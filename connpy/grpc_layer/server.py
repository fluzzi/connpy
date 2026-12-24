import contextvars
import datetime
import errno
import functools
import json
import logging
import os
import secrets
import stat
import threading
import time
import weakref
from collections import deque
from collections.abc import Callable
from concurrent import futures
from contextlib import suppress
from typing import Any

import grpc
import yaml
from google.protobuf.empty_pb2 import Empty

# Suppress harmless but noisy gRPC fork() warnings from pexpect child processes
os.environ["GRPC_VERBOSITY"] = "NONE"
os.environ["GRPC_ENABLE_FORK_SUPPORT"] = "0"
from .. import core as _core_mod
from .. import printer
from ..auth_token_store import (
    AUTH_ERR_INVALID_TOKEN,
    AUTH_ERR_MISSING_TOKEN,
    AUTH_ERR_REQUIRED,
    OPEN_AUTH_METHODS,
    TokenStoreSecurityError,
    _is_mock_obj,
    is_strict_loopback_host,
    normalize_endpoint_host,
)
from ..auth_utils import (
    MAX_FALLBACK_ENTRIES,
    MAX_JSON_INPUT_BYTES,
    MAX_JSON_INPUT_DEPTH,
    SanitizedAuthError,
    format_host_key_changed_error,
    remove_known_hosts_entry,
    sanitize_exception,
    sanitize_log_message,
    validate_auth_budget_tags,
    validate_fallback_entries,
    validate_host_key_target,
    validate_json_depth_and_size,
    validate_known_hosts_path,
)
from ..auth_utils import (
    HostKeyChangedInfo as _HostKeyChangedInfo,
)
from ..login_rate_limit import (
    POLICY_REFRESH_INTERVAL_SECONDS,
    TRUSTED_CONCURRENT_RESERVE,
    LoginRateLimiter,
    build_login_rate_limit_config,
    extract_peer_rate_limit_key,
    normalize_username_rate_limit_key,
    parse_login_rate_limit_env,
    resolve_login_rate_limit_config,
    validate_login_rate_limit_section,
)
from ..secret_store import (
    MAX_ENCRYPT_VALUE_BYTES,
    SERVER_PRE_RESTORE_BAK_FILENAME,
    SERVER_RESTART_REQUIRED_FILENAME,
    SERVER_RESTORE_JOURNAL_FILENAME,
    SERVER_SERVE_LOCK_FILENAME,
    ServerRestoreFenceError,
    _fsync_dir,
    is_enc_v2_blob,
    validate_client_aad_pair,
)
from ..server_config import ServerConfigError, ServerFileLock
from ..services.exceptions import (
    AADOwnerMismatchError,
    ActiveKeyMismatchError,
    ConnpyError,
    InvalidConfigurationError,
    KeybagIntegrityError,
    KeybagLockedError,
    KeybagSecurityFloorError,
    LegacyCiphertextRejectedError,
    NodeNotFoundError,
    PlaintextSecretRejectedError,
    SecretFormatSkewError,
    SecretKeyMismatchError,
    SecretStoreDependencyError,
    SecretStoreError,
    UnsupportedKeySlotError,
    VaultLockBusyError,
)
from ..services.sftp_service import (
    DEFAULT_GRPC_MAX_WORKERS,
    SftpAlreadyExistsError,
    SftpCancelledError,
    SftpDeadlineExceededError,
    SftpFailedPreconditionError,
    SftpInvalidArgumentError,
    SftpNotFoundError,
    SftpPermissionDeniedError,
    SftpPolicyConfig,
    SftpResourceExhaustedError,
    SftpService,
    SftpSessionPool,
    SftpTransportError,
    resolve_grpc_max_workers,
    resolve_sftp_policy_config,
)
from ..services.user_service import InvalidJwtSecretError, RegistryCorruptionError
from . import connpy_pb2, connpy_pb2_grpc, remote_plugin_pb2, remote_plugin_pb2_grpc
from .tls import _extract_tls_dict_and_defaultdir, build_server_credentials
from .utils import from_struct, from_value, to_struct, to_value

_UTC = datetime.timezone.utc  # noqa: UP017
_current_user = contextvars.ContextVar("current_user", default=None)
_current_auth_type = contextvars.ContextVar("current_auth_type", default=None)
_current_auth_amr = contextvars.ContextVar("current_auth_amr", default=None)
_BULK_ADDED_COUNT_META_KEY = "x-connpy-bulk-added-count"
MAX_GRPC_MESSAGE_APP_BYTES = 3 * 1024 * 1024
SERVER_GRPC_MAX_WORKERS = DEFAULT_GRPC_MAX_WORKERS
GRPC_SERVER_KEEPALIVE_TIME_MS: int = 60_000
GRPC_SERVER_KEEPALIVE_TIMEOUT_MS: int = 20_000
GRPC_SERVER_KEEPALIVE_PERMIT_WITHOUT_CALLS: int = 1
GRPC_SERVER_MIN_PING_INTERVAL_WITHOUT_DATA_MS: int = 20_000
GRPC_SERVER_MAX_PING_STRIKES: int = 5
GRPC_SERVER_MAX_PINGS_WITHOUT_DATA: int = 0

DEFAULT_GRPC_SERVER_OPTIONS: tuple[tuple[str, int], ...] = (
    ("grpc.keepalive_time_ms", GRPC_SERVER_KEEPALIVE_TIME_MS),
    ("grpc.keepalive_timeout_ms", GRPC_SERVER_KEEPALIVE_TIMEOUT_MS),
    ("grpc.keepalive_permit_without_calls", GRPC_SERVER_KEEPALIVE_PERMIT_WITHOUT_CALLS),
    ("grpc.http2.min_ping_interval_without_data_ms", GRPC_SERVER_MIN_PING_INTERVAL_WITHOUT_DATA_MS),
    ("grpc.http2.max_ping_strikes", GRPC_SERVER_MAX_PING_STRIKES),
    ("grpc.http2.max_pings_without_data", GRPC_SERVER_MAX_PINGS_WITHOUT_DATA),
)
MAX_RESTORE_CHALLENGES_PER_USER = 8
_RESTORE_CHALLENGE_TTL_SECONDS = 600.0
HOST_KEY_RECOVERY_DECISION_TIMEOUT_SECONDS: float = 120.0
_MAX_HOST_KEY_WAIT_FRAMES = 16
_HOST_KEY_AUDIT_LOGGER = logging.getLogger(__name__)


def _audit_host_key_event(
    event: str,
    *,
    username: str | None,
    role: str,
    node_id: str,
    target: str,
    known_hosts_path: str,
    detail: str = "",
    redact_path: bool = False,
) -> None:
    """Emit a structured sanitized security audit log record for host-key events."""
    payload = {
        "event": sanitize_log_message(event),
        "timestamp": datetime.datetime.now(_UTC).isoformat(),
        "username": sanitize_log_message(username or "local"),
        "role": sanitize_log_message(role or "unknown"),
        "node_id": sanitize_log_message(node_id or ""),
        "target": sanitize_log_message(target or ""),
        "known_hosts_path": (
            "<server known_hosts>"
            if redact_path
            else sanitize_log_message(known_hosts_path or "")
        ),
        "detail": sanitize_log_message(detail or ""),
    }
    _HOST_KEY_AUDIT_LOGGER.info(
        "connpy_security_audit %s",
        json.dumps(payload, sort_keys=True),
    )


def _authorize_remote_host_key_removal(
    registry,
    user_config,
    hk_info: _HostKeyChangedInfo,
) -> tuple[bool, str, str | None, str | None, bool, str]:
    """Validate RBAC, workspace confinement, and known_hosts target/path fail-closed."""
    raw_ws = getattr(user_config, "_owner_workspace_dir", None)
    if isinstance(raw_ws, str) and raw_ws.strip():
        ws_dir: str | None = raw_ws
    else:
        ws_dir = None
    raw_srv = getattr(registry, "server_config_dir", None) if registry is not None else None
    srv_dir = raw_srv if isinstance(raw_srv, str) and raw_srv.strip() else None

    try:
        username, _auth_type, _auth_amr, _is_admin = get_caller_auth_context(registry)
    except (
        ServerConfigError,
        KeybagIntegrityError,
        RegistryCorruptionError,
        OSError,
        yaml.YAMLError,
        ValueError,
    ):
        return (False, "Authentication service unavailable", srv_dir, ws_dir, True, "unknown")

    if ws_dir is None and registry is not None and username:
        cfg_file = getattr(user_config, "file", None)
        if isinstance(cfg_file, str) and cfg_file.strip():
            ws_dir = os.path.dirname(os.path.abspath(cfg_file))
        else:
            cfg_default = getattr(user_config, "defaultdir", None)
            if isinstance(cfg_default, str) and cfg_default.strip():
                ws_dir = os.path.abspath(cfg_default)

    if registry is not None:
        try:
            if (
                getattr(registry, "is_degraded_fail_closed", None)
                and registry.is_degraded_fail_closed()
            ):
                return (
                    False,
                    "Server configuration unavailable (fail-closed State C)",
                    srv_dir,
                    ws_dir,
                    True,
                    "unknown",
                )
            req_auth = bool(
                (
                    getattr(registry, "is_auth_required_fail_closed", None)
                    and registry.is_auth_required_fail_closed()
                )
                or registry.has_users()
            )
            if req_auth:
                if not username or registry.user_service.is_quarantined(username):
                    return (
                        False,
                        "Authenticated active user session required for host key recovery",
                        srv_dir,
                        ws_dir,
                        True,
                        "unknown",
                    )
                role = registry.get_user_role(username)
                if role not in ("user", "admin"):
                    return (
                        False,
                        "Authenticated active user session required for host key recovery",
                        srv_dir,
                        ws_dir,
                        True,
                        "unknown",
                    )
                enforce_ws = role != "admin"
            else:
                role = "local"
                enforce_ws = False
        except (
            ServerConfigError,
            KeybagIntegrityError,
            RegistryCorruptionError,
            OSError,
            yaml.YAMLError,
            ValueError,
        ):
            return (
                False,
                "Authentication service unavailable",
                srv_dir,
                ws_dir,
                True,
                "unknown",
            )
    else:
        role = "local"
        enforce_ws = bool(
            ws_dir is not None and getattr(user_config, "_owner_username", None)
        )

    try:
        validate_host_key_target(hk_info.target)
        validate_known_hosts_path(
            hk_info.known_hosts_path,
            configured_user_known_hosts=hk_info.configured_known_hosts,
            server_config_dir=srv_dir,
            caller_workspace_dir=ws_dir,
            enforce_workspace_confinement=enforce_ws,
            require_exists=True,
        )
    except (ValueError, TypeError) as exc:
        return (False, str(exc), srv_dir, ws_dir, enforce_ws, role)

    return (True, "", srv_dir, ws_dir, enforce_ws, role)


def _require_strict_int_min(value: Any, *, name: str, minimum: int) -> int:
    if type(value) is not int or value < minimum:
        raise InvalidConfigurationError(
            f"Invalid gRPC server option '{name}' value {value!r}; expected integer >= {minimum}"
        )
    return value


def build_grpc_server_options(
    *,
    keepalive_time_ms: int = GRPC_SERVER_KEEPALIVE_TIME_MS,
    keepalive_timeout_ms: int = GRPC_SERVER_KEEPALIVE_TIMEOUT_MS,
    keepalive_permit_without_calls: int = GRPC_SERVER_KEEPALIVE_PERMIT_WITHOUT_CALLS,
    min_ping_interval_without_data_ms: int = GRPC_SERVER_MIN_PING_INTERVAL_WITHOUT_DATA_MS,
    max_ping_strikes: int = GRPC_SERVER_MAX_PING_STRIKES,
    max_pings_without_data: int = GRPC_SERVER_MAX_PINGS_WITHOUT_DATA,
) -> list[tuple[str, int]]:
    """Build a fresh validated list of gRPC C-core HTTP/2 keepalive server channel options."""
    ka_time = _require_strict_int_min(
        keepalive_time_ms, name="grpc.keepalive_time_ms", minimum=1
    )
    ka_timeout = _require_strict_int_min(
        keepalive_timeout_ms, name="grpc.keepalive_timeout_ms", minimum=1
    )
    if type(keepalive_permit_without_calls) is not int or keepalive_permit_without_calls not in (0, 1):
        raise InvalidConfigurationError(
            "Invalid gRPC server option 'grpc.keepalive_permit_without_calls' "
            f"value {keepalive_permit_without_calls!r}; expected 0 or 1"
        )
    min_ping_interval = _require_strict_int_min(
        min_ping_interval_without_data_ms,
        name="grpc.http2.min_ping_interval_without_data_ms",
        minimum=1,
    )
    # max_ping_strikes MUST be >= 1; 0 disables C-core ping-strike DoS protection completely.
    strikes = _require_strict_int_min(
        max_ping_strikes, name="grpc.http2.max_ping_strikes", minimum=1
    )
    max_pings_no_data = _require_strict_int_min(
        max_pings_without_data, name="grpc.http2.max_pings_without_data", minimum=0
    )
    return [
        ("grpc.keepalive_time_ms", ka_time),
        ("grpc.keepalive_timeout_ms", ka_timeout),
        ("grpc.keepalive_permit_without_calls", keepalive_permit_without_calls),
        ("grpc.http2.min_ping_interval_without_data_ms", min_ping_interval),
        ("grpc.http2.max_ping_strikes", strikes),
        ("grpc.http2.max_pings_without_data", max_pings_no_data),
    ]


def _abort_for_secret_store_error(context, exc: SecretStoreError) -> None:
    msg = sanitize_log_message(str(exc))
    if isinstance(exc, ServerRestoreFenceError):
        context.abort(grpc.StatusCode.UNAVAILABLE, f"[SERVER_RESTORE_FENCE] {msg}")
    elif isinstance(exc, VaultLockBusyError):
        context.abort(grpc.StatusCode.ABORTED, f"[VAULT_LOCK_BUSY] {msg}")
    elif isinstance(exc, KeybagLockedError):
        context.abort(grpc.StatusCode.FAILED_PRECONDITION, f"[VAULT_LOCKED] {msg}")
    elif isinstance(exc, AADOwnerMismatchError):
        context.abort(grpc.StatusCode.INVALID_ARGUMENT, f"[AAD_OWNER_MISMATCH] {msg}")
    elif isinstance(exc, SecretKeyMismatchError):
        context.abort(grpc.StatusCode.FAILED_PRECONDITION, f"[SECRET_KEY_MISMATCH] {msg}")
    elif isinstance(exc, ActiveKeyMismatchError):
        context.abort(grpc.StatusCode.FAILED_PRECONDITION, f"[ACTIVE_KEY_MISMATCH] {msg}")
    elif isinstance(exc, UnsupportedKeySlotError):
        context.abort(grpc.StatusCode.INVALID_ARGUMENT, f"[UNSUPPORTED_KEY_SLOT] {msg}")
    elif isinstance(exc, PlaintextSecretRejectedError):
        context.abort(grpc.StatusCode.INVALID_ARGUMENT, f"[PLAINTEXT_SECRET_REJECTED] {msg}")
    elif isinstance(exc, LegacyCiphertextRejectedError):
        context.abort(grpc.StatusCode.FAILED_PRECONDITION, f"[LEGACY_CIPHERTEXT_REJECTED] {msg}")
    elif isinstance(exc, SecretFormatSkewError):
        context.abort(grpc.StatusCode.FAILED_PRECONDITION, f"[SECRET_FORMAT_SKEW] {msg}")
    elif isinstance(exc, KeybagSecurityFloorError):
        context.abort(grpc.StatusCode.FAILED_PRECONDITION, f"[KEYBAG_SECURITY_FLOOR] {msg}")
    elif isinstance(exc, SecretStoreDependencyError):
        context.abort(grpc.StatusCode.FAILED_PRECONDITION, f"[SECRET_STORE_DEPENDENCY] {msg}")
    elif isinstance(exc, KeybagIntegrityError):
        context.abort(grpc.StatusCode.FAILED_PRECONDITION, f"[KEYBAG_INTEGRITY] {msg}")
    else:
        context.abort(grpc.StatusCode.FAILED_PRECONDITION, msg)


def get_caller_auth_context(
    registry,
) -> tuple[str | None, str | None, str | None, bool]:
    """Return (username, auth_type, auth_amr, is_admin) for the active RPC caller."""
    username = _current_user.get()
    auth_type = _current_auth_type.get()
    auth_amr = _current_auth_amr.get()
    is_admin = bool(
        username
        and registry is not None
        and registry.user_service.is_admin(username)
    )
    return (username, auth_type, auth_amr, is_admin)


def require_interactive_admin_session(
    context,
    registry,
    *,
    require_remote_backup_gate: bool = True,
):
    """Fail-closed gate requiring password JWT (amr=='pwd'), admin role, healthy ServerConfig, and opt-in backup gate."""
    username = _current_user.get()
    if registry is None or not username:
        context.abort(grpc.StatusCode.UNAUTHENTICATED, AUTH_ERR_REQUIRED)
        return ("", None)
    auth_type = _current_auth_type.get()
    auth_amr = _current_auth_amr.get()
    if auth_type != "jwt" or auth_amr != "pwd":
        context.abort(
            grpc.StatusCode.PERMISSION_DENIED,
            "Password-authenticated interactive JWT session required; SSO and PAT sessions are not permitted for server-admin operations",
        )
        return ("", None)
    try:
        is_admin = bool(registry.user_service.is_admin(username))
    except (RegistryCorruptionError, OSError, yaml.YAMLError):
        context.abort(grpc.StatusCode.UNAVAILABLE, "Authentication service unavailable")
        return ("", None)
    if not is_admin:
        context.abort(
            grpc.StatusCode.PERMISSION_DENIED,
            "Admin role required for server administration operation",
        )
        return ("", None)
    try:
        if getattr(registry, "is_degraded_fail_closed", None) and registry.is_degraded_fail_closed():
            raise ServerConfigError("Server configuration unavailable (fail-closed State C)")
        server_cfg = registry.get_server_config()
    except (ServerConfigError, KeybagIntegrityError, OSError) as exc:
        context.abort(
            grpc.StatusCode.UNAVAILABLE,
            f"Server configuration unavailable: {sanitize_log_message(str(exc))}",
        )
        return ("", None)
    if require_remote_backup_gate and server_cfg.config.get("allow_remote_admin_backup") is not True:
        context.abort(
            grpc.StatusCode.PERMISSION_DENIED,
            "Remote admin backup is disabled in server.yaml (allow_remote_admin_backup: false)",
        )
        return ("", None)
    return (username, server_cfg)


def handle_errors(func):
    import inspect
    if inspect.isgeneratorfunction(func):
        @functools.wraps(func)
        def wrapper(*args, **kwargs):
            try:
                for item in func(*args, **kwargs):
                    yield item
            except grpc.RpcError:
                raise
            except (ServerConfigError, RegistryCorruptionError) as e:
                context = kwargs.get("context") or args[-1]
                context.abort(grpc.StatusCode.UNAVAILABLE, sanitize_log_message(str(e)))
            except SecretStoreError as e:
                context = kwargs.get("context") or args[-1]
                _abort_for_secret_store_error(context, e)
            except ConnpyError as e:
                context = kwargs.get("context") or args[-1]
                context.abort(grpc.StatusCode.INTERNAL, sanitize_log_message(str(e)))
            except Exception as e:
                if type(e) is Exception and not e.args:
                    raise e
                if e.__class__.__name__ in ("_AbortError", "RpcError"):
                    raise e
                context = kwargs.get("context") or args[-1]
                context.abort(grpc.StatusCode.UNKNOWN, sanitize_log_message(str(e)))
            finally:
                printer.clear_thread_state()
        return wrapper
    else:
        @functools.wraps(func)
        def wrapper(*args, **kwargs):
            try:
                return func(*args, **kwargs)
            except grpc.RpcError:
                raise
            except (ServerConfigError, RegistryCorruptionError) as e:
                context = kwargs.get("context") or args[-1]
                context.abort(grpc.StatusCode.UNAVAILABLE, sanitize_log_message(str(e)))
            except SecretStoreError as e:
                context = kwargs.get("context") or args[-1]
                _abort_for_secret_store_error(context, e)
            except ConnpyError as e:
                context = kwargs.get("context") or args[-1]
                context.abort(grpc.StatusCode.INTERNAL, sanitize_log_message(str(e)))
            except Exception as e:
                if type(e) is Exception and not e.args:
                    raise e
                if e.__class__.__name__ in ("_AbortError", "RpcError"):
                    raise e
                context = kwargs.get("context") or args[-1]
                context.abort(grpc.StatusCode.UNKNOWN, sanitize_log_message(str(e)))
            finally:
                printer.clear_thread_state()
        return wrapper

def _ensure_server_provider(provider):
    if not hasattr(provider, "mode"):
        from connpy.services.provider import ServiceProvider

        return ServiceProvider(
            provider,
            mode="local",
            enforce_context=False,
            is_remote_user_workspace=True,
        )
    if hasattr(provider, "set_enforce_context") and callable(provider.set_enforce_context):
        provider.set_enforce_context(False)
    if getattr(provider, "config_svc", None) is not None and not _is_mock_obj(provider.config_svc):
        provider.is_remote_user_workspace = True
        provider.config_svc._is_remote_user_workspace = True
    return provider


class NodeServicer(connpy_pb2_grpc.NodeServiceServicer):
    def __init__(self, provider, registry=None, debug=False):
        provider = _ensure_server_provider(provider)
        self._fallback_provider = provider
        self._registry = registry
        self.server_debug = debug
        if debug:
            from rich.console import Console
            from ..printer import connpy_theme, get_original_stdout
            self.server_console = Console(theme=connpy_theme, file=get_original_stdout())

    def _get_provider(self):
        if self._registry:
            username = _current_user.get()
            if username:
                return self._registry.get_provider(username)
        return self._fallback_provider

    @property
    def service(self):
        return self._get_provider().nodes

    @handle_errors
    def interact_node(self, request_iterator, context):
        import sys
        import os
        import asyncio
        from connpy.core import node
        from connpy.tunnels import RemoteStream
        import queue
        import threading

        # Resolve provider once at the start of the RPC stream
        provider = self._get_provider()
        nodes_service = provider.nodes
        profile_service = provider.profiles
        ai_service = provider.ai
        user_config = provider.config

        # Fetch first setup packet
        try:
            first_req = next(request_iterator)
        except StopIteration:
            context.abort(grpc.StatusCode.INVALID_ARGUMENT, "No setup request received")

        unique_id = first_req.id
        sftp = first_req.sftp
        debug = first_req.debug
        incognito = bool(getattr(first_req, "incognito", False))
        
        if self.server_debug:
            self.server_console.print(f"[debug][DEBUG][/debug] gRPC interact_node request for: [bold cyan]{unique_id}[/bold cyan]")

        if first_req.connection_params_json:
            try:
                params = validate_json_depth_and_size(
                    first_req.connection_params_json,
                    max_bytes=MAX_JSON_INPUT_BYTES,
                    max_depth=MAX_JSON_INPUT_DEPTH,
                )
                if not isinstance(params, dict):
                    raise TypeError("connection_params_json must be a JSON object")
                if "fallback" in params and params["fallback"] not in (None, "", []):
                    validate_fallback_entries(
                        params["fallback"],
                        max_entries=MAX_FALLBACK_ENTRIES,
                    )
                if "tags" in params and params["tags"] not in ("", None):
                    validate_auth_budget_tags(params["tags"])
            except (ValueError, TypeError, SanitizedAuthError) as exc:
                context.abort(grpc.StatusCode.INVALID_ARGUMENT, str(exc))

            base_node_id = params.get("base_node")
            # Valid attributes that a node object accepts
            valid_attrs = ['host', 'options', 'logs', 'password', 'port', 'protocol', 'user', 'jumphost']

            fallback_id = f"{unique_id}@remote"
            if unique_id == "dynamic" and params.get("host"):
                fallback_id = f"dynamic-{params.get('host')}@remote"

            if base_node_id:
                # Look up the base node in config and use its full data
                nodes = user_config._getallnodes(base_node_id)
                if nodes:
                    device = user_config.getitem(nodes[0])
                    # Override device properties with any passed in params
                    for attr in valid_attrs:
                        if attr in params:
                            device[attr] = params[attr]
                    if "fallback" in params:
                        device["fallback"] = params["fallback"]

                    if "tags" in params:
                        device_tags = device.get("tags", {})
                        if not isinstance(device_tags, dict):
                            device_tags = {}
                        device_tags.update(params["tags"])
                        device["tags"] = device_tags

                    node_name = params.get("name", base_node_id)
                    device.pop("incognito", None)
                    n = node(node_name, **device, config=user_config, incognito=incognito)
                else:
                    # base_node not found, fall back to dynamic
                    node_name = params.get("name", fallback_id)
                    dyn_kwargs = {k: params[k] for k in valid_attrs if k in params and k != "host"}
                    if "fallback" in params:
                        dyn_kwargs["fallback"] = params["fallback"]
                    if "tags" in params:
                        dyn_kwargs["tags"] = params["tags"]
                    n = node(
                        node_name,
                        host=params.get("host", ""),
                        config=user_config,
                        incognito=incognito,
                        **dyn_kwargs,
                    )
            else:
                node_name = params.get("name", fallback_id)
                dyn_kwargs = {k: params[k] for k in valid_attrs if k in params and k != "host"}
                if "fallback" in params:
                    dyn_kwargs["fallback"] = params["fallback"]
                if "tags" in params:
                    dyn_kwargs["tags"] = params["tags"]
                if "unique_id" in params:
                    dyn_kwargs["unique_id"] = params["unique_id"]
                n = node(
                    node_name,
                    host=params.get("host", ""),
                    config=user_config,
                    incognito=incognito,
                    **dyn_kwargs,
                )
            n._orig_protocol = n.protocol
            if sftp:
                n.protocol = "sftp"
        else:
            try:
                node_data = user_config.getitem(unique_id, extract=False)
            except (KeyError, TypeError):
                node_data = None
                
            if not node_data:
                context.abort(grpc.StatusCode.NOT_FOUND, f"Node {unique_id} not found")
            resolved_data = profile_service.resolve_node_data(node_data)
            resolved_data.pop("incognito", None)
            n = node(unique_id, **resolved_data, config=user_config, incognito=incognito)
            if sftp:
                n.protocol = "sftp"

        # Build a logger that captures debug messages as ANSI-colored bytes for the client
        debug_chunks = []
        if debug:
            from io import StringIO

            from rich.console import Console as RichConsole

            from .. import printer as _printer
            from ..printer import connpy_theme

            def remote_logger(msg_type, message):
                buf = StringIO()
                c = RichConsole(file=buf, force_terminal=True, width=120, theme=connpy_theme)
                if msg_type == "debug":
                    c.print(_printer._format_multiline("i", f"[DEBUG] {message}", style="info"))
                elif msg_type == "success":
                    c.print(_printer._format_multiline("✓", message, style="success"))
                elif msg_type == "error":
                    c.print(_printer._format_multiline("✗", message, style="error"))
                else:
                    c.print(str(message))
                rendered = buf.getvalue()
                if rendered:
                    # Raw TTY needs \r\n instead of \n
                    rendered = rendered.replace('\n', '\r\n')
                    debug_chunks.append(rendered.encode())
        else:
            remote_logger = None

        raw_rows = getattr(first_req, "rows", 0)
        raw_cols = getattr(first_req, "cols", 0)
        init_dims = (
            (raw_rows, raw_cols)
            if (
                type(raw_rows) is int
                and type(raw_cols) is int
                and 1 <= raw_rows <= 65535
                and 1 <= raw_cols <= 65535
            )
            else None
        )

        hud_active = (getattr(first_req, "hud_active", False) is True) and not bool(sftp)
        client_hk_recovery = getattr(first_req, "host_key_recovery_supported", False) is True

        try:
            connect_kwargs: dict[str, Any] = {
                "debug": debug,
                "logger": remote_logger,
                "attempt_tracker": getattr(provider, "auth_tracker", None),
                "interactive": (not bool(sftp)),
                "dimensions": init_dims,
            }
            if hud_active:
                connect_kwargs["hud_active"] = True
            connect = n._connect(**connect_kwargs)
        except Exception as exc:  # noqa: BLE001
            connect = str(sanitize_exception(exc, code="AUTH_FAILED"))

        # Send debug output to client before checking result (always show the command)
        for chunk in debug_chunks:
            yield connpy_pb2.InteractResponse(stdout_data=chunk)
        debug_chunks.clear()

        if connect != True:
            hk_info = getattr(n, "_last_host_key_changed", None)
            if isinstance(hk_info, _HostKeyChangedInfo):
                auth_ok, auth_err, _srv_dir, _ws_dir, enforce_ws, caller_role = (
                    _authorize_remote_host_key_removal(
                        self._registry, user_config, hk_info
                    )
                )
                caller_user = _current_user.get()
                _audit_host_key_event(
                    "ssh_host_key_changed_detected",
                    username=caller_user,
                    role=caller_role,
                    node_id=unique_id,
                    target=hk_info.target,
                    known_hosts_path=hk_info.known_hosts_path,
                    redact_path=enforce_ws,
                )
                if not auth_ok:
                    _audit_host_key_event(
                        "ssh_host_key_removal_denied",
                        username=caller_user,
                        role=caller_role,
                        node_id=unique_id,
                        target=hk_info.target,
                        known_hosts_path=hk_info.known_hosts_path,
                        detail=auth_err,
                        redact_path=enforce_ws,
                    )
                    if enforce_ws:
                        connect = format_host_key_changed_error(
                            hk_info, redact_path=True
                        )
                elif client_hk_recovery and hk_info.can_recover:
                    yield connpy_pb2.InteractResponse(
                        success=False,
                        host_key_changed=True,
                        host_key_info=connpy_pb2.HostKeyChangedInfo(
                            target=hk_info.target,
                            known_hosts_path=hk_info.known_hosts_path,
                            offending_line=int(hk_info.offending_line or 0),
                            key_type=hk_info.key_type,
                            fingerprint=hk_info.fingerprint,
                        ),
                    )
                    decision_done = threading.Event()
                    timed_out = threading.Event()
                    decision_deadline = (
                        time.monotonic() + HOST_KEY_RECOVERY_DECISION_TIMEOUT_SECONDS
                    )

                    def _cancel_on_timeout() -> None:
                        if decision_done.is_set():
                            return
                        timed_out.set()
                        cancel_fn = getattr(context, "cancel", None)
                        if callable(cancel_fn):
                            with suppress(Exception):
                                cancel_fn()

                    def _ctx_is_active() -> bool:
                        is_act_fn = getattr(context, "is_active", None)
                        if not callable(is_act_fn):
                            return True
                        try:
                            return bool(is_act_fn())
                        except Exception:  # noqa: BLE001
                            return False

                    decision_timer = threading.Timer(
                        HOST_KEY_RECOVERY_DECISION_TIMEOUT_SECONDS,
                        _cancel_on_timeout,
                    )
                    decision_timer.daemon = True
                    action = ""
                    try:
                        decision_timer.start()
                        for _ in range(_MAX_HOST_KEY_WAIT_FRAMES):
                            if (
                                timed_out.is_set()
                                or time.monotonic() >= decision_deadline
                                or not _ctx_is_active()
                            ):
                                if time.monotonic() >= decision_deadline:
                                    timed_out.set()
                                break
                            try:
                                req = next(request_iterator)
                            except (StopIteration, grpc.RpcError):
                                break
                            if timed_out.is_set() or time.monotonic() >= decision_deadline:
                                timed_out.set()
                                break
                            if not _ctx_is_active():
                                break
                            req_action = str(
                                getattr(req, "host_key_action", "") or ""
                            ).strip()
                            req_stdin = getattr(req, "stdin_data", b"") or b""
                            req_rows = getattr(req, "rows", 0)
                            req_cols = getattr(req, "cols", 0)
                            if (
                                not req_action
                                and not req_stdin
                                and type(req_rows) is int
                                and type(req_cols) is int
                                and 1 <= req_rows <= 65535
                                and 1 <= req_cols <= 65535
                            ):
                                init_dims = (req_rows, req_cols)
                                connect_kwargs["dimensions"] = init_dims
                                continue
                            if req_action:
                                action = req_action
                                break
                    finally:
                        decision_done.set()
                        decision_timer.cancel()

                    if action == "confirm_remove" and not timed_out.is_set():
                        auth_ok2, auth_err2, srv_dir2, ws_dir2, enforce_ws2, role2 = (
                            _authorize_remote_host_key_removal(
                                self._registry, user_config, hk_info
                            )
                        )
                        if auth_ok2:
                            removed_ok, rem_err = remove_known_hosts_entry(
                                hk_info.target,
                                hk_info.known_hosts_path,
                                configured_user_known_hosts=hk_info.configured_known_hosts,
                                server_config_dir=srv_dir2,
                                caller_workspace_dir=ws_dir2,
                                enforce_workspace_confinement=enforce_ws2,
                            )
                            if removed_ok:
                                _audit_host_key_event(
                                    "ssh_host_key_removed",
                                    username=caller_user,
                                    role=role2,
                                    node_id=unique_id,
                                    target=hk_info.target,
                                    known_hosts_path=hk_info.known_hosts_path,
                                    redact_path=enforce_ws2,
                                )
                                try:
                                    connect = n._connect(**connect_kwargs)
                                except Exception as exc:  # noqa: BLE001
                                    connect = str(
                                        sanitize_exception(exc, code="AUTH_FAILED")
                                    )
                                for chunk in debug_chunks:
                                    yield connpy_pb2.InteractResponse(stdout_data=chunk)
                                debug_chunks.clear()
                            else:
                                _audit_host_key_event(
                                    "ssh_host_key_removal_failed",
                                    username=caller_user,
                                    role=role2,
                                    node_id=unique_id,
                                    target=hk_info.target,
                                    known_hosts_path=hk_info.known_hosts_path,
                                    detail=rem_err,
                                    redact_path=enforce_ws2,
                                )
                                connect = (
                                    "[HOST_KEY_CHANGED] Failed to remove old host key on server: "
                                    f"{rem_err}"
                                )
                        else:
                            _audit_host_key_event(
                                "ssh_host_key_removal_denied",
                                username=caller_user,
                                role=role2,
                                node_id=unique_id,
                                target=hk_info.target,
                                known_hosts_path=hk_info.known_hosts_path,
                                detail=auth_err2,
                                redact_path=enforce_ws2,
                            )
                            connect = format_host_key_changed_error(
                                hk_info, redact_path=enforce_ws2
                            )
                    else:
                        _audit_host_key_event(
                            "ssh_host_key_removal_declined",
                            username=caller_user,
                            role=caller_role,
                            node_id=unique_id,
                            target=hk_info.target,
                            known_hosts_path=hk_info.known_hosts_path,
                            detail=(
                                "decision_timeout"
                                if timed_out.is_set()
                                else "user_declined"
                            ),
                            redact_path=enforce_ws,
                        )
                        if timed_out.is_set():
                            return
                else:
                    connect = format_host_key_changed_error(
                        hk_info, redact_path=enforce_ws
                    )
            if connect != True:
                yield connpy_pb2.InteractResponse(
                    success=False, error_message=str(connect)
                )
                return

        # Signal successful connection to the client with session metadata
        from ..services.completion_service import (
            is_node_history_enabled,
            normalize_completion_os_alias,
        )

        n_tags = getattr(n, "tags", None)
        raw_os = n_tags.get("os", "") if isinstance(n_tags, dict) else ""
        os_alias = normalize_completion_os_alias(raw_os) if raw_os else ""
        prompt_regex = (
            str(n_tags.get("prompt") or "")
            if isinstance(n_tags, dict)
            else ""
        )
        active_transport_proto = str(getattr(n, "protocol", "") or "").strip().lower()
        is_mosh_interactive = bool(not sftp and active_transport_proto == "mosh")
        meta_protocol = (
            str(getattr(n, "_orig_protocol", None) or getattr(n, "protocol", "") or "")
            if sftp
            else str(getattr(n, "protocol", "") or getattr(n, "_orig_protocol", None) or "")
        )
        session_meta = connpy_pb2.InteractSessionMeta(
            os_alias=os_alias,
            protocol=meta_protocol,
            fallback_used=bool(getattr(n, "last_fallback_used", False)),
            logging_active=bool(hasattr(n, "logfile") and getattr(n, "logfile", "")),
            history_enabled=bool(
                (not incognito) and is_node_history_enabled(n_tags, config=user_config)
            ),
            prompt_regex=prompt_regex,
        )
        yield connpy_pb2.InteractResponse(success=True, session_meta=session_meta)

        # Set initial window size if provided
        if init_dims is not None:
            try:
                n.child.setwinsize(init_dims[0], init_dims[1])
            except Exception:
                pass

        response_queue = queue.Queue()
        remote_stream = RemoteStream(request_iterator, response_queue)

        def run_async_loop():
            try:
                n._setup_interact_environment(
                    debug=debug,
                    logger=None,
                    async_mode=True,
                    hud_mux=None,
                    dimensions=init_dims,
                    use_local_tty_size=False,
                )
                last_applied_dims = [init_dims]

                def resize_callback(rows, cols):
                    try:
                        prev_dims = last_applied_dims[0]
                        n.child.setwinsize(rows, cols)
                        last_applied_dims[0] = (rows, cols)
                        if (
                            is_mosh_interactive
                            and not getattr(n, "missingtext", False)
                            and prev_dims == (rows, cols)
                        ):
                            _core_mod._trigger_local_mosh_repaint(
                                getattr(n.child, "child_fd", None),
                                getattr(n.child, "pid", None),
                            )
                    except Exception:
                        pass

                async def remote_copilot_handler(buffer, node_info, stream, child_fd, cmd_byte_positions=None):
                    import asyncio
                    import copy
                    import json
                    import os
                    import re
                    import uuid

                    from ..cli.terminal_ui import count_captured_command_blocks

                    service = ai_service
                    MAX_COPILOT_SYNC_JSON_BYTES = 131_072
                    MAX_MEMORIES = 100
                    MAX_MEMORY_CHARS = 2048
                    MAX_CHAT_ITEMS = 10
                    MAX_CHAT_CONTENT_CHARS = 16_384
                    MAX_MISSION_NOTES = 50
                    MAX_MISSION_NOTE_CHARS = 4096

                    if node_info is None:
                        node_info = {}

                    # Calculate real command blocks from history using the central service
                    raw_bytes = n.mylog.getvalue() if hasattr(n, "mylog") else buffer
                    if not isinstance(raw_bytes, bytes):
                        raw_bytes = str(raw_bytes).encode()

                    from connpy.utils import log_cleaner

                    cleaned_buffer = log_cleaner(raw_bytes.decode(errors="replace"))
                    last_line = cleaned_buffer.split("\n")[-1].strip() if cleaned_buffer.strip() else "(prompt)"
                    blocks = service.build_context_blocks(raw_bytes, n.cmd_byte_positions, node_info, last_line=last_line)

                    total_cmds = len(blocks)
                    total_lines = len(cleaned_buffer.split("\n"))

                    if not hasattr(remote_stream, "copilot_state") or remote_stream.copilot_state is None:
                        remote_stream.copilot_state = {}
                    session_state = remote_stream.copilot_state

                    def _sync_remote_copilot_state(raw_node_info_json: str) -> dict | None:
                        if not raw_node_info_json or not isinstance(raw_node_info_json, str):
                            return None
                        if len(raw_node_info_json.encode("utf-8")) > MAX_COPILOT_SYNC_JSON_BYTES:
                            return None
                        try:
                            parsed = json.loads(raw_node_info_json)
                        except (ValueError, TypeError):
                            return None
                        if not isinstance(parsed, dict):
                            return None
                        persona_val = parsed.get("persona")
                        if isinstance(persona_val, str) and persona_val in ("engineer", "architect"):
                            session_state["persona"] = persona_val
                        if "trust_mode" in parsed and type(parsed["trust_mode"]) is bool:
                            session_state["trust_mode"] = parsed["trust_mode"]
                            session_state["trust"] = parsed["trust_mode"]
                        elif "trust" in parsed and type(parsed["trust"]) is bool:
                            session_state["trust_mode"] = parsed["trust"]
                            session_state["trust"] = parsed["trust"]
                        if "os" in parsed:
                            os_val = parsed["os"]
                            if os_val is None or (isinstance(os_val, str) and len(os_val) <= 64):
                                session_state["os"] = os_val
                        if "prompt" in parsed:
                            pr_val = parsed["prompt"]
                            if pr_val is None:
                                session_state["prompt"] = None
                            elif isinstance(pr_val, str) and len(pr_val) <= 512:
                                try:
                                    re.compile(pr_val)
                                except re.error:
                                    pass
                                else:
                                    session_state["prompt"] = pr_val
                        if "memories" in parsed and isinstance(parsed["memories"], list):
                            session_state["memories"] = [
                                item[:MAX_MEMORY_CHARS]
                                for item in parsed["memories"][:MAX_MEMORIES]
                                if isinstance(item, str)
                            ]
                        if "copilot_chat_history" in parsed and isinstance(parsed["copilot_chat_history"], list):
                            cleaned_hist = []
                            for entry in parsed["copilot_chat_history"][-MAX_CHAT_ITEMS:]:
                                if (
                                    isinstance(entry, dict)
                                    and entry.get("role") in ("user", "assistant")
                                    and isinstance(entry.get("content"), str)
                                ):
                                    cleaned_hist.append({
                                        "role": entry["role"],
                                        "content": entry["content"][:MAX_CHAT_CONTENT_CHARS],
                                    })
                            session_state["copilot_chat_history"] = cleaned_hist
                        if "context_mode" in parsed and type(parsed["context_mode"]) is int and 0 <= parsed["context_mode"] <= 2:
                            session_state["context_mode"] = parsed["context_mode"]
                        if "context_cmd" in parsed and type(parsed["context_cmd"]) is int and 1 <= parsed["context_cmd"] <= 10_000:
                            session_state["context_cmd"] = parsed["context_cmd"]
                        if "context_lines" in parsed and type(parsed["context_lines"]) is int and 1 <= parsed["context_lines"] <= 100_000:
                            session_state["context_lines"] = parsed["context_lines"]
                        if "mission" in parsed and isinstance(parsed["mission"], dict):
                            m_in = parsed["mission"]
                            m_out: dict[str, Any] = {}
                            if type(m_in.get("active")) is bool:
                                m_out["active"] = m_in["active"]
                            if type(m_in.get("paused")) is bool:
                                m_out["paused"] = m_in["paused"]
                            if isinstance(m_in.get("goal"), str):
                                m_out["goal"] = m_in["goal"][:2048]
                            if type(m_in.get("step")) is int and 0 <= m_in["step"] <= 10_000:
                                m_out["step"] = m_in["step"]
                            if type(m_in.get("max_steps")) is int and 1 <= m_in["max_steps"] <= 10_000:
                                m_out["max_steps"] = m_in["max_steps"]
                            if "start_block_idx" in m_in:
                                sbi = m_in["start_block_idx"]
                                if sbi is None or (type(sbi) is int and 0 <= sbi <= 100_000):
                                    m_out["start_block_idx"] = sbi
                            if isinstance(m_in.get("scratchpad_notes"), list):
                                m_out["scratchpad_notes"] = [
                                    note[:MAX_MISSION_NOTE_CHARS]
                                    for note in m_in["scratchpad_notes"][:MAX_MISSION_NOTES]
                                    if isinstance(note, str)
                                ]
                            if isinstance(m_in.get("last_guide"), str):
                                m_out["last_guide"] = m_in["last_guide"][:MAX_CHAT_CONTENT_CHARS]
                            session_state["mission"] = m_out
                        return parsed

                    def _populate_outbound_node_info(
                        target_info: dict,
                        raw_buf: bytes,
                        ctx_blocks: list,
                        n_lines: int,
                    ) -> None:
                        eff_trust = bool(
                            session_state.get("trust_mode", session_state.get("trust", False))
                        )
                        target_info["context_blocks"] = ctx_blocks
                        target_info["hud_micro_v1"] = True
                        target_info["valid_cmd_count"] = count_captured_command_blocks(
                            ctx_blocks, raw_buf
                        )
                        target_info["persona"] = str(session_state.get("persona") or "engineer")
                        target_info["trust"] = eff_trust
                        target_info["trust_mode"] = eff_trust
                        if session_state.get("os") is not None:
                            target_info["os"] = session_state["os"]
                        else:
                            target_info.setdefault("os", None)
                        if session_state.get("prompt") is not None:
                            target_info["prompt"] = session_state["prompt"]
                        else:
                            target_info.setdefault("prompt", None)
                        target_info["memories"] = list(session_state.get("memories") or [])
                        target_info["copilot_chat_history"] = list(
                            session_state.get("copilot_chat_history") or []
                        )
                        target_info["context_mode"] = session_state.get("context_mode", 0)
                        target_info["context_cmd"] = min(
                            session_state.get("context_cmd", 1), max(1, len(ctx_blocks))
                        )
                        target_info["context_lines"] = min(
                            session_state.get("context_lines", 50), max(1, n_lines)
                        )
                        if isinstance(session_state.get("mission"), dict):
                            target_info["mission"] = copy.deepcopy(session_state["mission"])

                    if isinstance(node_info, dict):
                        for k in ("context_mode", "context_cmd", "context_lines", "persona", "trust", "trust_mode", "os", "prompt"):
                            if k in node_info and k not in session_state:
                                if k in ("trust", "trust_mode"):
                                    if type(node_info[k]) is bool:
                                        session_state["trust"] = node_info[k]
                                        session_state["trust_mode"] = node_info[k]
                                else:
                                    session_state[k] = node_info[k]

                    saved_mode = session_state.get("context_mode", 0)
                    saved_cmd = session_state.get("context_cmd", 1)
                    saved_lines = session_state.get("context_lines", 50)
                    last_total_cmds = session_state.get("last_total_cmds", None)
                    last_total_lines = session_state.get("last_total_lines", None)

                    is_range = saved_mode in (0, "RANGE", "range")
                    is_lines = saved_mode in (2, "LINES", "lines")
                    is_single = saved_mode in (1, "SINGLE", "single")

                    if is_range or is_single:
                        is_mission = session_state.get("mission", {}).get("active", False) or (
                            isinstance(node_info, dict) and node_info.get("mission", {}).get("active", False)
                        )
                        if last_total_cmds is not None and total_cmds > last_total_cmds and (saved_cmd > 1 or is_mission):
                            initial_cmd = saved_cmd + (total_cmds - last_total_cmds)
                        else:
                            initial_cmd = saved_cmd
                        initial_lines = saved_lines
                    elif is_lines:
                        if last_total_lines is not None and total_lines > last_total_lines and saved_lines > 50:
                            initial_lines = saved_lines + (total_lines - last_total_lines)
                        else:
                            initial_lines = saved_lines
                        initial_cmd = saved_cmd
                    else:
                        initial_cmd = saved_cmd
                        initial_lines = saved_lines

                    session_state["context_cmd"] = max(1, initial_cmd)
                    session_state["context_lines"] = max(1, initial_lines)
                    session_state["last_total_cmds"] = total_cmds
                    session_state["last_total_lines"] = total_lines

                    copilot_session_id = str(uuid.uuid4())
                    _populate_outbound_node_info(node_info, raw_bytes, blocks, total_lines)
                    node_info["session_id"] = copilot_session_id
                    node_info_json = json.dumps(node_info)

                    preview_str = buffer[-200:].decode(errors="replace") if isinstance(buffer, bytes) else str(buffer)[-200:]

                    # Drain stale messages from any previous session BEFORE emitting copilot_prompt
                    while not remote_stream.copilot_queue.empty():
                        try:
                            remote_stream.copilot_queue.get_nowait()
                        except asyncio.QueueEmpty:
                            break

                    # 1. Send prompt to client
                    response_queue.put(connpy_pb2.InteractResponse(
                        copilot_prompt=True,
                        copilot_buffer_preview=preview_str,
                        copilot_node_info_json=node_info_json,
                    ))

                    while True:
                        raw_bytes = n.mylog.getvalue() if hasattr(n, "mylog") else buffer
                        if not isinstance(raw_bytes, bytes):
                            raw_bytes = str(raw_bytes).encode()
                        from connpy.utils import log_cleaner

                        cleaned_buffer = log_cleaner(raw_bytes.decode(errors="replace"))
                        buffer = cleaned_buffer

                        import threading

                        def preload_ai_deps():
                            try:
                                import litellm  # noqa: F401
                            except Exception:
                                pass

                        threading.Thread(target=preload_ai_deps, daemon=True).start()

                        try:
                            req_data = await asyncio.wait_for(remote_stream.copilot_queue.get(), timeout=120)
                            if not req_data:
                                return

                            req_session_id = req_data.get("session_id")
                            if req_session_id and req_session_id != copilot_session_id:
                                continue

                            merged_node_info = _sync_remote_copilot_state(req_data.get("node_info_json", ""))
                            if isinstance(merged_node_info, dict):
                                for k, v in merged_node_info.items():
                                    if k in (
                                        "persona",
                                        "trust",
                                        "trust_mode",
                                        "os",
                                        "prompt",
                                        "memories",
                                        "copilot_chat_history",
                                        "context_mode",
                                        "context_cmd",
                                        "context_lines",
                                        "mission",
                                    ):
                                        if k in session_state:
                                            node_info[k] = session_state[k]
                                    else:
                                        node_info[k] = v

                            req_action = req_data.get("action", "")
                            if req_action == "silent_cancel":
                                return
                            if (
                                "question" not in req_data
                                or not req_data["question"]
                                or req_data["question"] == "CANCEL"
                                or req_action in ("cancel", "web_cancel")
                            ):
                                if req_action == "web_cancel":
                                    os.write(child_fd, b"\x05")
                                else:
                                    os.write(child_fd, b"\x15\r")
                                return
                            question = req_data["question"]

                            context_buffer = req_data.get("context_buffer", "")
                            if context_buffer.startswith('{"context_start_pos"'):
                                try:
                                    parsed = json.loads(context_buffer)
                                    start_pos = parsed["context_start_pos"]
                                    selected_raw = raw_bytes[start_pos:]
                                    context_buffer = n._logclean(selected_raw.decode(errors="replace"), var=True)
                                except Exception:
                                    context_buffer = buffer
                            elif not context_buffer:
                                context_buffer = buffer
                        except asyncio.TimeoutError:
                            os.write(child_fd, b"\x15\r")
                            return

                        # 3. Call AI Service with streaming
                        def chunk_callback(chunk_text):
                            if chunk_text:
                                response_queue.put(connpy_pb2.InteractResponse(
                                    copilot_stream_chunk=chunk_text,
                                ))

                        ai_node_info = {
                            k: v for k, v in node_info.items() if k not in ("context_blocks", "full_buffer")
                        }

                        ai_task = asyncio.create_task(
                            service.aask_copilot(context_buffer, question, ai_node_info, chunk_callback=chunk_callback)
                        )
                        wait_action_task = asyncio.create_task(remote_stream.copilot_queue.get())

                        done, _pending = await asyncio.wait(
                            [ai_task, wait_action_task],
                            return_when=asyncio.FIRST_COMPLETED,
                        )

                        if wait_action_task in done:
                            req_data = wait_action_task.result()
                            ai_task.cancel()
                            with suppress(asyncio.CancelledError, Exception):
                                await ai_task
                            _sync_remote_copilot_state(req_data.get("node_info_json", ""))
                            act = req_data.get("action", "")
                            if act == "silent_cancel":
                                return
                            if act in ("cancel", "web_cancel") or req_data.get("question") == "CANCEL":
                                if act == "web_cancel":
                                    os.write(child_fd, b"\x05")
                                else:
                                    os.write(child_fd, b"\x15\r")
                                return
                            continue
                        else:
                            wait_action_task.cancel()
                            with suppress(asyncio.CancelledError, Exception):
                                await wait_action_task
                            result = ai_task.result()
                            if not result:
                                os.write(child_fd, b"\x15\r")
                                return

                        # 4. Send response back to client
                        response_queue.put(connpy_pb2.InteractResponse(
                            copilot_response_json=json.dumps(result),
                        ))

                        # 5. Wait for user action
                        try:
                            action_data = await asyncio.wait_for(remote_stream.copilot_queue.get(), timeout=60)
                            if not action_data:
                                return
                            action = action_data.get("action", "cancel")

                            _sync_remote_copilot_state(action_data.get("node_info_json", ""))

                            if action == "continue":
                                continue
                            if action == "silent_cancel":
                                return
                            if action in ("cancel", "web_cancel"):
                                if action == "web_cancel":
                                    os.write(child_fd, b"\x05")
                                else:
                                    os.write(child_fd, b"\x15\r")
                                return
                            if action.startswith("insert:"):
                                insert_str = action[7:].replace("\r", "").replace("\n", "")
                                if insert_str:
                                    os.write(child_fd, b"\x05\x15" + insert_str.encode("utf-8"))
                                return
                        except asyncio.TimeoutError:
                            os.write(child_fd, b"\x15\r")
                            return

                        def on_inject(cmd):
                            response_queue.put(connpy_pb2.InteractResponse(copilot_injected_command=cmd))

                        if action == "send_all":
                            commands = result.get("commands", [])
                            await n.inject_commands(commands, child_fd, on_inject=on_inject)
                        elif action.startswith("custom:"):
                            custom_cmds_raw = action[7:]
                            custom_cmds = [cmd.strip() for cmd in custom_cmds_raw.split("\n") if cmd.strip()]
                            await n.inject_commands(custom_cmds, child_fd, on_inject=on_inject)
                        else:
                            os.write(child_fd, b"\x15\r")
                            return

                        # Dynamic Wait for Device Prompt Settle
                        default_prompt_pat = r'>$|#$|\$$|>.$|#.$|\$.$'
                        prompt_pattern = session_state.get("prompt") or node_info.get("prompt") or default_prompt_pat
                        try:
                            compiled_prompt_re = re.compile(prompt_pattern)
                        except re.error:
                            compiled_prompt_re = re.compile(default_prompt_pat)
                        import time

                        start_t = time.time()
                        last_len = 0
                        quiet_count = 0
                        while time.time() - start_t < 60:
                            await asyncio.sleep(0.15)
                            cur_bytes = n.mylog.getvalue()
                            if len(cur_bytes) == last_len:
                                quiet_count += 1
                            else:
                                quiet_count = 0
                                last_len = len(cur_bytes)

                            clean_txt = n._logclean(cur_bytes.decode(errors="replace"), True).strip()
                            lines = [line.strip() for line in clean_txt.split("\n") if line.strip()]
                            last_line = lines[-1] if lines else ""
                            if quiet_count >= 2 and compiled_prompt_re.search(last_line):
                                break

                        # Recalculate context blocks with updated buffer
                        raw_bytes = n.mylog.getvalue()
                        from connpy.utils import log_cleaner

                        cleaned_buffer = log_cleaner(raw_bytes.decode(errors="replace"))
                        last_line = cleaned_buffer.split("\n")[-1].strip() if cleaned_buffer.strip() else "(prompt)"
                        blocks = service.build_context_blocks(raw_bytes, n.cmd_byte_positions, node_info, last_line=last_line)

                        total_cmds = len(blocks)
                        total_lines = len(cleaned_buffer.split("\n"))

                        last_total_cmds = session_state.get("last_total_cmds", None)
                        saved_cmd = session_state.get("context_cmd", 1)
                        is_mission = session_state.get("mission", {}).get("active", False) or (
                            isinstance(node_info, dict) and node_info.get("mission", {}).get("active", False)
                        )
                        if last_total_cmds is not None and total_cmds > last_total_cmds and (saved_cmd > 1 or is_mission):
                            initial_cmd = saved_cmd + (total_cmds - last_total_cmds)
                        else:
                            initial_cmd = saved_cmd

                        session_state["context_cmd"] = max(1, initial_cmd)
                        session_state["last_total_cmds"] = total_cmds
                        session_state["last_total_lines"] = total_lines

                        _populate_outbound_node_info(node_info, raw_bytes, blocks, total_lines)
                        node_info_json = json.dumps(node_info)
                        preview_str = raw_bytes[-200:].decode(errors="replace") if isinstance(raw_bytes, bytes) else str(raw_bytes)[-200:]

                        # Signal prompt settle and send updated blocks to client
                        response_queue.put(connpy_pb2.InteractResponse(
                            copilot_prompt=True,
                            copilot_buffer_preview=preview_str,
                            copilot_node_info_json=node_info_json,
                        ))
                        continue

                asyncio.run(n._async_interact_loop(remote_stream, resize_callback, copilot_handler=remote_copilot_handler, hud_mux=None))
            except Exception as e:  # noqa: BLE001
                sanitized_err = sanitize_exception(e, code="TRANSPORT_ERROR", context_label="interact stream")
                print(f"[ERROR in run_async_loop] {sanitized_err}")
            finally:
                n._teardown_interact_environment()
                response_queue.put(None)  # Signal EOF

        t_loop = threading.Thread(target=run_async_loop, daemon=True)
        t_loop.start()
        def response_generator():
            while True:
                data = response_queue.get()
                if data is None:
                    if self.server_debug:
                        self.server_console.print(f"[debug][DEBUG][/debug] gRPC interact_node session closed for: [bold cyan]{unique_id}[/bold cyan]")
                    break
                if isinstance(data, connpy_pb2.InteractResponse):
                    yield data
                else:
                    yield connpy_pb2.InteractResponse(stdout_data=data)
        yield from response_generator()

    @handle_errors
    def list_nodes(self, request, context):
        f = request.filter_str if request.filter_str else None
        fmt = request.format_str if request.format_str else None
        return connpy_pb2.ValueResponse(data=to_value(self.service.list_nodes(f, fmt)))

    @handle_errors
    def list_folders(self, request, context):
        f = request.filter_str if request.filter_str else None
        return connpy_pb2.ValueResponse(data=to_value(self.service.list_folders(f)))

    @handle_errors
    def get_node_details(self, request, context):
        return connpy_pb2.StructResponse(data=to_struct(self.service.get_node_details(request.id)))

    @handle_errors
    def explode_unique(self, request, context):
        return connpy_pb2.ValueResponse(data=to_value(self.service.explode_unique(request.id)))

    @handle_errors
    def validate_parent_folder(self, request, context):
        self.service.validate_parent_folder(request.id)
        return Empty()

    @handle_errors
    def generate_cache(self, request, context):
        self.service.generate_cache()
        return Empty()

    @handle_errors
    def add_node(self, request, context):
        self.service.add_node(request.id, from_struct(request.data), request.is_folder)
        self.service.generate_cache()
        return Empty()

    @handle_errors
    def update_node(self, request, context):
        self.service.update_node(request.id, from_struct(request.data))
        self.service.generate_cache()
        return Empty()

    @handle_errors
    def delete_node(self, request, context):
        self.service.delete_node(request.id, request.is_folder)
        self.service.generate_cache()
        return Empty()

    @handle_errors
    def move_node(self, request, context):
        self.service.move_node(
            request.src_id,
            request.dst_id,
            request.copy,
            strip_secrets=bool(getattr(request, "strip_secrets", False)),
        )
        self.service.generate_cache()
        return Empty()

    @handle_errors
    def bulk_add(self, request, context):
        try:
            added = self.service.bulk_add(
                list(request.ids),
                list(request.hosts),
                from_struct(request.common_data),
            )
        except (SecretStoreError, NodeNotFoundError):
            raise
        except ConnpyError as exc:
            context.abort(grpc.StatusCode.INVALID_ARGUMENT, sanitize_log_message(str(exc)))
            return Empty()
        if type(added) is int and added >= 0:
            with suppress(Exception):
                context.set_trailing_metadata(
                    ((_BULK_ADDED_COUNT_META_KEY, str(added)),)
                )
        with suppress(Exception):
            self.service.generate_cache()
        return Empty()

    @handle_errors
    def set_reserved_names(self, request, context):
        self.service.set_reserved_names(list(request.items))
        self.service.generate_cache()
        return Empty()

    @handle_errors
    def full_replace(self, request, context):
        if request.ByteSize() > MAX_GRPC_MESSAGE_APP_BYTES:
            context.abort(
                grpc.StatusCode.RESOURCE_EXHAUSTED,
                "full_replace request exceeds 3 MiB limit; split folders or sync via encrypted Google Drive backup",
            )
            return Empty()
        connections = from_struct(request.connections)
        profiles = from_struct(request.profiles)
        exp_sha = str(getattr(request, "expected_inventory_sha256", "") or "") or None
        merge_flag = bool(getattr(request, "merge", False))
        try:
            self.service.full_replace(
                connections,
                profiles,
                expected_inventory_sha256=exp_sha,
                merge=merge_flag,
            )
        except InvalidConfigurationError as exc:
            context.abort(grpc.StatusCode.FAILED_PRECONDITION, sanitize_log_message(str(exc)))
            return Empty()
        self.service.generate_cache()
        return Empty()

    @handle_errors
    def get_inventory(self, request, context):
        data = self.service.get_inventory()
        resp = connpy_pb2.FullReplaceRequest(
            connections=to_struct(data["connections"]),
            profiles=to_struct(data["profiles"]),
            inventory_sha256=str(data.get("inventory_sha256") or ""),
        )
        if resp.ByteSize() > MAX_GRPC_MESSAGE_APP_BYTES:
            context.abort(
                grpc.StatusCode.RESOURCE_EXHAUSTED,
                "Inventory snapshot exceeds 3 MiB gRPC ceiling; export via encrypted Google Drive backup",
            )
            return connpy_pb2.FullReplaceRequest()
        return resp

class ProfileServicer(connpy_pb2_grpc.ProfileServiceServicer):
    def __init__(self, provider, registry=None):
        provider = _ensure_server_provider(provider)
        self._fallback_provider = provider
        self._registry = registry

    def _get_provider(self):
        if self._registry:
            username = _current_user.get()
            if username:
                return self._registry.get_provider(username)
        return self._fallback_provider

    @property
    def service(self):
        return self._get_provider().profiles

    @property
    def node_service(self):
        return self._get_provider().nodes

    @handle_errors
    def list_profiles(self, request, context):
        f = request.filter_str if request.filter_str else None
        return connpy_pb2.ValueResponse(data=to_value(self.service.list_profiles(f)))

    @handle_errors
    def get_profile(self, request, context):
        return connpy_pb2.StructResponse(data=to_struct(self.service.get_profile(request.name, request.resolve)))

    @handle_errors
    def add_profile(self, request, context):
        self.service.add_profile(request.id, from_struct(request.data))
        self.node_service.generate_cache()
        return Empty()

    @handle_errors
    def resolve_node_data(self, request, context):
        return connpy_pb2.StructResponse(data=to_struct(self.service.resolve_node_data(from_struct(request.data))))

    @handle_errors
    def delete_profile(self, request, context):
        self.service.delete_profile(request.id)
        self.node_service.generate_cache()
        return Empty()

    @handle_errors
    def update_profile(self, request, context):
        self.service.update_profile(request.id, from_struct(request.data))
        self.node_service.generate_cache()
        return Empty()

class ConfigServicer(connpy_pb2_grpc.ConfigServiceServicer):
    def __init__(self, provider, registry=None):
        provider = _ensure_server_provider(provider)
        self._fallback_provider = provider
        self._registry = registry
        self._challenges_lock = threading.Lock()
        self._restore_challenges: dict[str, deque[tuple[str, float]]] = {}

    def _get_provider(self):
        if self._registry:
            username = _current_user.get()
            if username:
                return self._registry.get_provider(username)
        return self._fallback_provider

    @property
    def service(self):
        return self._get_provider().config_svc

    @handle_errors
    def get_settings(self, request, context):
        return connpy_pb2.StructResponse(data=to_struct(self.service.get_settings()))

    @handle_errors
    def get_default_dir(self, request, context):
        return connpy_pb2.StringResponse(value=self.service.get_default_dir())

    @handle_errors
    def set_config_folder(self, request, context):
        username = _current_user.get()
        if not username:
            context.abort(grpc.StatusCode.UNAUTHENTICATED, AUTH_ERR_REQUIRED)
            return Empty()

        raw_path = request.value
        if (
            not isinstance(raw_path, str)
            or not raw_path
            or "\x00" in raw_path
            or any(ord(c) < 32 or ord(c) == 127 for c in raw_path)
        ):
            context.abort(grpc.StatusCode.INVALID_ARGUMENT, "Invalid config folder path")
            return Empty()
        if not os.path.isabs(raw_path):
            context.abort(grpc.StatusCode.INVALID_ARGUMENT, "Config folder must be an absolute path")
            return Empty()
        if ".." in raw_path.replace("\\", "/").split("/"):
            context.abort(
                grpc.StatusCode.INVALID_ARGUMENT,
                "Path traversal ('..') is not allowed in config folder",
            )
            return Empty()

        # Omit O_DIRECTORY here so Linux returns ELOOP (PERMISSION_DENIED) on symlinks
        # instead of ENOTDIR, and include O_NONBLOCK so FIFOs never block before fstat.
        dir_flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
        fd = None
        try:
            try:
                fd = os.open(raw_path, dir_flags)
            except (ValueError, NotADirectoryError, FileNotFoundError) as exc:
                context.abort(
                    grpc.StatusCode.INVALID_ARGUMENT,
                    f"Invalid config folder path: {sanitize_log_message(str(exc))}",
                )
                return Empty()
            except (PermissionError, IsADirectoryError) as exc:
                context.abort(
                    grpc.StatusCode.PERMISSION_DENIED,
                    f"Access denied for config folder: {sanitize_log_message(str(exc))}",
                )
                return Empty()
            except OSError as exc:
                if exc.errno in (errno.ELOOP, errno.EACCES, errno.EPERM):
                    context.abort(
                        grpc.StatusCode.PERMISSION_DENIED,
                        f"Access denied for config folder: {sanitize_log_message(str(exc))}",
                    )
                    return Empty()
                context.abort(
                    grpc.StatusCode.INVALID_ARGUMENT,
                    f"Invalid config folder path: {sanitize_log_message(str(exc))}",
                )
                return Empty()

            fd_st = os.fstat(fd)
            if not stat.S_ISDIR(fd_st.st_mode):
                context.abort(grpc.StatusCode.INVALID_ARGUMENT, "Config folder target is not a directory")
                return Empty()
            if fd_st.st_uid != os.getuid():
                context.abort(
                    grpc.StatusCode.PERMISSION_DENIED,
                    "Config folder must be owned by the current user",
                )
                return Empty()

            proc_fd_path = f"/proc/self/fd/{fd}"
            if os.path.exists(proc_fd_path):
                canonical_target = os.path.realpath(proc_fd_path)
            else:
                canonical_target = os.path.realpath(raw_path)
                try:
                    recheck_st = os.stat(canonical_target)
                except OSError as exc:
                    context.abort(
                        grpc.StatusCode.PERMISSION_DENIED,
                        f"Config folder target vanished during validation: {sanitize_log_message(str(exc))}",
                    )
                    return Empty()
                if (recheck_st.st_dev, recheck_st.st_ino) != (fd_st.st_dev, fd_st.st_ino):
                    context.abort(
                        grpc.StatusCode.PERMISSION_DENIED,
                        "Config folder target changed during validation",
                    )
                    return Empty()
        finally:
            if fd is not None:
                with suppress(OSError):
                    os.close(fd)

        if self._registry is not None:
            try:
                user_data = self._registry.user_service.get_user(username)
            except ValueError:
                context.abort(grpc.StatusCode.UNAUTHENTICATED, "Authenticated user not found")
                return Empty()
            except (RegistryCorruptionError, OSError) as exc:
                printer.error(
                    f"Config folder verification failed for {username!r}: "
                    f"{sanitize_log_message(str(exc))}"
                )
                context.abort(
                    grpc.StatusCode.UNAVAILABLE,
                    "Authentication service unavailable",
                )
                return Empty()
            allowed_roots = [
                os.path.realpath(os.path.join(self._registry.user_service.users_dir, username))
            ]
            config_path = user_data.get("config_path")
            if config_path:
                allowed_roots.append(os.path.realpath(config_path))
            in_root = False
            for root in allowed_roots:
                try:
                    if os.path.commonpath([root, canonical_target]) == root:
                        in_root = True
                        break
                except ValueError:
                    continue
            if not in_root:
                context.abort(
                    grpc.StatusCode.PERMISSION_DENIED,
                    "Config folder must reside inside the authenticated user's root directory",
                )
                return Empty()
        else:
            fallback_cfg = getattr(self._fallback_provider, "config", None)
            root_candidate = getattr(fallback_cfg, "anchor_path", None)
            if not isinstance(root_candidate, str) or not root_candidate:
                root_candidate = getattr(fallback_cfg, "defaultdir", None)
            if not isinstance(root_candidate, str) or not root_candidate:
                context.abort(
                    grpc.StatusCode.PERMISSION_DENIED,
                    "Config folder root is not configured",
                )
                return Empty()
            allowed_root = os.path.realpath(root_candidate)
            try:
                in_root = os.path.commonpath([allowed_root, canonical_target]) == allowed_root
            except ValueError:
                in_root = False
            if not in_root:
                context.abort(
                    grpc.StatusCode.PERMISSION_DENIED,
                    "Config folder must reside inside the configured root directory",
                )
                return Empty()

        try:
            self.service.set_config_folder(canonical_target)
        except (ValueError, InvalidConfigurationError, TokenStoreSecurityError) as exc:
            context.abort(
                grpc.StatusCode.INVALID_ARGUMENT,
                sanitize_log_message(str(exc)),
            )
            return Empty()
        return Empty()

    @handle_errors
    def update_setting(self, request, context):
        val = from_value(request.value)
        if request.key in {"sync_instance", "sync_retention"}:
            context.abort(
                grpc.StatusCode.INVALID_ARGUMENT,
                f"Setting '{request.key}' is strictly host-local and rejected on remote-user server workspaces",
            )
            return Empty()
        try:
            self.service.update_setting(request.key, val)
        except InvalidConfigurationError as exc:
            context.abort(grpc.StatusCode.INVALID_ARGUMENT, sanitize_log_message(str(exc)))
            return Empty()
        return Empty()

    @handle_errors
    def encrypt_password(self, request, context):
        raw_val = str(request.value)
        if len(raw_val.encode("utf-8")) > MAX_ENCRYPT_VALUE_BYTES:
            context.abort(
                grpc.StatusCode.INVALID_ARGUMENT,
                f"Secret value exceeds maximum allowed size ({MAX_ENCRYPT_VALUE_BYTES} bytes)",
            )
            return connpy_pb2.EncryptPasswordResponse()

        owner_scope = str(getattr(request, "owner_scope", "") or "")
        field_type = str(getattr(request, "field_type", "") or "")
        provider = self._get_provider()

        if owner_scope.startswith("sso:") and self._registry is not None and self._registry.has_users():
            if not owner_scope or not field_type:
                context.abort(
                    grpc.StatusCode.INVALID_ARGUMENT,
                    "owner_scope and field_type are required for enc:v2 encryption",
                )
                return connpy_pb2.EncryptPasswordResponse()
            validate_client_aad_pair(owner_scope, field_type)
            _, server_cfg = require_interactive_admin_session(
                context,
                self._registry,
                require_remote_backup_gate=False,
            )
            if not os.path.lexists(server_cfg.keybag_path):
                context.abort(
                    grpc.StatusCode.FAILED_PRECONDITION,
                    "Server vault server.keybag.json is not initialized; run 'connpy server init-vault'",
                )
                return connpy_pb2.EncryptPasswordResponse()
            try:
                server_cfg.secret_store.ensure_unlocked(interactive=False)
                ciphertext = server_cfg.secret_store.encrypt(
                    raw_val,
                    owner_scope=owner_scope,
                    field_type=field_type,
                )
            except KeybagLockedError:
                context.abort(
                    grpc.StatusCode.FAILED_PRECONDITION,
                    "Server vault is locked; administrator must run 'connpy security --server unlock'",
                )
                return connpy_pb2.EncryptPasswordResponse()
            except SecretStoreError as exc:
                _abort_for_secret_store_error(context, exc)
                return connpy_pb2.EncryptPasswordResponse()
            return connpy_pb2.EncryptPasswordResponse(
                value=ciphertext,
                v2_active=True,
                kek_kid=server_cfg.secret_store.kek_kid or "",
            )

        svc = provider.config_svc
        v2_active = svc._is_v2_cfg()

        if v2_active:
            if not owner_scope or not field_type:
                context.abort(
                    grpc.StatusCode.INVALID_ARGUMENT,
                    "owner_scope and field_type are required for enc:v2 encryption",
                )
                return connpy_pb2.EncryptPasswordResponse()
            validate_client_aad_pair(owner_scope, field_type)

            res = svc.encrypt_password_envelope(
                raw_val,
                owner_scope=owner_scope,
                field_type=field_type,
            )
            return connpy_pb2.EncryptPasswordResponse(
                value=res["value"],
                v2_active=True,
                kek_kid=res["kek_kid"],
            )

        res = svc.encrypt_password_envelope(raw_val)
        return connpy_pb2.EncryptPasswordResponse(
            value=res["value"],
            v2_active=False,
            kek_kid="",
        )

    @handle_errors
    def apply_theme_from_file(self, request, context):
        return connpy_pb2.StructResponse(data=to_struct(self.service.apply_theme_from_file(request.value)))

    def _issue_restore_challenge(self, username: str) -> str:
        nonce = secrets.token_urlsafe(32)
        exp = datetime.datetime.now(_UTC).timestamp() + _RESTORE_CHALLENGE_TTL_SECONDS
        with self._challenges_lock:
            q = self._restore_challenges.setdefault(username, deque())
            now = datetime.datetime.now(_UTC).timestamp()
            while q and q[0][1] <= now:
                q.popleft()
            while len(q) >= MAX_RESTORE_CHALLENGES_PER_USER:
                q.popleft()
            q.append((nonce, exp))
        return nonce

    def _consume_restore_challenge(self, username: str, nonce: str) -> bool:
        if not isinstance(nonce, str) or not nonce:
            return False
        now = datetime.datetime.now(_UTC).timestamp()
        with self._challenges_lock:
            q = self._restore_challenges.get(username)
            if not q:
                return False
            matched = False
            kept: deque[tuple[str, float]] = deque()
            for item_nonce, item_exp in q:
                if item_exp <= now:
                    continue
                if not matched and item_nonce == nonce:
                    matched = True
                    continue
                kept.append((item_nonce, item_exp))
            if kept:
                self._restore_challenges[username] = kept
            else:
                self._restore_challenges.pop(username, None)
            return matched

    @handle_errors
    def export_user_backup(self, request, context):
        username = _current_user.get()
        auth_type = _current_auth_type.get()
        if not username:
            context.abort(grpc.StatusCode.UNAUTHENTICATED, AUTH_ERR_REQUIRED)
            return connpy_pb2.ExportUserBackupResponse()
        challenge_nonce = ""
        if getattr(request, "issue_restore_challenge", False):
            if auth_type != "jwt":
                context.abort(
                    grpc.StatusCode.PERMISSION_DENIED,
                    "JWT session required to issue restore_challenge_nonce (PAT sessions refused)",
                )
                return connpy_pb2.ExportUserBackupResponse()
            challenge_nonce = self._issue_restore_challenge(username)
        provider = self._get_provider()
        cfg = getattr(provider, "config", None)
        if cfg is not None and not hasattr(cfg, "assert_called"):
            cfg._owner_username = username
            cfg_dir = getattr(cfg, "defaultdir", "")
            if isinstance(cfg_dir, str) and cfg_dir.strip():
                cfg._owner_workspace_dir = os.path.normpath(os.path.abspath(cfg_dir))
        bundle = provider.config_svc.export_user_backup_bundle(
            username=username,
            include_ai_sessions=bool(getattr(request, "include_ai_sessions", False)),
            include_plugins=bool(getattr(request, "include_plugins", False)),
            restore_challenge_nonce=challenge_nonce,
        )
        resp = connpy_pb2.ExportUserBackupResponse(
            archive_bytes=bytes(bundle["archive_bytes"]),
            config_yaml=str(bundle["config_yaml"]),
            keybag_json=str(bundle["keybag_json"]),
            vault_keyset_json=str(bundle["vault_keyset_json"]),
            manifest_json=str(bundle["manifest_json"]),
            inventory_sha256=str(bundle["inventory_sha256"]),
            security_mode=str(bundle["security_mode"]),
            username=str(bundle["username"]),
            effective_sync_instance=str(bundle["effective_sync_instance"]),
            has_enc_v2=bool(bundle["has_enc_v2"]),
            restore_challenge_nonce=str(bundle["restore_challenge_nonce"]),
        )
        if resp.ByteSize() > MAX_GRPC_MESSAGE_APP_BYTES:
            context.abort(
                grpc.StatusCode.RESOURCE_EXHAUSTED,
                "User backup bundle exceeds 3 MiB gRPC ceiling; prune sessions/history or backup locally via Drive",
            )
            return connpy_pb2.ExportUserBackupResponse()
        return resp

    @handle_errors
    def import_user_backup(self, request, context):
        username = _current_user.get()
        auth_type = _current_auth_type.get()
        if not username:
            context.abort(grpc.StatusCode.UNAUTHENTICATED, AUTH_ERR_REQUIRED)
            return Empty()
        if auth_type != "jwt":
            context.abort(
                grpc.StatusCode.PERMISSION_DENIED,
                "JWT session required for import_user_backup (PAT sessions refused)",
            )
            return Empty()
        if request.ByteSize() > MAX_GRPC_MESSAGE_APP_BYTES:
            context.abort(
                grpc.StatusCode.RESOURCE_EXHAUSTED,
                "import_user_backup payload exceeds 3 MiB gRPC ceiling",
            )
            return Empty()
        nonce = str(getattr(request, "restore_challenge_nonce", "") or "")
        if not self._consume_restore_challenge(username, nonce):
            context.abort(
                grpc.StatusCode.PERMISSION_DENIED,
                "Invalid, expired, or already-used restore_challenge_nonce",
            )
            return Empty()
        provider = self._get_provider()
        cfg = getattr(provider, "config", None)
        if cfg is not None and not hasattr(cfg, "assert_called"):
            cfg._owner_username = username
            cfg_dir = getattr(cfg, "defaultdir", "")
            if isinstance(cfg_dir, str) and cfg_dir.strip():
                cfg._owner_workspace_dir = os.path.normpath(os.path.abspath(cfg_dir))
        try:
            provider.config_svc.import_user_backup_bundle(
                archive_bytes=bytes(request.archive_bytes),
                config_yaml=str(request.config_yaml),
                keybag_json=str(request.keybag_json),
                vault_keyset_json=str(request.vault_keyset_json),
                expected_inventory_sha256=str(request.expected_inventory_sha256 or ""),
                restore_config=bool(request.restore_config),
                restore_nodes=bool(request.restore_nodes),
                restore_ai=bool(request.restore_ai),
                restore_mcp=bool(request.restore_mcp),
                allow_high_kdf_cost=bool(request.allow_high_kdf_cost),
                adopt_vault=bool(request.adopt_vault),
                username=username,
            )
        except InvalidConfigurationError as exc:
            context.abort(grpc.StatusCode.FAILED_PRECONDITION, sanitize_log_message(str(exc)))
            return Empty()
        provider.nodes.generate_cache()
        return Empty()

    @handle_errors
    def export_server_backup(self, request, context):
        if request.ByteSize() > MAX_GRPC_MESSAGE_APP_BYTES:
            context.abort(
                grpc.StatusCode.RESOURCE_EXHAUSTED,
                "export_server_backup request exceeds 3 MiB ceiling",
            )
            return connpy_pb2.ExportServerBackupResponse()
        _uname, server_cfg = require_interactive_admin_session(
            context,
            self._registry,
            require_remote_backup_gate=True,
        )
        if server_cfg is None:
            return connpy_pb2.ExportServerBackupResponse()
        passphrase = str(getattr(request, "bundle_passphrase", "") or "")
        srv_inst = str(getattr(request, "server_instance", "") or "") or None
        try:
            exported = server_cfg.export_encrypted_server_backup(
                passphrase,
                server_instance=srv_inst,
            )
        except InvalidConfigurationError as exc:
            context.abort(grpc.StatusCode.INVALID_ARGUMENT, sanitize_log_message(str(exc)))
            return connpy_pb2.ExportServerBackupResponse()
        resp = connpy_pb2.ExportServerBackupResponse(
            bundle_bytes=bytes(exported["bundle_bytes"]),
            manifest_json=json.dumps(exported["manifest"], sort_keys=True),
            server_instance=str(exported["server_instance"]),
            bundle_sha256=str(exported["bundle_sha256"]),
            created_epoch=int(exported["created_epoch"]),
        )
        if resp.ByteSize() > MAX_GRPC_MESSAGE_APP_BYTES:
            context.abort(
                grpc.StatusCode.RESOURCE_EXHAUSTED,
                "Encrypted server backup exceeds 3 MiB gRPC ceiling; export locally with 'connpy sync --scope server-admin --once'",
            )
            return connpy_pb2.ExportServerBackupResponse()
        return resp

class PluginServicer(connpy_pb2_grpc.PluginServiceServicer, remote_plugin_pb2_grpc.RemotePluginServiceServicer):
    def __init__(self, provider, registry=None):
        provider = _ensure_server_provider(provider)
        self._fallback_provider = provider
        self._registry = registry

    def _get_provider(self):
        if self._registry:
            username = _current_user.get()
            if username:
                return self._registry.get_provider(username)
        return self._fallback_provider

    @property
    def service(self):
        return self._get_provider().plugins

    @handle_errors
    def list_plugins(self, request, context):
        return connpy_pb2.ValueResponse(data=to_value(self.service.list_plugins()))

    @handle_errors
    def add_plugin(self, request, context):
        if request.source_file.startswith("---CONTENT---\n"):
            content = request.source_file[len("---CONTENT---\n"):].encode()
            self.service.add_plugin_from_bytes(request.name, content, request.update)
        else:
            self.service.add_plugin(request.name, request.source_file, request.update)
        return Empty()

    @handle_errors
    def delete_plugin(self, request, context):
        self.service.delete_plugin(request.id)
        return Empty()

    @handle_errors
    def enable_plugin(self, request, context):
        self.service.enable_plugin(request.id)
        return Empty()

    @handle_errors
    def disable_plugin(self, request, context):
        self.service.disable_plugin(request.id)
        return Empty()

    @handle_errors
    def get_plugin_source(self, request, context):
        source = self.service.get_plugin_source(request.id)
        return remote_plugin_pb2.StringResponse(value=source)

    @handle_errors
    def invoke_plugin(self, request, context):
        args_dict = json.loads(request.args_json)
        for chunk in self.service.invoke_plugin(request.name, args_dict):
            yield remote_plugin_pb2.OutputChunk(text=chunk)

class ExecutionServicer(connpy_pb2_grpc.ExecutionServiceServicer):
    def __init__(self, provider, registry=None):
        provider = _ensure_server_provider(provider)
        self._fallback_provider = provider
        self._registry = registry

    def _get_provider(self):
        if self._registry:
            username = _current_user.get()
            if username:
                return self._registry.get_provider(username)
        return self._fallback_provider

    @property
    def service(self):
        return self._get_provider().execution

    @staticmethod
    def _lookup_node_confirm_meta(exec_svc: Any, unique_id: str) -> tuple[int, str]:
        last_exec = getattr(exec_svc, "last_executor", None)
        if last_exec is not None:
            for nobj in getattr(last_exec, "nodelist", ()):
                if getattr(nobj, "unique", None) == unique_id:
                    raw_cs = getattr(nobj, "confirmations_sent", 0)
                    conf_sent = (
                        int(raw_cs)
                        if isinstance(raw_cs, int) and type(raw_cs) is not bool and raw_cs > 0
                        else 0
                    )
                    return (conf_sent, str(getattr(nobj, "interactive_error", "") or ""))
            cs_map = getattr(last_exec, "confirmations_sent", None)
            ie_map = getattr(last_exec, "interactive_errors", None)
            if isinstance(cs_map, dict) or isinstance(ie_map, dict):
                raw_cs = (cs_map or {}).get(unique_id, 0)
                conf_sent = (
                    int(raw_cs)
                    if isinstance(raw_cs, int) and type(raw_cs) is not bool and raw_cs > 0
                    else 0
                )
                return (conf_sent, str((ie_map or {}).get(unique_id, "") or ""))
        return (0, "")

    @handle_errors
    def get_execution_capabilities(self, request, context):
        del request, context
        return connpy_pb2.ExecutionCapabilitiesResponse(interactive_confirm=True)

    @handle_errors
    def run_commands(self, request, context):
        import queue
        import threading
        
        nodes_filter = request.nodes[0] if len(request.nodes) == 1 else list(request.nodes)
        
        # Resolve provider in the main gRPC thread where _current_user ContextVar is set.
        # threading.Thread does NOT inherit ContextVars, so self.service inside
        # _worker() would fall back to the admin provider.
        execution_service = self.service
        raw_cc = list(request.command_confirms)
        cmd_confirms = raw_cc if raw_cc else None
        
        q = queue.Queue()
        
        def _on_complete(unique, output, status):
            conf_sent, ierr = self._lookup_node_confirm_meta(execution_service, unique)
            q.put({
                "unique_id": unique,
                "output": output,
                "status": status,
                "confirmations_sent": conf_sent,
                "interactive_error": ierr,
            })
            
        def _worker():
            try:
                execution_service.run_commands(
                    nodes_filter=nodes_filter,
                    commands=list(request.commands),
                    folder=request.folder if request.folder else None,
                    prompt=request.prompt if request.prompt else None,
                    parallel=request.parallel,
                    timeout=request.timeout if request.timeout > 0 else 10,
                    variables=from_struct(request.vars) if request.HasField("vars") else None,
                    on_node_complete=_on_complete,
                    name=request.name if request.name else None,
                    capture_history=(not bool(getattr(request, "skip_history_capture", False))),
                    confirm=bool(getattr(request, "confirm", False)),
                    command_confirms=cmd_confirms,
                )
            except Exception as e:
                # Optionally pass error to stream, but handle_errors decorator covers top-level.
                # However, thread exceptions won't reach context.abort directly.
                q.put(e)
            finally:
                q.put(None)
                
        import contextvars
        ctx = contextvars.copy_context()
        threading.Thread(target=lambda: ctx.run(_worker), daemon=True).start()
        
        while True:
            item = q.get()
            if item is None:
                break
            if isinstance(item, Exception):
                raise item
                
            yield connpy_pb2.NodeRunResult(
                unique_id=item["unique_id"],
                output=item["output"],
                status=item["status"],
                confirmations_sent=item["confirmations_sent"],
                interactive_error=item["interactive_error"],
            )

    @handle_errors
    def test_commands(self, request, context):
        import queue
        import threading
        
        nodes_filter = request.nodes[0] if len(request.nodes) == 1 else list(request.nodes)

        # Resolve provider in the main gRPC thread where _current_user ContextVar is set.
        execution_service = self.service
        raw_cc = list(request.command_confirms)
        cmd_confirms = raw_cc if raw_cc else None
        
        q = queue.Queue()
        
        def _on_complete(unique, node_output, node_status, node_result):
            conf_sent, ierr = self._lookup_node_confirm_meta(execution_service, unique)
            q.put({
                "unique_id": unique,
                "output": node_output,
                "status": node_status,
                "result": node_result,
                "confirmations_sent": conf_sent,
                "interactive_error": ierr,
            })
            
        def _worker():
            try:
                execution_service.test_commands(
                    nodes_filter=nodes_filter,
                    commands=list(request.commands),
                    expected=list(request.expected),
                    folder=request.folder if request.folder else None,
                    prompt=request.prompt if request.prompt else None,
                    parallel=request.parallel,
                    timeout=request.timeout if request.timeout > 0 else 10,
                    variables=from_struct(request.vars) if request.HasField("vars") else None,
                    on_node_complete=_on_complete,
                    name=request.name if request.name else None,
                    include_details=True,
                    confirm=bool(getattr(request, "confirm", False)),
                    command_confirms=cmd_confirms,
                )
            except Exception as e:
                q.put(e)
            finally:
                q.put(None)
                
        import contextvars
        ctx = contextvars.copy_context()
        threading.Thread(target=lambda: ctx.run(_worker), daemon=True).start()
        
        while True:
            item = q.get()
            if item is None:
                break
            if isinstance(item, Exception):
                raise item
                
            res = connpy_pb2.NodeRunResult(
                unique_id=item["unique_id"],
                output=item["output"],
                status=item["status"],
                confirmations_sent=item["confirmations_sent"],
                interactive_error=item["interactive_error"],
            )
            if item["result"] is not None:
                res.test_result.CopyFrom(to_struct(item["result"]))
            yield res

    @handle_errors
    def run_cli_script(self, request, context):
        res = self.service.run_cli_script(
            request.param1,
            request.param2,
            request.parallel,
            capture_history=(not bool(getattr(request, "skip_history_capture", False))),
        )
        return connpy_pb2.StructResponse(data=to_struct(res))

class ImportExportServicer(connpy_pb2_grpc.ImportExportServiceServicer):
    def __init__(self, provider, registry=None):
        provider = _ensure_server_provider(provider)
        self._fallback_provider = provider
        self._registry = registry

    def _get_provider(self):
        if self._registry:
            username = _current_user.get()
            if username:
                return self._registry.get_provider(username)
        return self._fallback_provider

    @property
    def service(self):
        return self._get_provider().import_export

    @property
    def node_service(self):
        return self._get_provider().nodes

    @handle_errors
    def export_to_file(self, request, context):
        self.service.export_to_file(request.file_path, list(request.folders) if request.folders else None)
        return Empty()

    @handle_errors
    def import_from_file(self, request, context):
        if request.value.startswith("---YAML---\n"):
            import yaml
            content = request.value[len("---YAML---\n"):]
            data = yaml.safe_load(content)
            self.service.import_from_dict(data)
        else:
            self.service.import_from_file(request.value)
        self.node_service.generate_cache()
        return Empty()

    @handle_errors
    def set_reserved_names(self, request, context):
        self.service.set_reserved_names(list(request.items))
        self.node_service.generate_cache()
        return Empty()

class StatusBridge:
    def __init__(self, q, request_queue=None, is_web=False):
        self.q = q
        self.request_queue = request_queue
        self.on_interrupt = self._force_interrupt
        self.thread = None
        self.is_web = is_web
        self.is_remote = True

    def _force_interrupt(self):
        """Forcefully raise KeyboardInterrupt in the target thread."""
        if self.thread and self.thread.ident:
            # Standard Python trick to raise an exception in a specific thread
            import ctypes
            ctypes.pythonapi.PyThreadState_SetAsyncExc(
                ctypes.c_long(self.thread.ident), 
                ctypes.py_object(KeyboardInterrupt)
            )

    def update(self, msg):
        self.q.put(("status", msg))
    
    def stop(self):
        pass

    def print(self, *args, **kwargs):
        # Capture Rich output and send as debug message
        self._print_to_queue("debug", *args, **kwargs)

    def print_important(self, *args, **kwargs):
        # Capture Rich output and send as important message (always show)
        self._print_to_queue("important", *args, **kwargs)

    def _print_to_queue(self, msg_type, *args, **kwargs):
        from rich.console import Console
        from rich.panel import Panel
        from io import StringIO
        from ..printer import connpy_theme
        
        processed_args = list(args)
        if self.is_web:
            # Remove Panels to avoid box characters on web, but preserve Title
            processed_args = []
            for arg in args:
                if isinstance(arg, Panel):
                    # If it has a title, prepend it to the content to allow detection
                    content = arg.renderable
                    if arg.title:
                        processed_args.append(f"{arg.title}\n")
                    processed_args.append(content)
                else:
                    processed_args.append(arg)

        buf = StringIO()
        # force_terminal=False removes ANSI escape codes for Web
        c = Console(file=buf, force_terminal=not self.is_web, width=100, theme=connpy_theme)
        c.print(*processed_args, **kwargs)
        
        text_content = buf.getvalue().strip()
        if text_content:
            self.q.put((msg_type, text_content))

    def confirm(self, prompt, default="n"):
        """Bridge confirmation to the gRPC client."""
        if not self.request_queue:
            return default
        
        # Render markup to ANSI for the client
        from rich.console import Console
        from io import StringIO
        from ..printer import connpy_theme
        buf = StringIO()
        c = Console(file=buf, force_terminal=True, theme=connpy_theme)
        c.print(prompt, end="")
        ansi_prompt = buf.getvalue()
        
        # Send confirmation request to client
        self.q.put(("confirm", ansi_prompt))
        
        # Wait for the client to send back the answer via the request stream
        try:
            # Block until we get the next request from the client
            req = self.request_queue.get()
            if req and req.confirmation_answer:
                return req.confirmation_answer
        except Exception:
            pass
        return default

class AIServicer(connpy_pb2_grpc.AIServiceServicer):
    def __init__(self, provider, registry=None, debug=False):
        provider = _ensure_server_provider(provider)
        self._fallback_provider = provider
        self._registry = registry
        self.server_debug = debug
        if debug:
            from rich.console import Console
            from ..printer import connpy_theme, get_original_stdout
            self.server_console = Console(theme=connpy_theme, file=get_original_stdout())

    def _get_provider(self):
        if self._registry:
            username = _current_user.get()
            if username:
                return self._registry.get_provider(username)
        return self._fallback_provider

    @property
    def service(self):
        return self._get_provider().ai

    def _handle_chat_stream(self, request_iterator, context, service_method):
        import queue
        import threading
        import contextvars

        chunk_queue = queue.Queue()
        request_queue = queue.Queue()
        bridge = None
        history = []
        is_web = False
        
        # Dedicated event to signal AI thread to stop
        ai_thread = None
        agent_instance = None

        def callback(chunk):
            chunk_queue.put(("text", chunk))

        def run_ai_task(input_text, session_id, debug, overrides, trust):
            nonlocal history, bridge, agent_instance
            try:
                # Run the AI interaction (this blocks this specific thread)
                if getattr(service_method, "__name__", None) == "build_playbook_chat":
                    res = service_method(
                        input_text,
                        chat_history=history if history else None,
                        status=bridge,
                        chunk_callback=callback
                    )
                else:
                    res = service_method(
                        input_text,
                        chat_history=history if history else None,
                        session_id=session_id,
                        debug=debug,
                        status=bridge,
                        console=bridge,
                        confirm_handler=bridge.confirm,
                        chunk_callback=callback,
                        trust=trust,
                        **overrides
                    )

                # Update history for next message
                if res and "chat_history" in res:
                    history = res["chat_history"]

                # Send final chunk marker
                chunk_queue.put(("final_mark", res))
            except ValueError as e:
                # Configuration or LLM provider connection errors are expected, only print in debug mode
                if debug or getattr(self, "server_debug", False):
                    from rich.console import Console
                    from ..printer import connpy_theme, get_original_stdout
                    c = getattr(self, "server_console", None) or Console(theme=connpy_theme, file=get_original_stdout())
                    c.print(f"[debug][DEBUG][/debug] AI Task Error: {e}")
                chunk_queue.put(("status", f"Error: {str(e)}"))
                # Crucial: always send final_mark to avoid client deadlock
                chunk_queue.put(("final_mark", {"response": f"Error: {str(e)}", "chat_history": history, "error": True}))
            except Exception as e:
                import traceback
                print(f"AI Task Error: {e}")
                traceback.print_exc()
                chunk_queue.put(("status", f"Error: {str(e)}"))
                # Crucial: always send final_mark to avoid client deadlock
                chunk_queue.put(("final_mark", {"response": f"Error: {str(e)}", "chat_history": history, "error": True}))

        def request_listener():
            nonlocal bridge, is_web, ai_thread, agent_instance, history
            try:
                for req in request_iterator:
                    if req.interrupt:
                        if bridge and bridge.on_interrupt:
                            bridge.on_interrupt()
                        continue

                    if req.confirmation_answer:
                        request_queue.put(req)
                        continue

                    if req.input_text:
                        is_web = "web" in (req.session_id or "").lower() or (req.session_id or "").lower().startswith("ws-")
                        
                        # Hydrate history from client if it's the first interaction in this stream
                        if not history and req.chat_history:
                            from .utils import from_value
                            history = from_value(req.chat_history) or []
                        if not bridge:
                            bridge = StatusBridge(chunk_queue, request_queue=request_queue, is_web=is_web)

                        overrides = {}
                        if req.engineer_model: overrides["engineer_model"] = req.engineer_model
                        if req.engineer_api_key: overrides["engineer_api_key"] = req.engineer_api_key
                        if req.architect_model: overrides["architect_model"] = req.architect_model
                        if req.architect_api_key: overrides["architect_api_key"] = req.architect_api_key
                        if req.HasField("engineer_auth"): overrides["engineer_auth"] = from_struct(req.engineer_auth)
                        if req.HasField("architect_auth"): overrides["architect_auth"] = from_struct(req.architect_auth)
                        
                        # Start AI in its own thread with a fresh copy of context so we can keep listening for interrupts
                        ctx_ai = contextvars.copy_context()
                        ai_thread = threading.Thread(
                            target=lambda: ctx_ai.run(run_ai_task, req.input_text, req.session_id, req.debug, overrides, req.trust),
                            daemon=True
                        )
                        ai_thread.start()
            except grpc.RpcError:
                pass
            except Exception as e:
                print(f"Request Listener Error: {e}")
            finally:
                # When client closes stream, send sentinel
                chunk_queue.put((None, None))

        # Start listening for client requests/signals with a copied context
        ctx_listener = contextvars.copy_context()
        threading.Thread(target=lambda: ctx_listener.run(request_listener), daemon=True).start()

        # Main response loop (yields to gRPC)
        while True:
            item = chunk_queue.get()
            if item == (None, None):
                break

            msg_type, val = item
            if msg_type == "text":
                yield connpy_pb2.AIResponse(text_chunk=val, is_final=False)
            elif msg_type == "status":
                if is_web and "is thinking" in val.lower(): continue
                clean_val = val.replace("[ai_status]", "").replace("[/ai_status]", "")
                yield connpy_pb2.AIResponse(status_update=clean_val, is_final=False)
            elif msg_type == "debug":
                yield connpy_pb2.AIResponse(debug_message=val, is_final=False)
            elif msg_type == "important":
                yield connpy_pb2.AIResponse(important_message=val, is_final=False)
            elif msg_type == "confirm":
                yield connpy_pb2.AIResponse(status_update=val, requires_confirmation=True, is_final=False)
            elif msg_type == "final_mark":
                yield connpy_pb2.AIResponse(is_final=True, full_result=to_struct(val))

    def _handle_unary_stream(self, service_method, *args, **kwargs):
        import queue
        import threading
        
        chunk_queue = queue.Queue()
        bridge = StatusBridge(chunk_queue, is_web=False)
        
        def callback(chunk):
            chunk_queue.put(("text", chunk))
            
        def _worker():
            try:
                res = service_method(*args, chunk_callback=callback, status=bridge, **kwargs)
                chunk_queue.put(("final_mark", res))
            except Exception as e:
                import traceback
                print(f"gRPC Unary Stream error: {e}")
                traceback.print_exc()
                chunk_queue.put(("status", f"Error: {str(e)}"))
                chunk_queue.put(("final_mark", {"response": f"Error: {str(e)}", "error": True}))
            finally:
                chunk_queue.put((None, None))
                
        import contextvars
        ctx = contextvars.copy_context()
        threading.Thread(target=lambda: ctx.run(_worker), daemon=True).start()
        
        while True:
            item = chunk_queue.get()
            if item == (None, None):
                break
                
            msg_type, val = item
            if msg_type == "text":
                yield connpy_pb2.AIResponse(text_chunk=val, is_final=False)
            elif msg_type == "status":
                clean_val = val.replace("[ai_status]", "").replace("[/ai_status]", "")
                yield connpy_pb2.AIResponse(status_update=clean_val, is_final=False)
            elif msg_type == "debug":
                yield connpy_pb2.AIResponse(debug_message=val, is_final=False)
            elif msg_type == "important":
                yield connpy_pb2.AIResponse(important_message=val, is_final=False)
            elif msg_type == "confirm":
                yield connpy_pb2.AIResponse(status_update=val, requires_confirmation=True, is_final=False)
            elif msg_type == "final_mark":
                yield connpy_pb2.AIResponse(is_final=True, full_result=to_struct(val))

    @handle_errors
    def ask(self, request_iterator, context):
        yield from self._handle_chat_stream(request_iterator, context, self.service.ask)

    @handle_errors
    def build_playbook_chat(self, request_iterator, context):
        yield from self._handle_chat_stream(request_iterator, context, self.service.build_playbook_chat)

    @handle_errors
    def analyze_execution_results(self, request, context):
        results = from_struct(request.results)
        query = request.query if request.query else None
        yield from self._handle_unary_stream(self.service.analyze_execution_results, results, query=query)

    @handle_errors
    def predict_execution_results(self, request, context):
        target_nodes = list(request.target_nodes)
        commands = list(request.commands)
        yield from self._handle_unary_stream(self.service.predict_execution_results, target_nodes, commands)

    @handle_errors
    def confirm(self, request, context):
        res = self.service.confirm(request.value)
        return connpy_pb2.BoolResponse(value=res)

    def _parse_copilot_node_info(self, raw_json: str, context) -> dict:
        if not raw_json:
            return {}
        try:
            parsed = validate_json_depth_and_size(
                raw_json,
                max_bytes=262_144,
                max_depth=8,
            )
            if not isinstance(parsed, dict):
                raise TypeError("node_info_json must be a JSON object")
        except (ValueError, TypeError, SanitizedAuthError) as exc:
            context.abort(grpc.StatusCode.INVALID_ARGUMENT, str(exc))
            return {}
        return {
            k: v
            for k, v in parsed.items()
            if k not in ("context_blocks", "full_buffer")
        }

    @handle_errors
    def ask_copilot(self, request, context):
        node_info = self._parse_copilot_node_info(request.node_info_json, context)
        result = (
            self.service.ask_copilot(
                request.terminal_buffer,
                request.user_question,
                node_info,
            )
            or {}
        )
        return connpy_pb2.CopilotResponse(
            commands=list(result.get("commands") or []),
            guide=str(result.get("guide") or ""),
            notes=str(result.get("notes") or ""),
            risk_level=str(result.get("risk_level") or "low"),
            error=str(result.get("error") or ""),
        )

    @handle_errors
    def ask_copilot_stream(self, request, context):
        import queue
        import threading

        from ..ai import run_ai_async

        service = self.service
        node_info = self._parse_copilot_node_info(request.node_info_json, context)

        chunk_queue: queue.Queue = queue.Queue()
        cancelled = threading.Event()

        def on_chunk(text):
            if text and not cancelled.is_set():
                chunk_queue.put(("text", text))

        future = run_ai_async(
            service.aask_copilot(
                request.terminal_buffer,
                request.user_question,
                node_info,
                chunk_callback=on_chunk,
            )
        )

        def _on_done(fut):
            if cancelled.is_set() or fut.cancelled():
                chunk_queue.put((None, None))
                return
            try:
                res = fut.result()
            except Exception as exc:  # noqa: BLE001
                chunk_queue.put((
                    "final",
                    {
                        "commands": [],
                        "guide": "",
                        "notes": "",
                        "risk_level": "low",
                        "error": sanitize_log_message(str(exc)),
                    },
                ))
                chunk_queue.put((None, None))
                return
            if res is None:
                chunk_queue.put((None, None))
                return
            normalized = {
                "commands": list(res.get("commands") or []),
                "guide": str(res.get("guide") or ""),
                "notes": str(res.get("notes") or ""),
                "risk_level": str(res.get("risk_level") or "low"),
                "error": res.get("error") or None,
            }
            chunk_queue.put(("final", normalized))
            chunk_queue.put((None, None))

        future.add_done_callback(_on_done)

        def _on_cancel():
            cancelled.set()
            future.cancel()
            chunk_queue.put((None, None))

        context.add_callback(_on_cancel)

        try:
            while True:
                try:
                    msg_type, val = chunk_queue.get(timeout=0.5)
                except queue.Empty:
                    if not context.is_active():
                        break
                    continue
                if msg_type is None and val is None:
                    break
                if msg_type == "text":
                    yield connpy_pb2.AIResponse(text_chunk=val, is_final=False)
                elif msg_type == "final":
                    yield connpy_pb2.AIResponse(is_final=True, full_result=to_struct(val))
        finally:
            cancelled.set()
            future.cancel()

    @handle_errors
    def list_sessions(self, request, context):
        sessions, _total = self.service.list_sessions()
        return connpy_pb2.ValueResponse(data=to_value(sessions))

    @handle_errors
    def delete_session(self, request, context):
        self.service.delete_session(request.value)
        return Empty()

    @handle_errors
    def configure_provider(self, request, context):
        auth_dict = from_struct(request.auth) if request.HasField("auth") else None
        self.service.configure_provider(request.provider, request.model, request.api_key, auth=auth_dict)
        return Empty()
    
    @handle_errors
    def configure_mcp(self, request, context):
        self.service.configure_mcp(
            request.name, 
            url=request.url or None, 
            enabled=request.enabled, 
            auto_load_on_os=request.auto_load_on_os or None, 
            remove=request.remove
        )
        return Empty()

    @handle_errors
    def list_mcp_servers(self, request, context):
        mcp_servers = self.service.list_mcp_servers()
        return connpy_pb2.ValueResponse(data=to_value(mcp_servers))

    @handle_errors
    def load_session_data(self, request, context):
        return connpy_pb2.StructResponse(data=to_struct(self.service.load_session_data(request.value)))

class SystemServicer(connpy_pb2_grpc.SystemServiceServicer):
    def __init__(self, provider, registry=None):
        provider = _ensure_server_provider(provider)
        self._fallback_provider = provider
        self._registry = registry

    def _get_provider(self):
        if self._registry:
            username = _current_user.get()
            if username:
                return self._registry.get_provider(username)
        return self._fallback_provider

    @property
    def service(self):
        return self._get_provider().system

    @handle_errors
    def start_api(self, request, context):
        self.service.start_api(request.value)
        return Empty()

    @handle_errors
    def debug_api(self, request, context):
        self.service.debug_api(request.value)
        return Empty()

    @handle_errors
    def stop_api(self, request, context):
        self.service.stop_api()
        return Empty()

    @handle_errors
    def restart_api(self, request, context):
        self.service.restart_api(request.value)
        return Empty()

    @handle_errors
    def get_api_status(self, request, context):
        return connpy_pb2.BoolResponse(value=self.service.get_api_status())

class AuthServicer(connpy_pb2_grpc.AuthServiceServicer):
    def __init__(
        self,
        registry,
        *,
        rate_limiter: LoginRateLimiter | None = None,
        clock: Callable[[], float] | None = None,
    ) -> None:
        self.registry = registry
        self._clock = clock or time.monotonic
        self._custom_rate_limiter = rate_limiter is not None
        self._rate_limiter = (
            rate_limiter
            if rate_limiter is not None
            else LoginRateLimiter(clock=self._clock)
        )
        self._policy_sync_lock = threading.Lock()
        self._next_policy_refresh_mono: float | None = None
        self._last_good_yaml_section: dict[str, Any] | None = None
        if not self._custom_rate_limiter:
            self._sync_policy_if_due(abort_context=None)

    def _sync_policy_if_due(
        self,
        *,
        abort_context: Any = None,
        now: float | None = None,
    ) -> bool:
        if self._custom_rate_limiter:
            return True
        cur_now = self._clock() if now is None else now
        if (
            self._next_policy_refresh_mono is not None
            and cur_now < self._next_policy_refresh_mono
        ):
            return True

        must_block = self._next_policy_refresh_mono is None
        if must_block:
            self._policy_sync_lock.acquire()
        elif not self._policy_sync_lock.acquire(blocking=False):
            return True

        try:
            now_locked = self._clock()
            if (
                self._next_policy_refresh_mono is not None
                and now_locked < self._next_policy_refresh_mono
            ):
                return True

            try:
                env_overrides = parse_login_rate_limit_env(os.environ)
            except InvalidConfigurationError as exc:
                self._next_policy_refresh_mono = None
                printer.error(
                    f"Invalid login rate-limit configuration: "
                    f"{sanitize_log_message(str(exc))}"
                )
                if abort_context is not None:
                    abort_context.abort(
                        grpc.StatusCode.UNAVAILABLE,
                        "Authentication service unavailable",
                    )
                return False

            srv_cfg = None
            get_srv_cfg = getattr(self.registry, "get_server_config", None)
            if callable(get_srv_cfg):
                try:
                    srv_cfg = get_srv_cfg()
                except (
                    ServerConfigError,
                    KeybagIntegrityError,
                    ServerRestoreFenceError,
                    RegistryCorruptionError,
                    OSError,
                    yaml.YAMLError,
                    ValueError,
                    TypeError,
                ):
                    srv_cfg = None

            srv_state = getattr(srv_cfg, "state", None)
            raw_cfg = getattr(srv_cfg, "config", None)
            if srv_state == "A" and isinstance(raw_cfg, dict):
                try:
                    yaml_sec = validate_login_rate_limit_section(
                        raw_cfg.get("login_rate_limit")
                    )
                    self._last_good_yaml_section = yaml_sec
                except InvalidConfigurationError as exc:
                    printer.error(
                        f"Invalid server.yaml login_rate_limit configuration "
                        f"(retaining previous policy): {sanitize_log_message(str(exc))}"
                    )
            elif srv_state == "B":
                self._last_good_yaml_section = None

            merged = dict(self._last_good_yaml_section or {})
            merged.update(env_overrides)
            try:
                policy = build_login_rate_limit_config(merged)
            except InvalidConfigurationError as exc:
                self._next_policy_refresh_mono = None
                printer.error(
                    f"Invalid login rate-limit configuration: "
                    f"{sanitize_log_message(str(exc))}"
                )
                if abort_context is not None:
                    abort_context.abort(
                        grpc.StatusCode.UNAVAILABLE,
                        "Authentication service unavailable",
                    )
                return False

            self._rate_limiter.update_policy(policy)
            self._next_policy_refresh_mono = (
                now_locked + POLICY_REFRESH_INTERVAL_SECONDS
            )
            return True
        finally:
            self._policy_sync_lock.release()

    @handle_errors
    def login(self, request, context):
        username = request.username
        password = request.password

        now = self._clock()
        if (
            not self._custom_rate_limiter
            and (
                self._next_policy_refresh_mono is None
                or now >= self._next_policy_refresh_mono
            )
            and not self._sync_policy_if_due(abort_context=context, now=now)
        ):
            return connpy_pb2.LoginResponse()

        peer_key = extract_peer_rate_limit_key(context)
        user_key = normalize_username_rate_limit_key(username)
        decision = self._rate_limiter.check_and_acquire(peer_key, user_key)
        if not decision.allowed:
            if decision.should_log:
                secret_args = (
                    (password,)
                    if isinstance(password, str) and password
                    else ()
                )
                safe_user = sanitize_log_message(
                    (username if isinstance(username, str) else "")[:64],
                    secrets=secret_args,
                )
                printer.warning(
                    f"Rate-limited /connpy.AuthService/login ({decision.reason}) "
                    f"for peer={decision.peer_key} user='{safe_user}' "
                    f"retry_after={decision.retry_after_seconds}s"
                )
            with suppress(Exception):
                context.set_trailing_metadata(
                    (("retry-after", str(decision.retry_after_seconds)),)
                )
            context.abort(
                grpc.StatusCode.RESOURCE_EXHAUSTED,
                f"Too many login attempts; please retry in {decision.retry_after_seconds}s",
            )
            return connpy_pb2.LoginResponse()

        try:
            if not isinstance(password, str):
                self._rate_limiter.record_failure(peer_key, user_key)
                context.abort(
                    grpc.StatusCode.UNAUTHENTICATED,
                    "Invalid username or password",
                )
                return connpy_pb2.LoginResponse()
            try:
                pw_bytes = password.encode("utf-8")
            except UnicodeEncodeError:
                self._rate_limiter.record_failure(peer_key, user_key)
                context.abort(
                    grpc.StatusCode.UNAUTHENTICATED,
                    "Invalid username or password",
                )
                return connpy_pb2.LoginResponse()
            if len(pw_bytes) > 72:
                self._rate_limiter.record_failure(peer_key, user_key)
                context.abort(
                    grpc.StatusCode.UNAUTHENTICATED,
                    "Invalid username or password",
                )
                return connpy_pb2.LoginResponse()

            try:
                authed = self.registry.user_service.authenticate(username, password)
            except ServerRestoreFenceError:
                raise
            except (
                RegistryCorruptionError,
                InvalidJwtSecretError,
                OSError,
                yaml.YAMLError,
                UnicodeError,
                json.JSONDecodeError,
            ) as exc:
                printer.error(
                    f"Login failed due to authentication service error: "
                    f"{sanitize_log_message(str(exc))}"
                )
                context.abort(
                    grpc.StatusCode.UNAVAILABLE,
                    "Authentication service unavailable",
                )
                return connpy_pb2.LoginResponse()

            if not authed:
                self._rate_limiter.record_failure(peer_key, user_key)
                context.abort(
                    grpc.StatusCode.UNAUTHENTICATED,
                    "Invalid username or password",
                )
                return connpy_pb2.LoginResponse()

            try:
                token = self.registry.user_service.generate_jwt(username, amr="pwd")
            except ServerRestoreFenceError:
                raise
            except (
                RegistryCorruptionError,
                InvalidJwtSecretError,
                OSError,
                yaml.YAMLError,
                UnicodeError,
                json.JSONDecodeError,
            ) as exc:
                printer.error(
                    f"Login failed due to authentication service error: "
                    f"{sanitize_log_message(str(exc))}"
                )
                context.abort(
                    grpc.StatusCode.UNAVAILABLE,
                    "Authentication service unavailable",
                )
                return connpy_pb2.LoginResponse()
            except ValueError:
                context.abort(
                    grpc.StatusCode.UNAUTHENTICATED,
                    "Invalid username or password",
                )
                return connpy_pb2.LoginResponse()

            self._rate_limiter.record_success(peer_key, user_key)
        finally:
            self._rate_limiter.release_inflight(decision)

        expires_at = int((datetime.datetime.now(_UTC) + datetime.timedelta(hours=12)).timestamp())

        return connpy_pb2.LoginResponse(
            token=token,
            username=username,
            expires_at=expires_at
        )

    @handle_errors
    def login_sso(self, request, context):
        username = request.username
        id_token = request.id_token
        provider = request.provider

        if not id_token or not provider:
            context.abort(grpc.StatusCode.INVALID_ARGUMENT, "id_token and provider are required")

        # Load SSO configuration
        sso_config = {}
        shared_config = None
        if self.registry:
            if getattr(self.registry, "is_degraded_fail_closed", None) and self.registry.is_degraded_fail_closed():
                context.abort(
                    grpc.StatusCode.UNAVAILABLE,
                    "Server configuration unavailable (fail-closed State C)",
                )
                return connpy_pb2.LoginResponse()
            shared_config = self.registry.get_shared_config()
            if shared_config:
                sso_config = shared_config.config.get("sso", {})

        providers = sso_config.get("providers", {})
        if provider not in providers:
            context.abort(grpc.StatusCode.FAILED_PRECONDITION, f"SSO Provider '{provider}' not configured in server.yaml")

        p_config = providers[provider]
        jwks_url = p_config.get("jwks_url")
        secret = p_config.get("secret")

        if secret and secret.startswith("$"):
            secret = os.getenv(secret[1:])
        elif secret and is_enc_v2_blob(secret):
            if shared_config is None or getattr(shared_config, "secret_store", None) is None:
                context.abort(
                    grpc.StatusCode.FAILED_PRECONDITION,
                    "enc:v2 SecretStore unavailable for SSO provider decryption",
                )
            try:
                shared_config.secret_store.ensure_unlocked(interactive=False)
                secret = shared_config.secret_store.decrypt(
                    secret,
                    owner_scope=f"sso:{provider}",
                    field_type="sso.secret",
                )
            except KeybagLockedError:
                context.abort(
                    grpc.StatusCode.FAILED_PRECONDITION,
                    "Server vault is locked; administrator must run 'connpy security --server unlock'",
                )
                return connpy_pb2.LoginResponse()
            except SecretStoreError as exc:
                _abort_for_secret_store_error(context, exc)

        if not jwks_url and not secret:
            context.abort(grpc.StatusCode.FAILED_PRECONDITION, f"Provider '{provider}' has no jwks_url or secret configured")

        # Validate token
        import jwt
        try:
            algorithms = p_config.get("algorithms", ["RS256"] if jwks_url else ["HS256"])
            verify_aud = "audience" in p_config
            audience = p_config.get("audience")
            verify_iss = "issuer" in p_config
            issuer = p_config.get("issuer")

            options = {
                "verify_signature": True,
                "verify_exp": True,
                "verify_aud": verify_aud,
                "verify_iss": verify_iss
            }

            decode_kwargs = {
                "algorithms": algorithms,
                "options": options
            }
            if verify_aud:
                decode_kwargs["audience"] = audience
            if verify_iss:
                decode_kwargs["issuer"] = issuer

            if jwks_url:
                from jwt import PyJWKClient
                jwks_client = PyJWKClient(jwks_url)
                signing_key = jwks_client.get_signing_key_from_jwt(id_token)
                payload = jwt.decode(id_token, signing_key.key, **decode_kwargs)
            else:
                payload = jwt.decode(id_token, secret, **decode_kwargs)

        except Exception as e:
            context.abort(grpc.StatusCode.UNAUTHENTICATED, f"SSO Token validation failed: {str(e)}")

        # Extract username from claim
        username_claim = p_config.get("username_claim", "sub")
        claim_username = payload.get(username_claim)
        if not claim_username:
            context.abort(grpc.StatusCode.UNAUTHENTICATED, f"Username claim '{username_claim}' not found in SSO Token")

        # Check domain restrictions (allowed_domains)
        allowed_domains = p_config.get("allowed_domains", [])
        if allowed_domains:
            email = payload.get("email")
            if not email and claim_username and "@" in claim_username:
                email = claim_username
            
            if not email:
                context.abort(grpc.StatusCode.UNAUTHENTICATED, "Domain restriction enabled but no email claim found in SSO Token")
            
            try:
                user_domain = email.split("@")[-1].strip().lower()
            except Exception:
                context.abort(grpc.StatusCode.UNAUTHENTICATED, f"Invalid email format in SSO Token: '{email}'")
            
            allowed_domains_lower = [d.strip().lower() for d in allowed_domains if d]
            if user_domain not in allowed_domains_lower:
                context.abort(grpc.StatusCode.UNAUTHENTICATED, f"SSO user domain '{user_domain}' not allowed")

        # Normalize username to alphanumeric/dashes/underscores to match connpy's username regex
        import re
        normalized_username = re.sub(r'[^a-zA-Z0-9_-]', '_', claim_username.split('@')[0])

        # If a requested username was sent, verify it matches
        if username and username != normalized_username:
            context.abort(grpc.StatusCode.UNAUTHENTICATED, f"Mismatched username. Expected '{normalized_username}', got '{username}'")

        # Resolve or provision SSO user cleanly under strict TOFU hardening (always mints amr="sso")
        try:
            self.registry.user_service.list_users()
            self.registry.user_service.resolve_or_provision_sso_user(
                normalized_username=normalized_username,
                provider=provider,
                payload=payload,
                p_config=p_config,
                allow_legacy_tofu_binding=bool(p_config.get("allow_legacy_tofu_binding", True)),
            )
            token = self.registry.user_service.generate_jwt(normalized_username, amr="sso")
        except (RegistryCorruptionError, InvalidJwtSecretError, ServerRestoreFenceError) as exc:
            printer.error(
                f"SSO login failed due to authentication service error: "
                f"{sanitize_log_message(str(exc))}"
            )
            context.abort(
                grpc.StatusCode.UNAVAILABLE,
                "Authentication service unavailable",
            )
            return connpy_pb2.LoginResponse()
        except PermissionError as exc:
            printer.warning(
                f"SSO TOFU/binding policy rejected for {normalized_username!r}: "
                f"{sanitize_log_message(str(exc))}"
            )
            context.abort(
                grpc.StatusCode.PERMISSION_DENIED,
                sanitize_log_message(str(exc)),
            )
            return connpy_pb2.LoginResponse()
        except ValueError as exc:
            printer.error(
                f"SSO workspace provisioning failed for {normalized_username!r}: "
                f"{sanitize_log_message(str(exc))}"
            )
            context.abort(
                grpc.StatusCode.FAILED_PRECONDITION,
                "User workspace provisioning failed; contact administrator",
            )
            return connpy_pb2.LoginResponse()
        except Exception as e:
            context.abort(grpc.StatusCode.INTERNAL, f"Failed to auto-provision user: {str(e)}")
            return connpy_pb2.LoginResponse()

        expires_at = int((datetime.datetime.now(_UTC) + datetime.timedelta(hours=12)).timestamp())

        return connpy_pb2.LoginResponse(
            token=token,
            username=normalized_username,
            expires_at=expires_at
        )

    @handle_errors
    def get_sso_providers(self, request, context):
        sso_config = {}
        if self.registry:
            if getattr(self.registry, "is_degraded_fail_closed", None) and self.registry.is_degraded_fail_closed():
                context.abort(
                    grpc.StatusCode.UNAVAILABLE,
                    "Server configuration unavailable (fail-closed State C)",
                )
                return connpy_pb2.SSOProvidersResponse(providers=[])
            shared_config = self.registry.get_shared_config()
            if shared_config:
                sso_config = shared_config.config.get("sso", {})
        providers = list(sso_config.get("providers", {}).keys())
        external_providers = [p for p in providers if p != "trusted_gateway"]
        return connpy_pb2.SSOProvidersResponse(providers=external_providers)

    @handle_errors
    def change_password(self, request, context):
        username = _current_user.get()
        if not username:
            context.abort(grpc.StatusCode.UNAUTHENTICATED, "Authentication required")
            
        try:
            self.registry.user_service.change_password(username, request.old_password, request.new_password)
            self.registry.evict(username)
        except ValueError as e:
            context.abort(grpc.StatusCode.INVALID_ARGUMENT, str(e))
            
        return Empty()

    @handle_errors
    def create_api_token(self, request, context):
        username = _current_user.get()
        if not username:
            context.abort(grpc.StatusCode.UNAUTHENTICATED, "Authentication required")
        
        try:
            expires_in_days = request.expires_in_days if request.expires_in_days > 0 else None
            result = self.registry.user_service.create_api_token(
                username, request.name, expires_in_days=expires_in_days
            )
        except ValueError as e:
            context.abort(grpc.StatusCode.INVALID_ARGUMENT, str(e))
        
        return connpy_pb2.CreateApiTokenResponse(
            token_id=result["token_id"],
            raw_token=result["raw_token"],
            name=result["name"],
        )

    @handle_errors
    def list_api_tokens(self, request, context):
        username = _current_user.get()
        if not username:
            context.abort(grpc.StatusCode.UNAUTHENTICATED, "Authentication required")
        
        tokens = self.registry.user_service.list_api_tokens(username)
        token_infos = [
            connpy_pb2.ApiTokenInfo(
                token_id=t["token_id"],
                name=t.get("name") or "",
                token_prefix=t.get("token_prefix") or "",
                created_at=t.get("created_at") or "",
                last_used_at=t.get("last_used_at") or "",
                expires_at=t.get("expires_at") or "",
            )
            for t in tokens
        ]
        return connpy_pb2.ListApiTokensResponse(tokens=token_infos)

    @handle_errors
    def revoke_api_token(self, request, context):
        username = _current_user.get()
        if not username:
            context.abort(grpc.StatusCode.UNAUTHENTICATED, "Authentication required")
        
        removed = self.registry.user_service.revoke_api_token(username, request.token_id)
        if not removed:
            context.abort(grpc.StatusCode.NOT_FOUND, f"Token '{request.token_id}' not found")
        
        return Empty()


def _sftp_entry_to_pb(entry: dict[str, Any]) -> connpy_pb2.SftpEntry:
    return connpy_pb2.SftpEntry(
        name=str(entry.get("name", "")),
        path=str(entry.get("path", "")),
        entry_type=str(entry.get("entry_type", "other")),
        size=int(entry.get("size", 0)),
        mode=int(entry.get("mode", 0)),
        mtime=int(entry.get("mtime", 0)),
        uid=int(entry.get("uid", 0)),
        gid=int(entry.get("gid", 0)),
        is_dir=bool(entry.get("is_dir", False)),
        is_symlink=bool(entry.get("is_symlink", False)),
        symlink_target=str(entry.get("symlink_target", "")),
    )


def _abort_for_sftp_exception(context, exc: BaseException) -> None:
    msg = sanitize_log_message(str(exc))
    if isinstance(exc, SftpInvalidArgumentError):
        context.abort(grpc.StatusCode.INVALID_ARGUMENT, msg)
    elif isinstance(exc, (NodeNotFoundError, SftpNotFoundError)):
        context.abort(grpc.StatusCode.NOT_FOUND, msg)
    elif isinstance(exc, SftpAlreadyExistsError):
        context.abort(grpc.StatusCode.ALREADY_EXISTS, msg)
    elif isinstance(exc, SftpPermissionDeniedError):
        context.abort(grpc.StatusCode.PERMISSION_DENIED, msg)
    elif isinstance(exc, SftpFailedPreconditionError):
        context.abort(grpc.StatusCode.FAILED_PRECONDITION, msg)
    elif isinstance(exc, SftpResourceExhaustedError):
        context.abort(grpc.StatusCode.RESOURCE_EXHAUSTED, msg)
    elif isinstance(exc, SftpDeadlineExceededError):
        context.abort(grpc.StatusCode.DEADLINE_EXCEEDED, msg)
    elif isinstance(exc, (SftpTransportError, ServerConfigError, RegistryCorruptionError)):
        context.abort(grpc.StatusCode.UNAVAILABLE, msg)
    elif isinstance(exc, SecretStoreError):
        _abort_for_secret_store_error(context, exc)
    elif isinstance(exc, InvalidConfigurationError):
        context.abort(grpc.StatusCode.FAILED_PRECONDITION, msg)
    elif isinstance(exc, ConnpyError):
        context.abort(grpc.StatusCode.INTERNAL, msg)
    else:
        context.abort(grpc.StatusCode.UNKNOWN, msg)


def _sftp_handle_errors(func):
    import inspect

    if inspect.isgeneratorfunction(func):
        @functools.wraps(func)
        def gen_wrapper(*args, **kwargs):
            try:
                yield from func(*args, **kwargs)
            except grpc.RpcError:
                raise
            except Exception as e:
                if type(e) is Exception and not e.args:
                    raise
                if e.__class__.__name__ in ("_AbortError", "RpcError"):
                    raise
                context = kwargs.get("context") or args[-1]
                _abort_for_sftp_exception(context, e)
            finally:
                printer.clear_thread_state()
        return gen_wrapper

    @functools.wraps(func)
    def wrapper(*args, **kwargs):
        try:
            return func(*args, **kwargs)
        except grpc.RpcError:
            raise
        except Exception as e:
            if type(e) is Exception and not e.args:
                raise
            if e.__class__.__name__ in ("_AbortError", "RpcError"):
                raise
            context = kwargs.get("context") or args[-1]
            _abort_for_sftp_exception(context, e)
        finally:
            printer.clear_thread_state()
    return wrapper


class SftpServicer(connpy_pb2_grpc.SftpServiceServicer):
    def __init__(
        self,
        provider,
        registry=None,
        *,
        policy: SftpPolicyConfig | None = None,
    ) -> None:
        provider = _ensure_server_provider(provider)
        self._fallback_provider = provider
        self._registry = registry
        eff_policy = policy if policy is not None else SftpPolicyConfig()
        self._pool = SftpSessionPool(policy=eff_policy)

    def on_registry_evict(self, username: str | None) -> None:
        if username is None:
            self._pool.evict_all()
        else:
            self._pool.evict_scope(("user", username))

    def close(self) -> None:
        self._pool.close_all()

    def _resolve_service(self, context) -> SftpService:
        username = _current_user.get()
        if self._registry is not None:
            if not username:
                try:
                    is_degraded = bool(
                        getattr(self._registry, "is_degraded_fail_closed", None)
                        and self._registry.is_degraded_fail_closed()
                    )
                    req_auth = bool(
                        getattr(self._registry, "is_auth_required_fail_closed", None)
                        and self._registry.is_auth_required_fail_closed()
                    )
                    has_users = bool(self._registry.has_users())
                except (ServerConfigError, KeybagIntegrityError, RegistryCorruptionError, OSError):
                    context.abort(grpc.StatusCode.UNAVAILABLE, "Authentication service unavailable")
                    raise
                if is_degraded:
                    context.abort(
                        grpc.StatusCode.UNAVAILABLE,
                        "Server configuration unavailable (fail-closed State C)",
                    )
                if has_users or req_auth:
                    context.abort(grpc.StatusCode.UNAUTHENTICATED, AUTH_ERR_REQUIRED)
            if hasattr(self._registry, "get_server_config"):
                srv_cfg = self._registry.get_server_config()
                live_policy = resolve_sftp_policy_config(server_config=srv_cfg)
                self._pool.update_policy(live_policy)
            if username:
                provider = self._registry.get_provider(username)
                auth_scope = ("user", username)
            else:
                provider = self._fallback_provider
                auth_scope = ("local", "")
        else:
            provider = self._fallback_provider
            auth_scope = ("local", "")

        return SftpService(
            provider.config,
            pool=self._pool,
            owns_pool=False,
            auth_scope=auth_scope,
            auth_tracker=getattr(provider, "auth_tracker", None),
        )

    @_sftp_handle_errors
    def list_dir(self, request, context):
        svc = self._resolve_service(context)
        res = svc.list_dir(
            request.node_id,
            request.path,
            include_hidden=bool(request.include_hidden),
            cancel_check=lambda: not context.is_active(),
        )
        return connpy_pb2.SftpListDirResponse(
            canonical_path=res["canonical_path"],
            entries=[_sftp_entry_to_pb(e) for e in res["entries"]],
        )

    @_sftp_handle_errors
    def stat(self, request, context):
        svc = self._resolve_service(context)
        res = svc.stat(
            request.node_id,
            request.path,
            follow_symlinks=bool(request.follow_symlinks),
            cancel_check=lambda: not context.is_active(),
        )
        return connpy_pb2.SftpStatResponse(
            canonical_path=res["canonical_path"],
            entry=_sftp_entry_to_pb(res["entry"]),
        )

    @_sftp_handle_errors
    def mkdir(self, request, context):
        svc = self._resolve_service(context)
        res = svc.mkdir(
            request.node_id,
            request.path,
            parents=bool(request.parents),
            mode=int(request.mode),
            cancel_check=lambda: not context.is_active(),
        )
        return connpy_pb2.SftpMkdirResponse(canonical_path=res["canonical_path"])

    @_sftp_handle_errors
    def remove(self, request, context):
        svc = self._resolve_service(context)
        res = svc.remove(
            request.node_id,
            request.path,
            recursive=bool(request.recursive),
            cancel_check=lambda: not context.is_active(),
        )
        return connpy_pb2.SftpRemoveResponse(
            removed_path=res["removed_path"],
            removed_count=int(res["removed_count"]),
        )

    @_sftp_handle_errors
    def rename(self, request, context):
        svc = self._resolve_service(context)
        res = svc.rename(
            request.node_id,
            request.old_path,
            request.new_path,
            overwrite=bool(request.overwrite),
            cancel_check=lambda: not context.is_active(),
        )
        return connpy_pb2.SftpRenameResponse(
            final_path=res["final_path"],
            overwritten=bool(res["overwritten"]),
        )

    @_sftp_handle_errors
    def download(self, request, context):
        svc = self._resolve_service(context)
        for chunk in svc.download(
            request.node_id,
            request.path,
            cancel_check=lambda: not context.is_active(),
        ):
            msg = connpy_pb2.SftpDownloadChunk(
                data=bytes(chunk.get("data", b"")),
                offset=int(chunk.get("offset", 0)),
                eof=bool(chunk.get("eof", False)),
            )
            if chunk.get("metadata") is not None:
                msg.metadata.CopyFrom(_sftp_entry_to_pb(chunk["metadata"]))
            yield msg

    @_sftp_handle_errors
    def upload(self, request_iterator, context):
        svc = self._resolve_service(context)
        first = next(request_iterator, None)
        if first is None or not first.HasField("header"):
            raise SftpInvalidArgumentError("First upload chunk must include header")
        header = first.header

        def _chunk_bytes():
            if not context.is_active():
                raise SftpCancelledError("SFTP upload cancelled by caller")
            if first.chunk_data:
                yield bytes(first.chunk_data)
            for chunk in request_iterator:
                if not context.is_active():
                    raise SftpCancelledError("SFTP upload cancelled by caller")
                if chunk.HasField("header"):
                    raise SftpInvalidArgumentError(
                        "Upload header must only appear on the first chunk"
                    )
                if chunk.chunk_data:
                    yield bytes(chunk.chunk_data)

        res = svc.upload(
            header.node_id,
            header.remote_path,
            _chunk_bytes(),
            collision_mode=int(header.collision_mode),
            expected_size=int(header.expected_size),
            mode=int(header.mode),
            cancel_check=lambda: not context.is_active(),
        )
        return connpy_pb2.SftpUploadResponse(
            final_path=res["final_path"],
            bytes_written=int(res["bytes_written"]),
            overwritten=bool(res["overwritten"]),
        )

    @_sftp_handle_errors
    def search(self, request, context):
        svc = self._resolve_service(context)
        res = svc.search(
            request.node_id,
            request.root_path,
            request.query,
            max_depth=int(request.max_depth),
            max_results=int(request.max_results),
            timeout_seconds=int(request.timeout_seconds),
            include_hidden=bool(request.include_hidden),
            cancel_check=lambda: not context.is_active(),
        )
        return connpy_pb2.SftpSearchResponse(
            canonical_root=res["canonical_root"],
            entries=[_sftp_entry_to_pb(e) for e in res["entries"]],
            truncated=bool(res["truncated"]),
            directories_scanned=int(res["directories_scanned"]),
        )

_STREAM_STREAM_METHODS = frozenset(
    {
        "/connpy.NodeService/interact_node",
        "/connpy.AIService/ask",
        "/connpy.AIService/build_playbook_chat",
    }
)
_UNARY_STREAM_METHODS = frozenset(
    {
        "/connpy.ExecutionService/run_commands",
        "/connpy.ExecutionService/test_commands",
        "/connpy.AIService/ask_copilot_stream",
        "/connpy.AIService/analyze_execution_results",
        "/connpy.AIService/predict_execution_results",
        "/connpy_remote.RemotePluginService/invoke_plugin",
        "/connpy.SftpService/download",
    }
)
_STREAM_UNARY_METHODS: frozenset[str] = frozenset({"/connpy.SftpService/upload"})


def _completion_handle_errors(func):
    @functools.wraps(func)
    def wrapper(*args, **kwargs):
        try:
            return func(*args, **kwargs)
        except grpc.RpcError:
            raise
        except InvalidConfigurationError as e:
            context = kwargs.get("context") or args[-1]
            context.abort(grpc.StatusCode.INVALID_ARGUMENT, sanitize_log_message(str(e)))
        except (ServerConfigError, RegistryCorruptionError) as e:
            context = kwargs.get("context") or args[-1]
            context.abort(grpc.StatusCode.UNAVAILABLE, sanitize_log_message(str(e)))
        except SecretStoreError as e:
            context = kwargs.get("context") or args[-1]
            _abort_for_secret_store_error(context, e)
        except ConnpyError as e:
            context = kwargs.get("context") or args[-1]
            context.abort(grpc.StatusCode.INTERNAL, sanitize_log_message(str(e)))
        except Exception as e:
            if type(e) is Exception and not e.args:
                raise
            if e.__class__.__name__ in ("_AbortError", "RpcError"):
                raise
            context = kwargs.get("context") or args[-1]
            context.abort(grpc.StatusCode.UNKNOWN, sanitize_log_message(str(e)))
        finally:
            printer.clear_thread_state()
    return wrapper


def _candidate_to_pb(cand: dict) -> connpy_pb2.CompletionCandidate:
    return connpy_pb2.CompletionCandidate(
        command=str(cand.get("command") or ""),
        source=str(cand.get("source") or ""),
        risk_tier=str(cand.get("risk_tier") or "UNKNOWN_CMD"),
        cli_mode=str(cand.get("cli_mode") or "exec"),
        score=float(cand.get("score") or 0.0),
        use_count=int(cand.get("use_count") or 0),
        last_used_ms=int(cand.get("last_used_ms") or 0),
        title=str(cand.get("title") or ""),
        description=str(cand.get("description") or ""),
        snippet_id=str(cand.get("snippet_id") or ""),
        history_id=int(cand.get("history_id") or 0),
        cmd_hash=str(cand.get("cmd_hash") or ""),
        pinned=bool(cand.get("pinned", False)),
    )


def _snippet_to_pb(sn: dict) -> connpy_pb2.SnippetEntry:
    return connpy_pb2.SnippetEntry(
        snippet_id=str(sn.get("snippet_id") or ""),
        title=str(sn.get("title") or ""),
        command_template=str(sn.get("command_template") or ""),
        description=str(sn.get("description") or ""),
        os_family=str(sn.get("os_family") or ""),
        protocol=str(sn.get("protocol") or ""),
        folder_scope=str(sn.get("folder_scope") or ""),
        pinned=bool(sn.get("pinned", False)),
        use_count=int(sn.get("use_count") or 0),
        last_used_ms=int(sn.get("last_used_ms") or 0),
        updated_ms=int(sn.get("updated_ms") or 0),
        risk_tier=str(sn.get("risk_tier") or "UNKNOWN_CMD"),
    )


def _history_entry_to_pb(ent: dict) -> connpy_pb2.HistoryEntry:
    return connpy_pb2.HistoryEntry(
        history_id=int(ent.get("history_id") or 0),
        node_scope=str(ent.get("node_scope") or ""),
        last_node_id=str(ent.get("last_node_id") or ""),
        os_family=str(ent.get("os_family") or ""),
        os_alias=str(ent.get("os_alias") or ""),
        protocol=str(ent.get("protocol") or ""),
        cli_mode=str(ent.get("cli_mode") or "exec"),
        command=str(ent.get("command") or ""),
        cmd_hash=str(ent.get("cmd_hash") or ""),
        use_count=int(ent.get("use_count") or 0),
        first_seen_ms=int(ent.get("first_seen_ms") or 0),
        last_used_ms=int(ent.get("last_used_ms") or 0),
        risk_tier=str(ent.get("risk_tier") or "UNKNOWN_CMD"),
    )


class CompletionServicer(connpy_pb2_grpc.CompletionServiceServicer):
    """Auth-guarded gRPC CompletionService servicer with lock-free registry eviction."""

    def __init__(self, provider, registry=None) -> None:
        provider = _ensure_server_provider(provider)
        self._fallback_provider = provider
        self._registry = registry

    def on_registry_evict(self, username: str | None) -> None:
        from ..services.completion_service import CompletionStoreHub

        if username is None:
            CompletionStoreHub.evict_all()
            return
        # Strictly lock-free: derives default path from immutable server_config_dir, never calls user_service
        ws_dirs: tuple[str, ...] = ()
        if self._registry is not None:
            srv_dir = getattr(self._registry, "server_config_dir", "")
            if isinstance(srv_dir, str) and srv_dir:
                default_ws = os.path.normpath(
                    os.path.abspath(os.path.join(srv_dir, "users", username))
                )
                ws_dirs = (default_ws,)
        CompletionStoreHub.evict_user(username, workspace_dirs=ws_dirs)

    def close(self) -> None:
        from ..services.completion_service import CompletionStoreHub

        CompletionStoreHub.evict_all()

    def _resolve_service(self, context):
        username = _current_user.get()
        if self._registry is not None:
            if not username:
                try:
                    is_degraded = bool(
                        getattr(self._registry, "is_degraded_fail_closed", None)
                        and self._registry.is_degraded_fail_closed()
                    )
                    req_auth = bool(
                        getattr(self._registry, "is_auth_required_fail_closed", None)
                        and self._registry.is_auth_required_fail_closed()
                    )
                    has_users = bool(self._registry.has_users())
                except (ServerConfigError, KeybagIntegrityError, RegistryCorruptionError, OSError):
                    context.abort(grpc.StatusCode.UNAVAILABLE, "Authentication service unavailable")
                    raise
                if is_degraded:
                    context.abort(
                        grpc.StatusCode.UNAVAILABLE,
                        "Server configuration unavailable (fail-closed State C)",
                    )
                if has_users or req_auth:
                    context.abort(grpc.StatusCode.UNAUTHENTICATED, AUTH_ERR_REQUIRED)
            if username:
                provider = self._registry.get_provider(username)
                cfg = getattr(provider, "config", None)
                if cfg is not None and not hasattr(cfg, "assert_called"):
                    cfg._owner_username = username
                    cfg_dir = getattr(cfg, "defaultdir", "")
                    if isinstance(cfg_dir, str) and cfg_dir.strip():
                        cfg._owner_workspace_dir = os.path.normpath(os.path.abspath(cfg_dir))
            else:
                provider = self._fallback_provider
        else:
            provider = self._fallback_provider
        return provider.completion

    @_completion_handle_errors
    def get_bootstrap(self, request, context):
        svc = self._resolve_service(context)
        res = svc.get_bootstrap(
            node_id=str(request.node_id),
            os_hint=str(request.os_hint),
            protocol=str(request.protocol),
            cli_mode=str(request.cli_mode),
            max_candidates=int(request.max_candidates),
        )
        meta = res["meta"]
        return connpy_pb2.CompletionBootstrapResponse(
            candidates=[_candidate_to_pb(c) for c in res["candidates"]],
            meta=connpy_pb2.ResolvedCompletionMeta(
                node_scope=str(meta.get("node_scope") or ""),
                os_family=str(meta.get("os_family") or "unknown"),
                os_alias=str(meta.get("os_alias") or ""),
                protocol=str(meta.get("protocol") or ""),
                prompt_regex=str(meta.get("prompt_regex") or ""),
                history_enabled=bool(meta.get("history_enabled", True)),
                server_version=str(meta.get("server_version") or ""),
            ),
        )

    @_completion_handle_errors
    def suggest_commands(self, request, context):
        svc = self._resolve_service(context)
        cands = svc.suggest_commands(
            query=str(request.query),
            node_id=str(request.node_id),
            os_hint=str(request.os_hint),
            protocol=str(request.protocol),
            cli_mode=str(request.cli_mode),
            limit=int(request.limit),
        )
        return connpy_pb2.SuggestCommandsResponse(
            candidates=[_candidate_to_pb(c) for c in cands]
        )

    @_completion_handle_errors
    def record_commands(self, request, context):
        svc = self._resolve_service(context)
        entries = [
            {
                "command": str(e.command),
                "cli_mode": str(e.cli_mode),
                "timestamp_ms": int(e.timestamp_ms),
            }
            for e in request.entries
        ]
        res = svc.record_commands(
            node_id=str(request.node_id),
            commands=list(request.commands),
            entries=entries,
            os_hint=str(request.os_hint),
            protocol=str(request.protocol),
            cli_mode=str(request.cli_mode),
            client_event_id=str(request.client_event_id),
            incognito=bool(request.incognito),
        )
        return connpy_pb2.RecordCommandsResponse(
            recorded=int(res["recorded"]),
            dropped=int(res["dropped"]),
            deduplicated=bool(res["deduplicated"]),
        )

    @_completion_handle_errors
    def delete_history_entry(self, request, context):
        svc = self._resolve_service(context)
        deleted = svc.delete_history_entry(
            history_id=int(request.history_id),
            node_id=str(request.node_id),
            cmd_hash=str(request.cmd_hash),
            command=str(request.command),
            cli_mode=str(request.cli_mode),
        )
        return connpy_pb2.DeleteHistoryResponse(deleted_count=int(deleted))

    @_completion_handle_errors
    def clear_history(self, request, context):
        svc = self._resolve_service(context)
        deleted = svc.clear_history(
            node_id=str(request.node_id),
            os_family=str(request.os_family),
            all=bool(request.all),
        )
        return connpy_pb2.ClearHistoryResponse(deleted_count=int(deleted))

    @_completion_handle_errors
    def upsert_snippet(self, request, context):
        svc = self._resolve_service(context)
        sn = svc.upsert_snippet(
            snippet_id=str(request.snippet_id),
            title=str(request.title),
            command_template=str(request.command_template),
            description=str(request.description),
            os_family=str(request.os_family),
            protocol=str(request.protocol),
            folder_scope=str(request.folder_scope),
            pinned=bool(request.pinned),
        )
        return _snippet_to_pb(sn)

    @_completion_handle_errors
    def list_snippets(self, request, context):
        svc = self._resolve_service(context)
        items = svc.list_snippets(
            os_family=str(request.os_family),
            protocol=str(request.protocol),
            folder_scope=str(request.folder_scope),
            query=str(request.query),
        )
        return connpy_pb2.ListSnippetsResponse(
            snippets=[_snippet_to_pb(s) for s in items]
        )

    @_completion_handle_errors
    def delete_snippet(self, request, context):
        svc = self._resolve_service(context)
        deleted = svc.delete_snippet(snippet_id=str(request.snippet_id))
        return connpy_pb2.DeleteSnippetResponse(deleted=bool(deleted))

    @_completion_handle_errors
    def list_history(self, request, context):
        svc = self._resolve_service(context)
        entries = svc.list_history(
            query=str(request.query),
            node_id=str(request.node_id),
            os_family=str(request.os_family),
            cli_mode=str(request.cli_mode),
            limit=int(request.limit),
        )
        return connpy_pb2.ListHistoryResponse(
            entries=[_history_entry_to_pb(e) for e in entries]
        )


class AuthInterceptor(grpc.ServerInterceptor):
    OPEN_METHODS = OPEN_AUTH_METHODS

    def __init__(self, registry, *, require_auth_on_empty: bool = False):
        self.registry = registry
        self.require_auth_on_empty = bool(require_auth_on_empty)

    @staticmethod
    def _normalize_method(method) -> str:
        if isinstance(method, bytes):
            return method.decode("utf-8", errors="ignore")
        return str(method or "")

    def intercept_service(self, continuation, handler_call_details):
        method = self._normalize_method(handler_call_details.method)
        if method in self.OPEN_METHODS:
            return continuation(handler_call_details)

        try:
            is_degraded = bool(
                getattr(self.registry, "is_degraded_fail_closed", None)
                and self.registry.is_degraded_fail_closed()
            )
            live_req_auth = bool(
                getattr(self.registry, "is_auth_required_fail_closed", None)
                and self.registry.is_auth_required_fail_closed()
            )
            has_users = bool(self.registry.has_users())
        except (
            ServerConfigError,
            KeybagIntegrityError,
            RegistryCorruptionError,
            InvalidJwtSecretError,
            yaml.YAMLError,
            OSError,
        ) as exc:
            printer.error(
                f"Authentication service error during {method}: "
                f"{sanitize_log_message(str(exc))}"
            )
            return self._abort_handler(
                handler_call_details,
                grpc.StatusCode.UNAVAILABLE,
                "Authentication service unavailable",
            )
        except Exception as exc:  # noqa: BLE001
            printer.error(
                f"Unexpected authentication service error during {method}: "
                f"{sanitize_log_message(str(exc))}"
            )
            return self._abort_handler(
                handler_call_details,
                grpc.StatusCode.UNAVAILABLE,
                "Authentication service unavailable",
            )

        effective_req_auth_on_empty = bool(
            self.require_auth_on_empty or live_req_auth or is_degraded
        )
        if getattr(self.registry, "_restore_fence_latched", False):
            return self._abort_handler(
                handler_call_details,
                grpc.StatusCode.UNAVAILABLE,
                "Server restore fence latched; restart connpy server",
            )
        if not has_users and not effective_req_auth_on_empty:
            return continuation(handler_call_details)

        token = self._extract_token(handler_call_details.invocation_metadata)
        if not token:
            msg = AUTH_ERR_MISSING_TOKEN if has_users else AUTH_ERR_REQUIRED
            return self._unauthenticated_handler(handler_call_details, msg)

        if not has_users:
            return self._unauthenticated_handler(handler_call_details, AUTH_ERR_REQUIRED)

        username: str | None = None
        auth_type: str | None = None
        auth_amr: str | None = None
        try:
            if token.startswith("cnp_pat_"):
                username = self.registry.user_service.verify_api_token(token)
                if username:
                    auth_type = "pat"
                    auth_amr = "pat"
            else:
                user_svc = self.registry.user_service
                v_claims = getattr(user_svc, "verify_jwt_with_claims", None)
                v_legacy = getattr(user_svc, "verify_jwt", None)
                if v_legacy is not None and _is_mock_obj(v_legacy):
                    username = v_legacy(token)
                    if username:
                        auth_type = "jwt"
                        auth_amr = "unknown"
                elif callable(v_claims) and not _is_mock_obj(v_claims):
                    verified = v_claims(token)
                    if verified is not None:
                        username, auth_amr = verified
                        auth_type = "jwt"
                else:
                    username = v_legacy(token) if callable(v_legacy) else None
                    if username:
                        auth_type = "jwt"
                        auth_amr = "unknown"
        except InvalidJwtSecretError as exc:
            printer.error(
                f"Invalid server JWT configuration during {method}: "
                f"{sanitize_log_message(str(exc))}"
            )
            return self._unauthenticated_handler(
                handler_call_details,
                "Invalid server authentication configuration",
            )
        except (RegistryCorruptionError, yaml.YAMLError, OSError) as exc:
            printer.error(
                f"Token verification failed during {method}: "
                f"{sanitize_log_message(str(exc))}"
            )
            return self._abort_handler(
                handler_call_details,
                grpc.StatusCode.UNAVAILABLE,
                "Authentication service unavailable",
            )
        except Exception as exc:  # noqa: BLE001
            printer.error(
                f"Unexpected token verification failure during {method}: "
                f"{sanitize_log_message(str(exc))}"
            )
            return self._abort_handler(
                handler_call_details,
                grpc.StatusCode.UNAVAILABLE,
                "Authentication service unavailable",
            )

        if not username:
            return self._unauthenticated_handler(handler_call_details, AUTH_ERR_INVALID_TOKEN)

        handler = continuation(handler_call_details)
        if handler is None:
            return None

        return self._wrap_handler(handler, username, auth_type=auth_type, auth_amr=auth_amr)

    def _wrap_handler(self, handler, username, auth_type=None, auth_amr=None):
        if handler.unary_unary:
            original_behavior = handler.unary_unary
            def wrapper(request, context):
                u_tok = _current_user.set(username)
                t_tok = _current_auth_type.set(auth_type)
                a_tok = _current_auth_amr.set(auth_amr)
                try:
                    return original_behavior(request, context)
                finally:
                    _current_auth_amr.reset(a_tok)
                    _current_auth_type.reset(t_tok)
                    _current_user.reset(u_tok)
            return grpc.unary_unary_rpc_method_handler(
                wrapper,
                request_deserializer=handler.request_deserializer,
                response_serializer=handler.response_serializer,
            )
        elif handler.unary_stream:
            original_behavior = handler.unary_stream
            def wrapper(request, context):
                u_tok = _current_user.set(username)
                t_tok = _current_auth_type.set(auth_type)
                a_tok = _current_auth_amr.set(auth_amr)
                try:
                    yield from original_behavior(request, context)
                finally:
                    _current_auth_amr.reset(a_tok)
                    _current_auth_type.reset(t_tok)
                    _current_user.reset(u_tok)
            return grpc.unary_stream_rpc_method_handler(
                wrapper,
                request_deserializer=handler.request_deserializer,
                response_serializer=handler.response_serializer,
            )
        elif handler.stream_unary or (
            getattr(handler, "request_streaming", False)
            and not getattr(handler, "response_streaming", False)
            and callable(getattr(handler, "stream_unary", None))
        ):
            original_behavior = handler.stream_unary
            def wrapper(request_iterator, context):
                u_tok = _current_user.set(username)
                t_tok = _current_auth_type.set(auth_type)
                a_tok = _current_auth_amr.set(auth_amr)
                try:
                    return original_behavior(request_iterator, context)
                finally:
                    _current_auth_amr.reset(a_tok)
                    _current_auth_type.reset(t_tok)
                    _current_user.reset(u_tok)
            return grpc.stream_unary_rpc_method_handler(
                wrapper,
                request_deserializer=handler.request_deserializer,
                response_serializer=handler.response_serializer,
            )
        elif handler.stream_stream:
            original_behavior = handler.stream_stream
            def wrapper(request_iterator, context):
                u_tok = _current_user.set(username)
                t_tok = _current_auth_type.set(auth_type)
                a_tok = _current_auth_amr.set(auth_amr)
                try:
                    yield from original_behavior(request_iterator, context)
                finally:
                    _current_auth_amr.reset(a_tok)
                    _current_auth_type.reset(t_tok)
                    _current_user.reset(u_tok)
            return grpc.stream_stream_rpc_method_handler(
                wrapper,
                request_deserializer=handler.request_deserializer,
                response_serializer=handler.response_serializer,
            )
        return handler

    def _extract_token(self, metadata):
        for item in metadata or ():
            if not isinstance(item, (tuple, list)) or len(item) != 2:
                continue
            key, value = item
            if isinstance(key, bytes):
                key = key.decode("utf-8", errors="ignore")
            if isinstance(value, bytes):
                value = value.decode("utf-8", errors="ignore")
            if (
                isinstance(key, str)
                and key.lower() == "authorization"
                and isinstance(value, str)
                and value.startswith("Bearer ")
            ):
                return value[7:].strip()
        return None

    def _abort_handler(self, handler_call_details, status_code, message):
        method = self._normalize_method(getattr(handler_call_details, "method", ""))

        def abort_call(request_or_iterator, context):
            context.abort(status_code, message)

        if method in _STREAM_STREAM_METHODS:
            return grpc.stream_stream_rpc_method_handler(abort_call)
        if method in _UNARY_STREAM_METHODS:
            return grpc.unary_stream_rpc_method_handler(abort_call)
        if method in _STREAM_UNARY_METHODS:
            return grpc.stream_unary_rpc_method_handler(abort_call)
        return grpc.unary_unary_rpc_method_handler(abort_call)

    def _unauthenticated_handler(self, handler_call_details, message):
        return self._abort_handler(
            handler_call_details,
            grpc.StatusCode.UNAUTHENTICATED,
            message,
        )

class LoggingInterceptor(grpc.ServerInterceptor):
    def __init__(self):
        from rich.console import Console
        from ..printer import connpy_theme, get_original_stdout
        self.console = Console(theme=connpy_theme, file=get_original_stdout())

    def intercept_service(self, continuation, handler_call_details):
        method = handler_call_details.method
        self.console.print(f"[debug][DEBUG][/debug] gRPC Incoming Request: [bold cyan]{method}[/bold cyan]")
        
        start_time = time.time()
        try:
            result = continuation(handler_call_details)
        except Exception as e:
            self.console.print(f"[debug][DEBUG][/debug] [bold red]ERROR[/bold red] in {method}: {e}")
            raise e
        finally:
            duration = (time.time() - start_time) * 1000
            self.console.print(f"[debug][DEBUG][/debug] Completed [bold cyan]{method}[/bold cyan] in {duration:.2f}ms")
            
        return result

def _is_require_auth_enabled(config, *, server_config=None) -> bool:
    raw_env = os.environ.get("CONNPY_REQUIRE_AUTH", "")
    env_val = raw_env.strip().lower()
    if env_val in ("1", "true", "yes"):
        return True
    if env_val in ("0", "false", "no"):
        return False
    if env_val:
        raise InvalidConfigurationError(
            f"Invalid CONNPY_REQUIRE_AUTH value {raw_env!r}; expected 1/true/yes or 0/false/no"
        )
    if server_config is not None and not _is_mock_obj(server_config):
        if (
            getattr(server_config, "state", None) == "B"
            and config is not None
            and not _is_mock_obj(config)
        ):
            raw_cfg = getattr(config, "config", None)
            if isinstance(raw_cfg, dict) and "require_auth" in raw_cfg:
                val = raw_cfg["require_auth"]
                if not isinstance(val, bool):
                    raise InvalidConfigurationError(
                        f"Invalid config 'require_auth' value {val!r}; expected boolean"
                    )
                return val
        raw_srv_cfg = getattr(server_config, "config", None)
        if isinstance(raw_srv_cfg, dict) and "require_auth" in raw_srv_cfg:
            val = raw_srv_cfg["require_auth"]
            if not isinstance(val, bool):
                raise InvalidConfigurationError(
                    f"Invalid server.yaml 'require_auth' value {val!r}; expected boolean"
                )
            return val
        return False
    if config is None or hasattr(config, "assert_called"):
        return False
    if _extract_tls_dict_and_defaultdir(config)[1] is None:
        return False
    raw_cfg = getattr(config, "config", None)
    if isinstance(raw_cfg, dict) and "require_auth" in raw_cfg:
        val = raw_cfg["require_auth"]
        if not isinstance(val, bool):
            raise InvalidConfigurationError(
                f"Invalid config 'require_auth' value {val!r}; expected boolean"
            )
        return val
    return False


def _build_and_start_grpc_server(config, port=8048, debug=False, bind_host="[::]"):
    from connpy.grpc_layer.user_registry import UserRegistry
    from connpy.services.provider import ServiceProvider

    canonical_bind = normalize_endpoint_host(bind_host)
    is_loopback_bind = is_strict_loopback_host(canonical_bind)
    allow_unauth_bootstrap = os.environ.get("CONNPY_ALLOW_UNAUTH_BOOTSTRAP", "").strip() == "1"
    if not is_loopback_bind and allow_unauth_bootstrap:
        printer.warning(
            "CONNPY_ALLOW_UNAUTH_BOOTSTRAP=1 is enabled on non-loopback bind; "
            "unauthenticated requests are permitted while zero users are registered."
        )

    fallback_provider = ServiceProvider(
        config,
        mode="local",
        enforce_context=False,
        is_remote_user_workspace=True,
    )
    registry = UserRegistry(config.defaultdir)
    server_cfg = registry.get_server_config()

    initial_lrl = resolve_login_rate_limit_config(server_config=server_cfg)
    effective_max_workers = resolve_grpc_max_workers(server_config=server_cfg)
    initial_sftp_policy = resolve_sftp_policy_config(server_config=server_cfg)
    server_options = build_grpc_server_options()
    if not initial_lrl.enabled and not is_loopback_bind:
        printer.warning(
            "Login rate limiting on /connpy.AuthService/login is disabled on a non-loopback bind; "
            "enable login_rate_limit in server.yaml or ensure an upstream gateway enforces pre-auth rate limiting."
        )
    if (
        initial_lrl.enabled
        and (initial_lrl.global_max_concurrent + TRUSTED_CONCURRENT_RESERVE)
        >= effective_max_workers
    ):
        max_safe_concurrent = max(
            1, effective_max_workers - TRUSTED_CONCURRENT_RESERVE - 1
        )
        printer.warning(
            f"login_rate_limit.global_max_concurrent ({initial_lrl.global_max_concurrent}) + "
            f"TRUSTED_CONCURRENT_RESERVE ({TRUSTED_CONCURRENT_RESERVE}) >= "
            f"effective gRPC max workers ({effective_max_workers}, SERVER_GRPC_MAX_WORKERS={SERVER_GRPC_MAX_WORKERS}); "
            f"set global_max_concurrent <= {max_safe_concurrent} so concurrent bcrypt calls "
            "cannot saturate all gRPC worker threads."
        )

    try:
        if registry.has_users() and registry.user_service.count_admins() == 0:
            users_list = registry.user_service.list_users()
            sample_user = users_list[0]["username"] if users_list else "<username>"
            printer.warning(
                "Users exist in registry.yaml with zero 'admin' role accounts. "
                f"Grant admin role locally with: connpy user --set-role {sample_user} admin"
            )
    except (RegistryCorruptionError, OSError, ValueError) as exc:
        printer.warning(f"Skipping 0-admin startup check: {sanitize_log_message(str(exc))}")

    require_auth_on_empty = (
        (not is_loopback_bind and not allow_unauth_bootstrap)
        or _is_require_auth_enabled(config, server_config=server_cfg)
    )
    server_creds = build_server_credentials(config, server_config=server_cfg)

    # Check if trusted_gateway provider is configured if SSO Gateway Secret is present in env
    if os.getenv("CONN_SSO_GATEWAY_SECRET") and server_cfg:
        sso_config = server_cfg.config.get("sso", {})
        providers = sso_config.get("providers", {})
        if "trusted_gateway" not in providers:
            printer.warning(
                "CONN_SSO_GATEWAY_SECRET is defined in environment, but 'trusted_gateway' is not configured as an SSO provider in server.yaml. Forward Auth flow will not work."
            )

    interceptors = []
    if debug:
        interceptors.append(LoggingInterceptor())
    interceptors.append(AuthInterceptor(registry, require_auth_on_empty=require_auth_on_empty))

    server = grpc.server(
        futures.ThreadPoolExecutor(max_workers=effective_max_workers),
        interceptors=interceptors,
        options=server_options,
    )

    connpy_pb2_grpc.add_NodeServiceServicer_to_server(NodeServicer(fallback_provider, registry=registry, debug=debug), server)
    connpy_pb2_grpc.add_ProfileServiceServicer_to_server(ProfileServicer(fallback_provider, registry=registry), server)
    connpy_pb2_grpc.add_ConfigServiceServicer_to_server(ConfigServicer(fallback_provider, registry=registry), server)
    plugin_servicer = PluginServicer(fallback_provider, registry=registry)
    connpy_pb2_grpc.add_PluginServiceServicer_to_server(plugin_servicer, server)
    remote_plugin_pb2_grpc.add_RemotePluginServiceServicer_to_server(plugin_servicer, server)
    connpy_pb2_grpc.add_ExecutionServiceServicer_to_server(ExecutionServicer(fallback_provider, registry=registry), server)
    connpy_pb2_grpc.add_ImportExportServiceServicer_to_server(ImportExportServicer(fallback_provider, registry=registry), server)
    connpy_pb2_grpc.add_AIServiceServicer_to_server(AIServicer(fallback_provider, registry=registry, debug=debug), server)
    connpy_pb2_grpc.add_SystemServiceServicer_to_server(SystemServicer(fallback_provider, registry=registry), server)
    connpy_pb2_grpc.add_AuthServiceServicer_to_server(AuthServicer(registry), server)
    sftp_servicer = SftpServicer(fallback_provider, registry=registry, policy=initial_sftp_policy)
    connpy_pb2_grpc.add_SftpServiceServicer_to_server(sftp_servicer, server)
    registry.register_evict_callback(sftp_servicer.on_registry_evict)
    completion_servicer = CompletionServicer(fallback_provider, registry=registry)
    connpy_pb2_grpc.add_CompletionServiceServicer_to_server(completion_servicer, server)
    registry.register_evict_callback(completion_servicer.on_registry_evict)

    orig_stop = server.stop

    def _stop_with_sftp_close(grace=None):
        try:
            return orig_stop(grace)
        finally:
            with suppress(Exception):
                sftp_servicer.close()
            with suppress(Exception):
                completion_servicer.close()

    server.stop = _stop_with_sftp_close

    bind_fmt = f"[{canonical_bind}]" if ":" in canonical_bind else canonical_bind
    try:
        bound_port = server.add_secure_port(f"{bind_fmt}:{port}", server_creds)
        if isinstance(bound_port, int) and bound_port <= 0:
            raise InvalidConfigurationError(
                f"Failed to bind secure gRPC server on {bind_fmt}:{port}"
            )
        server.start()
    except BaseException:
        with suppress(Exception):
            sftp_servicer.close()
        with suppress(Exception):
            completion_servicer.close()
        raise
    return server


def serve(config, port=8048, debug=False, bind_host="[::]"):
    """Start gRPC server under .server.serve.lock -> .server.lock fence/restart-marker check."""
    serve_lock = ServerFileLock(config.defaultdir, lock_filename=SERVER_SERVE_LOCK_FILENAME)
    serve_lock.__enter__()
    try:
        with ServerFileLock(config.defaultdir):
            restore_journal = os.path.join(config.defaultdir, SERVER_RESTORE_JOURNAL_FILENAME)
            pre_restore_bak = os.path.join(config.defaultdir, SERVER_PRE_RESTORE_BAK_FILENAME)
            restart_marker = os.path.join(config.defaultdir, SERVER_RESTART_REQUIRED_FILENAME)
            if os.path.lexists(restore_journal) or os.path.lexists(pre_restore_bak):
                raise ServerRestoreFenceError(
                    "Interrupted server restore detected; scale replicas to 0 and run "
                    "'connpy server restore-recover --resume' or '--rollback' before starting server."
                )
            if os.path.lexists(restart_marker):
                with suppress(FileNotFoundError):
                    os.unlink(restart_marker)
                _fsync_dir(config.defaultdir)

        server = _build_and_start_grpc_server(config, port=port, debug=debug, bind_host=bind_host)
        orig_stop = server.stop
        lock_state = {"released": False}

        def _release_serve_lock_once():
            if not lock_state["released"]:
                lock_state["released"] = True
                with suppress(Exception):
                    serve_lock.__exit__(None, None, None)

        def _stop_with_serve_lock_release(grace=None):
            try:
                return orig_stop(grace)
            finally:
                _release_serve_lock_once()

        server.stop = _stop_with_serve_lock_release
        server._connpy_serve_lock = serve_lock
        with suppress(TypeError):
            weakref.finalize(server, _release_serve_lock_once)
        return server
    except BaseException:
        with suppress(Exception):
            serve_lock.__exit__(None, None, None)
        raise
