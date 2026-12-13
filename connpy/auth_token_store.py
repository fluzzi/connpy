"""Pure-stdlib unified TokenStore, endpoint host normalization, safe .folder I/O, and secret masking."""

from __future__ import annotations

import datetime
import errno
import fcntl
import ipaddress
import json
import math
import os
import re
import secrets
import stat
import sys
import threading
import time
from collections.abc import Callable
from contextlib import suppress
from dataclasses import dataclass
from typing import Any, Literal

from . import printer
from .auth_utils import (
    _mask_secret_key,
    is_compose_expression,
    is_rsa_blob,
    sanitize_log_message,
)
from .services.exceptions import ConnpyError, InvalidConfigurationError

_UTC = datetime.timezone.utc  # noqa: UP017

KEYRING_SERVICE_NAME = "connpy"
POSITIVE_CACHE_TTL_SECONDS = 60.0
NEGATIVE_CACHE_TTL_SECONDS = 2.0
KEYRING_RESOLVE_TIMEOUT_SECONDS = 5.0
KEYRING_CIRCUIT_BREAKER_SECONDS = 15.0
DEFAULT_GRPC_PORT = 8048
MAX_INFLIGHT_WRITES_PER_SCOPE = 2
MAX_TOKEN_FILE_BYTES = 64 * 1024

OPEN_AUTH_METHODS: tuple[str, ...] = (
    "/connpy.AuthService/login",
    "/connpy.AuthService/login_sso",
    "/connpy.AuthService/get_sso_providers",
)
AUTH_ERR_MISSING_TOKEN = "Authorization token is missing"
AUTH_ERR_INVALID_TOKEN = "Invalid or expired token"
AUTH_ERR_REQUIRED = "Authentication required (server requires authenticated access)"
SERVER_AUTH_UNAUTH_MARKERS: tuple[str, ...] = (
    AUTH_ERR_MISSING_TOKEN.lower(),
    AUTH_ERR_INVALID_TOKEN.lower(),
    AUTH_ERR_REQUIRED.lower(),
)

_ALLOWED_SCHEMES = frozenset({"grpcs", "https", "mtls", "grpc"})
_CONTROL_CHAR_RE = re.compile(r"[\x00-\x1f\x7f]")
_RFC1123_LABEL_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")
_EXTRA_MASKED_EXACT_KEYS = frozenset({"api_tokens", "jwt_secret", "password_hash", "client_key_pem"})


class TokenStoreError(ConnpyError):
    """Base error raised by TokenStore operations."""


class TokenStoreSecurityError(TokenStoreError):
    """Raised when on-disk token or pointer storage fails security validation."""


class InsecureKeyringError(TokenStoreError):
    """Raised when no secure OS keyring is available and file storage is disallowed."""


@dataclass(frozen=True)
class _CacheEntry:
    token: str | None
    source: str | None
    expires_monotonic: float
    error_msg: str | None = None


class _InflightCall:
    def __init__(self, *, epoch: tuple[int, int] = (0, 0)) -> None:
        self.epoch = epoch
        self.event = threading.Event()
        self.result: str | None = None
        self.error: BaseException | None = None
        self.timed_out: bool = False
        self.invalidated: bool = False


_RAM_LOCK = threading.RLock()
_RAM_CACHE: dict[tuple[str, str], _CacheEntry] = {}
_BREAKER_UNTIL: dict[tuple[str, str], float] = {}
_INFLIGHT: dict[tuple[str, str], _InflightCall] = {}
_GLOBAL_EPOCH: int = 0
_SCOPE_EPOCHS: dict[str, int] = {}
_CLEAR_EPOCHS: dict[str, int] = {}
_PENDING_SET_COUNT: dict[str, int] = {}
_LAST_CONFIRMED_WRITE: dict[str, tuple[tuple[int, int], int, str]] = {}
_INFLIGHT_WRITES: dict[tuple[str, str], int] = {}
_SCOPE_WRITE_LOCKS: dict[str, threading.Lock] = {}
_TOKEN_FILE_LOCKS: dict[str, threading.Lock] = {}


def _is_mock_obj(obj: Any) -> bool:
    return obj is not None and hasattr(obj, "assert_called")


def resolve_allow_insecure_legacy(
    *,
    args: Any = None,
    app: Any = None,
    config: Any = None,
) -> bool:
    """Resolve explicit legacy non-loopback plaintext opt-in safely across CLI/app/config."""
    if args is not None and not _is_mock_obj(args) and getattr(args, "allow_insecure_legacy", False) is True:
        return True
    if app is not None and not _is_mock_obj(app) and getattr(app, "allow_insecure_legacy", False) is True:
        return True
    eff_cfg = config
    if eff_cfg is None and app is not None and not _is_mock_obj(app):
        eff_cfg = getattr(app, "config", None)
    return bool(
        eff_cfg is not None
        and not _is_mock_obj(eff_cfg)
        and getattr(eff_cfg, "_allow_insecure_legacy", False) is True
    )


def _current_scope_epoch_locked(scope_uri: str) -> tuple[int, int]:
    return (_GLOBAL_EPOCH, _SCOPE_EPOCHS.get(scope_uri, 0))


def _current_clear_epoch_locked(scope_uri: str) -> int:
    return _CLEAR_EPOCHS.get(scope_uri, 0)


def _evict_scope_cache_locked(scope_uri: str) -> None:
    keys = [k for k in _RAM_CACHE if k[1] == scope_uri]
    for key in keys:
        _RAM_CACHE.pop(key, None)


def _get_scope_write_lock(scope_uri: str) -> threading.Lock:
    with _RAM_LOCK:
        lock = _SCOPE_WRITE_LOCKS.get(scope_uri)
        if lock is None:
            lock = threading.Lock()
            _SCOPE_WRITE_LOCKS[scope_uri] = lock
        return lock


def _get_token_file_lock(token_file: str) -> threading.Lock:
    abs_path = os.path.abspath(token_file)
    with _RAM_LOCK:
        lock = _TOKEN_FILE_LOCKS.get(abs_path)
        if lock is None:
            lock = threading.Lock()
            _TOKEN_FILE_LOCKS[abs_path] = lock
        return lock


def _extract_defaultdir_from_config(config: Any) -> str | None:
    if config is None:
        return None
    raw_dir = getattr(config, "defaultdir", None)
    if raw_dir is None or _is_mock_obj(raw_dir):
        return None
    if isinstance(raw_dir, (str, os.PathLike)):
        val = os.fspath(raw_dir)
        return os.path.abspath(val) if val else None
    return None


def normalize_endpoint_host(raw_host: str) -> str:
    """Validate and canonicalize an IPv4, IPv6, or RFC 1123 DNS endpoint host."""
    if not isinstance(raw_host, str):
        raise InvalidConfigurationError("Endpoint host must be a string")
    if not raw_host or _CONTROL_CHAR_RE.search(raw_host) or any(ch.isspace() for ch in raw_host):
        raise InvalidConfigurationError(f"Invalid endpoint host: {raw_host!r}")
    for forbidden in ("@", "/", "?", "#", "\\", "%"):
        if forbidden in raw_host:
            raise InvalidConfigurationError(f"Invalid character {forbidden!r} in endpoint host: {raw_host!r}")

    unbracketed = raw_host
    was_bracketed = False
    if raw_host.startswith("[") or raw_host.endswith("]"):
        if not (raw_host.startswith("[") and raw_host.endswith("]")):
            raise InvalidConfigurationError(f"Malformed IPv6 brackets in endpoint host: {raw_host!r}")
        unbracketed = raw_host[1:-1]
        was_bracketed = True
        if not unbracketed or "[" in unbracketed or "]" in unbracketed or ":" not in unbracketed:
            raise InvalidConfigurationError(f"Invalid bracketed IPv6 host: {raw_host!r}")

    try:
        ip_obj = ipaddress.ip_address(unbracketed)
    except ValueError:
        ip_obj = None

    if ip_obj is not None:
        if was_bracketed and not isinstance(ip_obj, ipaddress.IPv6Address):
            raise InvalidConfigurationError(f"IPv4 address cannot be bracketed: {raw_host!r}")
        if isinstance(ip_obj, ipaddress.IPv6Address) and ip_obj.ipv4_mapped is not None:
            raise InvalidConfigurationError(f"IPv4-mapped IPv6 addresses are rejected: {raw_host!r}")
        return ip_obj.compressed

    if was_bracketed:
        raise InvalidConfigurationError(f"Bracketed hostname is not a valid IPv6 address: {raw_host!r}")
    if ":" in unbracketed:
        raise InvalidConfigurationError(f"Unbracketed IPv6 or unexpected ':' in host: {raw_host!r}")

    dns_host = unbracketed.lower().rstrip(".")
    if not dns_host or len(dns_host) > 253 or "*" in dns_host:
        raise InvalidConfigurationError(f"Invalid DNS hostname: {raw_host!r}")

    labels = dns_host.split(".")
    if any(not _RFC1123_LABEL_RE.fullmatch(label) for label in labels):
        raise InvalidConfigurationError(f"Invalid DNS hostname label in: {raw_host!r}")
    if labels[-1].isdigit():
        raise InvalidConfigurationError(f"Invalid numeric-TLD hostname: {raw_host!r}")
    return dns_host


def is_strict_loopback_host(canonical_host: str) -> bool:
    """Return True strictly for canonical numeric loopback addresses 127.0.0.1 and ::1."""
    return canonical_host in ("127.0.0.1", "::1")


def split_endpoint_raw(
    raw_endpoint: str,
    *,
    default_port: int = DEFAULT_GRPC_PORT,
) -> tuple[str | None, str, int]:
    """Parse optional scheme, canonical host, and integer port from an endpoint string."""
    if not isinstance(raw_endpoint, str):
        raise InvalidConfigurationError("gRPC endpoint must be a non-empty string")
    if _CONTROL_CHAR_RE.search(raw_endpoint):
        raise InvalidConfigurationError("gRPC endpoint contains control characters")

    stripped = raw_endpoint.strip()
    if not stripped:
        raise InvalidConfigurationError("gRPC endpoint cannot be empty")
    if any(ch.isspace() for ch in stripped):
        raise InvalidConfigurationError(f"gRPC endpoint contains whitespace: {raw_endpoint!r}")

    scheme: str | None = None
    authority = stripped
    if "://" in stripped:
        raw_scheme, rest = stripped.split("://", 1)
        scheme_lower = raw_scheme.lower()
        if scheme_lower not in _ALLOWED_SCHEMES:
            raise InvalidConfigurationError(f"Unsupported gRPC endpoint scheme: {raw_scheme!r}")
        scheme = "grpcs" if scheme_lower == "https" else scheme_lower
        authority = rest

    if not authority:
        raise InvalidConfigurationError(f"Missing host in gRPC endpoint: {raw_endpoint!r}")
    if any(ch in authority for ch in ("/", "?", "#", "\\", "@")):
        raise InvalidConfigurationError(f"gRPC endpoint must not contain path, query, fragment, or userinfo: {raw_endpoint!r}")

    port = default_port
    if authority.startswith("["):
        closing = authority.find("]")
        if closing < 0:
            raise InvalidConfigurationError(f"Unclosed IPv6 bracket in gRPC endpoint: {raw_endpoint!r}")
        host_part = authority[: closing + 1]
        remainder = authority[closing + 1 :]
        if remainder:
            if not remainder.startswith(":"):
                raise InvalidConfigurationError(f"Invalid port separator in gRPC endpoint: {raw_endpoint!r}")
            port_str = remainder[1:]
            port = _parse_port(port_str, raw_endpoint)
    else:
        colon_count = authority.count(":")
        if colon_count > 1:
            raise InvalidConfigurationError(
                f"IPv6 addresses in gRPC endpoints must be enclosed in brackets [...]: {raw_endpoint!r}"
            )
        if colon_count == 1:
            host_part, port_str = authority.split(":", 1)
            port = _parse_port(port_str, raw_endpoint)
        else:
            host_part = authority

    canonical_host = normalize_endpoint_host(host_part)
    return scheme, canonical_host, port


def _parse_port(port_str: str, raw_endpoint: str) -> int:
    if not port_str or not port_str.isdigit():
        raise InvalidConfigurationError(f"Invalid port in gRPC endpoint: {raw_endpoint!r}")
    port = int(port_str)
    if port < 1 or port > 65535:
        raise InvalidConfigurationError(f"Port out of range (1-65535) in gRPC endpoint: {raw_endpoint!r}")
    return port


def format_host_port(canonical_host: str, port: int) -> str:
    """Format a canonical host and port, bracketing IPv6 literals."""
    host_fmt = f"[{canonical_host}]" if ":" in canonical_host else canonical_host
    return f"{host_fmt}:{port}"


def canonicalize_token_scope(
    remote_host: str | None,
    *,
    default_port: int = DEFAULT_GRPC_PORT,
) -> tuple[str, str]:
    """Return (token://<host_port>, <host_port>) canonical keyring and .token scope."""
    if remote_host is None or (isinstance(remote_host, str) and not remote_host.strip()):
        host_port = f"127.0.0.1:{default_port}"
        return f"token://{host_port}", host_port

    _, canonical_host, port = split_endpoint_raw(remote_host, default_port=default_port)
    host_port = format_host_port(canonical_host, port)
    return f"token://{host_port}", host_port


def _atomic_write_0600(target_path: str, content: str) -> None:
    """Atomically write text to target_path with O_NOFOLLOW, O_EXCL temp, 0o600, and fsync."""
    if os.path.islink(target_path):
        raise TokenStoreSecurityError(f"Refusing to write through symlink: {target_path}")
    target_dir = os.path.dirname(os.path.abspath(target_path)) or "."
    os.makedirs(target_dir, mode=0o700, exist_ok=True)
    open_flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0)
    tmp_name = f".{os.path.basename(target_path)}.tmp.{os.getpid()}.{secrets.token_hex(8)}"
    tmp_path = os.path.join(target_dir, tmp_name)
    fd = os.open(tmp_path, open_flags, 0o600)
    try:
        try:
            os.fchmod(fd, 0o600)
        except OSError:
            os.close(fd)
            raise
        with os.fdopen(fd, "w", encoding="utf-8") as fp:
            fp.write(content)
            fp.flush()
            os.fsync(fp.fileno())
        os.replace(tmp_path, target_path)
        try:
            dir_fd = os.open(target_dir, os.O_RDONLY | getattr(os, "O_DIRECTORY", 0))
        except OSError:
            dir_fd = -1
        if dir_fd >= 0:
            try:
                os.fsync(dir_fd)
            except OSError:
                pass
            finally:
                with suppress(OSError):
                    os.close(dir_fd)
    except BaseException:
        with suppress(OSError):
            os.unlink(tmp_path)
        raise


def _has_parent_traversal(raw_path: str) -> bool:
    normalized_sep = raw_path.replace("\\", "/")
    return ".." in normalized_sep.split("/")


def _emit_pointer_warning(msg: str, *, warn_stderr: bool) -> None:
    if warn_stderr:
        sys.stderr.write(f"connpy: warning: {msg}\n")
    else:
        printer.warning(msg)


def read_safe_folder_pointer(
    defaultdir: str,
    *,
    fallback_to_default: bool = False,
    warn_stderr: bool = False,
) -> str:
    """Safely read <defaultdir>/.folder using O_NOFOLLOW, fstat, and target dir verification."""
    abs_default = os.path.abspath(defaultdir)
    pathfile = os.path.join(abs_default, ".folder")
    open_flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
    try:
        fd = os.open(pathfile, open_flags)
    except FileNotFoundError:
        if fallback_to_default:
            return abs_default
        raise TokenStoreSecurityError(f"Pointer file not found: {pathfile}") from None
    except OSError as exc:
        msg = f"Unsafe .folder pointer at {pathfile} ({sanitize_log_message(str(exc))}); falling back to {abs_default}"
        if fallback_to_default:
            _emit_pointer_warning(msg, warn_stderr=warn_stderr)
            return abs_default
        raise TokenStoreSecurityError(msg) from None

    fd_owned = True
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise TokenStoreSecurityError(f".folder pointer is not a regular file: {pathfile}")
        if st.st_uid != os.getuid():
            raise TokenStoreSecurityError(f".folder pointer is not owned by current user: {pathfile}")
        if (st.st_mode & 0o002) != 0:
            raise TokenStoreSecurityError(f".folder pointer is world-writable: {pathfile}")
        with os.fdopen(fd, "r", encoding="utf-8") as fp:
            fd_owned = False
            raw_text = fp.read(4096)
    except (UnicodeDecodeError, OSError, TokenStoreSecurityError) as exc:
        if fd_owned:
            with suppress(OSError):
                os.close(fd)
        msg = f"Invalid .folder pointer at {pathfile} ({sanitize_log_message(str(exc))}); falling back to {abs_default}"
        if fallback_to_default:
            _emit_pointer_warning(msg, warn_stderr=warn_stderr)
            return abs_default
        raise TokenStoreSecurityError(msg) from None

    cleaned_line = raw_text.rstrip("\r\n")
    if not cleaned_line or _CONTROL_CHAR_RE.search(cleaned_line) or any(ch in cleaned_line for ch in ("\r", "\n")):
        msg = f"Unsafe control characters or empty target in .folder at {pathfile}; falling back to {abs_default}"
        if fallback_to_default:
            _emit_pointer_warning(msg, warn_stderr=warn_stderr)
            return abs_default
        raise TokenStoreSecurityError(msg)

    target = cleaned_line.strip()
    if not target or not os.path.isabs(target) or _has_parent_traversal(target):
        msg = f"Unsafe relative or traversal target in .folder at {pathfile}; falling back to {abs_default}"
        if fallback_to_default:
            _emit_pointer_warning(msg, warn_stderr=warn_stderr)
            return abs_default
        raise TokenStoreSecurityError(msg)

    norm_target = os.path.normpath(target)
    if norm_target != "/" and norm_target.endswith("/"):
        norm_target = norm_target.rstrip("/")

    try:
        t_st = os.lstat(norm_target)
    except OSError as exc:
        msg = f".folder target directory does not exist ({sanitize_log_message(str(exc))}); falling back to {abs_default}"
        if fallback_to_default:
            _emit_pointer_warning(msg, warn_stderr=warn_stderr)
            return abs_default
        raise TokenStoreSecurityError(msg) from None

    if stat.S_ISLNK(t_st.st_mode) or not stat.S_ISDIR(t_st.st_mode) or t_st.st_uid != os.getuid():
        msg = f"Unsafe .folder target directory {norm_target} (symlink or owner mismatch); falling back to {abs_default}"
        if fallback_to_default:
            _emit_pointer_warning(msg, warn_stderr=warn_stderr)
            return abs_default
        raise TokenStoreSecurityError(msg)

    return norm_target


def write_safe_folder_pointer(anchor_dir: str, target_dir: str) -> str:
    """Validate target_dir and atomically write <anchor_dir>/.folder with mode 0o600."""
    if not isinstance(target_dir, str):
        raise ConnpyError("Config folder path must be a string")
    if not target_dir or _CONTROL_CHAR_RE.search(target_dir):
        raise ConnpyError("Config folder path contains invalid control characters or is empty")
    raw = target_dir.strip()
    if not raw or _has_parent_traversal(raw):
        raise ConnpyError(f"Unsafe config folder path: {target_dir!r}")

    no_slash = raw.rstrip("/") or "/"
    if os.path.islink(no_slash):
        raise ConnpyError(f"Refusing symlink config folder path: {target_dir!r}")

    abs_target = os.path.abspath(no_slash)
    try:
        t_st = os.lstat(abs_target)
    except OSError:
        raise ConnpyError(f"readable_dir:{target_dir} is not a valid path") from None

    if stat.S_ISLNK(t_st.st_mode) or not stat.S_ISDIR(t_st.st_mode):
        raise ConnpyError(f"readable_dir:{target_dir} is not a valid path")
    if t_st.st_uid != os.getuid():
        raise ConnpyError(f"Config folder {abs_target} is not owned by current user")

    abs_anchor = os.path.abspath(anchor_dir)
    pathfile = os.path.join(abs_anchor, ".folder")
    _atomic_write_0600(pathfile, abs_target)
    return abs_target


def scrub_child_environ(env: dict[str, str] | None = None) -> dict[str, str]:
    """Return a copy of env with CONNPY_TOKEN and CONNPY_JWT_SECRET scrubbed."""
    cleaned = dict(os.environ if env is None else env)
    cleaned.pop("CONNPY_TOKEN", None)
    cleaned.pop("CONNPY_JWT_SECRET", None)
    return cleaned


def mask_cli_display_data(obj: Any) -> Any:
    """Recursively mask secret values in CLI display payloads with '********'."""
    visiting: set[int] = set()

    def _is_preserved_ref(val: str) -> bool:
        if not val or is_compose_expression(val):
            return False
        return (val.startswith("@") and len(val) > 1) or (val.startswith("$") and len(val) > 1)

    def _mask_scalar_or_ref(val: Any) -> Any:
        if val is None or val == "":
            return val
        if isinstance(val, str):
            if _is_preserved_ref(val):
                return val
            return "********"
        if isinstance(val, bool):
            return val
        return "********"

    def _recurse(val: Any, *, under_secret_key: bool = False, in_fallback: bool = False) -> Any:
        if isinstance(val, dict):
            obj_id = id(val)
            if obj_id in visiting:
                return "********"
            visiting.add(obj_id)
            try:
                out: dict[Any, Any] = {}
                for k, v in val.items():
                    k_lower = k.lower() if isinstance(k, str) else str(k).lower()
                    if k_lower in ("engineer_auth", "architect_auth"):
                        if v in (None, "", {}, []) or (isinstance(v, str) and _is_preserved_ref(v)):
                            out[k] = v
                        elif isinstance(v, dict):
                            out[k] = _recurse(v, under_secret_key=True, in_fallback=False)
                        else:
                            out[k] = "********"
                    elif _mask_secret_key(k_lower) or k_lower in _EXTRA_MASKED_EXACT_KEYS:
                        out[k] = _recurse(v, under_secret_key=True, in_fallback=False)
                    elif k_lower in ("fallback", "_fallback"):
                        if v in (None, "", []):
                            out[k] = v
                        elif isinstance(v, (dict, list, tuple)):
                            out[k] = _recurse(v, under_secret_key=False, in_fallback=True)
                        else:
                            out[k] = _mask_scalar_or_ref(v)
                    else:
                        out[k] = _recurse(v, under_secret_key=under_secret_key, in_fallback=False)
                return out
            finally:
                visiting.discard(obj_id)

        if isinstance(val, list):
            obj_id = id(val)
            if obj_id in visiting:
                return "********"
            visiting.add(obj_id)
            try:
                return [
                    _recurse(item, under_secret_key=under_secret_key, in_fallback=in_fallback)
                    for item in val
                ]
            finally:
                visiting.discard(obj_id)

        if isinstance(val, tuple):
            obj_id = id(val)
            if obj_id in visiting:
                return "********"
            visiting.add(obj_id)
            try:
                return tuple(
                    _recurse(item, under_secret_key=under_secret_key, in_fallback=in_fallback)
                    for item in val
                )
            finally:
                visiting.discard(obj_id)

        if under_secret_key or in_fallback:
            return _mask_scalar_or_ref(val)

        if isinstance(val, str) and (
            is_rsa_blob(val) or val.startswith("enc:v2:") or is_compose_expression(val)
        ):
            return "********"

        return val

    return _recurse(obj)


class TokenStore:
    """Unified credential store backed by OS keyring with single-flight, circuit-breaker, and 0o600 .token."""

    def __init__(self, defaultdir: str | None = None) -> None:
        self.defaultdir = os.path.abspath(defaultdir) if defaultdir else None
        self.token_file = os.path.join(self.defaultdir, ".token") if self.defaultdir else None
        self._cache_dir_key = self.defaultdir or "<memory>"

    @classmethod
    def for_config(cls, config: Any) -> TokenStore:
        """Create a TokenStore from a config object, guarding against MagicMock."""
        return cls(defaultdir=_extract_defaultdir_from_config(config))

    @staticmethod
    def clear_ram_cache() -> None:
        """Clear process-wide positive, negative, and circuit-breaker RAM caches."""
        global _GLOBAL_EPOCH
        with _RAM_LOCK:
            _GLOBAL_EPOCH += 1
            for inf in _INFLIGHT.values():
                inf.invalidated = True
            _RAM_CACHE.clear()
            _BREAKER_UNTIL.clear()
            for scope_key in list(_LAST_CONFIRMED_WRITE):
                if _PENDING_SET_COUNT.get(scope_key, 0) <= 0:
                    _LAST_CONFIRMED_WRITE.pop(scope_key, None)

    def invalidate(self, remote_host: str | None = None) -> None:
        """Invalidate RAM cache entries for remote_host (or all entries for this store)."""
        global _GLOBAL_EPOCH
        with _RAM_LOCK:
            if remote_host is None:
                _GLOBAL_EPOCH += 1
                for inf in _INFLIGHT.values():
                    inf.invalidated = True
                keys = [k for k in _RAM_CACHE if k[0] == self._cache_dir_key]
                for k in keys:
                    _RAM_CACHE.pop(k, None)
                b_keys = [k for k in _BREAKER_UNTIL if k[0] == self._cache_dir_key]
                for k in b_keys:
                    _BREAKER_UNTIL.pop(k, None)
                return
            scope_uri, _ = canonicalize_token_scope(remote_host)
            _SCOPE_EPOCHS[scope_uri] = _SCOPE_EPOCHS.get(scope_uri, 0) + 1
            cache_key = (self._cache_dir_key, scope_uri)
            _RAM_CACHE.pop(cache_key, None)
            _BREAKER_UNTIL.pop(cache_key, None)
            inf = _INFLIGHT.get((KEYRING_SERVICE_NAME, scope_uri))
            if inf is not None:
                inf.invalidated = True

    @staticmethod
    def _get_secure_keyring_backend() -> Any | None:
        """Return validated leaf keyring backend or None if missing/insecure."""
        try:
            import keyring
            kr = keyring.get_keyring()
        except Exception:  # noqa: BLE001
            return None
        if kr is None:
            return None

        visited: set[int] = set()
        while type(kr).__name__ == "ChainerBackend" or (
            hasattr(kr, "backends") and "Chainer" in type(kr).__name__
        ):
            if id(kr) in visited:
                return None
            visited.add(id(kr))
            backends = getattr(kr, "backends", None)
            if not backends:
                return None
            kr = backends[0]

        cls = type(kr)
        cls_name = cls.__name__
        mod_name = getattr(cls, "__module__", "") or ""
        if cls_name in ("PlaintextKeyring", "NullKeyring") or "Plaintext" in cls_name:
            return None
        if mod_name.startswith("keyrings.alt"):
            return None
        if mod_name in ("keyring.backends.fail", "keyring.backends.null"):
            return None

        try:
            prio = getattr(kr, "priority", 1)
            if isinstance(prio, (int, float)) and type(prio) is not bool and prio <= 0:
                return None
        except Exception:  # noqa: BLE001
            return None

        return kr

    @staticmethod
    def _call_keyring_with_timeout(
        fn: Callable[..., Any],
        *args: Any,
        timeout: float | None = None,
        write_scope_uri: str | None = None,
        cache_key: tuple[str, str] | None = None,
        on_timeout_locked: Callable[[dict[str, Any]], None] | None = None,
        on_late_complete: Callable[[dict[str, Any], dict[str, Any]], None] | None = None,
    ) -> Any:
        if timeout is None:
            timeout = KEYRING_RESOLVE_TIMEOUT_SECONDS
        done = threading.Event()
        box: dict[str, Any] = {}
        state: dict[str, Any] = {"timed_out": False}
        inflight_write_key = (
            (KEYRING_SERVICE_NAME, write_scope_uri) if write_scope_uri is not None else None
        )

        if inflight_write_key is not None:
            with _RAM_LOCK:
                if _INFLIGHT_WRITES.get(inflight_write_key, 0) >= MAX_INFLIGHT_WRITES_PER_SCOPE:
                    if cache_key is not None:
                        _RAM_CACHE[cache_key] = _CacheEntry(
                            token=None,
                            source=None,
                            expires_monotonic=time.monotonic() + KEYRING_CIRCUIT_BREAKER_SECONDS,
                            error_msg="OS keyring write concurrency limit reached while backend is hung",
                        )
                    raise TokenStoreError(
                        "OS keyring write concurrency limit reached while backend is hung"
                    )
                _INFLIGHT_WRITES[inflight_write_key] = _INFLIGHT_WRITES.get(inflight_write_key, 0) + 1

        def _worker() -> None:
            try:
                box["result"] = fn(*args)
            except BaseException as exc:  # noqa: BLE001
                box["error"] = exc
            finally:
                with _RAM_LOCK:
                    if inflight_write_key is not None:
                        cur = _INFLIGHT_WRITES.get(inflight_write_key, 0)
                        if cur <= 1:
                            _INFLIGHT_WRITES.pop(inflight_write_key, None)
                        else:
                            _INFLIGHT_WRITES[inflight_write_key] = cur - 1
                    timed_out = bool(state.get("timed_out"))
                    done.set()
                if timed_out and on_late_complete is not None:
                    on_late_complete(state, box)

        t = threading.Thread(target=_worker, daemon=True)
        t.start()
        finished = done.wait(timeout=timeout)
        if not finished:
            with _RAM_LOCK:
                if not done.is_set():
                    state["timed_out"] = True
                    if on_timeout_locked is not None:
                        on_timeout_locked(state)
                    raise TokenStoreError("OS keyring operation timed out")
        if "error" in box:
            raise box["error"]
        return box.get("result")

    def _token_file_lock(self):
        if not self.token_file:
            raise TokenStoreError("Cannot lock token file without a config directory")
        token_file = os.path.abspath(self.token_file)
        thread_lock = _get_token_file_lock(token_file)
        token_dir = os.path.dirname(token_file) or "."

        class _TokenFileLockCtx:
            def __init__(self) -> None:
                self._lock_fd: int | None = None

            def __enter__(self) -> _TokenFileLockCtx:  # noqa: PYI034
                thread_lock.acquire()
                try:
                    os.makedirs(token_dir, mode=0o700, exist_ok=True)
                    lock_path = os.path.join(token_dir, ".token.lock")
                    open_flags = (
                        os.O_WRONLY
                        | os.O_CREAT
                        | getattr(os, "O_NOFOLLOW", 0)
                        | getattr(os, "O_NONBLOCK", 0)
                    )
                    try:
                        fd = os.open(lock_path, open_flags, 0o600)
                    except OSError as exc:
                        unsafe_errnos = tuple(
                            code
                            for code in (
                                getattr(errno, "ELOOP", None),
                                getattr(errno, "ENXIO", None),
                                getattr(errno, "EISDIR", None),
                            )
                            if code is not None
                        )
                        if exc.errno in unsafe_errnos:
                            raise TokenStoreSecurityError(
                                f"Unsafe .token.lock file at {lock_path}: {sanitize_log_message(str(exc))}"
                            ) from exc
                        raise
                    try:
                        st = os.fstat(fd)
                        if not stat.S_ISREG(st.st_mode) or st.st_uid != os.getuid():
                            raise TokenStoreSecurityError(
                                f"Unsafe .token.lock file at {lock_path}"
                            )
                        if (st.st_mode & 0o077) != 0:
                            os.fchmod(fd, 0o600)
                        fcntl.flock(fd, fcntl.LOCK_EX)
                    except BaseException:
                        with suppress(OSError):
                            os.close(fd)
                        raise
                    self._lock_fd = fd
                    return self
                except BaseException:
                    thread_lock.release()
                    raise

            def __exit__(self, *_exc: object) -> None:
                try:
                    if self._lock_fd is not None:
                        with suppress(OSError):
                            fcntl.flock(self._lock_fd, fcntl.LOCK_UN)
                        with suppress(OSError):
                            os.close(self._lock_fd)
                        self._lock_fd = None
                finally:
                    thread_lock.release()

        return _TokenFileLockCtx()

    def _read_token_file_data(self) -> tuple[dict[str, str] | None, str | None]:
        """Read and validate 0o600 .token file. Returns (tokens_dict, legacy_str)."""
        if not self.token_file or not os.path.lexists(self.token_file):
            return None, None

        open_flags = (
            os.O_RDONLY
            | getattr(os, "O_NOFOLLOW", 0)
            | getattr(os, "O_NONBLOCK", 0)
        )
        try:
            fd = os.open(self.token_file, open_flags)
        except OSError as exc:
            raise TokenStoreSecurityError(
                f"Cannot safely open token file {self.token_file}: {sanitize_log_message(str(exc))}"
            ) from exc

        fd_owned = True
        try:
            st = os.fstat(fd)
            if not stat.S_ISREG(st.st_mode):
                raise TokenStoreSecurityError(f"Token file is not a regular file: {self.token_file}")
            if st.st_uid != os.getuid():
                raise TokenStoreSecurityError(f"Token file is not owned by current user: {self.token_file}")
            if (st.st_mode & 0o077) != 0:
                raise TokenStoreSecurityError(
                    f"Refusing to read .token with insecure permissions ({oct(st.st_mode & 0o777)}) "
                    f"at {self.token_file}; run any 'connpy' command to auto-harden or run: "
                    f"chmod 600 {self.token_file} (or 'connpy login --save')"
                )
            if st.st_size > MAX_TOKEN_FILE_BYTES:
                raise TokenStoreSecurityError(
                    f"Refusing oversized .token file ({st.st_size} > {MAX_TOKEN_FILE_BYTES} bytes) at {self.token_file}"
                )
            with os.fdopen(fd, "rb") as fp:
                fd_owned = False
                raw_bytes = fp.read(MAX_TOKEN_FILE_BYTES + 1)
            if len(raw_bytes) > MAX_TOKEN_FILE_BYTES:
                raise TokenStoreSecurityError(
                    f"Refusing oversized .token file (> {MAX_TOKEN_FILE_BYTES} bytes) at {self.token_file}"
                )
            raw = raw_bytes.decode("utf-8")
        finally:
            if fd_owned:
                with suppress(OSError):
                    os.close(fd)

        stripped = raw.strip()
        if not stripped:
            return None, None
        if stripped.startswith("{"):
            try:
                parsed = json.loads(stripped)
            except ValueError as exc:
                raise TokenStoreError(f"Corrupt JSON token file: {exc}") from exc
            if (
                not isinstance(parsed, dict)
                or parsed.get("version") != 1
                or not isinstance(parsed.get("tokens"), dict)
            ):
                raise TokenStoreError("Invalid JSON token store schema")
            tokens: dict[str, str] = {}
            for k, v in parsed["tokens"].items():
                if isinstance(k, str) and isinstance(v, str) and v.strip():
                    tokens[k] = v.strip()
            return tokens, None
        return None, stripped

    def _read_file_entry(self, host_port: str) -> str | None:
        tokens, legacy = self._read_token_file_data()
        if tokens is not None:
            return tokens.get(host_port)
        return legacy

    def _purge_file_entry(self, host_port: str | None) -> bool:
        if not self.token_file or not os.path.lexists(self.token_file):
            return False

        with self._token_file_lock():
            if not os.path.lexists(self.token_file):
                return False

            if host_port is None:
                os.unlink(self.token_file)
                return True

            tokens, legacy = self._read_token_file_data()
            if tokens is not None:
                if host_port not in tokens:
                    return False
                remaining = {k: v for k, v in tokens.items() if k != host_port}
                if not remaining:
                    os.unlink(self.token_file)
                else:
                    payload = json.dumps({"version": 1, "tokens": remaining}, sort_keys=True)
                    _atomic_write_0600(self.token_file, payload)
                return True

            if legacy is not None or os.path.lexists(self.token_file):
                os.unlink(self.token_file)
                return True
            return False

    @staticmethod
    def _lookup_cache_or_breaker_locked(
        cache_key: tuple[str, str],
        now: float,
    ) -> tuple[bool, str | None, str | None]:
        """Strictly enforce 3-tier precedence: positive _RAM_CACHE -> _BREAKER_UNTIL -> negative/error _RAM_CACHE."""
        cached = _RAM_CACHE.get(cache_key)
        if cached is not None and now < cached.expires_monotonic and cached.token is not None:
            return True, cached.token, cached.source

        breaker_until = _BREAKER_UNTIL.get(cache_key)
        if breaker_until is not None:
            if now < breaker_until:
                raise TokenStoreError("OS keyring lookup timed out")
            _BREAKER_UNTIL.pop(cache_key, None)

        if cached is not None:
            if now < cached.expires_monotonic:
                if cached.error_msg is not None:
                    raise TokenStoreError(cached.error_msg)
                return True, None, None
            _RAM_CACHE.pop(cache_key, None)

        return False, None, None

    @staticmethod
    def _record_timeout_breaker_locked(cache_key: tuple[str, str], now: float) -> None:
        _BREAKER_UNTIL[cache_key] = now + KEYRING_CIRCUIT_BREAKER_SECONDS
        existing = _RAM_CACHE.get(cache_key)
        if existing is not None and existing.token is None:
            _RAM_CACHE.pop(cache_key, None)

    def _resolve_keyring_singleflight(
        self,
        kr: Any,
        scope_uri: str,
        cache_key: tuple[str, str],
        *,
        keyring_timeout: float | None = None,
    ) -> str | None:
        if keyring_timeout is None:
            eff_timeout = KEYRING_RESOLVE_TIMEOUT_SECONDS
        else:
            if isinstance(keyring_timeout, bool) or not isinstance(keyring_timeout, (int, float)):
                raise TokenStoreError(
                    f"Invalid keyring_timeout: expected finite number > 0, got {keyring_timeout!r}"
                )
            raw_timeout = float(keyring_timeout)
            if not math.isfinite(raw_timeout) or raw_timeout <= 0 or raw_timeout > 86400.0:
                raise TokenStoreError(
                    f"Invalid keyring_timeout: expected finite number in (0, 86400], got {keyring_timeout!r}"
                )
            eff_timeout = max(0.001, raw_timeout)
        inflight_key = (KEYRING_SERVICE_NAME, scope_uri)
        for _attempt in range(8):
            with _RAM_LOCK:
                now = time.monotonic()
                hit, hit_tok, _hit_src = self._lookup_cache_or_breaker_locked(cache_key, now)
                if hit:
                    return hit_tok

                start_epoch = _current_scope_epoch_locked(scope_uri)
                inflight = _INFLIGHT.get(inflight_key)
                if inflight is not None:
                    if inflight.timed_out and not inflight.event.is_set():
                        self._record_timeout_breaker_locked(cache_key, now)
                        raise TokenStoreError("OS keyring lookup timed out")
                else:
                    inflight = _InflightCall(epoch=start_epoch)
                    _INFLIGHT[inflight_key] = inflight

                    def _worker(cur_inflight: _InflightCall = inflight) -> None:
                        try:
                            res = kr.get_password(KEYRING_SERVICE_NAME, scope_uri)
                            cur_inflight.result = (
                                res.strip() if isinstance(res, str) and res.strip() else None
                            )
                        except BaseException as exc:  # noqa: BLE001
                            cur_inflight.error = exc
                        finally:
                            with _RAM_LOCK:
                                if _INFLIGHT.get(inflight_key) is cur_inflight:
                                    _INFLIGHT.pop(inflight_key, None)
                                epoch_matches = (
                                    _current_scope_epoch_locked(scope_uri) == cur_inflight.epoch
                                )
                                if (
                                    epoch_matches
                                    and not cur_inflight.timed_out
                                    and not cur_inflight.invalidated
                                ):
                                    mono_done = time.monotonic()
                                    if cur_inflight.error is not None:
                                        err_msg = (
                                            "OS keyring lookup failed: "
                                            f"{sanitize_log_message(str(cur_inflight.error))}"
                                        )
                                        _RAM_CACHE[cache_key] = _CacheEntry(
                                            token=None,
                                            source=None,
                                            expires_monotonic=mono_done + KEYRING_CIRCUIT_BREAKER_SECONDS,
                                            error_msg=err_msg,
                                        )
                                    elif cur_inflight.result is not None:
                                        _RAM_CACHE[cache_key] = _CacheEntry(
                                            token=cur_inflight.result,
                                            source="OS keyring",
                                            expires_monotonic=mono_done + POSITIVE_CACHE_TTL_SECONDS,
                                        )
                                cur_inflight.event.set()

                    threading.Thread(target=_worker, daemon=True).start()

            finished = inflight.event.wait(timeout=eff_timeout)
            with _RAM_LOCK:
                if not finished and not inflight.event.is_set():
                    inflight.timed_out = True
                    self._record_timeout_breaker_locked(cache_key, time.monotonic())
                    raise TokenStoreError("OS keyring lookup timed out")

                cur_epoch = _current_scope_epoch_locked(scope_uri)
                if inflight.invalidated or cur_epoch != inflight.epoch:
                    continue
                if inflight.error is not None:
                    raise TokenStoreError(
                        f"OS keyring lookup failed: {sanitize_log_message(str(inflight.error))}"
                    )
                return inflight.result

        with _RAM_LOCK:
            hit, hit_tok, _ = self._lookup_cache_or_breaker_locked(cache_key, time.monotonic())
            if hit:
                return hit_tok
        return None

    def resolve_token_with_source(
        self,
        remote_host: str | None = None,
        *,
        allow_persisted_store: bool = True,
        include_env: bool = True,
        keyring_timeout: float | None = None,
    ) -> tuple[str | None, str | None]:
        """Resolve bearer token and its source string."""
        if include_env:
            env_token = os.environ.get("CONNPY_TOKEN")
            if isinstance(env_token, str) and env_token.strip():
                return env_token.strip(), "CONNPY_TOKEN env var"

        if not allow_persisted_store:
            return None, None

        scope_uri, host_port = canonicalize_token_scope(remote_host)
        cache_key = (self._cache_dir_key, scope_uri)
        now = time.monotonic()

        with _RAM_LOCK:
            hit, hit_tok, hit_src = self._lookup_cache_or_breaker_locked(cache_key, now)
            if hit:
                return hit_tok, hit_src

        kr = self._get_secure_keyring_backend()
        if kr is not None:
            kr_tok = self._resolve_keyring_singleflight(
                kr,
                scope_uri,
                cache_key,
                keyring_timeout=keyring_timeout,
            )
            if kr_tok is not None:
                return kr_tok, "OS keyring"

        with _RAM_LOCK:
            pre_file_epoch = _current_scope_epoch_locked(scope_uri)
        file_tok = self._read_file_entry(host_port)
        now_after = time.monotonic()
        with _RAM_LOCK:
            if _current_scope_epoch_locked(scope_uri) == pre_file_epoch:
                if file_tok is not None:
                    _RAM_CACHE[cache_key] = _CacheEntry(
                        token=file_tok,
                        source=self.token_file,
                        expires_monotonic=now_after + POSITIVE_CACHE_TTL_SECONDS,
                    )
                    return file_tok, self.token_file
                _RAM_CACHE[cache_key] = _CacheEntry(
                    token=None,
                    source=None,
                    expires_monotonic=now_after + NEGATIVE_CACHE_TTL_SECONDS,
                )
            return file_tok, (self.token_file if file_tok is not None else None)

    def resolve_token(
        self,
        remote_host: str | None = None,
        *,
        allow_persisted_store: bool = True,
        include_env: bool = True,
        keyring_timeout: float | None = None,
    ) -> str | None:
        """Resolve bearer token using CONNPY_TOKEN -> keyring -> 0o600 .token."""
        token, _ = self.resolve_token_with_source(
            remote_host,
            allow_persisted_store=allow_persisted_store,
            include_env=include_env,
            keyring_timeout=keyring_timeout,
        )
        return token

    def get_token(self, remote_host: str | None = None) -> str | None:
        """Alias for resolve_token(remote_host)."""
        return self.resolve_token(remote_host)

    def preflight_save_target(self, *, allow_file_store: bool = False) -> str:
        """Return 'keyring' or 'file', or raise InsecureKeyringError if file store disallowed."""
        if self._get_secure_keyring_backend() is not None:
            return "keyring"
        if allow_file_store:
            return "file"
        raise InsecureKeyringError(
            "No secure OS keyring backend is available. Re-run with '--allow-file-store' to store the token in a 0o600 .token file."
        )

    def save_token(
        self,
        token: str,
        remote_host: str | None = None,
        *,
        allow_file_store: bool = False,
        force_backend: Literal["keyring", "file"] | None = None,
    ) -> str:
        """Persist token atomically to keyring (purging .token after) or 0o600 .token."""
        if not isinstance(token, str) or not token.strip() or _CONTROL_CHAR_RE.search(token):
            raise TokenStoreError("Token must be a non-empty string without control characters")
        clean_token = token.strip()
        scope_uri, host_port = canonicalize_token_scope(remote_host)
        cache_key = (self._cache_dir_key, scope_uri)
        if force_backend is None:
            target = self.preflight_save_target(allow_file_store=allow_file_store)
        elif force_backend == "keyring":
            if self._get_secure_keyring_backend() is None:
                raise InsecureKeyringError(
                    "No secure OS keyring backend is available for keyring storage."
                )
            target = "keyring"
        elif force_backend == "file":
            target = "file"
        else:
            raise TokenStoreError(f"Unsupported force_backend: {force_backend!r}")

        if target == "keyring":
            kr = self._get_secure_keyring_backend()
            if kr is None:
                raise InsecureKeyringError("Secure OS keyring backend became unavailable")

            write_lock = _get_scope_write_lock(scope_uri)
            if not write_lock.acquire(timeout=KEYRING_RESOLVE_TIMEOUT_SECONDS):
                raise TokenStoreError("Timed out waiting for OS keyring write lock")
            try:
                with _RAM_LOCK:
                    _SCOPE_EPOCHS[scope_uri] = _SCOPE_EPOCHS.get(scope_uri, 0) + 1
                    write_epoch = _current_scope_epoch_locked(scope_uri)
                    write_clear_epoch = _current_clear_epoch_locked(scope_uri)
                    _evict_scope_cache_locked(scope_uri)
                    inf = _INFLIGHT.get((KEYRING_SERVICE_NAME, scope_uri))
                    if inf is not None:
                        inf.invalidated = True

                def _on_timeout_locked(state: dict[str, Any]) -> None:
                    _PENDING_SET_COUNT[scope_uri] = _PENDING_SET_COUNT.get(scope_uri, 0) + 1
                    _SCOPE_EPOCHS[scope_uri] = _SCOPE_EPOCHS.get(scope_uri, 0) + 1
                    state["cleanup_epoch"] = _current_scope_epoch_locked(scope_uri)
                    state["cleanup_clear_epoch"] = _current_clear_epoch_locked(scope_uri)
                    _evict_scope_cache_locked(scope_uri)
                    _BREAKER_UNTIL[cache_key] = time.monotonic() + KEYRING_CIRCUIT_BREAKER_SECONDS

                def _on_late_complete(state: dict[str, Any], box: dict[str, Any]) -> None:
                    cleanup_epoch = state["cleanup_epoch"]
                    succeeded = "error" not in box
                    with write_lock:
                        with _RAM_LOCK:
                            pending = _PENDING_SET_COUNT.get(scope_uri, 0)
                            if pending <= 1:
                                _PENDING_SET_COUNT.pop(scope_uri, None)
                            else:
                                _PENDING_SET_COUNT[scope_uri] = pending - 1
                            cur_clear_ep = _current_clear_epoch_locked(scope_uri)
                            last_write = _LAST_CONFIRMED_WRITE.get(scope_uri)
                            if _PENDING_SET_COUNT.get(scope_uri, 0) == 0:
                                _LAST_CONFIRMED_WRITE.pop(scope_uri, None)

                        if not succeeded:
                            return

                        if (
                            last_write is not None
                            and last_write[0] > cleanup_epoch
                            and last_write[1] == cur_clear_ep
                        ):
                            with suppress(Exception):
                                TokenStore._call_keyring_with_timeout(
                                    kr.set_password,
                                    KEYRING_SERVICE_NAME,
                                    scope_uri,
                                    last_write[2],
                                    write_scope_uri=scope_uri,
                                )
                            with _RAM_LOCK:
                                if (
                                    _current_scope_epoch_locked(scope_uri) == last_write[0]
                                    and _current_clear_epoch_locked(scope_uri) == last_write[1]
                                ):
                                    _BREAKER_UNTIL.pop(cache_key, None)
                                    _RAM_CACHE[cache_key] = _CacheEntry(
                                        token=last_write[2],
                                        source="OS keyring",
                                        expires_monotonic=time.monotonic() + POSITIVE_CACHE_TTL_SECONDS,
                                    )
                        else:
                            with suppress(Exception):
                                TokenStore._call_keyring_with_timeout(
                                    kr.delete_password,
                                    KEYRING_SERVICE_NAME,
                                    scope_uri,
                                    write_scope_uri=scope_uri,
                                )

                try:
                    self._call_keyring_with_timeout(
                        kr.set_password,
                        KEYRING_SERVICE_NAME,
                        scope_uri,
                        clean_token,
                        write_scope_uri=scope_uri,
                        cache_key=cache_key,
                        on_timeout_locked=_on_timeout_locked,
                        on_late_complete=_on_late_complete,
                    )
                except TokenStoreError as exc:
                    if "timed out" in str(exc).lower():
                        printer.warning(
                            "OS keyring write timed out; session may require 'connpy logout' if keyring completes asynchronously."
                        )
                    raise
                except Exception as exc:
                    raise TokenStoreError(
                        f"Failed to store token in OS keyring: {sanitize_log_message(str(exc))}"
                    ) from exc

                with _RAM_LOCK:
                    if (
                        _current_scope_epoch_locked(scope_uri) == write_epoch
                        and _current_clear_epoch_locked(scope_uri) == write_clear_epoch
                    ):
                        _BREAKER_UNTIL.pop(cache_key, None)
                        _RAM_CACHE[cache_key] = _CacheEntry(
                            token=clean_token,
                            source="OS keyring",
                            expires_monotonic=time.monotonic() + POSITIVE_CACHE_TTL_SECONDS,
                        )
                    if (
                        _PENDING_SET_COUNT.get(scope_uri, 0) > 0
                        and _current_clear_epoch_locked(scope_uri) == write_clear_epoch
                    ):
                        _LAST_CONFIRMED_WRITE[scope_uri] = (
                            write_epoch,
                            write_clear_epoch,
                            clean_token,
                        )
            finally:
                write_lock.release()

            try:
                self._purge_file_entry(host_port)
            except (OSError, TokenStoreError) as exc:
                printer.warning(
                    "Token saved in OS keyring, but failed to purge legacy .token entry "
                    f"({sanitize_log_message(str(exc))}). Run 'connpy logout' or delete it manually."
                )
            return "keyring"

        if not self.token_file:
            raise TokenStoreError("Cannot store file-backed token without a config directory")
        with self._token_file_lock():
            with _RAM_LOCK:
                _SCOPE_EPOCHS[scope_uri] = _SCOPE_EPOCHS.get(scope_uri, 0) + 1
                write_epoch = _current_scope_epoch_locked(scope_uri)
                _evict_scope_cache_locked(scope_uri)
                inf = _INFLIGHT.get((KEYRING_SERVICE_NAME, scope_uri))
                if inf is not None:
                    inf.invalidated = True
            tokens_map: dict[str, str] = {}
            if os.path.lexists(self.token_file):
                existing_tokens, _ = self._read_token_file_data()
                if existing_tokens is not None:
                    tokens_map.update(existing_tokens)
            tokens_map[host_port] = clean_token
            payload = json.dumps({"version": 1, "tokens": tokens_map}, sort_keys=True)
            _atomic_write_0600(self.token_file, payload)

        with _RAM_LOCK:
            if _current_scope_epoch_locked(scope_uri) == write_epoch:
                _RAM_CACHE[cache_key] = _CacheEntry(
                    token=clean_token,
                    source=self.token_file,
                    expires_monotonic=time.monotonic() + POSITIVE_CACHE_TTL_SECONDS,
                )
        return "file"

    def clear_credentials(self, remote_host: str | None = None) -> dict[str, bool]:
        """Clear RAM cache, keyring entry, and .token entry independently; raise if any store failed."""
        scope_uri, host_port = canonicalize_token_scope(remote_host)
        cache_key = (self._cache_dir_key, scope_uri)
        write_lock = _get_scope_write_lock(scope_uri)

        deleted_keyring = False
        deleted_file = False
        errors: list[str] = []

        if write_lock.acquire(timeout=KEYRING_RESOLVE_TIMEOUT_SECONDS):
            try:
                self.invalidate(remote_host)
                with _RAM_LOCK:
                    _CLEAR_EPOCHS[scope_uri] = _CLEAR_EPOCHS.get(scope_uri, 0) + 1
                    _LAST_CONFIRMED_WRITE.pop(scope_uri, None)
                    if remote_host is None:
                        for s in list(_SCOPE_EPOCHS):
                            _CLEAR_EPOCHS[s] = _CLEAR_EPOCHS.get(s, 0) + 1
                        _LAST_CONFIRMED_WRITE.clear()

                kr = self._get_secure_keyring_backend()
                if kr is not None:
                    def _on_clear_timeout(_state: dict[str, Any]) -> None:
                        _BREAKER_UNTIL[cache_key] = time.monotonic() + KEYRING_CIRCUIT_BREAKER_SECONDS
                        existing = _RAM_CACHE.get(cache_key)
                        if existing is not None and existing.token is None:
                            _RAM_CACHE.pop(cache_key, None)

                    try:
                        self._call_keyring_with_timeout(
                            kr.delete_password,
                            KEYRING_SERVICE_NAME,
                            scope_uri,
                            write_scope_uri=scope_uri,
                            cache_key=cache_key,
                            on_timeout_locked=_on_clear_timeout,
                        )
                        deleted_keyring = True
                    except Exception as exc:  # noqa: BLE001
                        if type(exc).__name__ != "PasswordDeleteError":
                            errors.append(f"keyring: {sanitize_log_message(str(exc))}")
            finally:
                write_lock.release()
        else:
            self.invalidate(remote_host)
            with _RAM_LOCK:
                _CLEAR_EPOCHS[scope_uri] = _CLEAR_EPOCHS.get(scope_uri, 0) + 1
                _LAST_CONFIRMED_WRITE.pop(scope_uri, None)
            errors.append("keyring: OS keyring write lock timed out")

        try:
            deleted_file = self._purge_file_entry(host_port if remote_host is not None else None)
        except (OSError, TokenStoreError) as exc:
            errors.append(f"file: {sanitize_log_message(str(exc))}")

        if errors:
            raise TokenStoreError(f"Failed to clear credentials ({'; '.join(errors)})")

        return {"keyring": deleted_keyring, "file": deleted_file}
