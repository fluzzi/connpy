"""Generic SFTPv3 transport over SSH (with Mosh fallback), askpass broker, and session pool."""

from __future__ import annotations

import collections
import datetime
import fnmatch
import hashlib
import inspect
import json
import math
import os
import posixpath
import re
import secrets
import selectors
import shlex
import shutil
import signal
import socket
import stat
import struct
import subprocess
import sys
import tempfile
import threading
import time
from collections import OrderedDict, deque
from collections.abc import Callable, Iterable, Iterator, Mapping
from contextlib import contextmanager, suppress
from dataclasses import dataclass
from typing import Any

from .base import BaseService
from .exceptions import (
    ConnpyError,
    InvalidConfigurationError,
    NodeNotFoundError,
    ProfileNotFoundError,
    SecretStoreError,
)

_UTC = datetime.timezone.utc  # noqa: UP017

# ---------------------------------------------------------------------------
# Worker Concurrency & SFTP Policy Configuration Constants
# ---------------------------------------------------------------------------

DEFAULT_GRPC_MAX_WORKERS: int = 32
MIN_GRPC_MAX_WORKERS: int = 4
MAX_GRPC_MAX_WORKERS: int = 256

ALLOWED_SFTP_CONFIG_KEYS: frozenset[str] = frozenset(
    {
        "max_file_size_bytes",
        "idle_ttl_seconds",
        "max_sessions_per_user",
        "max_total_sessions",
    }
)

DEFAULT_SFTP_MAX_FILE_BYTES: int = 536_870_912  # 512 MiB
MIN_SFTP_MAX_FILE_BYTES: int = 1_024            # 1 KiB
MAX_SFTP_MAX_FILE_BYTES: int = 10_737_418_240   # 10 GiB

DEFAULT_SFTP_IDLE_TTL_SECONDS: float = 60.0
MIN_SFTP_IDLE_TTL_SECONDS: float = 5.0
MAX_SFTP_IDLE_TTL_SECONDS: float = 3600.0

DEFAULT_SFTP_MAX_SESSIONS_PER_USER: int = 8
MIN_SFTP_MAX_SESSIONS_PER_USER: int = 1
MAX_SFTP_MAX_SESSIONS_PER_USER: int = 64

DEFAULT_SFTP_MAX_TOTAL_SESSIONS: int = 32
MIN_SFTP_MAX_TOTAL_SESSIONS: int = 1
MAX_SFTP_MAX_TOTAL_SESSIONS: int = 256

_SFTP_ENV_KEY_TO_FIELD: dict[str, str] = {
    "CONNPY_SFTP_MAX_FILE_BYTES": "max_file_size_bytes",
    "CONNPY_SFTP_IDLE_TTL_SECONDS": "idle_ttl_seconds",
    "CONNPY_SFTP_MAX_SESSIONS_PER_USER": "max_sessions_per_user",
    "CONNPY_SFTP_MAX_TOTAL_SESSIONS": "max_total_sessions",
}

_SFTP_INT_FIELD_BOUNDS: dict[str, tuple[int, int]] = {
    "max_file_size_bytes": (MIN_SFTP_MAX_FILE_BYTES, MAX_SFTP_MAX_FILE_BYTES),
    "max_sessions_per_user": (MIN_SFTP_MAX_SESSIONS_PER_USER, MAX_SFTP_MAX_SESSIONS_PER_USER),
    "max_total_sessions": (MIN_SFTP_MAX_TOTAL_SESSIONS, MAX_SFTP_MAX_TOTAL_SESSIONS),
}

# ---------------------------------------------------------------------------
# Protocol & Operational Bounds
# ---------------------------------------------------------------------------

SFTP_CHUNK_SIZE: int = 65_536
MAX_SFTP_VERSION_PACKET_BYTES: int = 65_536
MAX_SFTP_PACKET_BYTES: int = 262_144
MAX_LIST_DIR_ENTRIES: int = 10_000
MAX_RECURSIVE_REMOVE_ITEMS: int = 10_000
MAX_CREATE_COPY_INDEX: int = 100
DEFAULT_SEARCH_MAX_DEPTH: int = 4
MAX_SEARCH_MAX_DEPTH: int = 16
DEFAULT_SEARCH_MAX_RESULTS: int = 200
MAX_SEARCH_MAX_RESULTS: int = 500
DEFAULT_SEARCH_TIMEOUT_SECONDS: int = 15
MAX_SEARCH_TIMEOUT_SECONDS: int = 60
MAX_SEARCH_DIRS_SCANNED: int = 2_000
MAX_SFTP_PATH_BYTES: int = 4_096
MAX_SEARCH_QUERY_BYTES: int = 256
MAX_ASKPASS_REQ_BYTES: int = 4_096
MAX_STDERR_CAPTURE_BYTES: int = 8_192

SUPPORTED_SFTP_PROTOCOLS: frozenset[str] = frozenset({"ssh", "mosh", "sftp"})
UNSUPPORTED_KNOWN_PROTOCOLS: frozenset[str] = frozenset(
    {"telnet", "local", "docker", "kubectl", "ssm"}
)

# ---------------------------------------------------------------------------
# SFTPv3 Wire Constants (draft-ietf-secsh-filexfer-02)
# ---------------------------------------------------------------------------

SSH_FXP_INIT: int = 1
SSH_FXP_VERSION: int = 2
SSH_FXP_OPEN: int = 3
SSH_FXP_CLOSE: int = 4
SSH_FXP_READ: int = 5
SSH_FXP_WRITE: int = 6
SSH_FXP_LSTAT: int = 7
SSH_FXP_FSTAT: int = 8
SSH_FXP_SETSTAT: int = 9
SSH_FXP_FSETSTAT: int = 10
SSH_FXP_OPENDIR: int = 11
SSH_FXP_READDIR: int = 12
SSH_FXP_REMOVE: int = 13
SSH_FXP_MKDIR: int = 14
SSH_FXP_RMDIR: int = 15
SSH_FXP_REALPATH: int = 16
SSH_FXP_STAT: int = 17
SSH_FXP_RENAME: int = 18
SSH_FXP_READLINK: int = 19
SSH_FXP_SYMLINK: int = 20
SSH_FXP_STATUS: int = 101
SSH_FXP_HANDLE: int = 102
SSH_FXP_DATA: int = 103
SSH_FXP_NAME: int = 104
SSH_FXP_ATTRS: int = 105
SSH_FXP_EXTENDED: int = 200
SSH_FXP_EXTENDED_REPLY: int = 201

SSH_FX_OK: int = 0
SSH_FX_EOF: int = 1
SSH_FX_NO_SUCH_FILE: int = 2
SSH_FX_PERMISSION_DENIED: int = 3
SSH_FX_FAILURE: int = 4
SSH_FX_BAD_MESSAGE: int = 5
SSH_FX_NO_CONNECTION: int = 6
SSH_FX_CONNECTION_LOST: int = 7
SSH_FX_OP_UNSUPPORTED: int = 8

SSH_FXF_READ: int = 0x00000001
SSH_FXF_WRITE: int = 0x00000002
SSH_FXF_APPEND: int = 0x00000004
SSH_FXF_CREAT: int = 0x00000008
SSH_FXF_TRUNC: int = 0x00000010
SSH_FXF_EXCL: int = 0x00000020

SSH_FILEXFER_ATTR_SIZE: int = 0x00000001
SSH_FILEXFER_ATTR_UIDGID: int = 0x00000002
SSH_FILEXFER_ATTR_PERMISSIONS: int = 0x00000004
SSH_FILEXFER_ATTR_ACMODTIME: int = 0x00000008
SSH_FILEXFER_ATTR_EXTENDED: int = 0x80000000

SFTP_COLLISION_FAIL_IF_EXISTS: int = 0
SFTP_COLLISION_OVERWRITE: int = 1
SFTP_COLLISION_CREATE_COPY: int = 2


# ---------------------------------------------------------------------------
# Domain Exceptions (Zero grpc Imports)
# ---------------------------------------------------------------------------


class SftpError(ConnpyError):
    """Base domain exception for SftpService operations."""

    error_code: str = "SFTP_ERROR"

    def __init__(self, message: str = "", *, sftp_status: int | None = None) -> None:
        super().__init__(message)
        self.sftp_status = sftp_status


class SftpInvalidArgumentError(SftpError):
    """Raised on malformed paths, parameters, upload headers, or unknown protocols."""

    error_code: str = "SFTP_INVALID_ARGUMENT"


class SftpNotFoundError(SftpError):
    """Raised when a remote file, directory, or parent path does not exist."""

    error_code: str = "SFTP_NOT_FOUND"


class SftpAlreadyExistsError(SftpError):
    """Raised when creating/renaming/uploading collides with an existing entry."""

    error_code: str = "SFTP_ALREADY_EXISTS"


class SftpPermissionDeniedError(SftpError):
    """Raised on remote SSH/jumphost authentication or SFTP permission rejection."""

    error_code: str = "SFTP_PERMISSION_DENIED"


class SftpFailedPreconditionError(SftpError):
    """Raised on invalid state preconditions (dir/file mismatch, subsystem disabled, etc.)."""

    error_code: str = "SFTP_FAILED_PRECONDITION"


class SftpProtocolNotSupportedError(SftpFailedPreconditionError):
    """Raised when a node's protocol does not support SFTP."""

    error_code: str = "SFTP_PROTOCOL_NOT_SUPPORTED"


class SftpResourceExhaustedError(SftpError):
    """Raised when file size, pool capacity, item count, or AAA budgets are exhausted."""

    error_code: str = "SFTP_RESOURCE_EXHAUSTED"


class SftpDeadlineExceededError(SftpError):
    """Raised when SSH handshake, SFTP I/O, or search exceeds its timeout deadline."""

    error_code: str = "SFTP_DEADLINE_EXCEEDED"


class SftpTransportError(SftpError):
    """Raised on SSH/SFTP transport failure, EOF, or protocol framing violations."""

    error_code: str = "SFTP_TRANSPORT_ERROR"


class SftpHostKeyChangedError(SftpTransportError):
    """Raised when OpenSSH reports a changed remote host key."""

    error_code: str = "HOST_KEY_CHANGED"


class SftpCancelledError(SftpTransportError):
    """Raised when an in-progress SFTP stream is cancelled by the caller."""

    error_code: str = "SFTP_CANCELLED"


# ---------------------------------------------------------------------------
# Configuration Validation & Resolution
# ---------------------------------------------------------------------------


def _validate_strict_int(
    val: Any,
    label: str,
    bounds: tuple[int, int],
    error_cls: type[Exception],
) -> int:
    lo, hi = bounds
    if isinstance(val, bool) or not isinstance(val, int) or type(val) is not int or val < lo or val > hi:
        raise error_cls(f"Invalid {label}: expected integer in [{lo}, {hi}], got {val!r}")
    return val


def _validate_finite_float(
    val: Any,
    label: str,
    bounds: tuple[float, float],
    error_cls: type[Exception],
) -> float:
    lo, hi = bounds
    if isinstance(val, bool) or not isinstance(val, (int, float)):
        raise error_cls(f"Invalid {label}: expected finite number in [{lo}, {hi}], got {val!r}")
    fval = float(val)
    if not math.isfinite(fval) or fval < lo or fval > hi:
        raise error_cls(f"Invalid {label}: expected finite number in [{lo}, {hi}], got {val!r}")
    return fval


def _parse_ascii_int_str(raw: str, name: str, bounds: tuple[int, int]) -> int:
    stripped = raw.strip()
    if not stripped:
        raise InvalidConfigurationError(
            f"Invalid {name} value {raw!r}: whitespace-only override is not permitted"
        )
    if "_" in stripped or not stripped.isascii():
        raise InvalidConfigurationError(f"Invalid {name} value {raw!r}: expected ASCII integer")
    try:
        ival = int(stripped, 10)
    except ValueError:
        raise InvalidConfigurationError(f"Invalid {name} value {raw!r}: expected integer") from None
    lo, hi = bounds
    if ival < lo or ival > hi:
        raise InvalidConfigurationError(
            f"Invalid {name} value {raw!r}: expected integer in [{lo}, {hi}]"
        )
    return ival


def _parse_ascii_float_str(raw: str, name: str, bounds: tuple[float, float]) -> float:
    stripped = raw.strip()
    if not stripped:
        raise InvalidConfigurationError(
            f"Invalid {name} value {raw!r}: whitespace-only override is not permitted"
        )
    if "_" in stripped or not stripped.isascii():
        raise InvalidConfigurationError(
            f"Invalid {name} value {raw!r}: expected finite ASCII float"
        )
    try:
        fval = float(stripped)
    except ValueError:
        raise InvalidConfigurationError(
            f"Invalid {name} value {raw!r}: expected finite number"
        ) from None
    lo, hi = bounds
    if not math.isfinite(fval) or fval < lo or fval > hi:
        raise InvalidConfigurationError(
            f"Invalid {name} value {raw!r}: expected finite number in [{lo}, {hi}]"
        )
    return fval


def validate_grpc_max_workers(
    val: Any,
    *,
    error_cls: type[Exception] = InvalidConfigurationError,
) -> int:
    """Strictly validate grpc_max_workers in [4, 256], rejecting bool/float/str."""
    return _validate_strict_int(
        val,
        "grpc_max_workers",
        (MIN_GRPC_MAX_WORKERS, MAX_GRPC_MAX_WORKERS),
        error_cls,
    )


def parse_grpc_max_workers_env(environ: Mapping[str, str] | None = None) -> int | None:
    """Parse and fail-closed validate CONNPY_GRPC_MAX_WORKERS override."""
    env = os.environ if environ is None else environ
    if "CONNPY_GRPC_MAX_WORKERS" not in env:
        return None
    raw = env["CONNPY_GRPC_MAX_WORKERS"]
    if not isinstance(raw, str):
        raise InvalidConfigurationError(
            f"Invalid CONNPY_GRPC_MAX_WORKERS value {raw!r}: expected string"
        )
    if raw == "":
        return None
    return _parse_ascii_int_str(
        raw,
        "CONNPY_GRPC_MAX_WORKERS",
        (MIN_GRPC_MAX_WORKERS, MAX_GRPC_MAX_WORKERS),
    )


def resolve_grpc_max_workers(
    *,
    server_config: Any = None,
    environ: Mapping[str, str] | None = None,
) -> int:
    """Resolve effective gRPC worker pool size: env > State-A server.yaml > default (32)."""
    env_val = parse_grpc_max_workers_env(environ)
    yaml_val: int | None = None
    if server_config is not None:
        srv_state = getattr(server_config, "state", None)
        raw_cfg = getattr(server_config, "config", None)
        if srv_state == "A" and isinstance(raw_cfg, Mapping) and raw_cfg.get("grpc_max_workers") is not None:
            yaml_val = validate_grpc_max_workers(raw_cfg["grpc_max_workers"])
    if env_val is not None:
        return env_val
    if yaml_val is not None:
        return yaml_val
    return DEFAULT_GRPC_MAX_WORKERS


def _validate_sftp_session_limits(
    per_user: int,
    total: int,
    error_cls: type[Exception],
) -> None:
    if per_user > total:
        raise error_cls(
            "Invalid sftp configuration: "
            f"max_sessions_per_user ({per_user}) must not exceed max_total_sessions ({total})"
        )


@dataclass(frozen=True)
class SftpPolicyConfig:
    """Validated immutable SFTP transfer & session-pool policy."""

    max_file_size_bytes: int = DEFAULT_SFTP_MAX_FILE_BYTES
    idle_ttl_seconds: float = DEFAULT_SFTP_IDLE_TTL_SECONDS
    max_sessions_per_user: int = DEFAULT_SFTP_MAX_SESSIONS_PER_USER
    max_total_sessions: int = DEFAULT_SFTP_MAX_TOTAL_SESSIONS

    def __post_init__(self) -> None:
        _validate_strict_int(
            self.max_file_size_bytes,
            "sftp.max_file_size_bytes",
            _SFTP_INT_FIELD_BOUNDS["max_file_size_bytes"],
            InvalidConfigurationError,
        )
        fval = _validate_finite_float(
            self.idle_ttl_seconds,
            "sftp.idle_ttl_seconds",
            (MIN_SFTP_IDLE_TTL_SECONDS, MAX_SFTP_IDLE_TTL_SECONDS),
            InvalidConfigurationError,
        )
        object.__setattr__(self, "idle_ttl_seconds", fval)
        _validate_strict_int(
            self.max_sessions_per_user,
            "sftp.max_sessions_per_user",
            _SFTP_INT_FIELD_BOUNDS["max_sessions_per_user"],
            InvalidConfigurationError,
        )
        _validate_strict_int(
            self.max_total_sessions,
            "sftp.max_total_sessions",
            _SFTP_INT_FIELD_BOUNDS["max_total_sessions"],
            InvalidConfigurationError,
        )
        _validate_sftp_session_limits(
            self.max_sessions_per_user,
            self.max_total_sessions,
            InvalidConfigurationError,
        )


def validate_sftp_config_section(
    raw_section: Any,
    *,
    error_cls: type[Exception] = InvalidConfigurationError,
) -> dict[str, Any]:
    """Strictly validate an optional server.yaml 'sftp' mapping."""
    if raw_section is None:
        return {}
    if not isinstance(raw_section, Mapping):
        raise error_cls("server.yaml 'sftp' must be a mapping")

    bad_keys = [
        k for k in raw_section if not isinstance(k, str) or k not in ALLOWED_SFTP_CONFIG_KEYS
    ]
    if bad_keys:
        raise error_cls(
            f"Unknown keys under server.yaml 'sftp': {sorted(map(str, bad_keys))}"
        )

    cleaned: dict[str, Any] = {}
    for key, val in raw_section.items():
        if key == "idle_ttl_seconds":
            cleaned[key] = _validate_finite_float(
                val,
                f"sftp.{key}",
                (MIN_SFTP_IDLE_TTL_SECONDS, MAX_SFTP_IDLE_TTL_SECONDS),
                error_cls,
            )
        elif key in _SFTP_INT_FIELD_BOUNDS:
            cleaned[key] = _validate_strict_int(
                val,
                f"sftp.{key}",
                _SFTP_INT_FIELD_BOUNDS[key],
                error_cls,
            )

    eff_per_user = cleaned.get("max_sessions_per_user", DEFAULT_SFTP_MAX_SESSIONS_PER_USER)
    eff_total = cleaned.get("max_total_sessions", DEFAULT_SFTP_MAX_TOTAL_SESSIONS)
    _validate_sftp_session_limits(eff_per_user, eff_total, error_cls)
    return cleaned


def parse_sftp_policy_env(environ: Mapping[str, str] | None = None) -> dict[str, Any]:
    """Parse and fail-closed validate CONNPY_SFTP_* overrides."""
    env = os.environ if environ is None else environ
    overrides: dict[str, Any] = {}
    for env_name, field_name in _SFTP_ENV_KEY_TO_FIELD.items():
        if env_name not in env:
            continue
        raw = env[env_name]
        if not isinstance(raw, str):
            raise InvalidConfigurationError(f"Invalid {env_name} value {raw!r}: expected string")
        if raw == "":
            continue
        if field_name == "idle_ttl_seconds":
            overrides[field_name] = _parse_ascii_float_str(
                raw,
                env_name,
                (MIN_SFTP_IDLE_TTL_SECONDS, MAX_SFTP_IDLE_TTL_SECONDS),
            )
        else:
            overrides[field_name] = _parse_ascii_int_str(
                raw,
                env_name,
                _SFTP_INT_FIELD_BOUNDS[field_name],
            )
    return overrides


def resolve_sftp_policy_config(
    *,
    server_config: Any = None,
    environ: Mapping[str, str] | None = None,
) -> SftpPolicyConfig:
    """Resolve effective SftpPolicyConfig via defaults <- State-A server.yaml <- env."""
    env_overrides = parse_sftp_policy_env(environ)
    yaml_section: dict[str, Any] = {}
    if server_config is not None:
        srv_state = getattr(server_config, "state", None)
        raw_cfg = getattr(server_config, "config", None)
        if srv_state == "A" and isinstance(raw_cfg, Mapping) and raw_cfg.get("sftp") is not None:
            yaml_section = validate_sftp_config_section(raw_cfg.get("sftp"))
    merged: dict[str, Any] = {
        "max_file_size_bytes": DEFAULT_SFTP_MAX_FILE_BYTES,
        "idle_ttl_seconds": DEFAULT_SFTP_IDLE_TTL_SECONDS,
        "max_sessions_per_user": DEFAULT_SFTP_MAX_SESSIONS_PER_USER,
        "max_total_sessions": DEFAULT_SFTP_MAX_TOTAL_SESSIONS,
    }
    merged.update(yaml_section)
    merged.update(env_overrides)
    return SftpPolicyConfig(
        max_file_size_bytes=merged["max_file_size_bytes"],
        idle_ttl_seconds=merged["idle_ttl_seconds"],
        max_sessions_per_user=merged["max_sessions_per_user"],
        max_total_sessions=merged["max_total_sessions"],
    )


# ---------------------------------------------------------------------------
# Two-Phase POSIX Path Validation
# ---------------------------------------------------------------------------


def _collapse_leading_slashes(path: str) -> str:
    return re.sub(r"^/+", "/", path)


def validate_sftp_path_syntax(
    raw_path: Any,
    *,
    allow_empty: bool = False,
    forbid_root_or_dot: bool = False,
    forbid_home: bool = False,
) -> str:
    """Phase 1 pre-session syntactic validation for remote POSIX SFTP paths."""
    if not isinstance(raw_path, str):
        raise SftpInvalidArgumentError("Remote path must be a string")
    if any(ch in raw_path for ch in ("\x00", "\r", "\n")):
        raise SftpInvalidArgumentError("Remote path must not contain NUL or newline characters")
    if len(raw_path.encode()) > MAX_SFTP_PATH_BYTES:
        raise SftpInvalidArgumentError(
            f"Remote path exceeds maximum length ({MAX_SFTP_PATH_BYTES} bytes)"
        )
    if raw_path == "":
        if not allow_empty:
            raise SftpInvalidArgumentError("Remote path must not be empty")
        return "."

    collapsed = _collapse_leading_slashes(raw_path)
    if forbid_root_or_dot and collapsed in (".", "..", "/"):
        raise SftpInvalidArgumentError(f"Refusing sentinel remote path: {raw_path!r}")
    if forbid_home and collapsed == "~":
        raise SftpInvalidArgumentError("Refusing to remove or rename remote home directory root")
    return raw_path


def resolve_sftp_path(
    raw_path: Any,
    home_dir: str,
    *,
    allow_empty: bool = False,
    forbid_root_or_dot: bool = False,
    forbid_home: bool = False,
) -> str:
    """Phase 2 post-'~'/normpath POSIX resolution and sentinel guard against home_dir."""
    checked = validate_sftp_path_syntax(
        raw_path,
        allow_empty=allow_empty,
        forbid_root_or_dot=forbid_root_or_dot,
        forbid_home=forbid_home,
    )
    norm_home = _collapse_leading_slashes(posixpath.normpath(home_dir or "/"))
    if not norm_home.startswith("/"):
        norm_home = "/" + norm_home

    if checked == "~":
        expanded = norm_home
    elif checked.startswith("~/"):
        expanded = posixpath.join(norm_home, checked[2:])
    elif checked.startswith("/"):
        expanded = _collapse_leading_slashes(checked)
    else:
        expanded = posixpath.join(norm_home, checked)

    norm = _collapse_leading_slashes(posixpath.normpath(expanded))
    if forbid_root_or_dot and norm in ("", "/", ".", ".."):
        raise SftpInvalidArgumentError(f"Refusing sentinel remote path: {raw_path!r}")
    if forbid_home and norm == norm_home:
        raise SftpInvalidArgumentError("Refusing to remove or rename remote home directory root")
    return norm


def validate_sftp_path(
    raw_path: Any,
    *,
    home_dir: str | None = None,
    allow_empty: bool = False,
    forbid_root_or_dot: bool = False,
    forbid_home: bool = False,
) -> str:
    """Run Phase 1 (and Phase 2 when home_dir is supplied) POSIX path validation."""
    if home_dir is not None:
        return resolve_sftp_path(
            raw_path,
            home_dir,
            allow_empty=allow_empty,
            forbid_root_or_dot=forbid_root_or_dot,
            forbid_home=forbid_home,
        )
    return validate_sftp_path_syntax(
        raw_path,
        allow_empty=allow_empty,
        forbid_root_or_dot=forbid_root_or_dot,
        forbid_home=forbid_home,
    )


# ---------------------------------------------------------------------------
# SSH Command Construction & Argv Scrubbing
# ---------------------------------------------------------------------------


def build_sftp_ssh_argv(
    node_obj: Any,
    *,
    connect_timeout: int,
    user_override: str | None = None,
) -> list[str]:
    """Build non-TTY SSH subsystem argv (`ssh -o RequestTTY=no ... -T -s -- target sftp`)."""
    base_cmd = node_obj._get_cmd(
        force_ssh=True,
        connect_timeout=connect_timeout,
        user_override=user_override,
    )
    raw_tokens = shlex.split(base_cmd)
    if len(raw_tokens) < 2:
        raise SftpInvalidArgumentError("Failed to construct SSH SFTP command")

    ssh_bin = raw_tokens[0]
    opt_tokens = raw_tokens[1:-1]
    user_host = raw_tokens[-1]

    clean_opt_tokens: list[str] = []
    idx = 0
    while idx < len(opt_tokens):
        tok = opt_tokens[idx]
        if re.fullmatch(r"-t+", tok) or tok in ("-X", "-x", "-Y", "-N", "-f"):
            idx += 1
            continue
        if tok == "-o" and idx + 1 < len(opt_tokens):
            spec = opt_tokens[idx + 1]
            if spec.strip().lower().startswith("requesttty="):
                idx += 2
                continue
            clean_opt_tokens.extend([tok, spec])
            idx += 2
            continue
        if tok.lower().startswith("-orequesttty="):
            idx += 1
            continue
        clean_opt_tokens.append(tok)
        idx += 1

    has_fwd = any(a == "-A" or "forwardagent=" in a.lower() for a in clean_opt_tokens)
    if not has_fwd:
        clean_opt_tokens.extend(["-o", "ForwardAgent=no"])

    has_ident_only = any("identitiesonly=" in a.lower() for a in clean_opt_tokens)
    uses_explicit_key = any(
        a == "-i" or a.startswith("-i") or "identityfile=" in a.lower()
        for a in clean_opt_tokens
    )
    if uses_explicit_key and not has_ident_only:
        clean_opt_tokens.extend(["-o", "IdentitiesOnly=yes"])

    return [
        ssh_bin,
        "-o",
        "RequestTTY=no",
        "-o",
        "BatchMode=no",
        *clean_opt_tokens,
        "-T",
        "-s",
        "--",
        user_host,
        "sftp",
    ]


# ---------------------------------------------------------------------------
# Binary SFTPv3 Wire Codec
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class SftpAttrs:
    """Decoded SFTPv3 file attributes."""

    size: int = 0
    uid: int = 0
    gid: int = 0
    mode: int = 0
    atime: int = 0
    mtime: int = 0
    has_mode: bool = False


def _encode_string(val: str | bytes) -> bytes:
    raw = val.encode() if isinstance(val, str) else bytes(val)
    return struct.pack(">I", len(raw)) + raw


def _decode_bytes(buf: bytes | memoryview, offset: int) -> tuple[bytes, int]:
    if offset + 4 > len(buf):
        raise SftpTransportError("Truncated SFTP string length")
    (slen,) = struct.unpack_from(">I", buf, offset)
    offset += 4
    if slen > len(buf) - offset:
        raise SftpTransportError("Truncated SFTP string payload")
    end = offset + slen
    return bytes(buf[offset:end]), end


def _decode_str(buf: bytes | memoryview, offset: int) -> tuple[str, int]:
    raw, next_off = _decode_bytes(buf, offset)
    return raw.decode("utf-8", errors="replace"), next_off


def _encode_attrs(mode: int = 0) -> bytes:
    if mode and mode > 0:
        return struct.pack(">II", SSH_FILEXFER_ATTR_PERMISSIONS, int(mode) & 0o7777)
    return struct.pack(">I", 0)


def _decode_attrs(buf: bytes | memoryview, offset: int) -> tuple[SftpAttrs, int]:
    if offset + 4 > len(buf):
        raise SftpTransportError("Truncated SFTP ATTRS flags")
    (flags,) = struct.unpack_from(">I", buf, offset)
    offset += 4

    size = 0
    uid = 0
    gid = 0
    mode = 0
    atime = 0
    mtime = 0
    has_mode = False

    if flags & SSH_FILEXFER_ATTR_SIZE:
        if offset + 8 > len(buf):
            raise SftpTransportError("Truncated SFTP ATTRS size")
        (size,) = struct.unpack_from(">Q", buf, offset)
        offset += 8
    if flags & SSH_FILEXFER_ATTR_UIDGID:
        if offset + 8 > len(buf):
            raise SftpTransportError("Truncated SFTP ATTRS uid/gid")
        uid, gid = struct.unpack_from(">II", buf, offset)
        offset += 8
    if flags & SSH_FILEXFER_ATTR_PERMISSIONS:
        if offset + 4 > len(buf):
            raise SftpTransportError("Truncated SFTP ATTRS permissions")
        (mode,) = struct.unpack_from(">I", buf, offset)
        offset += 4
        has_mode = True
    if flags & SSH_FILEXFER_ATTR_ACMODTIME:
        if offset + 8 > len(buf):
            raise SftpTransportError("Truncated SFTP ATTRS acmodtime")
        atime, mtime = struct.unpack_from(">II", buf, offset)
        offset += 8
    if flags & SSH_FILEXFER_ATTR_EXTENDED:
        if offset + 4 > len(buf):
            raise SftpTransportError("Truncated SFTP ATTRS extended count")
        (ext_count,) = struct.unpack_from(">I", buf, offset)
        offset += 4
        if ext_count > 1024:
            raise SftpTransportError("Excessive SFTP ATTRS extended count")
        for _ in range(ext_count):
            _, offset = _decode_bytes(buf, offset)
            _, offset = _decode_bytes(buf, offset)

    return (
        SftpAttrs(
            size=int(size),
            uid=int(uid),
            gid=int(gid),
            mode=int(mode),
            atime=int(atime),
            mtime=int(mtime),
            has_mode=has_mode,
        ),
        offset,
    )


def _frame_packet(msg_type: int, payload: bytes) -> bytes:
    pkt_len = 1 + len(payload)
    return struct.pack(">IB", pkt_len, msg_type) + payload


def _entry_dict(
    *,
    name: str,
    path: str,
    attrs: SftpAttrs,
    entry_type: str,
    is_dir: bool,
    is_symlink: bool,
    symlink_target: str = "",
) -> dict[str, Any]:
    return {
        "name": name,
        "path": path,
        "entry_type": entry_type,
        "size": int(attrs.size),
        "mode": int(attrs.mode),
        "mtime": int(attrs.mtime),
        "uid": int(attrs.uid),
        "gid": int(attrs.gid),
        "is_dir": bool(is_dir),
        "is_symlink": bool(is_symlink),
        "symlink_target": str(symlink_target),
    }


def _classify_mode_basic(mode: int) -> tuple[str, bool, bool]:
    if stat.S_ISLNK(mode):
        return "symlink", False, True
    if stat.S_ISDIR(mode):
        return "dir", True, False
    if stat.S_ISREG(mode):
        return "file", False, False
    return "other", False, False


# ---------------------------------------------------------------------------
# Non-Blocking Selector-Driven SSH_ASKPASS + 0o700 AF_UNIX Broker
# ---------------------------------------------------------------------------

_ASKPASS_HELPER_SOURCE = """import json, os, socket, sys

def main() -> int:
    sock_path = os.environ.get("CONNPY_ASKPASS_SOCK", "")
    token = os.environ.get("CONNPY_ASKPASS_TOKEN", "")
    prompt = sys.argv[1] if len(sys.argv) > 1 else ""
    if not sock_path or not token:
        return 1
    sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    try:
        sock.settimeout(5.0)
        sock.connect(sock_path)
        req = (json.dumps({"token": token, "prompt": prompt}) + "\\n").encode("utf-8")
        sock.sendall(req)
        chunks = []
        total = 0
        while total < 65536:
            data = sock.recv(4096)
            if not data:
                break
            chunks.append(data)
            total += len(data)
            if b"\\n" in data:
                break
        line = b"".join(chunks).split(b"\\n", 1)[0].decode("utf-8", errors="replace")
        resp = json.loads(line)
        if isinstance(resp, dict) and resp.get("ok") is True and isinstance(resp.get("reply"), str):
            sys.stdout.write(resp["reply"] + "\\n")
            sys.stdout.flush()
            return 0
    except Exception:
        return 1
    finally:
        try:
            sock.close()
        except Exception:
            pass
    return 1

if __name__ == "__main__":
    raise SystemExit(main())
"""


class _AskpassBroker:
    """Selector-driven AF_UNIX SSH_ASKPASS broker with SO_PEERCRED & 256-bit capability token."""

    def __init__(
        self,
        *,
        node_obj: Any,
        effective_protocol: str,
        runtime_candidates: list[Any],
        hop_runtime_passwords: list[list[str]],
        raw_secrets: list[str],
        tracker: Any,
        max_auth_prompts: int,
        max_total_auth_attempts: int | None,
        max_hop_host_attempts: int | None,
        max_global_user_attempts: int | None,
        clock: Callable[[], float],
        deadline: float,
    ) -> None:
        self._node = node_obj
        self._effective_protocol = effective_protocol
        self._runtime_candidates = runtime_candidates
        self._hop_runtime_passwords = hop_runtime_passwords
        self._raw_secrets = raw_secrets
        self._tracker = tracker
        self._max_auth_prompts = max_auth_prompts
        self._max_total_auth_attempts = max_total_auth_attempts
        self._max_hop_host_attempts = max_hop_host_attempts
        self._max_global_user_attempts = max_global_user_attempts
        self._clock = clock
        self._deadline = deadline

        self._tmpdir: str = ""
        self.sock_path: str = ""
        self.helper_path: str = ""
        self.token: str = secrets.token_hex(32)
        self._listener: socket.socket | None = None
        self._stop_event = threading.Event()
        self._thread: threading.Thread | None = None
        self._state_lock = threading.Lock()

        # Per-attempt mutable state
        self.cur_cand_idx: int = 0
        self.next_cand_idx: int = 0
        self.prompts_this_conn: int = 0
        self.cand_sent_pw_this_conn: bool = False
        self.target_creds_sent: bool = False
        self.logged_fallback_this_cand: bool = False
        self.key_passphrase_prompt_seen: bool = False
        self.hop_pw_idx: list[int] = []
        self.hop_cursor: int = 0
        self.abort_code: str | None = None
        self.stop_reason: str | None = None

    def setup(self) -> None:
        tmpdir = tempfile.mkdtemp(prefix="cnp-ask-", dir="/tmp")
        try:
            os.chmod(tmpdir, 0o700)
            sock_path = os.path.join(tmpdir, "a.sock")
            helper_path = os.path.join(tmpdir, "askpass.py")

            open_flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0)
            fd = os.open(helper_path, open_flags, 0o700)
            try:
                script_bytes = f"#!{sys.executable}\n{_ASKPASS_HELPER_SOURCE}".encode()
                with os.fdopen(fd, "wb") as fp:
                    fd = -1
                    fp.write(script_bytes)
            finally:
                if fd >= 0:
                    with suppress(OSError):
                        os.close(fd)
            os.chmod(helper_path, 0o700)

            listener = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            listener.bind(sock_path)
            os.chmod(sock_path, 0o600)
            listener.listen(8)
            listener.setblocking(False)

            self._tmpdir = tmpdir
            self.sock_path = sock_path
            self.helper_path = helper_path
            self._listener = listener
        except BaseException:
            if self._listener is not None:
                with suppress(OSError):
                    self._listener.close()
                self._listener = None
            shutil.rmtree(tmpdir, ignore_errors=True)
            raise

    def start_attempt(self, cand_idx: int) -> None:
        self.stop_attempt()
        jumphost_hops = getattr(self._node, "_jumphost_hops", ())
        with self._state_lock:
            self.cur_cand_idx = cand_idx
            self.next_cand_idx = cand_idx
            self.prompts_this_conn = 0
            self.cand_sent_pw_this_conn = False
            self.target_creds_sent = False
            self.logged_fallback_this_cand = False
            self.key_passphrase_prompt_seen = False
            self.hop_pw_idx = [0] * len(jumphost_hops)
            self.hop_cursor = 0
            self.abort_code = None
            self.stop_reason = None
        self._stop_event.clear()
        t = threading.Thread(
            target=self._serve_loop,
            name="connpy-sftp-askpass-broker",
            daemon=True,
        )
        self._thread = t
        t.start()

    def stop_attempt(self) -> None:
        self._stop_event.set()
        if self._thread is not None:
            self._thread.join(timeout=2.0)
            self._thread = None

    def cleanup(self) -> None:
        self.stop_attempt()
        if self._listener is not None:
            with suppress(OSError):
                self._listener.close()
            self._listener = None
        if self._tmpdir:
            shutil.rmtree(self._tmpdir, ignore_errors=True)
            self._tmpdir = ""

    def _serve_loop(self) -> None:
        listener = self._listener
        if listener is None:
            return
        sel = selectors.DefaultSelector()
        try:
            sel.register(listener, selectors.EVENT_READ)
            while not self._stop_event.is_set() and self._clock() < self._deadline:
                events = sel.select(timeout=0.05)
                if not events:
                    continue
                while not self._stop_event.is_set():
                    try:
                        conn, _ = listener.accept()
                    except BlockingIOError:
                        break
                    except OSError:
                        return
                    try:
                        self._handle_conn(conn)
                    finally:
                        with suppress(OSError):
                            conn.close()
        finally:
            sel.close()

    def _handle_conn(self, conn: socket.socket) -> None:
        if hasattr(socket, "SO_PEERCRED"):
            try:
                cred = conn.getsockopt(
                    socket.SOL_SOCKET,
                    socket.SO_PEERCRED,
                    struct.calcsize("iII"),
                )
                _pid, peer_uid, _gid = struct.unpack("iII", cred)
                if peer_uid != os.getuid():
                    return
            except OSError:
                return

        conn.settimeout(2.0)
        buf = bytearray()
        while len(buf) < MAX_ASKPASS_REQ_BYTES:
            try:
                chunk = conn.recv(min(1024, MAX_ASKPASS_REQ_BYTES - len(buf)))
            except OSError:
                return
            if not chunk:
                break
            nl_idx = chunk.find(b"\n")
            if nl_idx >= 0:
                buf.extend(chunk[:nl_idx])
                break
            buf.extend(chunk)
        else:
            if b"\n" not in buf:
                return

        try:
            payload = json.loads(buf.decode("utf-8", errors="strict"))
        except (UnicodeDecodeError, ValueError):
            return
        if not isinstance(payload, dict):
            return
        req_token = payload.get("token")
        prompt = payload.get("prompt")
        if not isinstance(req_token, str) or not isinstance(prompt, str):
            return
        if not secrets.compare_digest(req_token, self.token):
            return

        ok, reply = self._evaluate_prompt(prompt)
        resp_bytes = (json.dumps({"ok": ok, "reply": reply}) + "\n").encode()
        with suppress(OSError):
            conn.sendall(resp_bytes)

    def _evaluate_prompt(self, prompt: str) -> tuple[bool, str]:
        p_low = prompt.lower()
        if "yes/no" in p_low:
            return True, "yes"
        if "enter passphrase for key" in p_low:
            with self._state_lock:
                self.key_passphrase_prompt_seen = True
            return False, ""

        with self._state_lock:
            jumphost_hops = getattr(self._node, "_jumphost_hops", ())
            if jumphost_hops:
                kind, hop_idx = self._node._disambiguate_prompt(prompt)
                if kind == "conflict":
                    self.abort_code = "JUMP_AUTH_FAILED"
                    return False, ""
                if kind == "hop":
                    assert hop_idx is not None
                    if self.target_creds_sent or hop_idx < self.hop_cursor:
                        self.abort_code = "JUMP_AUTH_FAILED"
                        return False, ""
                    self.hop_cursor = hop_idx
                    hop_obj = jumphost_hops[hop_idx]
                    hop_pws = self._hop_runtime_passwords[hop_idx]
                    if self.hop_pw_idx[hop_idx] >= len(hop_pws):
                        self.abort_code = "JUMP_AUTH_FAILED"
                        return False, ""
                    if not self._tracker.try_acquire_hop(
                        hop_obj["host"],
                        hop_obj["port"],
                        hop_obj["protocol"],
                        limit=self._max_hop_host_attempts,
                    ):
                        self.abort_code = "HOST_BUDGET_EXHAUSTED"
                        return False, ""
                    pw = hop_pws[self.hop_pw_idx[hop_idx]]
                    self.hop_pw_idx[hop_idx] += 1
                    return True, pw
                if kind == "target":
                    self.hop_cursor = len(jumphost_hops)
                else:
                    no_pending_hop_pws = all(
                        self.hop_pw_idx[i] >= len(self._hop_runtime_passwords[i])
                        for i in range(self.hop_cursor, len(jumphost_hops))
                    )
                    if (
                        self.target_creds_sent
                        or self.hop_cursor >= len(jumphost_hops)
                        or no_pending_hop_pws
                    ):
                        self.hop_cursor = len(jumphost_hops)
                    else:
                        tags_dict = self._node.tags if isinstance(self._node.tags, dict) else {}
                        allow_ambig = bool(tags_dict.get("allow_ambiguous_single_hop_prompt", False))
                        if len(jumphost_hops) > 1 or not allow_ambig:
                            self.abort_code = "JUMP_AUTH_FAILED"
                            return False, ""
                        hop_obj = jumphost_hops[self.hop_cursor]
                        if not self._tracker.try_acquire_hop(
                            hop_obj["host"],
                            hop_obj["port"],
                            hop_obj["protocol"],
                            limit=self._max_hop_host_attempts,
                        ):
                            self.abort_code = "HOST_BUDGET_EXHAUSTED"
                            return False, ""
                        pw = self._hop_runtime_passwords[self.hop_cursor][self.hop_pw_idx[self.hop_cursor]]
                        self.hop_pw_idx[self.hop_cursor] += 1
                        return True, pw

            if not self._runtime_candidates:
                self.abort_code = "NO_CREDS"
                return False, ""

            cur_cand = self._runtime_candidates[self.cur_cand_idx]
            cur_user = cur_cand.user

            if self.cand_sent_pw_this_conn or not cur_cand.has_password:
                nxt_idx = self.cur_cand_idx + 1
                if nxt_idx >= len(self._runtime_candidates):
                    self.abort_code = "AUTH_FAILED" if self.cand_sent_pw_this_conn else "NO_CREDS"
                    return False, ""
                nxt = self._runtime_candidates[nxt_idx]
                if (
                    nxt.user == cur_user
                    and nxt.has_password
                    and self.prompts_this_conn < self._max_auth_prompts
                ):
                    self.cur_cand_idx = nxt_idx
                    cur_cand = nxt
                    self.cand_sent_pw_this_conn = False
                    self.logged_fallback_this_cand = False
                else:
                    self.next_cand_idx = nxt_idx
                    self.stop_reason = "NEXT_CANDIDATE"
                    return False, ""

            if not cur_cand.has_password:
                self.abort_code = "NO_CREDS"
                return False, ""

            if self.prompts_this_conn >= self._max_auth_prompts:
                if (self.cur_cand_idx + 1) < len(self._runtime_candidates):
                    self.next_cand_idx = self.cur_cand_idx + 1
                    self.stop_reason = "NEXT_CANDIDATE"
                    return False, ""
                self.abort_code = "AUTH_FAILED"
                return False, ""

            eff_u = cur_cand.user or str(self._node.user or "")
            acquired, budget_err_code = self._tracker.try_acquire_target_attempt(
                host=str(self._node.host),
                port=str(self._node.port or ""),
                protocol=self._effective_protocol,
                user=eff_u,
                host_limit=self._max_total_auth_attempts,
                user_limit=self._max_global_user_attempts,
            )
            if not acquired:
                self.abort_code = budget_err_code or "HOST_BUDGET_EXHAUSTED"
                return False, ""

            if cur_cand.is_fallback and not self.logged_fallback_this_cand:
                self._node._emit_aaa_fallback_log(
                    None,
                    unique=str(self._node.unique),
                    host=str(self._node.host),
                    protocol=self._effective_protocol,
                    user=eff_u,
                    label=cur_cand.label,
                    secrets=self._raw_secrets,
                )
                self.logged_fallback_this_cand = True

            self.cand_sent_pw_this_conn = True
            self.target_creds_sent = True
            self.prompts_this_conn += 1
            return True, cur_cand.password


# ---------------------------------------------------------------------------
# Non-Blocking Selector-Bounded SFTPv3 Client Session
# ---------------------------------------------------------------------------


class SftpClientSession:
    """Manages a single SSH SFTPv3 subprocess with non-blocking selector-bounded pipe I/O."""

    def __init__(
        self,
        proc: subprocess.Popen[bytes],
        *,
        raw_secrets: list[str] | None = None,
        clock: Callable[[], float] = time.monotonic,
        default_op_timeout: float = 30.0,
    ) -> None:
        if proc.stdin is None or proc.stdout is None or proc.stderr is None:
            raise SftpTransportError("SSH SFTP process missing stdio pipes")
        self._proc = proc
        self._stdin_fd = proc.stdin.fileno()
        self._stdout_fd = proc.stdout.fileno()
        os.set_blocking(self._stdin_fd, False)
        os.set_blocking(self._stdout_fd, False)

        self._raw_secrets = list(raw_secrets or ())
        self._clock = clock
        self._default_op_timeout = float(default_op_timeout)
        self._next_req_id: int = 1
        self.broken: bool = False
        self._closed: bool = False

        self.server_version: int = 0
        self.extensions: dict[str, str] = {}
        self.supports_posix_rename: bool = False
        self.home_dir: str = "/"

        self._stderr_lock = threading.Lock()
        self._stderr_buf = bytearray()
        self._stderr_thread = threading.Thread(
            target=self._drain_stderr_loop,
            name="connpy-sftp-stderr-drain",
            daemon=True,
        )
        self._stderr_thread.start()

    @classmethod
    def spawn(
        cls,
        ssh_argv: list[str],
        *,
        env: dict[str, str],
        raw_secrets: list[str] | None = None,
        clock: Callable[[], float] = time.monotonic,
        default_op_timeout: float = 30.0,
    ) -> SftpClientSession:
        try:
            proc = subprocess.Popen(
                ssh_argv,
                stdin=subprocess.PIPE,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                bufsize=0,
                start_new_session=True,
                close_fds=True,
                env=env,
            )
        except OSError as exc:
            raise SftpTransportError(f"Failed to launch ssh for SFTP: {exc}") from exc
        return cls(
            proc,
            raw_secrets=raw_secrets,
            clock=clock,
            default_op_timeout=default_op_timeout,
        )

    def _drain_stderr_loop(self) -> None:
        stderr_pipe = self._proc.stderr
        if stderr_pipe is None:
            return
        try:
            fd = stderr_pipe.fileno()
        except (OSError, ValueError):
            return
        while True:
            try:
                chunk = os.read(fd, 4096)
            except OSError:
                break
            if not chunk:
                break
            with self._stderr_lock:
                if len(chunk) >= MAX_STDERR_CAPTURE_BYTES:
                    self._stderr_buf = bytearray(chunk[-MAX_STDERR_CAPTURE_BYTES:])
                else:
                    self._stderr_buf.extend(chunk)
                    overflow = len(self._stderr_buf) - MAX_STDERR_CAPTURE_BYTES
                    if overflow > 0:
                        del self._stderr_buf[:overflow]

    def get_redacted_stderr(self) -> str:
        from ..core import _redact_known_secrets

        with self._stderr_lock:
            raw = self._stderr_buf.decode("utf-8", errors="replace")
        return _redact_known_secrets(raw, self._raw_secrets)

    def is_alive(self) -> bool:
        return (not self._closed) and (not self.broken) and (self._proc.poll() is None)

    def wait_exit_brief(self, timeout: float = 0.3) -> None:
        if self._proc.poll() is None:
            with suppress(subprocess.TimeoutExpired, OSError):
                self._proc.wait(timeout=timeout)
        self._stderr_thread.join(timeout=0.3)

    def close(self) -> None:
        if self._closed:
            return
        self._closed = True
        for pipe in (self._proc.stdin, self._proc.stdout):
            if pipe is not None:
                with suppress(OSError, ValueError):
                    pipe.close()
        if self._proc.poll() is None:
            with suppress(ProcessLookupError, PermissionError, OSError):
                os.killpg(self._proc.pid, signal.SIGTERM)
            try:
                self._proc.wait(timeout=0.5)
            except subprocess.TimeoutExpired:
                with suppress(ProcessLookupError, PermissionError, OSError):
                    os.killpg(self._proc.pid, signal.SIGKILL)
                with suppress(subprocess.TimeoutExpired, OSError):
                    self._proc.wait(timeout=1.0)
        self._stderr_thread.join(timeout=0.5)
        if self._proc.stderr is not None:
            with suppress(OSError, ValueError):
                self._proc.stderr.close()

    def _check_cancel(
        self,
        cancel_check: Callable[[], bool] | None,
        *,
        partial_io: bool,
    ) -> None:
        if cancel_check is not None and cancel_check():
            if partial_io:
                self.broken = True
            raise SftpCancelledError("SFTP operation cancelled by caller")

    def _write_all(
        self,
        data: bytes,
        *,
        timeout: float,
        cancel_check: Callable[[], bool] | None,
    ) -> None:
        mv = memoryview(data)
        total = len(mv)
        offset = 0
        deadline = self._clock() + max(0.05, float(timeout))
        sel = selectors.DefaultSelector()
        try:
            sel.register(self._stdin_fd, selectors.EVENT_WRITE)
            while offset < total:
                self._check_cancel(cancel_check, partial_io=(offset > 0))
                remaining = deadline - self._clock()
                if remaining <= 0:
                    self.broken = True
                    raise SftpDeadlineExceededError("Timed out writing SFTP packet")
                events = sel.select(timeout=min(0.1, remaining))
                if not events:
                    continue
                try:
                    written = os.write(self._stdin_fd, mv[offset:])
                except BlockingIOError:
                    continue
                except OSError as exc:
                    self.broken = True
                    raise SftpTransportError(f"SFTP pipe write failed: {exc}") from exc
                if written <= 0:
                    self.broken = True
                    raise SftpTransportError("SFTP pipe closed during write")
                offset += written
        finally:
            sel.close()

    def _read_exact(
        self,
        n_bytes: int,
        *,
        timeout: float,
        cancel_check: Callable[[], bool] | None,
        allow_pre_io_cancel: bool = False,
    ) -> bytes:
        if n_bytes == 0:
            return b""
        buf = bytearray()
        deadline = self._clock() + max(0.05, float(timeout))
        sel = selectors.DefaultSelector()
        try:
            sel.register(self._stdout_fd, selectors.EVENT_READ)
            while len(buf) < n_bytes:
                self._check_cancel(
                    cancel_check,
                    partial_io=(len(buf) > 0 or not allow_pre_io_cancel),
                )
                remaining = deadline - self._clock()
                if remaining <= 0:
                    self.broken = True
                    raise SftpDeadlineExceededError("Timed out reading SFTP packet")
                events = sel.select(timeout=min(0.1, remaining))
                if not events:
                    continue
                try:
                    chunk = os.read(self._stdout_fd, n_bytes - len(buf))
                except BlockingIOError:
                    continue
                except OSError as exc:
                    self.broken = True
                    raise SftpTransportError(f"SFTP pipe read failed: {exc}") from exc
                if not chunk:
                    self.broken = True
                    raise SftpTransportError("Unexpected EOF on SFTP stream")
                buf.extend(chunk)
        finally:
            sel.close()
        return bytes(buf)

    def _read_packet(
        self,
        *,
        timeout: float,
        cancel_check: Callable[[], bool] | None,
        max_packet_bytes: int = MAX_SFTP_PACKET_BYTES,
    ) -> tuple[int, bytes]:
        deadline = self._clock() + max(0.05, float(timeout))
        hdr = self._read_exact(
            4,
            timeout=max(0.05, deadline - self._clock()),
            cancel_check=cancel_check,
            allow_pre_io_cancel=False,
        )
        (pkt_len,) = struct.unpack(">I", hdr)
        if pkt_len < 1 or pkt_len > max_packet_bytes:
            self.broken = True
            raise SftpTransportError(f"Invalid SFTP packet length: {pkt_len}")
        body = self._read_exact(
            pkt_len,
            timeout=max(0.05, deadline - self._clock()),
            cancel_check=cancel_check,
            allow_pre_io_cancel=False,
        )
        return body[0], body[1:]

    def handshake(self, *, timeout: float) -> None:
        deadline = self._clock() + max(0.1, float(timeout))
        init_pkt = _frame_packet(SSH_FXP_INIT, struct.pack(">I", 3))
        self._write_all(init_pkt, timeout=max(0.05, deadline - self._clock()), cancel_check=None)
        msg_type, payload = self._read_packet(
            timeout=max(0.05, deadline - self._clock()),
            cancel_check=None,
            max_packet_bytes=MAX_SFTP_VERSION_PACKET_BYTES,
        )
        if msg_type != SSH_FXP_VERSION or len(payload) < 4:
            self.broken = True
            raise SftpTransportError(f"Expected SSH_FXP_VERSION, got type={msg_type}")
        (srv_ver,) = struct.unpack_from(">I", payload, 0)
        if srv_ver < 3:
            self.broken = True
            raise SftpTransportError(f"Unsupported SFTP server version: {srv_ver}")
        self.server_version = int(srv_ver)
        exts: dict[str, str] = {}
        off = 4
        while off < len(payload):
            k, off = _decode_str(payload, off)
            v, off = _decode_str(payload, off)
            exts[k] = v
        self.extensions = exts
        self.supports_posix_rename = exts.get("posix-rename@openssh.com") == "1"

        rem = max(0.5, deadline - self._clock())
        self.home_dir = self.realpath(".", timeout=rem, cancel_check=None)

    def _alloc_req_id(self) -> int:
        rid = self._next_req_id
        self._next_req_id = (self._next_req_id + 1) & 0xFFFFFFFF
        if self._next_req_id == 0:
            self._next_req_id = 1
        return rid

    def _exchange(
        self,
        msg_type: int,
        body_without_req_id: bytes,
        *,
        timeout: float | None = None,
        cancel_check: Callable[[], bool] | None = None,
    ) -> tuple[int, bytes]:
        self._check_cancel(cancel_check, partial_io=False)
        if self.broken or self._closed:
            raise SftpTransportError("SFTP session is closed or broken")
        eff_timeout = self._default_op_timeout if timeout is None else float(timeout)
        deadline = self._clock() + max(0.05, eff_timeout)

        req_id = self._alloc_req_id()
        pkt = _frame_packet(msg_type, struct.pack(">I", req_id) + body_without_req_id)
        self._write_all(pkt, timeout=max(0.05, deadline - self._clock()), cancel_check=cancel_check)
        resp_type, resp_payload = self._read_packet(
            timeout=max(0.05, deadline - self._clock()),
            cancel_check=cancel_check,
        )
        if len(resp_payload) < 4:
            self.broken = True
            raise SftpTransportError("Truncated SFTP response header")
        (resp_id,) = struct.unpack_from(">I", resp_payload, 0)
        if resp_id != req_id:
            self.broken = True
            raise SftpTransportError(f"SFTP request ID mismatch: expected {req_id}, got {resp_id}")
        return resp_type, resp_payload[4:]

    def _parse_status_or_raise(
        self,
        payload: bytes,
        *,
        context_path: str = "",
        allow_eof: bool = False,
        failure_cls: type[SftpError] | None = None,
    ) -> int:
        if len(payload) < 4:
            self.broken = True
            raise SftpTransportError("Truncated SSH_FXP_STATUS packet")
        (code,) = struct.unpack_from(">I", payload, 0)
        msg = ""
        if len(payload) > 4:
            try:
                msg, _ = _decode_str(payload, 4)
            except SftpTransportError:
                msg = ""
        if code == SSH_FX_OK:
            return code
        if code == SSH_FX_EOF and allow_eof:
            return code

        detail = msg or f"SFTP error code {code}"
        if context_path:
            detail = f"{detail} ({context_path})"

        if code in (SSH_FX_BAD_MESSAGE, SSH_FX_NO_CONNECTION, SSH_FX_CONNECTION_LOST):
            self.broken = True
            raise SftpTransportError(detail, sftp_status=code)
        if code == SSH_FX_NO_SUCH_FILE:
            raise SftpNotFoundError(detail, sftp_status=code)
        if code == SSH_FX_PERMISSION_DENIED:
            raise SftpPermissionDeniedError(detail, sftp_status=code)
        if code == SSH_FX_OP_UNSUPPORTED:
            raise SftpFailedPreconditionError(detail, sftp_status=code)
        if code == 11:  # SSH_FX_FILE_ALREADY_EXISTS in v4+ servers
            raise SftpAlreadyExistsError(detail, sftp_status=code)
        if failure_cls is not None:
            raise failure_cls(detail, sftp_status=code)
        if code == SSH_FX_FAILURE and "already exists" in msg.lower():
            raise SftpAlreadyExistsError(detail, sftp_status=code)
        raise SftpFailedPreconditionError(detail, sftp_status=code)

    def realpath(
        self,
        path: str,
        *,
        timeout: float | None = None,
        cancel_check: Callable[[], bool] | None = None,
    ) -> str:
        resp_type, payload = self._exchange(
            SSH_FXP_REALPATH,
            _encode_string(path),
            timeout=timeout,
            cancel_check=cancel_check,
        )
        if resp_type == SSH_FXP_STATUS:
            self._parse_status_or_raise(payload, context_path=path)
        if resp_type != SSH_FXP_NAME or len(payload) < 4:
            self.broken = True
            raise SftpTransportError(f"Expected SSH_FXP_NAME for REALPATH, got {resp_type}")
        (count,) = struct.unpack_from(">I", payload, 0)
        if count < 1:
            raise SftpNotFoundError(f"REALPATH returned zero entries for {path}")
        canon, _ = _decode_str(payload, 4)
        return _collapse_leading_slashes(posixpath.normpath(canon)) or "/"

    def stat(
        self,
        path: str,
        *,
        timeout: float | None = None,
        cancel_check: Callable[[], bool] | None = None,
    ) -> SftpAttrs:
        return self._stat_common(
            SSH_FXP_STAT, path, timeout=timeout, cancel_check=cancel_check
        )

    def lstat(
        self,
        path: str,
        *,
        timeout: float | None = None,
        cancel_check: Callable[[], bool] | None = None,
    ) -> SftpAttrs:
        return self._stat_common(
            SSH_FXP_LSTAT, path, timeout=timeout, cancel_check=cancel_check
        )

    def _stat_common(
        self,
        msg_type: int,
        path: str,
        *,
        timeout: float | None = None,
        cancel_check: Callable[[], bool] | None = None,
    ) -> SftpAttrs:
        resp_type, payload = self._exchange(
            msg_type,
            _encode_string(path),
            timeout=timeout,
            cancel_check=cancel_check,
        )
        if resp_type == SSH_FXP_STATUS:
            self._parse_status_or_raise(payload, context_path=path)
        if resp_type != SSH_FXP_ATTRS:
            self.broken = True
            raise SftpTransportError(f"Expected SSH_FXP_ATTRS, got {resp_type}")
        attrs, _ = _decode_attrs(payload, 0)
        return attrs

    def readlink(
        self,
        path: str,
        *,
        timeout: float | None = None,
        cancel_check: Callable[[], bool] | None = None,
    ) -> str:
        resp_type, payload = self._exchange(
            SSH_FXP_READLINK,
            _encode_string(path),
            timeout=timeout,
            cancel_check=cancel_check,
        )
        if resp_type == SSH_FXP_STATUS:
            self._parse_status_or_raise(payload, context_path=path)
        if resp_type != SSH_FXP_NAME or len(payload) < 4:
            self.broken = True
            raise SftpTransportError(f"Expected SSH_FXP_NAME for READLINK, got {resp_type}")
        (count,) = struct.unpack_from(">I", payload, 0)
        if count < 1:
            return ""
        target, _ = _decode_str(payload, 4)
        return target

    def opendir(
        self,
        path: str,
        *,
        timeout: float | None = None,
        cancel_check: Callable[[], bool] | None = None,
    ) -> bytes:
        resp_type, payload = self._exchange(
            SSH_FXP_OPENDIR,
            _encode_string(path),
            timeout=timeout,
            cancel_check=cancel_check,
        )
        if resp_type == SSH_FXP_STATUS:
            self._parse_status_or_raise(payload, context_path=path)
        if resp_type != SSH_FXP_HANDLE:
            self.broken = True
            raise SftpTransportError(f"Expected SSH_FXP_HANDLE for OPENDIR, got {resp_type}")
        handle, _ = _decode_bytes(payload, 0)
        return handle

    def readdir(
        self,
        handle: bytes,
        *,
        timeout: float | None = None,
        cancel_check: Callable[[], bool] | None = None,
    ) -> list[tuple[str, SftpAttrs]] | None:
        resp_type, payload = self._exchange(
            SSH_FXP_READDIR,
            _encode_string(handle),
            timeout=timeout,
            cancel_check=cancel_check,
        )
        if resp_type == SSH_FXP_STATUS:
            code = self._parse_status_or_raise(payload, allow_eof=True)
            if code == SSH_FX_EOF:
                return None
            return []
        if resp_type != SSH_FXP_NAME or len(payload) < 4:
            self.broken = True
            raise SftpTransportError(f"Expected SSH_FXP_NAME for READDIR, got {resp_type}")
        (count,) = struct.unpack_from(">I", payload, 0)
        if count > MAX_LIST_DIR_ENTRIES + 2:
            raise SftpResourceExhaustedError(
                f"READDIR batch exceeded entry cap ({MAX_LIST_DIR_ENTRIES})"
            )
        off = 4
        entries: list[tuple[str, SftpAttrs]] = []
        for _ in range(count):
            filename, off = _decode_str(payload, off)
            _, off = _decode_bytes(payload, off)  # longname
            attrs, off = _decode_attrs(payload, off)
            entries.append((filename, attrs))
        return entries

    def open_file(
        self,
        path: str,
        pflags: int,
        *,
        mode: int = 0,
        timeout: float | None = None,
        cancel_check: Callable[[], bool] | None = None,
    ) -> bytes:
        body = _encode_string(path) + struct.pack(">I", int(pflags)) + _encode_attrs(mode)
        resp_type, payload = self._exchange(
            SSH_FXP_OPEN,
            body,
            timeout=timeout,
            cancel_check=cancel_check,
        )
        if resp_type == SSH_FXP_STATUS:
            self._parse_status_or_raise(payload, context_path=path)
        if resp_type != SSH_FXP_HANDLE:
            self.broken = True
            raise SftpTransportError(f"Expected SSH_FXP_HANDLE for OPEN, got {resp_type}")
        handle, _ = _decode_bytes(payload, 0)
        return handle

    def read_chunk(
        self,
        handle: bytes,
        offset: int,
        length: int,
        *,
        timeout: float | None = None,
        cancel_check: Callable[[], bool] | None = None,
    ) -> bytes | None:
        body = _encode_string(handle) + struct.pack(">QI", int(offset), int(length))
        resp_type, payload = self._exchange(
            SSH_FXP_READ,
            body,
            timeout=timeout,
            cancel_check=cancel_check,
        )
        if resp_type == SSH_FXP_STATUS:
            code = self._parse_status_or_raise(payload, allow_eof=True)
            if code == SSH_FX_EOF:
                return None
            return b""
        if resp_type != SSH_FXP_DATA:
            self.broken = True
            raise SftpTransportError(f"Expected SSH_FXP_DATA for READ, got {resp_type}")
        data, _ = _decode_bytes(payload, 0)
        return data

    def write_chunk(
        self,
        handle: bytes,
        offset: int,
        data: bytes,
        *,
        timeout: float | None = None,
        cancel_check: Callable[[], bool] | None = None,
    ) -> None:
        body = _encode_string(handle) + struct.pack(">Q", int(offset)) + _encode_string(data)
        resp_type, payload = self._exchange(
            SSH_FXP_WRITE,
            body,
            timeout=timeout,
            cancel_check=cancel_check,
        )
        if resp_type != SSH_FXP_STATUS:
            self.broken = True
            raise SftpTransportError(f"Expected SSH_FXP_STATUS for WRITE, got {resp_type}")
        self._parse_status_or_raise(payload)

    def close_handle(
        self,
        handle: bytes,
        *,
        timeout: float = 5.0,
        cancel_check: Callable[[], bool] | None = None,
    ) -> None:
        resp_type, payload = self._exchange(
            SSH_FXP_CLOSE,
            _encode_string(handle),
            timeout=timeout,
            cancel_check=cancel_check,
        )
        if resp_type != SSH_FXP_STATUS:
            self.broken = True
            raise SftpTransportError(f"Expected SSH_FXP_STATUS for CLOSE, got {resp_type}")
        self._parse_status_or_raise(payload)

    def raw_mkdir(
        self,
        path: str,
        *,
        mode: int = 0,
        timeout: float | None = None,
        cancel_check: Callable[[], bool] | None = None,
    ) -> None:
        body = _encode_string(path) + _encode_attrs(mode)
        resp_type, payload = self._exchange(
            SSH_FXP_MKDIR,
            body,
            timeout=timeout,
            cancel_check=cancel_check,
        )
        if resp_type != SSH_FXP_STATUS:
            self.broken = True
            raise SftpTransportError(f"Expected SSH_FXP_STATUS for MKDIR, got {resp_type}")
        self._parse_status_or_raise(payload, context_path=path)

    def raw_remove(
        self,
        path: str,
        *,
        timeout: float | None = None,
        cancel_check: Callable[[], bool] | None = None,
    ) -> None:
        resp_type, payload = self._exchange(
            SSH_FXP_REMOVE,
            _encode_string(path),
            timeout=timeout,
            cancel_check=cancel_check,
        )
        if resp_type != SSH_FXP_STATUS:
            self.broken = True
            raise SftpTransportError(f"Expected SSH_FXP_STATUS for REMOVE, got {resp_type}")
        self._parse_status_or_raise(payload, context_path=path)

    def raw_rmdir(
        self,
        path: str,
        *,
        timeout: float | None = None,
        cancel_check: Callable[[], bool] | None = None,
    ) -> None:
        resp_type, payload = self._exchange(
            SSH_FXP_RMDIR,
            _encode_string(path),
            timeout=timeout,
            cancel_check=cancel_check,
        )
        if resp_type != SSH_FXP_STATUS:
            self.broken = True
            raise SftpTransportError(f"Expected SSH_FXP_STATUS for RMDIR, got {resp_type}")
        self._parse_status_or_raise(payload, context_path=path)

    def raw_rename(
        self,
        old_path: str,
        new_path: str,
        *,
        timeout: float | None = None,
        cancel_check: Callable[[], bool] | None = None,
    ) -> None:
        body = _encode_string(old_path) + _encode_string(new_path)
        resp_type, payload = self._exchange(
            SSH_FXP_RENAME,
            body,
            timeout=timeout,
            cancel_check=cancel_check,
        )
        if resp_type != SSH_FXP_STATUS:
            self.broken = True
            raise SftpTransportError(f"Expected SSH_FXP_STATUS for RENAME, got {resp_type}")
        self._parse_status_or_raise(payload, context_path=new_path)

    def posix_rename(
        self,
        old_path: str,
        new_path: str,
        *,
        timeout: float | None = None,
        cancel_check: Callable[[], bool] | None = None,
    ) -> None:
        body = (
            _encode_string("posix-rename@openssh.com")
            + _encode_string(old_path)
            + _encode_string(new_path)
        )
        resp_type, payload = self._exchange(
            SSH_FXP_EXTENDED,
            body,
            timeout=timeout,
            cancel_check=cancel_check,
        )
        if resp_type != SSH_FXP_STATUS:
            self.broken = True
            raise SftpTransportError(f"Expected SSH_FXP_STATUS for POSIX_RENAME, got {resp_type}")
        self._parse_status_or_raise(payload, context_path=new_path)


# ---------------------------------------------------------------------------
# Generation-Fenced Thread-Safe Ephemeral Idle Session Pool
# ---------------------------------------------------------------------------


@dataclass
class _PooledEntry:
    entry_id: int
    key: tuple[tuple[str, str], str]
    auth_scope: tuple[str, str]
    node_fingerprint: str
    session: SftpClientSession
    last_used: float


@dataclass
class _SftpSessionLease:
    pool: SftpSessionPool
    key: tuple[tuple[str, str], str]
    auth_scope: tuple[str, str]
    node_fingerprint: str
    session: SftpClientSession
    gen: tuple[int, int, int]
    released: bool = False


class SftpSessionPool:
    """Server-wide thread-safe idle SFTPv3 session pool isolated by (auth_scope, node_id)."""

    def __init__(
        self,
        policy: SftpPolicyConfig | None = None,
        *,
        clock: Callable[[], float] = time.monotonic,
        start_reaper: bool = True,
    ) -> None:
        self._policy = policy if policy is not None else SftpPolicyConfig()
        self._clock = clock
        self._lock = threading.Lock()
        self._global_gen: int = 0
        self._scope_gen: dict[tuple[str, str], int] = {}
        self._key_gen: dict[tuple[tuple[str, str], str], int] = {}
        self._next_entry_id: int = 1

        self._idle_order: OrderedDict[int, _PooledEntry] = OrderedDict()
        self._idle_by_key: dict[tuple[tuple[str, str], str], deque[int]] = {}
        self._idle_by_scope: dict[tuple[str, str], OrderedDict[int, None]] = {}

        self._user_active: dict[tuple[str, str], int] = {}
        self._user_idle: dict[tuple[str, str], int] = {}
        self._total_active: int = 0
        self._total_idle: int = 0
        self._closed: bool = False

        self._stop_event = threading.Event()
        self._reaper_thread: threading.Thread | None = None
        if start_reaper:
            t = threading.Thread(
                target=self._reap_loop,
                name="connpy-sftp-pool-reaper",
                daemon=True,
            )
            self._reaper_thread = t
            t.start()

    @property
    def policy(self) -> SftpPolicyConfig:
        with self._lock:
            return self._policy

    def update_policy(self, new_policy: SftpPolicyConfig) -> None:
        to_close: list[SftpClientSession] = []
        with self._lock:
            if new_policy == self._policy:
                return
            self._policy = new_policy
            to_close.extend(self._sweep_expired_locked(self._clock()))
            while self._total_idle > new_policy.max_total_sessions:
                oldest = self._pop_oldest_global_locked()
                if oldest is None:
                    break
                to_close.append(oldest.session)
            for scope in list(self._idle_by_scope.keys()):
                while self._user_idle.get(scope, 0) > new_policy.max_sessions_per_user:
                    oldest_u = self._pop_oldest_scope_locked(scope)
                    if oldest_u is None:
                        break
                    to_close.append(oldest_u.session)
        self._close_sessions(to_close)

    def _reap_loop(self) -> None:
        while True:
            with self._lock:
                ttl = self._policy.idle_ttl_seconds
                stopped = self._closed
            if stopped:
                return
            wait_s = min(5.0, max(0.1, ttl / 2.0))
            if self._stop_event.wait(timeout=wait_s):
                return
            self.reap_expired()

    def _remove_idle_entry_locked(self, entry_id: int) -> _PooledEntry | None:
        entry = self._idle_order.pop(entry_id, None)
        if entry is None:
            return None
        dq = self._idle_by_key.get(entry.key)
        if dq is not None:
            with suppress(ValueError):
                dq.remove(entry_id)
            if not dq:
                self._idle_by_key.pop(entry.key, None)
        scope_od = self._idle_by_scope.get(entry.auth_scope)
        if scope_od is not None:
            scope_od.pop(entry_id, None)
            if not scope_od:
                self._idle_by_scope.pop(entry.auth_scope, None)
        cur_ui = self._user_idle.get(entry.auth_scope, 0) - 1
        if cur_ui > 0:
            self._user_idle[entry.auth_scope] = cur_ui
        else:
            self._user_idle.pop(entry.auth_scope, None)
        self._total_idle = max(0, self._total_idle - 1)
        return entry

    def _pop_oldest_global_locked(self) -> _PooledEntry | None:
        if not self._idle_order:
            return None
        eid = next(iter(self._idle_order))
        return self._remove_idle_entry_locked(eid)

    def _pop_oldest_scope_locked(self, scope: tuple[str, str]) -> _PooledEntry | None:
        scope_od = self._idle_by_scope.get(scope)
        if not scope_od:
            return None
        eid = next(iter(scope_od))
        return self._remove_idle_entry_locked(eid)

    def _sweep_expired_locked(self, now: float) -> list[SftpClientSession]:
        ttl = self._policy.idle_ttl_seconds
        expired_ids: list[int] = []
        for eid, entry in self._idle_order.items():
            if (now - entry.last_used) >= ttl or not entry.session.is_alive():
                expired_ids.append(eid)
        out: list[SftpClientSession] = []
        for eid in expired_ids:
            removed = self._remove_idle_entry_locked(eid)
            if removed is not None:
                out.append(removed.session)
        return out

    @staticmethod
    def _close_sessions(sessions: Iterable[SftpClientSession]) -> None:
        for sess in sessions:
            with suppress(Exception):
                sess.close()

    def _current_gen_locked(self, key: tuple[tuple[str, str], str]) -> tuple[int, int, int]:
        scope = key[0]
        return (
            self._global_gen,
            self._scope_gen.get(scope, 0),
            self._key_gen.get(key, 0),
        )

    def _dec_active_locked(self, auth_scope: tuple[str, str]) -> None:
        cur = self._user_active.get(auth_scope, 0) - 1
        if cur > 0:
            self._user_active[auth_scope] = cur
        else:
            self._user_active.pop(auth_scope, None)
        self._total_active = max(0, self._total_active - 1)

    @contextmanager
    def acquire(
        self,
        auth_scope: tuple[str, str],
        node_id: str,
        node_fingerprint: str,
        dial_fn: Callable[[], SftpClientSession],
    ) -> Iterator[SftpClientSession]:
        """Acquire a pooled or newly dialed session under active slot reservation & generation fencing."""
        key = (auth_scope, node_id)
        to_close: list[SftpClientSession] = []
        matched_session: SftpClientSession | None = None
        lease_gen: tuple[int, int, int]

        exhausted_error: str | None = None
        with self._lock:
            if self._closed:
                raise SftpTransportError("SFTP session pool is closed")
            now = self._clock()
            to_close.extend(self._sweep_expired_locked(now))

            # Inspect any cached idle sessions for (auth_scope, node_id)
            dq = self._idle_by_key.get(key)
            while dq:
                eid = dq[-1]
                entry = self._remove_idle_entry_locked(eid)
                if entry is None:
                    continue
                if entry.node_fingerprint != node_fingerprint or not entry.session.is_alive():
                    to_close.append(entry.session)
                else:
                    matched_session = entry.session
                    break

            if matched_session is not None:
                self._user_active[auth_scope] = self._user_active.get(auth_scope, 0) + 1
                self._total_active += 1
                lease_gen = self._current_gen_locked(key)
            else:
                policy = self._policy
                while (
                    self._user_active.get(auth_scope, 0) + self._user_idle.get(auth_scope, 0)
                ) >= policy.max_sessions_per_user:
                    evicted = self._pop_oldest_scope_locked(auth_scope)
                    if evicted is None:
                        exhausted_error = "Per-user SFTP session pool capacity exhausted"
                        break
                    to_close.append(evicted.session)

                if exhausted_error is None:
                    while (self._total_active + self._total_idle) >= policy.max_total_sessions:
                        evicted = self._pop_oldest_global_locked()
                        if evicted is None:
                            exhausted_error = "Global SFTP session pool capacity exhausted"
                            break
                        to_close.append(evicted.session)

                if exhausted_error is None:
                    # Pre-dial slot reservation before releasing lock
                    self._user_active[auth_scope] = self._user_active.get(auth_scope, 0) + 1
                    self._total_active += 1
                    lease_gen = self._current_gen_locked(key)

        if to_close:
            self._close_sessions(to_close)
        if exhausted_error is not None:
            raise SftpResourceExhaustedError(exhausted_error)

        if matched_session is None:
            try:
                matched_session = dial_fn()
            except BaseException:
                with self._lock:
                    self._dec_active_locked(auth_scope)
                raise

        lease = _SftpSessionLease(
            pool=self,
            key=key,
            auth_scope=auth_scope,
            node_fingerprint=node_fingerprint,
            session=matched_session,
            gen=lease_gen,
        )
        try:
            yield matched_session
        finally:
            self.release_lease(lease)

    def release_lease(self, lease: _SftpSessionLease) -> None:
        to_close: SftpClientSession | None = None
        with self._lock:
            if lease.released:
                return
            lease.released = True
            self._dec_active_locked(lease.auth_scope)

            cur_gen = self._current_gen_locked(lease.key)
            can_pool = (
                not self._closed
                and lease.gen == cur_gen
                and lease.session.is_alive()
                and (
                    self._user_active.get(lease.auth_scope, 0)
                    + self._user_idle.get(lease.auth_scope, 0)
                    < self._policy.max_sessions_per_user
                )
                and (self._total_active + self._total_idle < self._policy.max_total_sessions)
            )
            if can_pool:
                eid = self._next_entry_id
                self._next_entry_id += 1
                entry = _PooledEntry(
                    entry_id=eid,
                    key=lease.key,
                    auth_scope=lease.auth_scope,
                    node_fingerprint=lease.node_fingerprint,
                    session=lease.session,
                    last_used=self._clock(),
                )
                self._idle_order[eid] = entry
                dq = self._idle_by_key.setdefault(lease.key, deque())
                dq.append(eid)
                scope_od = self._idle_by_scope.setdefault(lease.auth_scope, OrderedDict())
                scope_od[eid] = None
                self._user_idle[lease.auth_scope] = self._user_idle.get(lease.auth_scope, 0) + 1
                self._total_idle += 1
            else:
                to_close = lease.session

        if to_close is not None:
            with suppress(Exception):
                to_close.close()

    def reap_expired(self) -> int:
        with self._lock:
            to_close = self._sweep_expired_locked(self._clock())
        self._close_sessions(to_close)
        return len(to_close)

    def evict_key(self, key: tuple[tuple[str, str], str]) -> int:
        to_close: list[SftpClientSession] = []
        with self._lock:
            self._key_gen[key] = self._key_gen.get(key, 0) + 1
            dq = self._idle_by_key.get(key)
            for eid in list(dq or ()):
                removed = self._remove_idle_entry_locked(eid)
                if removed is not None:
                    to_close.append(removed.session)
        self._close_sessions(to_close)
        return len(to_close)

    def evict_scope(self, auth_scope: tuple[str, str]) -> int:
        to_close: list[SftpClientSession] = []
        with self._lock:
            self._scope_gen[auth_scope] = self._scope_gen.get(auth_scope, 0) + 1
            for k in [k for k in self._key_gen if k[0] == auth_scope]:
                self._key_gen.pop(k, None)
            scope_od = self._idle_by_scope.get(auth_scope)
            for eid in list(scope_od or ()):
                removed = self._remove_idle_entry_locked(eid)
                if removed is not None:
                    to_close.append(removed.session)
        self._close_sessions(to_close)
        return len(to_close)

    def evict_all(self) -> int:
        to_close: list[SftpClientSession] = []
        with self._lock:
            self._global_gen += 1
            self._scope_gen.clear()
            self._key_gen.clear()
            for eid in list(self._idle_order.keys()):
                removed = self._remove_idle_entry_locked(eid)
                if removed is not None:
                    to_close.append(removed.session)
        self._close_sessions(to_close)
        return len(to_close)

    def close_all(self) -> None:
        to_close: list[SftpClientSession] = []
        with self._lock:
            self._closed = True
            self._global_gen += 1
            self._scope_gen.clear()
            self._key_gen.clear()
            for eid in list(self._idle_order.keys()):
                removed = self._remove_idle_entry_locked(eid)
                if removed is not None:
                    to_close.append(removed.session)
            reaper = self._reaper_thread
            self._reaper_thread = None
        self._stop_event.set()
        self._close_sessions(to_close)
        if reaper is not None and reaper is not threading.current_thread():
            reaper.join(timeout=2.0)

    def snapshot_stats(self) -> dict[str, Any]:
        with self._lock:
            return {
                "total_active": self._total_active,
                "total_idle": self._total_idle,
                "user_active": dict(self._user_active),
                "user_idle": dict(self._user_idle),
                "global_gen": self._global_gen,
                "scope_gen": dict(self._scope_gen),
            }


# ---------------------------------------------------------------------------
# Generic SftpService Domain Implementation
# ---------------------------------------------------------------------------


@dataclass
class _ResolvedNodeSftpCtx:
    node_id: str
    node_obj: Any
    protocol: str
    eff_ct: int
    eff_at: int
    eff_cmd: int
    max_total: int
    max_auth_prompts: int
    max_total_auth_attempts: int | None
    max_hop_host_attempts: int | None
    max_global_user_attempts: int | None
    runtime_candidates: list[Any]
    hop_runtime_passwords: list[list[str]]
    raw_secrets: list[str]
    node_fingerprint: str


class SftpService(BaseService):
    """Generic SFTPv3 service layered over connpy.core.node credentials & SftpSessionPool."""

    def __init__(
        self,
        config=None,
        *,
        pool: SftpSessionPool | None = None,
        owns_pool: bool | None = None,
        policy: SftpPolicyConfig | None = None,
        auth_scope: tuple[str, str] = ("local", ""),
        auth_tracker: Any = None,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        super().__init__(config)
        self._clock = clock
        self._auth_scope = auth_scope
        self._auth_tracker = auth_tracker
        if pool is not None:
            self._pool = pool
            self._owns_pool = False if owns_pool is None else bool(owns_pool)
        else:
            eff_policy = policy if policy is not None else resolve_sftp_policy_config()
            self._pool = SftpSessionPool(policy=eff_policy, clock=clock)
            self._owns_pool = True if owns_pool is None else bool(owns_pool)

    @property
    def policy(self) -> SftpPolicyConfig:
        return self._pool.policy

    def close(self) -> None:
        if self._owns_pool:
            self._pool.close_all()

    def _lookup_node_data(self, node_id: str) -> dict[str, Any]:
        if not isinstance(node_id, str) or not node_id.strip():
            raise SftpInvalidArgumentError("node_id must not be empty")
        if node_id.startswith("@"):
            raise NodeNotFoundError(f"Node '{node_id}' not found.")
        try:
            raw_conns = getattr(self.config, "connections", None)
            if isinstance(raw_conns, dict) and callable(getattr(self.config, "_explode_unique", None)):
                uniques = self.config._explode_unique(node_id)
                if isinstance(uniques, dict):
                    container = raw_conns
                    if "folder" in uniques and "subfolder" in uniques:
                        entry = (
                            container.get(uniques["folder"], {})
                            .get(uniques["subfolder"], {})
                            .get(uniques["id"])
                        )
                    elif "folder" in uniques:
                        entry = container.get(uniques["folder"], {}).get(uniques["id"])
                    else:
                        entry = container.get(uniques["id"])
                    if isinstance(entry, dict) and entry.get("type") in ("folder", "subfolder"):
                        raise NodeNotFoundError(f"Node '{node_id}' not found.")
            node_data = self.config.getitem(node_id, extract=False)
        except NodeNotFoundError:
            raise
        except (KeyError, TypeError, ValueError):
            raise NodeNotFoundError(f"Node '{node_id}' not found.") from None
        if not isinstance(node_data, dict) or not node_data:
            raise NodeNotFoundError(f"Node '{node_id}' not found.")
        return node_data

    def _prepare_node_context(self, node_id: str) -> _ResolvedNodeSftpCtx:
        from ..auth_utils import has_insecure_hostkey_checking
        from ..core import node, resolve_timeouts
        from .profile_service import ProfileService

        node_data = self._lookup_node_data(node_id)
        try:
            resolved_data = ProfileService(self.config).resolve_node_data(node_data)
        except (ProfileNotFoundError, InvalidConfigurationError) as exc:
            raise SftpFailedPreconditionError(str(exc)) from exc

        real_node_cls = getattr(node, "cls", node)
        node_params = set(inspect.signature(real_node_cls.__init__).parameters) - {
            "self",
            "unique",
            "config",
        }
        filtered_data = {k: v for k, v in resolved_data.items() if k in node_params}
        if "host" not in filtered_data:
            filtered_data["host"] = ""

        try:
            n = node(node_id, **filtered_data, config=self.config)
        except (ValueError, TypeError, KeyError) as exc:
            raise SftpInvalidArgumentError(f"Invalid node configuration for '{node_id}': {exc}") from exc

        proto = str(n.protocol or "ssh").strip().lower()
        if proto in UNSUPPORTED_KNOWN_PROTOCOLS:
            raise SftpProtocolNotSupportedError(
                f"SFTP is not supported for protocol '{proto}'"
            )
        if proto not in SUPPORTED_SFTP_PROTOCOLS:
            raise SftpInvalidArgumentError(
                f"Unknown protocol '{proto}' for node '{node_id}'"
            )

        try:
            eff_ct, eff_at, eff_cmd, _max_ext, max_total = resolve_timeouts(
                "ssh",
                n.tags,
                getattr(n, "_hop_chain_meta", None) or [],
            )
            (
                max_auth_prompts,
                max_total_auth_attempts,
                max_hop_host_attempts,
                max_global_user_attempts,
            ) = n._extract_auth_budgets()
        except ValueError as exc:
            raise SftpInvalidArgumentError(f"Invalid node timeout/auth configuration: {exc}") from exc

        cfg_dict = (
            self.config.config
            if (self.config and hasattr(self.config, "config") and isinstance(self.config.config, dict))
            else {}
        )
        tags_dict = n.tags if isinstance(n.tags, dict) else {}
        allow_fallback = not (tags_dict.get("allow_fallback") is False)
        disable_insecure_hk = bool(
            getattr(n, "disable_fallback_on_insecure_hostkey", False)
            or tags_dict.get("disable_fallback_on_insecure_hostkey")
            or cfg_dict.get("disable_fallback_on_insecure_hostkey")
        )
        if (
            allow_fallback
            and disable_insecure_hk
            and has_insecure_hostkey_checking(
                n.options,
                n.tags,
                getattr(n, "_jumphost_hops", ()),
            )
        ):
            allow_fallback = False

        try:
            runtime_candidates, hop_runtime_passwords, raw_secrets = n._resolve_runtime_credentials(
                allow_fallback=allow_fallback,
                unattended=True,
            )
        except SecretStoreError:
            self._pool.evict_key((self._auth_scope, node_id))
            raise

        try:
            proxy_opt = n._effective_jumphost_opt(connect_timeout=eff_ct)
            # Also validate base SSH command construction pre-pool
            build_sftp_ssh_argv(n, connect_timeout=eff_ct)
        except ValueError as exc:
            raise SftpInvalidArgumentError(str(exc)) from exc

        creds_and_hops_digest = hashlib.sha256(
            json.dumps(
                {
                    "cands": [
                        (c.user, c.password, c.has_password, c.is_fallback)
                        for c in runtime_candidates
                    ],
                    "hops": hop_runtime_passwords,
                    "proxy": proxy_opt,
                },
                sort_keys=True,
            ).encode()
        ).hexdigest()
        node_fingerprint = hashlib.sha256(
            json.dumps(
                {
                    "host": str(n.host),
                    "port": str(n.port),
                    "proto": proto,
                    "user": str(n.user),
                    "opts": str(n.options),
                    "mosh_opts": (
                        str(n.tags.get("mosh_ssh_options", ""))
                        if isinstance(n.tags, dict)
                        else ""
                    ),
                    "creds_hops": creds_and_hops_digest,
                },
                sort_keys=True,
            ).encode()
        ).hexdigest()

        return _ResolvedNodeSftpCtx(
            node_id=node_id,
            node_obj=n,
            protocol=proto,
            eff_ct=eff_ct,
            eff_at=eff_at,
            eff_cmd=eff_cmd,
            max_total=max_total,
            max_auth_prompts=max_auth_prompts,
            max_total_auth_attempts=max_total_auth_attempts,
            max_hop_host_attempts=max_hop_host_attempts,
            max_global_user_attempts=max_global_user_attempts,
            runtime_candidates=runtime_candidates,
            hop_runtime_passwords=hop_runtime_passwords,
            raw_secrets=raw_secrets,
            node_fingerprint=node_fingerprint,
        )

    def _dial_ssh_sftp(self, ctx: _ResolvedNodeSftpCtx) -> SftpClientSession:
        from ..auth_token_store import scrub_child_environ
        from ..auth_utils import (
            DEFAULT_MAX_HOP_HOST_ATTEMPTS,
            DEFAULT_MAX_TOTAL_AUTH_ATTEMPTS,
            AuthAttemptTracker,
        )

        tracker = (
            self._auth_tracker
            if self._auth_tracker is not None
            else AuthAttemptTracker(
                default_max_host_attempts=DEFAULT_MAX_TOTAL_AUTH_ATTEMPTS,
                default_max_hop_attempts=DEFAULT_MAX_HOP_HOST_ATTEMPTS,
                clock=self._clock,
            )
        )
        deadline = self._clock() + float(ctx.max_total)
        n = ctx.node_obj
        cands = ctx.runtime_candidates
        broker = _AskpassBroker(
            node_obj=n,
            effective_protocol="ssh",
            runtime_candidates=cands,
            hop_runtime_passwords=ctx.hop_runtime_passwords,
            raw_secrets=ctx.raw_secrets,
            tracker=tracker,
            max_auth_prompts=ctx.max_auth_prompts,
            max_total_auth_attempts=ctx.max_total_auth_attempts,
            max_hop_host_attempts=ctx.max_hop_host_attempts,
            max_global_user_attempts=ctx.max_global_user_attempts,
            clock=self._clock,
            deadline=deadline,
        )
        broker.setup()
        try:
            env = scrub_child_environ()
            env["SSH_ASKPASS"] = broker.helper_path
            env["SSH_ASKPASS_REQUIRE"] = "force"
            env["DISPLAY"] = env.get("DISPLAY") or "connpy:0"
            env["CONNPY_ASKPASS_SOCK"] = broker.sock_path
            env["CONNPY_ASKPASS_TOKEN"] = broker.token

            cand_idx = 0
            while True:
                remaining = deadline - self._clock()
                if remaining <= 0:
                    raise SftpDeadlineExceededError(
                        f"SFTP connection deadline ({ctx.max_total}s) exceeded"
                    )
                cur_cand = cands[cand_idx] if cand_idx < len(cands) else None
                cur_user = cur_cand.user if cur_cand is not None else str(n.user or "")
                user_override = (
                    cur_user
                    if (cand_idx > 0 or (cur_user and cur_user != str(n.user or "")))
                    else None
                )
                try:
                    ssh_argv = build_sftp_ssh_argv(
                        n,
                        connect_timeout=ctx.eff_ct,
                        user_override=user_override,
                    )
                except ValueError as exc:
                    raise SftpInvalidArgumentError(str(exc)) from exc

                broker.start_attempt(cand_idx)
                session: SftpClientSession | None = None
                try:
                    session = SftpClientSession.spawn(
                        ssh_argv,
                        env=env,
                        raw_secrets=ctx.raw_secrets,
                        clock=self._clock,
                        default_op_timeout=max(10.0, float(ctx.eff_cmd)),
                    )
                    hs_timeout = min(float(ctx.eff_ct + ctx.eff_at), max(0.1, remaining))
                    session.handshake(timeout=hs_timeout)
                    return session
                except BaseException as exc:
                    if session is not None:
                        if isinstance(exc, SftpTransportError):
                            session.wait_exit_brief(timeout=0.3)
                        stderr_text = session.get_redacted_stderr()
                        session.close()
                    else:
                        stderr_text = ""

                    broker.stop_attempt()
                    abort_code = broker.abort_code
                    stop_reason = broker.stop_reason
                    next_cand_idx = broker.next_cand_idx
                    cur_broker_idx = broker.cur_cand_idx

                    if abort_code in ("HOST_BUDGET_EXHAUSTED", "USER_BUDGET_EXHAUSTED"):
                        raise SftpResourceExhaustedError(
                            f"SFTP authentication budget exhausted ({abort_code})"
                        ) from exc
                    if abort_code == "JUMP_AUTH_FAILED":
                        raise SftpPermissionDeniedError(
                            "SFTP jumphost authentication failed (JUMP_AUTH_FAILED)"
                        ) from exc

                    if (
                        stop_reason == "NEXT_CANDIDATE"
                        and next_cand_idx < len(cands)
                        and self._clock() < deadline
                    ):
                        cand_idx = next_cand_idx
                        continue

                    stderr_low = stderr_text.lower()
                    if stderr_text:
                        from ..auth_utils import (
                            format_host_key_changed_error,
                            parse_host_key_changed,
                        )

                        hops = (
                            n._resolve_effective_jumphost_hops()
                            if callable(getattr(n, "_resolve_effective_jumphost_hops", None))
                            else getattr(n, "_jumphost_hops", ())
                        )
                        raw_ws = getattr(self.config, "_owner_workspace_dir", None)
                        ws_dir = raw_ws if isinstance(raw_ws, str) and raw_ws.strip() else None
                        shared_cfg = (
                            getattr(self.config, "_shared_config", None)
                            or getattr(self.config, "shared_config", None)
                        )
                        raw_srv = (
                            getattr(shared_cfg, "defaultdir", None)
                            or getattr(shared_cfg, "server_root", None)
                        )
                        srv_dir = raw_srv if isinstance(raw_srv, str) and raw_srv.strip() else None
                        hk_info = parse_host_key_changed(
                            stderr_text,
                            node_host=str(n.host or ""),
                            node_port=n.port,
                            node_options=n.options,
                            node_tags=n.tags,
                            jumphost_hops=hops,
                            server_config_dir=srv_dir,
                            caller_workspace_dir=ws_dir,
                        )
                        if hk_info is not None:
                            should_redact_path = False
                            if ws_dir is not None:
                                real_ws = os.path.realpath(os.path.abspath(ws_dir))
                                real_kh = os.path.realpath(os.path.abspath(hk_info.known_hosts_path))
                                should_redact_path = not real_kh.startswith(real_ws + os.sep)
                            hk_msg = format_host_key_changed_error(
                                hk_info,
                                redact_path=should_redact_path,
                            )
                            raise SftpHostKeyChangedError(hk_msg) from None

                    if "subsystem request failed" in stderr_low or (
                        "sftp" in stderr_low and "not supported" in stderr_low
                    ):
                        raise SftpFailedPreconditionError(
                            f"SFTP subsystem unavailable: {stderr_text.strip() or 'subsystem failed'}"
                        ) from exc

                    is_perm_denied = (
                        "permission denied" in stderr_low
                        or "authentication failed" in stderr_low
                        or "no more authentication methods" in stderr_low
                        or abort_code in ("AUTH_FAILED", "NO_CREDS")
                    )
                    if is_perm_denied:
                        if (
                            abort_code != "AUTH_FAILED"
                            and (cur_broker_idx + 1) < len(cands)
                            and self._clock() < deadline
                        ):
                            cand_idx = cur_broker_idx + 1
                            continue
                        detail = stderr_text.strip() or abort_code or "SSH authentication failed"
                        raise SftpPermissionDeniedError(detail) from exc

                    if isinstance(exc, SftpDeadlineExceededError) or (
                        "connection timed out" in stderr_low
                        or "operation timed out" in stderr_low
                        or "timed out during banner" in stderr_low
                    ):
                        raise SftpDeadlineExceededError(
                            stderr_text.strip() or str(exc) or "SFTP connection timed out"
                        ) from exc

                    if isinstance(exc, SftpError):
                        detail = stderr_text.strip()
                        if detail:
                            raise SftpTransportError(f"{exc}: {detail}") from exc
                        raise
                    raise SftpTransportError(stderr_text.strip() or str(exc)) from exc
                finally:
                    broker.stop_attempt()
        finally:
            broker.cleanup()

    @contextmanager
    def _checkout(self, ctx: _ResolvedNodeSftpCtx) -> Iterator[SftpClientSession]:
        with self._pool.acquire(
            self._auth_scope,
            ctx.node_id,
            ctx.node_fingerprint,
            lambda: self._dial_ssh_sftp(ctx),
        ) as session:
            yield session

    @staticmethod
    def _safe_close_handle(session: SftpClientSession, handle: bytes | None) -> None:
        """Close an open remote SFTP handle without masking primary exceptions."""
        if handle is None or session.broken:
            return
        try:
            session.close_handle(handle, timeout=5.0, cancel_check=None)
        except Exception:  # noqa: BLE001
            # Mark broken so poisoned SSH subprocess is torn down on lease release.
            session.broken = True

    @staticmethod
    def _safe_cleanup_stage(session: SftpClientSession, stage_path: str) -> None:
        """Remove an uncommitted staging file even after cancellation without masking errors."""
        if session.broken:
            return
        try:
            session.raw_remove(stage_path, timeout=5.0, cancel_check=None)
        except Exception:  # noqa: BLE001
            session.broken = True

    @staticmethod
    def _build_list_entry(
        session: SftpClientSession,
        child_path: str,
        name: str,
        attrs: SftpAttrs,
        *,
        cancel_check: Callable[[], bool] | None = None,
    ) -> dict[str, Any]:
        mode = attrs.mode
        if not attrs.has_mode:
            with suppress(SftpNotFoundError, SftpPermissionDeniedError, SftpFailedPreconditionError):
                attrs = session.lstat(child_path, cancel_check=cancel_check)
                mode = attrs.mode

        if stat.S_ISLNK(mode):
            target = ""
            with suppress(SftpNotFoundError, SftpPermissionDeniedError, SftpFailedPreconditionError):
                target = session.readlink(child_path, cancel_check=cancel_check)
            is_dir = False
            with suppress(SftpNotFoundError, SftpPermissionDeniedError, SftpFailedPreconditionError):
                tgt_attrs = session.stat(child_path, cancel_check=cancel_check)
                is_dir = stat.S_ISDIR(tgt_attrs.mode)
            return _entry_dict(
                name=name,
                path=child_path,
                attrs=attrs,
                entry_type="symlink",
                is_dir=is_dir,
                is_symlink=True,
                symlink_target=target,
            )

        etype, is_dir, is_sym = _classify_mode_basic(mode)
        return _entry_dict(
            name=name,
            path=child_path,
            attrs=attrs,
            entry_type=etype,
            is_dir=is_dir,
            is_symlink=is_sym,
        )

    def _atomic_or_swap_rename(
        self,
        session: SftpClientSession,
        old_canon: str,
        new_canon: str,
    ) -> None:
        if session.supports_posix_rename:
            session.posix_rename(old_canon, new_canon)
            return
        parent = posixpath.dirname(new_canon)
        base = posixpath.basename(new_canon)
        bak_path = posixpath.join(parent, f".{base}.connpy-bak-{secrets.token_hex(6)}")
        session.raw_rename(new_canon, bak_path)
        try:
            session.raw_rename(old_canon, new_canon)
        except BaseException:
            with suppress(Exception):
                session.raw_rename(bak_path, new_canon, timeout=5.0, cancel_check=None)
            raise
        # Post-commit cleanup strictly outside try/except so committed new_canon is never overwritten.
        with suppress(Exception):
            session.raw_remove(bak_path, timeout=5.0, cancel_check=None)

    def list_dir(
        self,
        node_id: str,
        path: str = "",
        *,
        include_hidden: bool = False,
        cancel_check: Callable[[], bool] | None = None,
    ) -> dict[str, Any]:
        ctx = self._prepare_node_context(node_id)
        validate_sftp_path_syntax(path, allow_empty=True, forbid_root_or_dot=False)
        with self._checkout(ctx) as session:
            norm = resolve_sftp_path(path, session.home_dir, allow_empty=True)
            canon = session.realpath(norm, cancel_check=cancel_check)
            st = session.stat(canon, cancel_check=cancel_check)
            if not stat.S_ISDIR(st.mode):
                raise SftpFailedPreconditionError(f"Path is not a directory: {canon}")

            handle = session.opendir(canon, cancel_check=cancel_check)
            raw_entries: list[tuple[str, SftpAttrs]] = []
            try:
                while True:
                    batch = session.readdir(handle, cancel_check=cancel_check)
                    if batch is None:
                        break
                    for name, attrs in batch:
                        if name in (".", ".."):
                            continue
                        if not include_hidden and name.startswith("."):
                            continue
                        raw_entries.append((name, attrs))
                        if len(raw_entries) > MAX_LIST_DIR_ENTRIES:
                            raise SftpResourceExhaustedError(
                                f"Directory listing exceeded {MAX_LIST_DIR_ENTRIES} entries"
                            )
            finally:
                self._safe_close_handle(session, handle)

            out_entries = [
                self._build_list_entry(
                    session,
                    posixpath.join(canon, name),
                    name,
                    attrs,
                    cancel_check=cancel_check,
                )
                for name, attrs in raw_entries
            ]
            out_entries.sort(
                key=lambda e: (not e["is_dir"], e["name"].casefold(), e["name"])
            )
            return {"canonical_path": canon, "entries": out_entries}

    def stat(
        self,
        node_id: str,
        path: str = "",
        *,
        follow_symlinks: bool = True,
        cancel_check: Callable[[], bool] | None = None,
    ) -> dict[str, Any]:
        ctx = self._prepare_node_context(node_id)
        validate_sftp_path_syntax(path, allow_empty=True, forbid_root_or_dot=False)
        with self._checkout(ctx) as session:
            norm = resolve_sftp_path(path, session.home_dir, allow_empty=True)
            if follow_symlinks:
                canon = session.realpath(norm, cancel_check=cancel_check)
                attrs = session.stat(canon, cancel_check=cancel_check)
                etype, is_dir, is_sym = _classify_mode_basic(attrs.mode)
                sym_target = ""
            else:
                parent_dir = posixpath.dirname(norm)
                base_name = posixpath.basename(norm)
                if norm == "/":
                    canon = "/"
                else:
                    parent_canon = session.realpath(parent_dir, cancel_check=cancel_check)
                    canon = posixpath.join(parent_canon, base_name)
                attrs = session.lstat(canon, cancel_check=cancel_check)
                etype, is_dir, is_sym = _classify_mode_basic(attrs.mode)
                sym_target = ""
                if is_sym:
                    with suppress(SftpNotFoundError, SftpPermissionDeniedError, SftpFailedPreconditionError):
                        sym_target = session.readlink(canon, cancel_check=cancel_check)

            entry_name = "/" if canon == "/" else posixpath.basename(canon)
            return {
                "canonical_path": canon,
                "entry": _entry_dict(
                    name=entry_name,
                    path=canon,
                    attrs=attrs,
                    entry_type=etype,
                    is_dir=is_dir,
                    is_symlink=is_sym,
                    symlink_target=sym_target,
                ),
            }

    def mkdir(
        self,
        node_id: str,
        path: str,
        *,
        parents: bool = False,
        mode: int = 0,
        cancel_check: Callable[[], bool] | None = None,
    ) -> dict[str, Any]:
        if isinstance(mode, bool) or not isinstance(mode, int) or mode < 0:
            raise SftpInvalidArgumentError("Directory mode must be a non-negative integer")
        ctx = self._prepare_node_context(node_id)
        validate_sftp_path_syntax(path, allow_empty=False, forbid_root_or_dot=True)
        with self._checkout(ctx) as session:
            norm = resolve_sftp_path(
                path,
                session.home_dir,
                allow_empty=False,
                forbid_root_or_dot=True,
            )
            if not parents:
                try:
                    session.lstat(norm, cancel_check=cancel_check)
                    raise SftpAlreadyExistsError(f"Path already exists: {norm}")
                except SftpNotFoundError:
                    pass
                try:
                    session.raw_mkdir(norm, mode=mode, cancel_check=cancel_check)
                except SftpFailedPreconditionError as exc:
                    with suppress(SftpNotFoundError):
                        session.lstat(norm, cancel_check=cancel_check)
                        raise SftpAlreadyExistsError(f"Path already exists: {norm}") from exc
                    raise
                canon = session.realpath(norm, cancel_check=cancel_check)
                return {"canonical_path": canon}

            # parents=True: find deepest existing ancestor, then create forward
            to_create: list[str] = []
            cur = norm
            while True:
                try:
                    st = session.stat(cur, cancel_check=cancel_check)
                    if not stat.S_ISDIR(st.mode):
                        raise SftpFailedPreconditionError(
                            f"Path component exists and is not a directory: {cur}"
                        )
                    break
                except SftpNotFoundError:
                    if cur == "/":
                        raise
                    to_create.append(cur)
                    cur = posixpath.dirname(cur)

            for seg in reversed(to_create):
                try:
                    session.raw_mkdir(seg, mode=mode, cancel_check=cancel_check)
                except SftpAlreadyExistsError:
                    st = session.stat(seg, cancel_check=cancel_check)
                    if not stat.S_ISDIR(st.mode):
                        raise SftpFailedPreconditionError(
                            f"Path component exists and is not a directory: {seg}"
                        ) from None
                except SftpFailedPreconditionError:
                    st = session.stat(seg, cancel_check=cancel_check)
                    if not stat.S_ISDIR(st.mode):
                        raise SftpFailedPreconditionError(
                            f"Path component exists and is not a directory: {seg}"
                        ) from None

            canon = session.realpath(norm, cancel_check=cancel_check)
            return {"canonical_path": canon}

    def remove(
        self,
        node_id: str,
        path: str,
        *,
        recursive: bool = False,
        cancel_check: Callable[[], bool] | None = None,
    ) -> dict[str, Any]:
        ctx = self._prepare_node_context(node_id)
        validate_sftp_path_syntax(
            path,
            allow_empty=False,
            forbid_root_or_dot=True,
            forbid_home=True,
        )
        with self._checkout(ctx) as session:
            norm = resolve_sftp_path(
                path,
                session.home_dir,
                allow_empty=False,
                forbid_root_or_dot=True,
                forbid_home=True,
            )
            parent_canon = session.realpath(posixpath.dirname(norm), cancel_check=cancel_check)
            canon = posixpath.join(parent_canon, posixpath.basename(norm))
            norm_home = _collapse_leading_slashes(posixpath.normpath(session.home_dir or "/"))
            if canon in ("", "/", ".", "..") or canon == norm_home:
                raise SftpInvalidArgumentError(
                    "Refusing to remove root or remote home directory"
                )

            st = session.lstat(canon, cancel_check=cancel_check)
            if stat.S_ISLNK(st.mode) or not stat.S_ISDIR(st.mode):
                session.raw_remove(canon, cancel_check=cancel_check)
                return {"removed_path": canon, "removed_count": 1}

            if not recursive:
                session.raw_rmdir(canon, cancel_check=cancel_check)
                return {"removed_path": canon, "removed_count": 1}

            # Post-order iterative removal; NEVER descend into symlinks
            removed_count = 0
            items_seen = 1
            stack: list[tuple[str, bool]] = [(canon, False)]
            while stack:
                cur_dir, expanded = stack.pop()
                if expanded:
                    session.raw_rmdir(cur_dir, cancel_check=cancel_check)
                    removed_count += 1
                    continue

                stack.append((cur_dir, True))
                dir_handle = session.opendir(cur_dir, cancel_check=cancel_check)
                children: list[tuple[str, SftpAttrs]] = []
                try:
                    while True:
                        batch = session.readdir(dir_handle, cancel_check=cancel_check)
                        if batch is None:
                            break
                        for name, attrs in batch:
                            if name in (".", ".."):
                                continue
                            items_seen += 1
                            if items_seen > MAX_RECURSIVE_REMOVE_ITEMS:
                                raise SftpResourceExhaustedError(
                                    f"Recursive remove exceeded {MAX_RECURSIVE_REMOVE_ITEMS} item limit"
                                )
                            children.append((name, attrs))
                finally:
                    self._safe_close_handle(session, dir_handle)

                for name, attrs in children:
                    child_path = posixpath.join(cur_dir, name)
                    mode = attrs.mode
                    if not attrs.has_mode:
                        mode = session.lstat(child_path, cancel_check=cancel_check).mode
                    if stat.S_ISDIR(mode) and not stat.S_ISLNK(mode):
                        stack.append((child_path, False))
                    else:
                        session.raw_remove(child_path, cancel_check=cancel_check)
                        removed_count += 1

            return {"removed_path": canon, "removed_count": removed_count}

    def rename(
        self,
        node_id: str,
        old_path: str,
        new_path: str,
        *,
        overwrite: bool = False,
        cancel_check: Callable[[], bool] | None = None,
    ) -> dict[str, Any]:
        ctx = self._prepare_node_context(node_id)
        validate_sftp_path_syntax(
            old_path,
            allow_empty=False,
            forbid_root_or_dot=True,
            forbid_home=True,
        )
        validate_sftp_path_syntax(
            new_path,
            allow_empty=False,
            forbid_root_or_dot=True,
        )
        with self._checkout(ctx) as session:
            old_norm = resolve_sftp_path(
                old_path,
                session.home_dir,
                allow_empty=False,
                forbid_root_or_dot=True,
                forbid_home=True,
            )
            new_norm = resolve_sftp_path(
                new_path,
                session.home_dir,
                allow_empty=False,
                forbid_root_or_dot=True,
            )

            old_parent_canon = session.realpath(
                posixpath.dirname(old_norm), cancel_check=cancel_check
            )
            old_canon = posixpath.join(old_parent_canon, posixpath.basename(old_norm))
            new_parent_canon = session.realpath(
                posixpath.dirname(new_norm), cancel_check=cancel_check
            )
            new_canon = posixpath.join(new_parent_canon, posixpath.basename(new_norm))

            norm_home = _collapse_leading_slashes(posixpath.normpath(session.home_dir or "/"))
            if old_canon in ("", "/", ".", "..") or old_canon == norm_home:
                raise SftpInvalidArgumentError(
                    "Refusing to rename root or remote home directory"
                )
            if new_canon in ("", "/", ".", ".."):
                raise SftpInvalidArgumentError("Invalid destination path")
            if old_canon == new_canon:
                raise SftpInvalidArgumentError(
                    "Source and destination paths refer to the same path"
                )

            old_st = session.lstat(old_canon, cancel_check=cancel_check)
            new_st: SftpAttrs | None = None
            try:
                new_st = session.lstat(new_canon, cancel_check=cancel_check)
            except SftpNotFoundError:
                new_st = None

            if new_st is None:
                session.raw_rename(old_canon, new_canon, cancel_check=cancel_check)
                return {"final_path": new_canon, "overwritten": False}

            if not overwrite:
                raise SftpAlreadyExistsError(f"Destination already exists: {new_canon}")
            if stat.S_ISDIR(new_st.mode):
                raise SftpFailedPreconditionError("Cannot overwrite existing directory")
            if stat.S_ISDIR(old_st.mode):
                raise SftpFailedPreconditionError("Cannot overwrite non-directory with directory")

            self._atomic_or_swap_rename(session, old_canon, new_canon)
            return {"final_path": new_canon, "overwritten": True}

    def download(
        self,
        node_id: str,
        path: str,
        *,
        cancel_check: Callable[[], bool] | None = None,
    ) -> Iterator[dict[str, Any]]:
        ctx = self._prepare_node_context(node_id)
        validate_sftp_path_syntax(path, allow_empty=False, forbid_root_or_dot=True)
        policy = self._pool.policy

        with self._checkout(ctx) as session:
            norm = resolve_sftp_path(
                path,
                session.home_dir,
                allow_empty=False,
                forbid_root_or_dot=True,
            )
            canon = session.realpath(norm, cancel_check=cancel_check)
            st = session.stat(canon, cancel_check=cancel_check)
            if stat.S_ISDIR(st.mode):
                raise SftpFailedPreconditionError(f"Cannot download a directory: {canon}")
            if st.size > policy.max_file_size_bytes:
                raise SftpResourceExhaustedError(
                    f"Remote file size ({st.size} bytes) exceeds max_file_size_bytes ({policy.max_file_size_bytes})"
                )

            etype, is_dir, is_sym = _classify_mode_basic(st.mode)
            entry = _entry_dict(
                name=posixpath.basename(canon),
                path=canon,
                attrs=st,
                entry_type=etype,
                is_dir=is_dir,
                is_symlink=is_sym,
            )

            handle: bytes | None = session.open_file(
                canon, SSH_FXF_READ, cancel_check=cancel_check
            )
            try:
                sent_eof = st.size == 0
                yield {
                    "metadata": entry,
                    "data": b"",
                    "offset": 0,
                    "eof": sent_eof,
                }
                offset = 0
                while True:
                    data = session.read_chunk(
                        handle,
                        offset,
                        SFTP_CHUNK_SIZE,
                        cancel_check=cancel_check,
                    )
                    if data is None:
                        if not sent_eof or offset > 0:
                            yield {
                                "metadata": None,
                                "data": b"",
                                "offset": offset,
                                "eof": True,
                            }
                        break
                    if len(data) == 0:
                        session.broken = True
                        raise SftpTransportError("Received empty SSH_FXP_DATA packet")
                    chunk_offset = offset
                    offset += len(data)
                    if offset > policy.max_file_size_bytes:
                        raise SftpResourceExhaustedError(
                            f"Download stream exceeded max_file_size_bytes ({policy.max_file_size_bytes})"
                        )
                    yield {
                        "metadata": None,
                        "data": data,
                        "offset": chunk_offset,
                        "eof": False,
                    }
            finally:
                self._safe_close_handle(session, handle)

    def upload(
        self,
        node_id: str,
        remote_path: str,
        data_iter: bytes | bytearray | memoryview | Iterable[bytes],
        *,
        collision_mode: int = SFTP_COLLISION_FAIL_IF_EXISTS,
        expected_size: int | None = None,
        mode: int = 0,
        cancel_check: Callable[[], bool] | None = None,
    ) -> dict[str, Any]:
        ctx = self._prepare_node_context(node_id)
        validate_sftp_path_syntax(remote_path, allow_empty=False, forbid_root_or_dot=True)
        if collision_mode not in (
            SFTP_COLLISION_FAIL_IF_EXISTS,
            SFTP_COLLISION_OVERWRITE,
            SFTP_COLLISION_CREATE_COPY,
        ):
            raise SftpInvalidArgumentError(f"Invalid collision_mode: {collision_mode!r}")
        if isinstance(mode, bool) or not isinstance(mode, int) or mode < 0:
            raise SftpInvalidArgumentError("Upload file mode must be a non-negative integer")

        policy = self._pool.policy
        if expected_size is not None:
            if isinstance(expected_size, bool) or not isinstance(expected_size, int) or expected_size < 0:
                raise SftpInvalidArgumentError("expected_size must be a non-negative integer")
            if expected_size > policy.max_file_size_bytes:
                raise SftpResourceExhaustedError(
                    f"expected_size ({expected_size} bytes) exceeds max_file_size_bytes ({policy.max_file_size_bytes})"
                )

        if isinstance(data_iter, (bytes, bytearray, memoryview)):
            raw_mv = memoryview(data_iter)
            chunks_src: Iterable[bytes] = (
                bytes(raw_mv[i : i + SFTP_CHUNK_SIZE])
                for i in range(0, len(raw_mv), SFTP_CHUNK_SIZE)
            )
        else:
            chunks_src = data_iter

        with self._checkout(ctx) as session:
            norm = resolve_sftp_path(
                remote_path,
                session.home_dir,
                allow_empty=False,
                forbid_root_or_dot=True,
            )
            parent_dir = posixpath.dirname(norm)
            base_name = posixpath.basename(norm)
            parent_canon = session.realpath(parent_dir, cancel_check=cancel_check)
            parent_st = session.stat(parent_canon, cancel_check=cancel_check)
            if not stat.S_ISDIR(parent_st.mode):
                raise SftpFailedPreconditionError(
                    f"Upload parent path is not a directory: {parent_canon}"
                )

            target_canon = posixpath.join(parent_canon, base_name)
            existing: SftpAttrs | None = None
            try:
                existing = session.lstat(target_canon, cancel_check=cancel_check)
            except SftpNotFoundError:
                existing = None

            final_path = target_canon
            if collision_mode == SFTP_COLLISION_FAIL_IF_EXISTS and existing is not None:
                raise SftpAlreadyExistsError(f"Remote file already exists: {target_canon}")
            if (
                collision_mode == SFTP_COLLISION_OVERWRITE
                and existing is not None
                and stat.S_ISDIR(existing.mode)
            ):
                raise SftpFailedPreconditionError(
                    f"Cannot overwrite existing directory: {target_canon}"
                )
            if collision_mode == SFTP_COLLISION_CREATE_COPY and existing is not None:
                stem, ext = posixpath.splitext(base_name)
                chosen: str | None = None
                for idx in range(1, MAX_CREATE_COPY_INDEX + 1):
                    cand_path = posixpath.join(parent_canon, f"{stem}_{idx}{ext}")
                    try:
                        session.lstat(cand_path, cancel_check=cancel_check)
                    except SftpNotFoundError:
                        chosen = cand_path
                        break
                if chosen is None:
                    raise SftpResourceExhaustedError(
                        f"Exceeded maximum copy index ({MAX_CREATE_COPY_INDEX}) for {target_canon}"
                    )
                final_path = chosen

            stage_path = posixpath.join(
                parent_canon, f".{base_name}.connpy-part-{secrets.token_hex(6)}"
            )
            committed = False
            stage_created = False
            stage_handle: bytes | None = None
            bytes_written = 0

            try:
                stage_handle = session.open_file(
                    stage_path,
                    SSH_FXF_WRITE | SSH_FXF_CREAT | SSH_FXF_EXCL,
                    mode=mode,
                    cancel_check=cancel_check,
                )
                stage_created = True

                for chunk in chunks_src:
                    if cancel_check is not None and cancel_check():
                        raise SftpCancelledError("SFTP upload cancelled by caller")
                    if not chunk:
                        continue
                    mv = memoryview(chunk)
                    pos = 0
                    while pos < len(mv):
                        slice_bytes = bytes(mv[pos : pos + SFTP_CHUNK_SIZE])
                        new_total = bytes_written + len(slice_bytes)
                        if new_total > policy.max_file_size_bytes:
                            raise SftpResourceExhaustedError(
                                f"Upload exceeded max_file_size_bytes ({policy.max_file_size_bytes})"
                            )
                        if expected_size is not None and new_total > expected_size:
                            raise SftpInvalidArgumentError(
                                f"Upload size exceeded expected_size ({expected_size} bytes)"
                            )
                        session.write_chunk(
                            stage_handle,
                            bytes_written,
                            slice_bytes,
                            cancel_check=cancel_check,
                        )
                        bytes_written = new_total
                        pos += len(slice_bytes)

                if cancel_check is not None and cancel_check():
                    raise SftpCancelledError("SFTP upload cancelled by caller")

                if expected_size is not None and bytes_written != expected_size:
                    raise SftpInvalidArgumentError(
                        f"Upload byte count mismatch: expected {expected_size}, got {bytes_written}"
                    )

                session.close_handle(stage_handle, timeout=5.0, cancel_check=None)
                stage_handle = None

                overwritten = False
                if collision_mode == SFTP_COLLISION_FAIL_IF_EXISTS:
                    try:
                        session.raw_rename(stage_path, final_path, cancel_check=cancel_check)
                    except SftpFailedPreconditionError as exc:
                        with suppress(SftpNotFoundError):
                            session.lstat(final_path, cancel_check=cancel_check)
                            raise SftpAlreadyExistsError(
                                f"Remote file already exists: {final_path}"
                            ) from exc
                        raise
                elif collision_mode == SFTP_COLLISION_OVERWRITE:
                    cur_target: SftpAttrs | None = None
                    with suppress(SftpNotFoundError):
                        cur_target = session.lstat(final_path, cancel_check=cancel_check)
                    if cur_target is not None:
                        if stat.S_ISDIR(cur_target.mode):
                            raise SftpFailedPreconditionError(
                                f"Cannot overwrite existing directory: {final_path}"
                            )
                        self._atomic_or_swap_rename(session, stage_path, final_path)
                        overwritten = True
                    else:
                        try:
                            session.raw_rename(stage_path, final_path, cancel_check=cancel_check)
                        except SftpFailedPreconditionError:
                            # Concurrent file creation race
                            cur_race = session.lstat(final_path, cancel_check=cancel_check)
                            if stat.S_ISDIR(cur_race.mode):
                                raise SftpFailedPreconditionError(
                                    f"Cannot overwrite existing directory: {final_path}"
                                ) from None
                            self._atomic_or_swap_rename(session, stage_path, final_path)
                            overwritten = True
                else:  # SFTP_COLLISION_CREATE_COPY
                    try:
                        session.raw_rename(stage_path, final_path, cancel_check=cancel_check)
                    except SftpFailedPreconditionError:
                        stem, ext = posixpath.splitext(base_name)
                        renamed = False
                        for idx in range(1, MAX_CREATE_COPY_INDEX + 1):
                            cand_path = posixpath.join(parent_canon, f"{stem}_{idx}{ext}")
                            try:
                                session.lstat(cand_path, cancel_check=cancel_check)
                                continue
                            except SftpNotFoundError:
                                pass
                            try:
                                session.raw_rename(stage_path, cand_path, cancel_check=cancel_check)
                                final_path = cand_path
                                renamed = True
                                break
                            except SftpFailedPreconditionError:
                                continue
                        if not renamed:
                            raise SftpResourceExhaustedError(
                                f"Exceeded maximum copy index ({MAX_CREATE_COPY_INDEX}) for {target_canon}"
                            ) from None

                committed = True
                return {
                    "final_path": final_path,
                    "bytes_written": bytes_written,
                    "overwritten": overwritten,
                }
            finally:
                if not committed:
                    self._safe_close_handle(session, stage_handle)
                    if stage_created:
                        self._safe_cleanup_stage(session, stage_path)

    def search(
        self,
        node_id: str,
        root_path: str = "",
        query: str = "",
        *,
        max_depth: int = 0,
        max_results: int = 0,
        timeout_seconds: int = 0,
        include_hidden: bool = False,
        cancel_check: Callable[[], bool] | None = None,
    ) -> dict[str, Any]:
        ctx = self._prepare_node_context(node_id)
        validate_sftp_path_syntax(root_path, allow_empty=True, forbid_root_or_dot=False)

        if not isinstance(query, str):
            raise SftpInvalidArgumentError("Search query must be a string")
        if "\x00" in query or len(query.encode()) > MAX_SEARCH_QUERY_BYTES:
            raise SftpInvalidArgumentError(
                f"Invalid search query (NUL forbidden, max {MAX_SEARCH_QUERY_BYTES} bytes)"
            )

        for name, val, default_v, cap_v in (
            ("max_depth", max_depth, DEFAULT_SEARCH_MAX_DEPTH, MAX_SEARCH_MAX_DEPTH),
            ("max_results", max_results, DEFAULT_SEARCH_MAX_RESULTS, MAX_SEARCH_MAX_RESULTS),
            (
                "timeout_seconds",
                timeout_seconds,
                DEFAULT_SEARCH_TIMEOUT_SECONDS,
                MAX_SEARCH_TIMEOUT_SECONDS,
            ),
        ):
            if isinstance(val, bool) or not isinstance(val, int) or val < 0 or val > cap_v:
                raise SftpInvalidArgumentError(
                    f"Invalid search {name}: expected 0 (default {default_v}) or [1, {cap_v}], got {val!r}"
                )

        eff_depth = DEFAULT_SEARCH_MAX_DEPTH if max_depth == 0 else max_depth
        eff_results = DEFAULT_SEARCH_MAX_RESULTS if max_results == 0 else max_results
        eff_timeout = DEFAULT_SEARCH_TIMEOUT_SECONDS if timeout_seconds == 0 else timeout_seconds

        is_glob = any(ch in query for ch in "*?[")
        q_cf = query.casefold()

        def _matches(entry_name: str) -> bool:
            if not q_cf:
                return True
            if is_glob:
                return fnmatch.fnmatchcase(entry_name.casefold(), q_cf)
            return q_cf in entry_name.casefold()

        with self._checkout(ctx) as session:
            norm_root = resolve_sftp_path(root_path, session.home_dir, allow_empty=True)
            canonical_root = session.realpath(norm_root, cancel_check=cancel_check)
            root_st = session.stat(canonical_root, cancel_check=cancel_check)
            if not stat.S_ISDIR(root_st.mode):
                raise SftpFailedPreconditionError(
                    f"Search root path is not a directory: {canonical_root}"
                )

            deadline = self._clock() + float(eff_timeout)
            queue: collections.deque[tuple[str, int]] = collections.deque([(canonical_root, 1)])
            results: list[dict[str, Any]] = []
            truncated = False
            directories_scanned = 0

            while queue:
                if cancel_check is not None and cancel_check():
                    raise SftpCancelledError("SFTP search cancelled by caller")
                if self._clock() >= deadline:
                    raise SftpDeadlineExceededError(
                        f"SFTP search timed out after {eff_timeout}s"
                    )
                if directories_scanned >= MAX_SEARCH_DIRS_SCANNED:
                    truncated = True
                    break

                cur_dir, depth = queue.popleft()
                directories_scanned += 1
                remaining = deadline - self._clock()
                if remaining <= 0:
                    raise SftpDeadlineExceededError(
                        f"SFTP search timed out after {eff_timeout}s"
                    )

                try:
                    dir_handle = session.opendir(
                        cur_dir,
                        timeout=min(session._default_op_timeout, max(0.1, remaining)),
                        cancel_check=cancel_check,
                    )
                except (SftpPermissionDeniedError, SftpNotFoundError):
                    if cur_dir == canonical_root:
                        raise
                    continue

                raw_entries: list[tuple[str, SftpAttrs]] = []
                try:
                    while True:
                        rem_read = deadline - self._clock()
                        if rem_read <= 0:
                            raise SftpDeadlineExceededError(
                                f"SFTP search timed out after {eff_timeout}s"
                            )
                        batch = session.readdir(
                            dir_handle,
                            timeout=min(session._default_op_timeout, max(0.1, rem_read)),
                            cancel_check=cancel_check,
                        )
                        if batch is None:
                            break
                        raw_entries.extend(batch)
                finally:
                    self._safe_close_handle(session, dir_handle)

                raw_entries.sort(key=lambda item: (item[0].casefold(), item[0]))
                for name, attrs in raw_entries:
                    if name in (".", ".."):
                        continue
                    if not include_hidden and name.startswith("."):
                        continue
                    child_path = posixpath.join(cur_dir, name)

                    if not attrs.has_mode:
                        rem_st = deadline - self._clock()
                        if rem_st <= 0:
                            raise SftpDeadlineExceededError(
                                f"SFTP search timed out after {eff_timeout}s"
                            )
                        try:
                            attrs = session.lstat(
                                child_path,
                                timeout=min(session._default_op_timeout, max(0.1, rem_st)),
                                cancel_check=cancel_check,
                            )
                        except (SftpPermissionDeniedError, SftpNotFoundError):
                            continue

                    is_symlink = stat.S_ISLNK(attrs.mode)
                    is_dir = stat.S_ISDIR(attrs.mode) and not is_symlink
                    etype = "symlink" if is_symlink else ("dir" if is_dir else ("file" if stat.S_ISREG(attrs.mode) else "other"))

                    if _matches(name):
                        results.append(
                            _entry_dict(
                                name=name,
                                path=child_path,
                                attrs=attrs,
                                entry_type=etype,
                                is_dir=is_dir,
                                is_symlink=is_symlink,
                            )
                        )
                        if len(results) >= eff_results:
                            truncated = True
                            break

                    # Strict non-symlink directory recursion guard
                    if depth < eff_depth and is_dir and not is_symlink:
                        queue.append((child_path, depth + 1))

                if truncated:
                    break

            return {
                "canonical_root": canonical_root,
                "entries": results,
                "truncated": truncated,
                "directories_scanned": directories_scanned,
            }
