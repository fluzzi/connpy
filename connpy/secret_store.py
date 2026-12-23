"""Post-quantum-ready enc:v2 AES-256-GCM envelope encryption, keybag.json, and session cache."""

from __future__ import annotations

import base64
import contextvars
import ctypes
import ctypes.util
import datetime
import errno
import fcntl
import getpass
import hashlib
import io
import json
import os
import re
import secrets
import stat
import sys
import tarfile
import threading
import time
import unicodedata
import zlib
from collections.abc import Callable, Iterator
from contextlib import contextmanager, suppress
from copy import deepcopy
from typing import Any, Literal

import yaml
from Crypto.Cipher import AES
from Crypto.Hash import SHA384
from Crypto.Protocol.KDF import HKDF

from .auth_token_store import TokenStore, _is_mock_obj
from .auth_utils import (
    _PROFILE_REF_BODY_RE,
    _tokenize_compose_body,
    is_compose_expression,
    is_rsa_blob,
    sanitize_log_message,
    validate_fallback_entries,
)
from .exceptions import (
    AADOwnerMismatchError,
    ActiveKeyMismatchError,
    InvalidConfigurationError,
    KeybagIntegrityError,
    KeybagLockedError,
    LegacyCiphertextRejectedError,
    PlaintextSecretRejectedError,
    SecretKeyMismatchError,
    SecretStoreDependencyError,
    SecretStoreError,
    UnsupportedKeySlotError,
    VaultLockBusyError,
)

_UTC = datetime.timezone.utc  # noqa: UP017

ENC_V2_PREFIX = "enc:v2:"
VALID_VAULT_DOMAINS = frozenset({"user", "server"})
KEYBAG_FILENAME = "keybag.json"
VAULT_KEYSET_FILENAME = ".vault.keyset"
VAULT_LOCK_FILENAME = ".vault.lock"
MIGRATE_JOURNAL_FILENAME = ".migrate.journal.json"
RESTORE_JOURNAL_FILENAME = ".restore.journal.json"
SYNC_PENDING_FILENAME = ".sync.pending"
SYNC_PENDING_LOCK_FILENAME = ".sync.pending.lock"
REMOTE_SYNC_PENDING_FILENAME = ".remote_sync.pending"
REMOTE_SYNC_PENDING_LOCK_FILENAME = ".remote_sync.pending.lock"
REMOTE_SYNC_UPLOAD_LOCK_FILENAME = ".remote_sync.upload.lock"
PORTABLE_KEYBAG_PENDING_FILENAME = ".keybag.portable.pending.json"
COMMAND_HISTORY_DB_FILENAME = "command_history.db"
COMMAND_HISTORY_WAL_FILENAME = "command_history.db-wal"
COMMAND_HISTORY_SHM_FILENAME = "command_history.db-shm"
COMMAND_HISTORY_JOURNAL_FILENAME = "command_history.db-journal"
SERVER_CONFIG_FILENAME = "server.yaml"
SERVER_MIGRATED_FILENAME = ".server_migrated"
SERVER_LOCK_FILENAME = ".server.lock"
SERVER_SERVE_LOCK_FILENAME = ".server.serve.lock"
SERVER_KEYBAG_FILENAME = "server.keybag.json"
SERVER_VAULT_KEYSET_FILENAME = ".server.vault.keyset"
SERVER_VAULT_LOCK_FILENAME = ".server.vault.lock"
SERVER_MIGRATE_JOURNAL_FILENAME = ".server_migrate.journal.json"
SERVER_RESTORE_JOURNAL_FILENAME = ".server_restore.journal.json"
SERVER_PRE_RESTORE_BAK_FILENAME = ".server_pre_restore.bak"
SERVER_RESTART_REQUIRED_FILENAME = ".server_restart_required"
SERVER_RESTORE_STAGED_DIRNAME = ".server_restore.staged"
SERVER_BACKUP_MAGIC = b"CONNPY-SRV-BKP-V1\n"
MAX_SERVER_BACKUP_TAR_BYTES = 4 * 1024 * 1024
SERVER_BACKUP_TOPLEVEL_ALLOWLIST = frozenset({
    SERVER_CONFIG_FILENAME,
    SERVER_KEYBAG_FILENAME,
    SERVER_VAULT_KEYSET_FILENAME,
    SERVER_MIGRATED_FILENAME,
    "users",
    "shared_plugins",
    "certs",
})
SERVER_BACKUP_BLOCKED_FILENAMES = frozenset({
    SERVER_LOCK_FILENAME,
    SERVER_SERVE_LOCK_FILENAME,
    SERVER_VAULT_LOCK_FILENAME,
    SERVER_MIGRATE_JOURNAL_FILENAME,
    SERVER_RESTORE_JOURNAL_FILENAME,
    SERVER_PRE_RESTORE_BAK_FILENAME,
    SERVER_RESTART_REQUIRED_FILENAME,
    SERVER_RESTORE_STAGED_DIRNAME,
    ".vault.lock",
    ".registry.lock",
    ".rename_from.tmp",
    RESTORE_JOURNAL_FILENAME,
    MIGRATE_JOURNAL_FILENAME,
    SYNC_PENDING_FILENAME,
    SYNC_PENDING_LOCK_FILENAME,
    REMOTE_SYNC_PENDING_FILENAME,
    REMOTE_SYNC_PENDING_LOCK_FILENAME,
    REMOTE_SYNC_UPLOAD_LOCK_FILENAME,
    COMMAND_HISTORY_DB_FILENAME,
    COMMAND_HISTORY_WAL_FILENAME,
    COMMAND_HISTORY_SHM_FILENAME,
    COMMAND_HISTORY_JOURNAL_FILENAME,
})
RESERVED_USERS_DIR_NAMES_FOLDED = frozenset({
    "registry.yaml",
    ".registry.lock",
    ".initialized",
})
KEYRING_SERVICE_NAME = "connpy"


class ServerRestoreFenceError(SecretStoreError):
    """Raised when live server state is fenced by an active or unfinalized server restore."""

    error_code: str = "SERVER_RESTORE_FENCE"


def _validate_vault_domain(vault_domain: str) -> str:
    if vault_domain not in VALID_VAULT_DOMAINS:
        raise ValueError(f"Unsupported vault_domain: {vault_domain!r}")
    return vault_domain


def _keybag_filename_for_domain(vault_domain: str) -> str:
    return (
        SERVER_KEYBAG_FILENAME
        if _validate_vault_domain(vault_domain) == "server"
        else KEYBAG_FILENAME
    )


def _vault_keyset_filename_for_domain(vault_domain: str) -> str:
    return (
        SERVER_VAULT_KEYSET_FILENAME
        if _validate_vault_domain(vault_domain) == "server"
        else VAULT_KEYSET_FILENAME
    )


def _vault_lock_filename_for_domain(vault_domain: str) -> str:
    return (
        SERVER_VAULT_LOCK_FILENAME
        if _validate_vault_domain(vault_domain) == "server"
        else VAULT_LOCK_FILENAME
    )

DEFAULT_VAULT_LOCK_TIMEOUT_SECONDS = 5.0
DEFAULT_SYNC_PENDING_LOCK_TIMEOUT_SECONDS = 1.0
PENDING_SYNC_FLUSH_TIMEOUT_SECONDS = 5.0
DEFAULT_UNLOCK_TTL_SECONDS = 86400
MIN_UNLOCK_TTL_SECONDS = 60
MAX_UNLOCK_TTL_SECONDS = 30 * 86400
CONNPY_UNLOCK_TTL = "CONNPY_UNLOCK_TTL"
MAX_ENCRYPT_VALUE_BYTES = 16384
MIN_PASSPHRASE_STRIPPED_LEN = 12
_PORTABLE_SLOT_TYPES: frozenset[str] = frozenset({"passphrase", "recovery"})
RESTORE_JOURNAL_STATES: frozenset[str] = frozenset({"committing", "post_commit_cleanup"})
RESTORE_ARTIFACT_FILENAMES: tuple[tuple[str, str], ...] = (
    ("config", "config.yaml"),
    ("keybag", KEYBAG_FILENAME),
    ("keyset", VAULT_KEYSET_FILENAME),
    ("pending_sidecar", PORTABLE_KEYBAG_PENDING_FILENAME),
    ("osk", ".osk"),
)
_SYNC_PENDING_TOKEN_RE = re.compile(r"^[0-9a-f]{32}$", re.ASCII)
_SHA256_HEX_RE = re.compile(r"^[0-9a-f]{64}$", re.ASCII)
_sync_pending_lock_held_tls = threading.local()
_remote_sync_pending_lock_held_tls = threading.local()
_vault_lock_depth_tls = threading.local()
_server_recovery_write_scope: contextvars.ContextVar[frozenset[str]] = contextvars.ContextVar(
    "connpy_server_recovery_write_scope",
    default=frozenset(),
)
_SYNC_PENDING_LOCK_REGISTRY_LOCK = threading.Lock()
_SYNC_PENDING_LOCK_REGISTRY: dict[str, _VaultLockEntry] = {}
_REMOTE_SYNC_PENDING_LOCK_REGISTRY_LOCK = threading.Lock()
_REMOTE_SYNC_PENDING_LOCK_REGISTRY: dict[str, _VaultLockEntry] = {}
_REMOTE_SYNC_UPLOAD_LOCK_REGISTRY_LOCK = threading.Lock()
_REMOTE_SYNC_UPLOAD_LOCK_REGISTRY: dict[str, _VaultLockEntry] = {}
_REGISTRY_LOCK_REGISTRY_LOCK = threading.Lock()
_REGISTRY_LOCK_REGISTRY: dict[str, _VaultLockEntry] = {}
_PORTABLE_SLOT_UPDATED_HOOKS_LOCK = threading.Lock()
_PORTABLE_SLOT_UPDATED_HOOKS: list[Callable[..., Any]] = []

DEFAULT_ARGON2_TIME_COST = 3
DEFAULT_ARGON2_MEMORY_COST = 65536
DEFAULT_ARGON2_PARALLELISM = 4
MIN_ARGON2_TIME_COST = 1
MAX_ARGON2_TIME_COST = 10
MIN_ARGON2_MEMORY_COST = 8192
MAX_ARGON2_MEMORY_COST = 524288
MAX_ARGON2_MEMORY_KIB = MAX_ARGON2_MEMORY_COST
MIN_ARGON2_PARALLELISM = 1
MAX_ARGON2_PARALLELISM = 8
MAX_ARGON2_HIGH_OVERRIDE_MEMORY_KIB = 2097152
MAX_ARGON2_HIGH_OVERRIDE_TIME_COST = 30
MAX_ARGON2_HIGH_OVERRIDE_PARALLELISM = 16
MIN_SERVER_ADMIN_ARGON2_MEMORY_KIB = 65536
MIN_SERVER_ADMIN_ARGON2_TIME_COST = 3
MIN_SERVER_ADMIN_ARGON2_PARALLELISM = 2

KEY_SPEC_SESSION_KEYRING = -3
KEY_SPEC_USER_SESSION_KEYRING = -5

_NODE_UID_RE = re.compile(r"^[0-9a-f]{32}$", re.ASCII)
_KID_RE = re.compile(r"^[A-Za-z0-9_-]{4,64}$", re.ASCII)
_PROFILE_NAME_RE = re.compile(r"^[A-Za-z0-9_.$#-]{1,128}$", re.ASCII)
_SSO_PROVIDER_RE = re.compile(r"^[A-Za-z0-9_.-]{1,128}$", re.ASCII)
_TTL_DURATION_RE = re.compile(r"^(\d+)([smhdSMHD]?)$", re.ASCII)

_NODE_OR_PROFILE_FIELDS: frozenset[str] = frozenset({
    "node.password",
    "node.fallback",
    "jumphost.password",
    "compose",
})
_AI_FIELDS: frozenset[str] = frozenset({
    "ai.engineer.api_key",
    "ai.architect.api_key",
})
_SSO_FIELDS: frozenset[str] = frozenset({"sso.secret"})
_INTERNAL_CANARY_SCOPE = "global:keybag"
_INTERNAL_CANARY_FIELD = "canary"
_SUPPORTED_SLOT_TYPES: frozenset[str] = frozenset({"passphrase", "recovery", "k8s", "keyring"})

_VAULT_LOCK_REGISTRY_LOCK = threading.Lock()


class _VaultLockEntry:
    def __init__(self, lock_path: str) -> None:
        self.lock_path = lock_path
        self.thread_lock = threading.Lock()
        self.refcount = 0
        self.owner_tid: int | None = None
        self.depth = 0


_VAULT_LOCK_REGISTRY: dict[str, _VaultLockEntry] = {}


def generate_node_unique_id() -> str:
    """Return a fresh 128-bit lowercase hex unique_id for a connection node."""
    return secrets.token_hex(16)


def compute_dir_hash16(config_dir: str) -> str:
    """Return a stable 16-hex-char digest scoping a vault directory."""
    resolved = os.path.realpath(os.path.abspath(config_dir))
    return hashlib.sha256(resolved.encode("utf-8")).hexdigest()[:16]


def _is_readonly_mount(path: str) -> bool:
    """Return True iff path (or its nearest existing ancestor dir) resides on an ST_RDONLY mount."""
    if not isinstance(path, str) or not path.strip():
        return False
    cur = os.path.abspath(path)
    while True:
        if os.path.lexists(cur):
            target = cur if os.path.isdir(cur) else (os.path.dirname(cur) or os.sep)
            try:
                st_vfs = os.statvfs(target)
                return bool(st_vfs.f_flag & getattr(os, "ST_RDONLY", 1))
            except OSError:
                return False
        parent = os.path.dirname(cur)
        if not parent or parent == cur:
            return False
        cur = parent


def validate_profile_name(name: Any) -> str:
    """Validate a profile name against safe ASCII grammar."""
    if not isinstance(name, str) or name in (".", "..") or not _PROFILE_NAME_RE.fullmatch(name):
        raise InvalidConfigurationError(
            f"Invalid profile name {name!r}: allowed characters [A-Za-z0-9_.$#-], length 1-128"
        )
    return name


def validate_sso_provider_name(name: Any) -> str:
    """Validate an SSO provider identifier."""
    if not isinstance(name, str) or name in (".", "..") or not _SSO_PROVIDER_RE.fullmatch(name):
        raise InvalidConfigurationError(
            f"Invalid SSO provider name {name!r}: allowed characters [A-Za-z0-9_.-], length 1-128"
        )
    return name


def validate_client_aad_pair(owner_scope: Any, field_type: Any) -> tuple[str, str]:
    """Enforce closed allowlist of client-sealable (owner_scope, field_type) pairs."""
    if not isinstance(owner_scope, str) or not isinstance(field_type, str):
        raise AADOwnerMismatchError("owner_scope and field_type must be strings")
    if owner_scope == _INTERNAL_CANARY_SCOPE or field_type == _INTERNAL_CANARY_FIELD:
        raise AADOwnerMismatchError("Internal keybag canary AAD pair cannot be used externally")

    if owner_scope.startswith("node:"):
        uid = owner_scope[5:]
        if not _NODE_UID_RE.fullmatch(uid):
            raise AADOwnerMismatchError(f"Invalid node owner_scope: {owner_scope!r}")
        if field_type not in _NODE_OR_PROFILE_FIELDS:
            raise AADOwnerMismatchError(f"Unsupported field_type {field_type!r} for node scope")
        return owner_scope, field_type

    if owner_scope.startswith("profile:"):
        prof_name = owner_scope[8:]
        try:
            validate_profile_name(prof_name)
        except InvalidConfigurationError as exc:
            raise AADOwnerMismatchError(str(exc)) from None
        if field_type not in _NODE_OR_PROFILE_FIELDS:
            raise AADOwnerMismatchError(f"Unsupported field_type {field_type!r} for profile scope")
        return owner_scope, field_type

    if owner_scope == "global:ai":
        if field_type not in _AI_FIELDS:
            raise AADOwnerMismatchError(f"Unsupported field_type {field_type!r} for global:ai")
        return owner_scope, field_type

    if owner_scope.startswith("sso:"):
        provider = owner_scope[4:]
        try:
            validate_sso_provider_name(provider)
        except InvalidConfigurationError as exc:
            raise AADOwnerMismatchError(str(exc)) from None
        if field_type not in _SSO_FIELDS:
            raise AADOwnerMismatchError(f"Unsupported field_type {field_type!r} for sso scope")
        return owner_scope, field_type

    raise AADOwnerMismatchError(f"Unsupported owner_scope: {owner_scope!r}")


def _b64u_encode(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).decode("ascii").rstrip("=")


def _b64u_decode(text: str) -> bytes:
    if not isinstance(text, str) or not text or any(ch.isspace() for ch in text):
        raise ValueError("Invalid base64url token segment")
    if "=" in text:
        raise ValueError("Unexpected padding in base64url token segment")
    padded = text + ("=" * ((4 - len(text) % 4) % 4))
    raw = base64.urlsafe_b64decode(padded.encode("ascii"))
    if _b64u_encode(raw) != text:
        raise ValueError("Non-canonical base64url token segment")
    return raw


def is_enc_v2_blob(value: Any) -> bool:
    """Return True if value is a string with the enc:v2: envelope prefix."""
    return isinstance(value, str) and value.startswith(ENC_V2_PREFIX)


def parse_enc_v2_header(token: Any) -> dict[str, Any]:
    """Parse and validate enc:v2:<kid>:<nonce_b64u>:<ct_b64u>:<tag_b64u> structure."""
    if not isinstance(token, str) or not token.startswith(ENC_V2_PREFIX):
        raise KeybagIntegrityError("Invalid enc:v2 envelope prefix")
    parts = token.split(":")
    if len(parts) != 6 or parts[0] != "enc" or parts[1] != "v2":
        raise KeybagIntegrityError("Malformed enc:v2 envelope structure")
    _, _, kid, nonce_b64, ct_b64, tag_b64 = parts
    if not _KID_RE.fullmatch(kid):
        raise KeybagIntegrityError(f"Invalid enc:v2 key ID: {kid!r}")
    try:
        nonce = _b64u_decode(nonce_b64)
        ct = _b64u_decode(ct_b64)
        tag = _b64u_decode(tag_b64)
    except Exception as exc:  # noqa: BLE001
        raise KeybagIntegrityError(f"Malformed enc:v2 encoding: {exc}") from None
    if len(nonce) != 12 or len(tag) != 16:
        raise KeybagIntegrityError("Invalid enc:v2 nonce or authentication tag length")
    return {
        "version": 2,
        "kid": kid,
        "nonce": nonce,
        "ciphertext": ct,
        "tag": tag,
    }


class ScopedSecretStr(str):
    """String subclass carrying AAD (owner_scope, field_type) provenance through resolution."""

    owner_scope: str
    field_type: str

    def __new__(  # noqa: PYI034
        cls,
        value: str,
        *,
        owner_scope: str = "",
        field_type: str = "",
    ) -> ScopedSecretStr:
        obj = super().__new__(cls, value)
        obj.owner_scope = str(owner_scope or "")
        obj.field_type = str(field_type or "")
        return obj

    def __reduce__(self) -> tuple[Any, ...]:
        return (_rebuild_scoped_secret_str, (str(self), self.owner_scope, self.field_type))

    def __deepcopy__(self, memo: dict[int, Any]) -> ScopedSecretStr:
        return ScopedSecretStr(
            str(self),
            owner_scope=self.owner_scope,
            field_type=self.field_type,
        )


def _rebuild_scoped_secret_str(value: str, owner_scope: str, field_type: str) -> ScopedSecretStr:
    return ScopedSecretStr(value, owner_scope=owner_scope, field_type=field_type)


def wrap_scoped_secret(value: Any, *, owner_scope: str, field_type: str) -> Any:
    """Attach (owner_scope, field_type) provenance to enc:v2/compose strings if unwrapped."""
    if isinstance(value, ScopedSecretStr):
        return value
    if isinstance(value, str) and value != "" and (
        is_enc_v2_blob(value) or is_compose_expression(value)
    ):
        return ScopedSecretStr(value, owner_scope=owner_scope, field_type=field_type)
    return value


def unwrap_scoped_secret(value: Any) -> tuple[str, str | None, str | None]:
    """Return (plain_str, owner_scope_or_none, field_type_or_none)."""
    if isinstance(value, ScopedSecretStr):
        return (
            str(value),
            value.owner_scope or None,
            value.field_type or None,
        )
    return ("" if value is None else str(value), None, None)


def decode_legacy_rsa_bytes_literal(literal: Any, *, max_len: int = 65536) -> bytes:
    """Decode Python b'...' / b"..." bytes literal strings in O(N) without eval."""
    if not isinstance(literal, str):
        raise ValueError("Legacy RSA ciphertext must be a string")  # noqa: TRY004
    n = len(literal)
    if n < 3 or n > max_len or literal[0] != "b" or literal[1] not in ("'", '"'):
        raise ValueError("Invalid legacy RSA bytes literal prefix")
    quote = literal[1]
    if literal[-1] != quote:
        raise ValueError("Unterminated legacy RSA bytes literal")

    simple_escapes = {
        "\\": 0x5C,
        "'": 0x27,
        '"': 0x22,
        "a": 0x07,
        "b": 0x08,
        "f": 0x0C,
        "n": 0x0A,
        "r": 0x0D,
        "t": 0x09,
        "v": 0x0B,
    }
    hex_chars = frozenset("0123456789abcdefABCDEF")
    oct_chars = frozenset("01234567")

    out = bytearray()
    i = 2
    end = n - 1
    while i < end:
        ch = literal[i]
        if ch == quote:
            raise ValueError("Unexpected unescaped quote inside legacy RSA bytes literal")
        if ch == "\\":
            i += 1
            if i >= end:
                raise ValueError("Unterminated escape inside legacy RSA bytes literal")
            esc = literal[i]
            if esc in simple_escapes:
                out.append(simple_escapes[esc])
                i += 1
            elif esc == "x":
                if i + 2 >= end:
                    raise ValueError("Truncated \\xHH escape in legacy RSA bytes literal")
                h1, h2 = literal[i + 1], literal[i + 2]
                if h1 not in hex_chars or h2 not in hex_chars:
                    raise ValueError("Invalid \\xHH escape in legacy RSA bytes literal")
                out.append(int(h1 + h2, 16))
                i += 3
            elif esc in oct_chars:
                oct_str = esc
                j = i + 1
                while j < end and len(oct_str) < 3 and literal[j] in oct_chars:
                    oct_str += literal[j]
                    j += 1
                val = int(oct_str, 8)
                if val > 255:
                    raise ValueError("Octal escape out of byte range in legacy RSA bytes literal")
                out.append(val)
                i = j
            elif esc in ("\n", "\r"):
                raise ValueError("Unsupported line continuation in legacy RSA bytes literal")
            else:
                code = ord(esc)
                if code > 0x7F:
                    raise ValueError("Non-ASCII character in legacy RSA bytes literal")
                out.append(0x5C)
                out.append(code)
                i += 1
        else:
            code = ord(ch)
            if code > 0x7F:
                raise ValueError("Non-ASCII character in legacy RSA bytes literal")
            out.append(code)
            i += 1
    return bytes(out)


def parse_unlock_ttl(raw: Any) -> int:
    """Parse unlock TTL seconds (0 disables session caching; else [60, 2592000])."""
    if isinstance(raw, bool):
        raise InvalidConfigurationError("Invalid unlock_ttl_seconds: boolean is not allowed")
    if isinstance(raw, int):
        ttl = raw
    elif isinstance(raw, str):
        text = raw.strip()
        if not text:
            raise InvalidConfigurationError("Invalid unlock TTL: empty string")
        m = _TTL_DURATION_RE.fullmatch(text)
        if not m:
            raise InvalidConfigurationError(f"Invalid unlock TTL format: {raw!r}")
        num = int(m.group(1))
        unit = m.group(2).lower()
        mult = {"": 1, "s": 1, "m": 60, "h": 3600, "d": 86400}[unit]
        ttl = num * mult
    else:
        raise InvalidConfigurationError(f"Invalid unlock TTL type: {raw!r}")

    if ttl == 0:
        return 0
    if ttl < MIN_UNLOCK_TTL_SECONDS or ttl > MAX_UNLOCK_TTL_SECONDS:
        raise InvalidConfigurationError(
            f"Unlock TTL must be 0 or between {MIN_UNLOCK_TTL_SECONDS}s and {MAX_UNLOCK_TTL_SECONDS}s (got {ttl}s)"
        )
    return ttl


def resolve_effective_unlock_ttl(config_dict: dict[str, Any] | None = None, *, cli_ttl: Any = None) -> int:
    """Resolve effective TTL honoring --ttl > CONNPY_UNLOCK_TTL > config.yaml > default."""
    if cli_ttl is not None:
        return parse_unlock_ttl(cli_ttl)
    env_raw = os.environ.get(CONNPY_UNLOCK_TTL, "")
    if isinstance(env_raw, str) and env_raw.strip():
        return parse_unlock_ttl(env_raw)
    if isinstance(config_dict, dict) and config_dict.get("unlock_ttl_seconds") is not None:
        return parse_unlock_ttl(config_dict["unlock_ttl_seconds"])
    return DEFAULT_UNLOCK_TTL_SECONDS


def parse_cli_bootstrap_args_ex(
    argv: list[str] | tuple[str, ...] | None = None,
) -> tuple[str | None, bool, bool]:
    """Extract global --config-dir, recovery_mode, and read_only before configfile() init."""
    if argv is None or argv is sys.argv:
        tokens = list(sys.argv[1:])
    else:
        tokens = list(argv)
        if tokens and os.path.basename(str(tokens[0])) in (
            "conn",
            "connpy",
            "python",
            "python3",
            "__main__.py",
        ):
            tokens = tokens[1:]
    config_dir: str | None = None
    positional: list[str] = []
    status_after_double_dash = False
    has_restore_flag = False
    has_resume_flag = False
    has_rollback_flag = False
    i = 0
    skip_next_flags = {
        "-c",
        "--config",
        "-k",
        "--key",
        "-r",
        "--remote",
        "-e",
        "--exec",
        "--command",
        "--cmd",
        "-H",
        "--host",
        "-t",
        "--token",
        "-u",
        "--user",
        "-p",
        "--password",
        "--create-token",
        "--revoke-token",
        "--sso",
        "--folder",
        "--theme",
        "--mode",
        "--expires-days",
        "-f",
        "--file",
        "-m",
        "--message",
        "-q",
        "--query",
        "--ttl",
        "--kek-dir",
        "--sync-instance",
        "--sync-retention",
        "--ca-cert",
        "--keep",
        "--server-instance",
        "--from-user",
        "--from-instance",
        "--from-host",
        "--scope",
        "--sync-scope",
        "--provider",
        "--sub",
        "--iss",
        "--role",
        "--target",
        "--profile-collision",
    }

    while i < len(tokens):
        tok = str(tokens[i])
        if tok == "--":
            if not positional:
                status_after_double_dash = True
            positional.extend(str(x) for x in tokens[i + 1 :])
            break
        if tok == "--restore" or tok.startswith("--restore=") or tok == "restore":
            has_restore_flag = True
        if tok == "--resume" or tok.startswith("--resume="):
            has_resume_flag = True
        if tok == "--rollback" or tok.startswith("--rollback="):
            has_rollback_flag = True
        if tok == "--config-dir":
            if i + 1 >= len(tokens) or not str(tokens[i + 1]).strip():
                raise InvalidConfigurationError("--config-dir requires a directory path")
            config_dir = str(tokens[i + 1]).strip()
            i += 2
            continue
        if tok.startswith("--config-dir="):
            val = tok.split("=", 1)[1].strip()
            if not val:
                raise InvalidConfigurationError("--config-dir requires a non-empty directory path")
            config_dir = val
            i += 1
            continue
        if tok in skip_next_flags:
            i += 2
            continue
        if not tok.startswith("-"):
            positional.append(tok)
        i += 1

    conf_path: str | None = None
    if config_dir is not None:
        if any(ord(ch) < 32 or ord(ch) == 127 for ch in config_dir):
            raise InvalidConfigurationError("Invalid control characters in --config-dir")
        no_slash = config_dir.rstrip("/") or "/"
        if os.path.islink(no_slash):
            raise InvalidConfigurationError(f"Refusing symlink --config-dir: {config_dir!r}")
        abs_dir = os.path.abspath(no_slash)
        if os.path.exists(abs_dir):
            st = os.lstat(abs_dir)
            if stat.S_ISLNK(st.st_mode) or not stat.S_ISDIR(st.st_mode):
                raise InvalidConfigurationError(f"--config-dir is not a directory: {config_dir!r}")
            if st.st_uid != os.getuid() and not (
                st.st_uid == 0 and _is_readonly_mount(abs_dir)
            ):
                raise InvalidConfigurationError(f"--config-dir is not owned by current user: {config_dir!r}")
        conf_path = os.path.join(abs_dir, "config.yaml")

    sec_recovery_subcommands = {
        "status",
        "verify",
        "restore-recover",
        "migrate",
        "repair-ids",
        "unlock",
        "lock",
        "enroll-keyring",
        "enroll-k8s",
        "passwd",
        "rotate-recovery",
        "retire-legacy",
        "remove-slot",
        "rekey",
    }
    is_sec = bool(positional and positional[0] == "security")
    is_srv = bool(positional and positional[0] == "server")
    srv_recovery = is_srv and (
        (
            len(positional) >= 2
            and positional[1] in {"show", "restore-recover", "bind-sso", "rename-legacy-user"}
        )
        or (
            len(positional) >= 2
            and positional[1] == "migrate"
            and (has_resume_flag or has_rollback_flag)
        )
    )
    read_only = bool(positional and positional[0] == "status" and not status_after_double_dash)
    recovery_mode = bool(
        (is_sec and (len(positional) < 2 or positional[1] in sec_recovery_subcommands))
        or (positional and positional[0] == "sync" and has_restore_flag)
        or srv_recovery
        or read_only
    )
    return conf_path, recovery_mode, read_only


def parse_cli_bootstrap_args(
    argv: list[str] | tuple[str, ...] | None = None,
) -> tuple[str | None, bool]:
    """Extract global --config-dir and detect security recovery mode before configfile() init."""
    return parse_cli_bootstrap_args_ex(argv)[:2]


def _load_libargon2():
    for candidate in (ctypes.util.find_library("argon2"), "libargon2.so.1", "libargon2.so"):
        if not candidate:
            continue
        try:
            lib = ctypes.CDLL(candidate)
            fn = getattr(lib, "argon2id_hash_raw", None)
            if fn is not None:
                fn.argtypes = [
                    ctypes.c_uint32,
                    ctypes.c_uint32,
                    ctypes.c_uint32,
                    ctypes.c_void_p,
                    ctypes.c_size_t,
                    ctypes.c_void_p,
                    ctypes.c_size_t,
                    ctypes.c_void_p,
                    ctypes.c_size_t,
                ]
                fn.restype = ctypes.c_int
                return lib
        except OSError:
            continue
    return None


def is_argon2_available() -> bool:
    """Return True if either argon2-cffi or native libargon2.so.1 is available."""
    try:
        from argon2 import low_level  # noqa: F401

        return True
    except ImportError:
        pass
    return _load_libargon2() is not None


def validate_keybag_kdf_params(
    kdf: Any,
    *,
    enforce_untrusted_ceilings: bool = True,
    allow_high_kdf_cost: bool | None = None,
) -> dict[str, int]:
    """Validate Argon2id KDF parameters before allocation, enforcing untrusted vs 2 GiB ceilings."""
    if allow_high_kdf_cost is not None:
        enforce_untrusted_ceilings = not bool(allow_high_kdf_cost)
    if not isinstance(kdf, dict):
        raise KeybagIntegrityError("Invalid Argon2id KDF metadata")
    alg = kdf.get("alg", "argon2id")
    if alg != "argon2id":
        raise KeybagIntegrityError(f"Unsupported Argon2id KDF alg: {alg!r}")

    time_cost = kdf.get("time_cost")
    memory_cost = kdf.get("memory_cost")
    parallelism = kdf.get("parallelism")

    for name, val, lo, hi in (
        ("time_cost", time_cost, MIN_ARGON2_TIME_COST, MAX_ARGON2_HIGH_OVERRIDE_TIME_COST),
        ("memory_cost", memory_cost, MIN_ARGON2_MEMORY_COST, MAX_ARGON2_HIGH_OVERRIDE_MEMORY_KIB),
        ("parallelism", parallelism, MIN_ARGON2_PARALLELISM, MAX_ARGON2_HIGH_OVERRIDE_PARALLELISM),
    ):
        if type(val) is not int or val < lo:
            raise KeybagIntegrityError(f"Invalid Argon2id {name}: {val!r}")
        if val > hi:
            raise KeybagIntegrityError(
                f"Argon2id {name}={val} exceeds hard OOM safety ceiling {hi} "
                f"(max {MAX_ARGON2_HIGH_OVERRIDE_MEMORY_KIB} KiB / t={MAX_ARGON2_HIGH_OVERRIDE_TIME_COST} / p={MAX_ARGON2_HIGH_OVERRIDE_PARALLELISM})"
            )

    if enforce_untrusted_ceilings and (
        time_cost > MAX_ARGON2_TIME_COST
        or memory_cost > MAX_ARGON2_MEMORY_KIB
        or parallelism > MAX_ARGON2_PARALLELISM
    ):
        raise KeybagIntegrityError(
            f"Untrusted Argon2id cost (memory_cost={memory_cost} KiB, time_cost={time_cost}, parallelism={parallelism}) "
            f"exceeds default ceiling ({MAX_ARGON2_MEMORY_KIB} KiB / t={MAX_ARGON2_TIME_COST} / p={MAX_ARGON2_PARALLELISM}); "
            "pass '--allow-high-kdf-cost' if restoring your own high-cost archive."
        )

    return {
        "time_cost": time_cost,
        "memory_cost": memory_cost,
        "parallelism": parallelism,
    }


def derive_argon2id_key(
    secret: bytes | str,
    salt: bytes,
    *,
    time_cost: int = DEFAULT_ARGON2_TIME_COST,
    memory_cost: int = DEFAULT_ARGON2_MEMORY_COST,
    parallelism: int = DEFAULT_ARGON2_PARALLELISM,
    hash_len: int = 32,
    enforce_untrusted_ceilings: bool = False,
    allow_high_kdf_cost: bool | None = None,
) -> bytes:
    """Derive a raw 256-bit key using Argon2id via argon2-cffi or libargon2.so.1."""
    if allow_high_kdf_cost is not None:
        enforce_untrusted_ceilings = not bool(allow_high_kdf_cost)
    max_t = MAX_ARGON2_TIME_COST if enforce_untrusted_ceilings else MAX_ARGON2_HIGH_OVERRIDE_TIME_COST
    max_m = MAX_ARGON2_MEMORY_KIB if enforce_untrusted_ceilings else MAX_ARGON2_HIGH_OVERRIDE_MEMORY_KIB
    max_p = MAX_ARGON2_PARALLELISM if enforce_untrusted_ceilings else MAX_ARGON2_HIGH_OVERRIDE_PARALLELISM
    for name, val, lo, hi in (
        ("time_cost", time_cost, MIN_ARGON2_TIME_COST, max_t),
        ("memory_cost", memory_cost, MIN_ARGON2_MEMORY_COST, max_m),
        ("parallelism", parallelism, MIN_ARGON2_PARALLELISM, max_p),
        ("hash_len", hash_len, 16, 64),
    ):
        if type(val) is not int or val < lo or val > hi:
            if (
                enforce_untrusted_ceilings
                and type(val) is int
                and val >= lo
                and name in {"time_cost", "memory_cost", "parallelism"}
                and (
                    val <= MAX_ARGON2_HIGH_OVERRIDE_MEMORY_KIB
                    if name == "memory_cost"
                    else val
                    <= (
                        MAX_ARGON2_HIGH_OVERRIDE_TIME_COST
                        if name == "time_cost"
                        else MAX_ARGON2_HIGH_OVERRIDE_PARALLELISM
                    )
                )
            ):
                raise KeybagIntegrityError(
                    f"Argon2id {name}={val!r} exceeds untrusted ceiling ({hi}); pass '--allow-high-kdf-cost' to override"
                )
            raise KeybagIntegrityError(f"Invalid Argon2id {name}: {val!r}")
    if not isinstance(salt, (bytes, bytearray)) or len(salt) < 8:
        raise KeybagIntegrityError("Invalid Argon2id salt")

    secret_bytes = secret.encode("utf-8") if isinstance(secret, str) else bytes(secret)
    salt_bytes = bytes(salt)

    try:
        from argon2.low_level import Type, hash_secret_raw

        return hash_secret_raw(
            secret=secret_bytes,
            salt=salt_bytes,
            time_cost=time_cost,
            memory_cost=memory_cost,
            parallelism=parallelism,
            hash_len=hash_len,
            type=Type.ID,
            version=19,
        )
    except ImportError:
        pass

    lib = _load_libargon2()
    if lib is None:
        raise SecretStoreDependencyError(
            "Argon2id support requires 'argon2-cffi' (pip install connpy[security]) or system libargon2.so.1"
        )

    pwd_buf = (ctypes.c_uint8 * max(1, len(secret_bytes))).from_buffer_copy(
        secret_bytes if secret_bytes else b"\x00"
    )
    salt_buf = (ctypes.c_uint8 * len(salt_bytes)).from_buffer_copy(salt_bytes)
    out_buf = (ctypes.c_uint8 * hash_len)()
    rc = lib.argon2id_hash_raw(
        ctypes.c_uint32(time_cost),
        ctypes.c_uint32(memory_cost),
        ctypes.c_uint32(parallelism),
        ctypes.byref(pwd_buf),
        ctypes.c_size_t(len(secret_bytes)),
        ctypes.byref(salt_buf),
        ctypes.c_size_t(len(salt_bytes)),
        ctypes.byref(out_buf),
        ctypes.c_size_t(hash_len),
    )
    if rc != 0:
        raise SecretStoreDependencyError(f"libargon2 argon2id_hash_raw failed with code {rc}")
    return bytes(out_buf)


def _load_libkeyutils():
    if os.name != "posix" or sys.platform == "darwin":
        return None
    for candidate in (ctypes.util.find_library("keyutils"), "libkeyutils.so.1"):
        if not candidate:
            continue
        try:
            lib = ctypes.CDLL(candidate, use_errno=True)
            for fn in ("add_key", "keyctl_search", "keyctl_read", "keyctl_set_timeout", "keyctl_unlink"):
                if not hasattr(lib, fn):
                    return None
            lib.add_key.argtypes = [
                ctypes.c_char_p,
                ctypes.c_char_p,
                ctypes.c_void_p,
                ctypes.c_size_t,
                ctypes.c_int32,
            ]
            lib.add_key.restype = ctypes.c_int32
            lib.keyctl_search.argtypes = [
                ctypes.c_int32,
                ctypes.c_char_p,
                ctypes.c_char_p,
                ctypes.c_int32,
            ]
            lib.keyctl_search.restype = ctypes.c_long
            lib.keyctl_read.argtypes = [ctypes.c_int32, ctypes.c_void_p, ctypes.c_size_t]
            lib.keyctl_read.restype = ctypes.c_long
            lib.keyctl_set_timeout.argtypes = [ctypes.c_int32, ctypes.c_uint32]
            lib.keyctl_set_timeout.restype = ctypes.c_long
            lib.keyctl_unlink.argtypes = [ctypes.c_int32, ctypes.c_int32]
            lib.keyctl_unlink.restype = ctypes.c_long
            return lib
        except OSError:
            continue
    return None


def _keyutils_desc(
    dir_hash16: str,
    keyset_public_id: str,
    *,
    vault_domain: str = "user",
) -> bytes:
    if _validate_vault_domain(vault_domain) == "server":
        return f"connpy:v2:server-dek:{dir_hash16}:{keyset_public_id}".encode("ascii")
    return f"connpy:v2:dek:{dir_hash16}:{keyset_public_id}".encode("ascii")


def _write_keyutils_dek(
    dir_hash16: str,
    keyset_public_id: str,
    payload: bytes,
    ttl_seconds: int,
    *,
    vault_domain: str = "user",
) -> bool:
    if ttl_seconds <= 0:
        return False
    lib = _load_libkeyutils()
    if lib is None:
        return False
    desc = _keyutils_desc(dir_hash16, keyset_public_id, vault_domain=vault_domain)
    buf = (ctypes.c_uint8 * len(payload)).from_buffer_copy(payload)
    for keyring_id in (KEY_SPEC_SESSION_KEYRING, KEY_SPEC_USER_SESSION_KEYRING):
        ctypes.set_errno(0)
        kid = int(lib.add_key(b"user", desc, ctypes.byref(buf), ctypes.c_size_t(len(payload)), keyring_id))
        err = ctypes.get_errno()
        if kid > 0:
            ctypes.set_errno(0)
            rc = int(lib.keyctl_set_timeout(ctypes.c_int32(kid), ctypes.c_uint32(ttl_seconds)))
            if rc != 0:
                with suppress(Exception):
                    lib.keyctl_unlink(ctypes.c_int32(kid), ctypes.c_int32(keyring_id))
                return False
            return True
        if err in (errno.ENOSYS, errno.EPERM, errno.EACCES):
            return False
    return False


def _read_keyutils_dek(
    dir_hash16: str,
    keyset_public_id: str,
    *,
    vault_domain: str = "user",
) -> bytes | None:
    lib = _load_libkeyutils()
    if lib is None:
        return None
    desc = _keyutils_desc(dir_hash16, keyset_public_id, vault_domain=vault_domain)
    for keyring_id in (KEY_SPEC_SESSION_KEYRING, KEY_SPEC_USER_SESSION_KEYRING):
        ctypes.set_errno(0)
        kid = int(lib.keyctl_search(ctypes.c_int32(keyring_id), b"user", desc, 0))
        err = ctypes.get_errno()
        if kid > 0:
            size = 4096
            out_buf = (ctypes.c_uint8 * size)()
            ctypes.set_errno(0)
            nbytes = int(lib.keyctl_read(ctypes.c_int32(kid), ctypes.byref(out_buf), ctypes.c_size_t(size)))
            if 0 < nbytes <= size:
                return bytes(out_buf[:nbytes])
            return None
        if err in (errno.ENOSYS, errno.EPERM, errno.EACCES):
            return None
    return None


def query_keyutils_remaining_ttl(
    config_dir: str,
    keyset_public_id: str,
    *,
    vault_domain: str = "user",
) -> str | None:
    """Read remaining kernel session keyring TTL string via keyctl_search + /proc/keys (0 writes)."""
    _validate_vault_domain(vault_domain)
    if not keyset_public_id:
        return None
    lib = _load_libkeyutils()
    if lib is None:
        return None
    dir_hash16 = (
        config_dir
        if (len(config_dir) == 16 and re.fullmatch(r"[0-9a-f]{16}", config_dir))
        else compute_dir_hash16(config_dir)
    )
    desc = _keyutils_desc(dir_hash16, keyset_public_id, vault_domain=vault_domain)
    for keyring_id in (KEY_SPEC_SESSION_KEYRING, KEY_SPEC_USER_SESSION_KEYRING):
        ctypes.set_errno(0)
        kid = int(lib.keyctl_search(ctypes.c_int32(keyring_id), b"user", desc, 0))
        err = ctypes.get_errno()
        if kid > 0:
            serial_hex = f"{kid & 0xFFFFFFFF:08x}"
            try:
                with open("/proc/keys", encoding="utf-8", errors="replace") as fp:
                    for line in fp:
                        parts = line.split()
                        if len(parts) >= 4 and parts[0].lower() == serial_hex:
                            ttl_col = parts[3].strip()
                            if ttl_col == "expd":
                                return None
                            return ttl_col or "cached"
                return "cached"
            except OSError:
                return "cached"
        if err in (errno.ENOSYS, errno.EPERM, errno.EACCES):
            return None
    return None


def purge_session_caches(
    config_dir: str,
    keyset_public_id: str | None = None,
    *,
    vault_domain: str = "user",
) -> int:
    """Unlink cached libkeyutils session keys for config_dir and vault_domain."""
    _validate_vault_domain(vault_domain)
    lib = _load_libkeyutils()
    if lib is None:
        return 0
    dir_hash16 = (
        config_dir
        if (len(config_dir) == 16 and re.fullmatch(r"[0-9a-f]{16}", config_dir))
        else compute_dir_hash16(config_dir)
    )
    kb_name = _keybag_filename_for_domain(vault_domain)
    ks_name = _vault_keyset_filename_for_domain(vault_domain)
    candidates: list[str] = []
    if keyset_public_id:
        candidates.append(keyset_public_id)
    else:
        for fname in (kb_name, ks_name):
            fpath = os.path.join(config_dir, fname)
            with suppress(OSError, ValueError):
                raw = _read_regular_0600_text(fpath, strict_mode=False)
                if fname == kb_name:
                    pub = json.loads(raw).get("keyset_public_id")
                else:
                    pub = raw.strip()
                if isinstance(pub, str) and pub and pub not in candidates:
                    candidates.append(pub)

    removed = 0
    for pub_id in candidates:
        desc = _keyutils_desc(dir_hash16, pub_id, vault_domain=vault_domain)
        for keyring_id in (KEY_SPEC_SESSION_KEYRING, KEY_SPEC_USER_SESSION_KEYRING):
            with suppress(OSError, ctypes.ArgumentError):
                ctypes.set_errno(0)
                kid = int(lib.keyctl_search(ctypes.c_int32(keyring_id), b"user", desc, 0))
                if (
                    kid > 0
                    and int(lib.keyctl_unlink(ctypes.c_int32(kid), ctypes.c_int32(keyring_id))) == 0
                ):
                    removed += 1
    return removed


def purge_configdir_session_caches(
    config_dir: str,
    keyset_public_id: str | None = None,
    *,
    vault_domain: str = "user",
) -> int:
    """Strictly idempotent libkeyutils session eviction helper for config_dir and vault_domain."""
    _validate_vault_domain(vault_domain)
    with suppress(OSError, ValueError):
        if vault_domain == "user":
            return purge_session_caches(config_dir, keyset_public_id)
        return purge_session_caches(config_dir, keyset_public_id, vault_domain=vault_domain)
    return 0


def delete_keyring_entry(
    account: str | None,
    *,
    service_name: str = KEYRING_SERVICE_NAME,
) -> bool:
    """Idempotently delete an OS keyring entry (missing/already-deleted entries are clean no-ops)."""
    if not account or not isinstance(account, str):
        return False
    kr = TokenStore._get_secure_keyring_backend()
    if kr is None:
        return False
    try:
        TokenStore._call_keyring_with_timeout(kr.delete_password, service_name, account)
        return True
    except (KeyError, FileNotFoundError):
        return False
    except Exception as exc:
        cls_name = type(exc).__name__
        msg = str(exc).lower()
        if (
            "delete" in cls_name.lower()
            or "notfound" in cls_name.lower()
            or "not found" in msg
            or "does not exist" in msg
        ):
            return False
        raise


def _fsync_dir(dir_path: str) -> None:
    """Best-effort fsync on a regular directory path."""
    target = os.path.abspath(dir_path)
    with suppress(OSError):
        dir_fd = os.open(target, os.O_RDONLY | getattr(os, "O_DIRECTORY", 0))
        try:
            os.fsync(dir_fd)
        finally:
            with suppress(OSError):
                os.close(dir_fd)


def _atomic_write_0600_bytes(target_path: str, data: bytes) -> None:
    if os.path.islink(target_path):
        raise KeybagIntegrityError(f"Refusing to write through symlink: {target_path}")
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
        with os.fdopen(fd, "wb") as fp:
            fp.write(data)
            fp.flush()
            os.fsync(fp.fileno())
        os.replace(tmp_path, target_path)
        with suppress(OSError):
            dir_fd = os.open(target_dir, os.O_RDONLY | getattr(os, "O_DIRECTORY", 0))
            try:
                os.fsync(dir_fd)
            finally:
                with suppress(OSError):
                    os.close(dir_fd)
    except BaseException:
        with suppress(OSError):
            os.unlink(tmp_path)
        raise


def atomic_write_0600_bytes(target_path: str, data: bytes) -> None:
    """Atomically write 0o600 bytes to target_path with symlink refusal and fsync."""
    _atomic_write_0600_bytes(target_path, data)


def read_regular_0600_text(
    path: str,
    *,
    strict_mode: bool = True,
    allow_group_read: bool = False,
    max_bytes: int = 1048576,
) -> str:
    """Read UTF-8 text from a symlink-free regular 0o600 file."""
    return _read_regular_0600_text(
        path,
        strict_mode=strict_mode,
        allow_group_read=allow_group_read,
        max_bytes=max_bytes,
    )


def seal_value_with_raw_dek(
    *,
    keyset_public_id: str,
    kid: str,
    dek: bytes,
    plaintext: str,
    owner_scope: str,
    field_type: str,
) -> str:
    """Pure cryptographic sealer binding plaintext to (owner_scope, field_type) under raw DEK."""
    if not isinstance(plaintext, str):
        raise InvalidConfigurationError("Secret plaintext must be a string")
    if len(plaintext.encode("utf-8")) > MAX_ENCRYPT_VALUE_BYTES:
        raise InvalidConfigurationError(
            f"Secret value exceeds maximum allowed size ({MAX_ENCRYPT_VALUE_BYTES} bytes)"
        )
    validate_client_aad_pair(owner_scope, field_type)
    aad = _format_aad_bytes(keyset_public_id, kid, owner_scope, field_type)
    nonce, ct, tag = _aead_encrypt_raw(dek, plaintext.encode("utf-8"), aad)
    return f"{ENC_V2_PREFIX}{kid}:{_b64u_encode(nonce)}:{_b64u_encode(ct)}:{_b64u_encode(tag)}"


def verify_token_with_raw_dek(
    *,
    keyset_public_id: str,
    deks: dict[str, bytes],
    token: str,
    owner_scope: str,
    field_type: str,
) -> str:
    """Pure cryptographic AEAD verifier/decryptor for staged migration tokens."""
    validate_client_aad_pair(owner_scope, field_type)
    parsed = parse_enc_v2_header(token)
    kid = parsed["kid"]
    dek = deks.get(kid)
    if dek is None:
        raise SecretKeyMismatchError(f"enc:v2 key ID {kid!r} not in DEK map")
    aad = _format_aad_bytes(keyset_public_id, kid, owner_scope, field_type)
    try:
        pt = _aead_decrypt_raw(dek, parsed["nonce"], parsed["ciphertext"], parsed["tag"], aad)
    except ValueError:
        raise AADOwnerMismatchError(
            f"enc:v2 envelope AAD authentication failed for ({owner_scope}, {field_type})"
        ) from None
    try:
        return pt.decode("utf-8")
    except UnicodeDecodeError:
        raise KeybagIntegrityError("Decrypted enc:v2 payload is not valid UTF-8") from None


def _read_regular_0600_text(
    path: str,
    *,
    strict_mode: bool = True,
    allow_group_read: bool = False,
    max_bytes: int = 1048576,
) -> str:
    open_flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
    try:
        fd = os.open(path, open_flags)
    except FileNotFoundError:
        raise
    except OSError as exc:
        if getattr(exc, "errno", None) == errno.ELOOP:
            raise KeybagIntegrityError(f"Refusing symlink file: {path}") from None
        raise KeybagIntegrityError(f"Cannot safely open {path}: {sanitize_log_message(str(exc))}") from None

    fd_owned = True
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise KeybagIntegrityError(f"Path is not a regular file: {path}")
        if strict_mode:
            if st.st_uid != os.getuid() and not allow_group_read:
                raise KeybagIntegrityError(f"Insecure ownership on {path}")
            bad_mask = 0o027 if allow_group_read else 0o077
            if (st.st_mode & bad_mask) != 0:
                raise KeybagIntegrityError(
                    f"Insecure permissions ({oct(st.st_mode & 0o777)}) on {path}; expected 0o600"
                )
        if st.st_size > max_bytes:
            raise KeybagIntegrityError(f"File exceeds maximum allowed size ({max_bytes} bytes): {path}")
        with os.fdopen(fd, "rb") as fp:
            fd_owned = False
            raw = fp.read(max_bytes + 1)
        if len(raw) > max_bytes:
            raise KeybagIntegrityError(f"File exceeds maximum allowed size ({max_bytes} bytes): {path}")
        return raw.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise KeybagIntegrityError(f"Invalid UTF-8 in {path}: {exc}") from None
    finally:
        if fd_owned:
            with suppress(OSError):
                os.close(fd)


class VaultFileLock:
    """Bounded-timeout, post-flock inode-verified, refcounted per-vault file lock."""

    def __init__(
        self,
        config_dir: str,
        *,
        timeout: float = DEFAULT_VAULT_LOCK_TIMEOUT_SECONDS,
        non_blocking: bool = False,
        vault_domain: Literal["user", "server"] = "user",
        lock_filename: str | None = None,
    ) -> None:
        self.config_dir = os.path.abspath(config_dir)
        self.timeout = float(timeout)
        self.non_blocking = bool(non_blocking)
        self.vault_domain = _validate_vault_domain(vault_domain)
        eff_lock_file = lock_filename or _vault_lock_filename_for_domain(self.vault_domain)
        self._lock_filename = eff_lock_file
        self._lock_key = f"{os.path.realpath(self.config_dir)}\x00{eff_lock_file}"
        self._lock_path = os.path.join(self.config_dir, eff_lock_file)
        self._entry: _VaultLockEntry | None = None
        self._fd: int | None = None
        self._reentrant = False

    def __enter__(self) -> VaultFileLock:  # noqa: PYI034
        if is_sync_pending_lock_held() or is_remote_sync_pending_lock_held():
            raise RuntimeError(
                "Leaf SyncPendingLock held: acquiring VaultFileLock or _mutation_lock is forbidden"
            )
        os.makedirs(self.config_dir, mode=0o700, exist_ok=True)
        deadline = time.monotonic() + (0.0 if self.non_blocking else max(0.0, self.timeout))
        with _VAULT_LOCK_REGISTRY_LOCK:
            entry = _VAULT_LOCK_REGISTRY.get(self._lock_key)
            if entry is None:
                entry = _VaultLockEntry(self._lock_path)
                _VAULT_LOCK_REGISTRY[self._lock_key] = entry
            entry.refcount += 1
            self._entry = entry

        tid = threading.get_ident()
        if entry.owner_tid == tid:
            entry.depth += 1
            self._reentrant = True
            _vault_lock_depth_tls.depth = int(getattr(_vault_lock_depth_tls, "depth", 0)) + 1
            return self

        acquired_thread_lock = False
        try:
            if self.non_blocking:
                acquired_thread_lock = entry.thread_lock.acquire(blocking=False)
            else:
                remaining = max(0.0, deadline - time.monotonic())
                acquired_thread_lock = entry.thread_lock.acquire(timeout=remaining)
            if not acquired_thread_lock:
                raise VaultLockBusyError(
                    f"Timed out waiting for vault lock on {self.config_dir}"
                )

            open_flags = os.O_RDWR | os.O_CREAT | getattr(os, "O_NOFOLLOW", 0)
            while True:
                fd = os.open(self._lock_path, open_flags, 0o600)
                try:
                    fst = os.fstat(fd)
                    if not stat.S_ISREG(fst.st_mode) or fst.st_uid != os.getuid():
                        raise KeybagIntegrityError(f"Unsafe .vault.lock file at {self._lock_path}")
                    if (fst.st_mode & 0o077) != 0:
                        os.fchmod(fd, 0o600)

                    while True:
                        try:
                            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                            break
                        except OSError as exc:
                            if exc.errno not in (errno.EAGAIN, errno.EACCES, errno.EWOULDBLOCK):
                                raise
                            if self.non_blocking or time.monotonic() >= deadline:
                                raise VaultLockBusyError(
                                    f"Vault lock is busy on {self.config_dir}"
                                ) from None
                            time.sleep(min(0.02, max(0.001, deadline - time.monotonic())))

                    try:
                        lst = os.lstat(self._lock_path)
                    except FileNotFoundError:
                        lst = None
                    if (
                        lst is not None
                        and not stat.S_ISLNK(lst.st_mode)
                        and stat.S_ISREG(lst.st_mode)
                        and (lst.st_dev, lst.st_ino) == (fst.st_dev, fst.st_ino)
                    ):
                        self._fd = fd
                        entry.owner_tid = tid
                        entry.depth = 1
                        _vault_lock_depth_tls.depth = int(getattr(_vault_lock_depth_tls, "depth", 0)) + 1
                        return self
                except BaseException:
                    with suppress(OSError):
                        fcntl.flock(fd, fcntl.LOCK_UN)
                    with suppress(OSError):
                        os.close(fd)
                    raise

                # Inode mismatch (raced unlink/replace): close and retry within deadline
                with suppress(OSError):
                    fcntl.flock(fd, fcntl.LOCK_UN)
                with suppress(OSError):
                    os.close(fd)
                if self.non_blocking or time.monotonic() >= deadline:
                    raise VaultLockBusyError(
                        f"Timed out re-verifying vault lock inode on {self.config_dir}"
                    )
        except BaseException:
            if acquired_thread_lock:
                entry.owner_tid = None
                entry.depth = 0
                entry.thread_lock.release()
            self._release_registry_ref()
            raise

    def _release_registry_ref(self) -> None:
        entry = self._entry
        if entry is None:
            return
        with _VAULT_LOCK_REGISTRY_LOCK:
            entry.refcount = max(0, entry.refcount - 1)
            if entry.refcount == 0 and _VAULT_LOCK_REGISTRY.get(self._lock_key) is entry:
                _VAULT_LOCK_REGISTRY.pop(self._lock_key, None)
        self._entry = None

    def __exit__(self, *_exc: object) -> None:
        entry = self._entry
        if entry is None:
            return
        try:
            if self._reentrant:
                entry.depth = max(0, entry.depth - 1)
            else:
                if self._fd is not None:
                    with suppress(OSError):
                        fcntl.flock(self._fd, fcntl.LOCK_UN)
                    with suppress(OSError):
                        os.close(self._fd)
                    self._fd = None
                entry.owner_tid = None
                entry.depth = 0
                entry.thread_lock.release()
        finally:
            try:
                cur_depth = int(getattr(_vault_lock_depth_tls, "depth", 0))
                _vault_lock_depth_tls.depth = max(0, cur_depth - 1)
            finally:
                self._release_registry_ref()


def vault_lock_held_by_current_thread() -> bool:
    """Return True conservatively if this thread currently holds ANY VaultFileLock (.vault.lock or .server.vault.lock)."""
    return int(getattr(_vault_lock_depth_tls, "depth", 0)) > 0


@contextmanager
def enter_server_recovery_write_scope(server_root: str) -> Iterator[None]:
    """Authorize controlled server recovery writes inside server_root for the current context."""
    abs_root = os.path.abspath(server_root)
    real_root = os.path.realpath(abs_root)
    cur = _server_recovery_write_scope.get()
    token = _server_recovery_write_scope.set(cur | frozenset({abs_root, real_root}))
    try:
        yield
    finally:
        _server_recovery_write_scope.reset(token)


def is_in_server_recovery_write_scope(server_root: str) -> bool:
    """Return True if the current ContextVar scope authorizes recovery writes on server_root."""
    abs_root = os.path.abspath(server_root)
    real_root = os.path.realpath(abs_root)
    scoped = _server_recovery_write_scope.get()
    return abs_root in scoped or real_root in scoped


def check_server_restore_fence_locked(server_root: str, *, recovery_mode: bool = False) -> None:
    """Fail closed with ServerRestoreFenceError if a server restore/restart fence exists."""
    if recovery_mode or is_in_server_recovery_write_scope(server_root):
        return
    abs_root = os.path.abspath(server_root)
    if os.path.lexists(os.path.join(abs_root, SERVER_RESTORE_JOURNAL_FILENAME)) or os.path.lexists(
        os.path.join(abs_root, SERVER_PRE_RESTORE_BAK_FILENAME)
    ):
        raise ServerRestoreFenceError(
            "Server restore in progress or interrupted; run 'connpy server restore-recover --resume' or '--rollback'."
        )
    if os.path.lexists(os.path.join(abs_root, SERVER_RESTART_REQUIRED_FILENAME)):
        raise ServerRestoreFenceError(
            "Server restore completed and requires restart; restart 'connpy serve' or run 'connpy server restore-recover' to clear .server_restart_required."
        )


class RegistryFileLock:
    """Bounded-timeout, post-flock inode-verified, reentrant lock for users/.registry.lock."""

    def __init__(
        self,
        users_dir: str,
        *,
        timeout: float = DEFAULT_VAULT_LOCK_TIMEOUT_SECONDS,
        non_blocking: bool = False,
    ) -> None:
        self.users_dir = os.path.abspath(users_dir)
        self.timeout = float(timeout)
        self.non_blocking = bool(non_blocking)
        self._lock_path = os.path.join(self.users_dir, ".registry.lock")
        self._lock_key = os.path.realpath(self.users_dir)
        self._entry: _VaultLockEntry | None = None
        self._fd: int | None = None
        self._reentrant = False

    def __enter__(self) -> RegistryFileLock:  # noqa: PYI034
        if is_sync_pending_lock_held() or is_remote_sync_pending_lock_held():
            raise RuntimeError(
                "Leaf SyncPendingLock held: acquiring RegistryFileLock is forbidden"
            )
        os.makedirs(self.users_dir, mode=0o700, exist_ok=True)
        self._lock_key = os.path.realpath(self.users_dir)
        deadline = time.monotonic() + (0.0 if self.non_blocking else max(0.0, self.timeout))
        with _REGISTRY_LOCK_REGISTRY_LOCK:
            entry = _REGISTRY_LOCK_REGISTRY.get(self._lock_key)
            if entry is None:
                entry = _VaultLockEntry(self._lock_path)
                _REGISTRY_LOCK_REGISTRY[self._lock_key] = entry
            entry.refcount += 1
            self._entry = entry

        tid = threading.get_ident()
        if entry.owner_tid == tid:
            entry.depth += 1
            self._reentrant = True
            return self

        acquired_thread_lock = False
        try:
            if self.non_blocking:
                acquired_thread_lock = entry.thread_lock.acquire(blocking=False)
            else:
                remaining = max(0.0, deadline - time.monotonic())
                acquired_thread_lock = entry.thread_lock.acquire(timeout=remaining)
            if not acquired_thread_lock:
                raise VaultLockBusyError(
                    f"Timed out waiting for registry lock on {self.users_dir}"
                )

            open_flags = os.O_RDWR | os.O_CREAT | getattr(os, "O_NOFOLLOW", 0)
            while True:
                fd = os.open(self._lock_path, open_flags, 0o600)
                try:
                    fst = os.fstat(fd)
                    if not stat.S_ISREG(fst.st_mode) or fst.st_uid != os.getuid():
                        raise KeybagIntegrityError(f"Unsafe .registry.lock file at {self._lock_path}")
                    if (fst.st_mode & 0o077) != 0:
                        os.fchmod(fd, 0o600)
                    while True:
                        try:
                            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                            break
                        except OSError as exc:
                            if exc.errno not in (errno.EAGAIN, errno.EACCES, errno.EWOULDBLOCK):
                                raise
                            if self.non_blocking or time.monotonic() >= deadline:
                                raise VaultLockBusyError(
                                    f"Registry lock is busy on {self.users_dir}"
                                ) from None
                            time.sleep(min(0.02, max(0.001, deadline - time.monotonic())))
                    try:
                        lst = os.lstat(self._lock_path)
                    except FileNotFoundError:
                        lst = None
                    if (
                        lst is not None
                        and not stat.S_ISLNK(lst.st_mode)
                        and stat.S_ISREG(lst.st_mode)
                        and (lst.st_dev, lst.st_ino) == (fst.st_dev, fst.st_ino)
                    ):
                        self._fd = fd
                        entry.owner_tid = tid
                        entry.depth = 1
                        return self
                except BaseException:
                    with suppress(OSError):
                        fcntl.flock(fd, fcntl.LOCK_UN)
                    with suppress(OSError):
                        os.close(fd)
                    raise
                with suppress(OSError):
                    fcntl.flock(fd, fcntl.LOCK_UN)
                with suppress(OSError):
                    os.close(fd)
                if self.non_blocking or time.monotonic() >= deadline:
                    raise VaultLockBusyError(
                        f"Timed out re-verifying registry lock inode on {self.users_dir}"
                    )
        except BaseException:
            if acquired_thread_lock:
                entry.owner_tid = None
                entry.depth = 0
                entry.thread_lock.release()
            self._release_registry_ref()
            raise

    def _release_registry_ref(self) -> None:
        entry = self._entry
        if entry is None:
            return
        with _REGISTRY_LOCK_REGISTRY_LOCK:
            entry.refcount = max(0, entry.refcount - 1)
            if entry.refcount == 0 and _REGISTRY_LOCK_REGISTRY.get(self._lock_key) is entry:
                _REGISTRY_LOCK_REGISTRY.pop(self._lock_key, None)
        self._entry = None

    def __exit__(self, *_exc: object) -> None:
        entry = self._entry
        if entry is None:
            return
        try:
            if self._reentrant:
                entry.depth = max(0, entry.depth - 1)
            else:
                if self._fd is not None:
                    with suppress(OSError):
                        fcntl.flock(self._fd, fcntl.LOCK_UN)
                    with suppress(OSError):
                        os.close(self._fd)
                    self._fd = None
                entry.owner_tid = None
                entry.depth = 0
                entry.thread_lock.release()
        finally:
            self._release_registry_ref()


def _fold_username_nfc(username: str) -> str:
    """Normalize Unicode NFC and apply casefold() for filesystem/registry equivalence checks."""
    return unicodedata.normalize("NFC", username).casefold()


def is_reserved_users_dir_name(username: str) -> bool:
    """Return True if username collides with internal users/ directory files or patterns (NFC+casefold)."""
    if not isinstance(username, str) or not username:
        return True
    if username in {".", ".."} or "/" in username or "\\" in username or "\x00" in username:
        return True
    uf = _fold_username_nfc(username)
    if uf in RESERVED_USERS_DIR_NAMES_FOLDED:
        return True
    if uf.startswith(".") or ".tmp." in uf:
        return True
    return uf.endswith((".tmp", ".bak", ".staged", ".lock"))


def validate_registry_username_security(username: Any) -> str:
    """Validate structural path/control-character safety without rejecting legacy reserved names."""
    if not isinstance(username, str) or not username:
        raise ValueError("Username cannot be empty")
    if username in {".", ".."} or "/" in username or "\\" in username or "\x00" in username:
        raise ValueError(f"Unsafe path character in username: {username!r}")
    if any(ord(ch) < 32 or ord(ch) == 127 for ch in username):
        raise ValueError(f"Unsafe control character in username: {username!r}")
    return username


def validate_registry_username_safe(username: Any, *, allow_legacy_reserved: bool = False) -> str:
    """Validate username for registry/workspace operations, quarantining reserved or non-standard names unless allowed."""
    validate_registry_username_security(username)
    if not allow_legacy_reserved:
        if is_reserved_users_dir_name(username):
            raise ValueError(
                f"Username {username!r} is reserved or conflicts with internal registry files"
            )
        if not re.fullmatch(r"[a-zA-Z0-9_-]{1,64}", username):
            raise ValueError(
                f"Username {username!r} is quarantined: must match ^[a-zA-Z0-9_-]{{1,64}}$; "
                "migrate with 'connpy server rename-legacy-user'"
            )
    return username


def is_sync_pending_lock_held() -> bool:
    """Return True if the current thread currently holds leaf SyncPendingLock."""
    return int(getattr(_sync_pending_lock_held_tls, "depth", 0)) > 0


def is_remote_sync_pending_lock_held() -> bool:
    """Return True if the current thread currently holds leaf RemoteSyncPendingLock."""
    return int(getattr(_remote_sync_pending_lock_held_tls, "depth", 0)) > 0


class SyncPendingLock:
    """Strict leaf file lock (.sync.pending.lock) guarding raw .sync.pending I/O only.

    Lock DAG order: never acquire VaultFileLock or configfile._mutation_lock while held.
    Symlink on .sync.pending.lock raises KeybagIntegrityError immediately (0 retries).
    Inode mismatch between os.lstat and os.fstat retries reopen at most once (max_reopen=1),
    raising KeybagIntegrityError fail-closed if mismatch or symlink persists.
    """

    def __init__(
        self,
        config_dir: str,
        *,
        timeout: float = DEFAULT_SYNC_PENDING_LOCK_TIMEOUT_SECONDS,
        non_blocking: bool = False,
        max_reopen: int = 1,
    ) -> None:
        self.config_dir = os.path.abspath(config_dir)
        self.timeout = float(timeout)
        self.non_blocking = bool(non_blocking)
        self.max_reopen = max(0, int(max_reopen))
        self._lock_key = os.path.realpath(self.config_dir)
        self._lock_path = os.path.join(self.config_dir, SYNC_PENDING_LOCK_FILENAME)
        self._entry: _VaultLockEntry | None = None
        self._fd: int | None = None
        self._reentrant = False

    def __enter__(self) -> SyncPendingLock:  # noqa: PYI034
        os.makedirs(self.config_dir, mode=0o700, exist_ok=True)
        if os.path.islink(self._lock_path):
            raise KeybagIntegrityError(
                f"Refusing symlink .sync.pending.lock at {self._lock_path}"
            )

        deadline = time.monotonic() + (0.0 if self.non_blocking else max(0.0, self.timeout))
        with _SYNC_PENDING_LOCK_REGISTRY_LOCK:
            entry = _SYNC_PENDING_LOCK_REGISTRY.get(self._lock_key)
            if entry is None:
                entry = _VaultLockEntry(self._lock_path)
                _SYNC_PENDING_LOCK_REGISTRY[self._lock_key] = entry
            entry.refcount += 1
            self._entry = entry

        tid = threading.get_ident()
        if entry.owner_tid == tid:
            entry.depth += 1
            self._reentrant = True
            _sync_pending_lock_held_tls.depth = (
                int(getattr(_sync_pending_lock_held_tls, "depth", 0)) + 1
            )
            return self

        acquired_thread_lock = False
        try:
            if self.non_blocking:
                acquired_thread_lock = entry.thread_lock.acquire(blocking=False)
            else:
                remaining = max(0.0, deadline - time.monotonic())
                acquired_thread_lock = entry.thread_lock.acquire(timeout=remaining)
            if not acquired_thread_lock:
                raise VaultLockBusyError(
                    f"Timed out waiting for .sync.pending.lock on {self.config_dir}"
                )

            open_flags = os.O_RDWR | os.O_CREAT | getattr(os, "O_NOFOLLOW", 0)
            reopens = 0
            while True:
                if os.path.islink(self._lock_path):
                    raise KeybagIntegrityError(
                        f"Refusing symlink .sync.pending.lock at {self._lock_path}"
                    )
                try:
                    fd = os.open(self._lock_path, open_flags, 0o600)
                except OSError as exc:
                    if exc.errno == errno.ELOOP:
                        raise KeybagIntegrityError(
                            f"Refusing symlink .sync.pending.lock at {self._lock_path}"
                        ) from None
                    raise
                try:
                    fst = os.fstat(fd)
                    if not stat.S_ISREG(fst.st_mode) or fst.st_uid != os.getuid():
                        raise KeybagIntegrityError(
                            f"Unsafe .sync.pending.lock file at {self._lock_path}"
                        )
                    if (fst.st_mode & 0o077) != 0:
                        os.fchmod(fd, 0o600)

                    while True:
                        try:
                            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                            break
                        except OSError as exc:
                            if exc.errno not in (errno.EAGAIN, errno.EACCES, errno.EWOULDBLOCK):
                                raise
                            if self.non_blocking or time.monotonic() >= deadline:
                                raise VaultLockBusyError(
                                    f".sync.pending.lock is busy on {self.config_dir}"
                                ) from None
                            time.sleep(min(0.02, max(0.001, deadline - time.monotonic())))

                    try:
                        lst = os.lstat(self._lock_path)
                    except FileNotFoundError:
                        lst = None

                    if lst is not None and stat.S_ISLNK(lst.st_mode):
                        raise KeybagIntegrityError(
                            f"Symlink replaced .sync.pending.lock at {self._lock_path}"
                        )
                    if (
                        lst is not None
                        and stat.S_ISREG(lst.st_mode)
                        and (lst.st_dev, lst.st_ino) == (fst.st_dev, fst.st_ino)
                    ):
                        self._fd = fd
                        entry.owner_tid = tid
                        entry.depth = 1
                        _sync_pending_lock_held_tls.depth = (
                            int(getattr(_sync_pending_lock_held_tls, "depth", 0)) + 1
                        )
                        return self
                except BaseException:
                    with suppress(OSError):
                        fcntl.flock(fd, fcntl.LOCK_UN)
                    with suppress(OSError):
                        os.close(fd)
                    raise

                # Inode mismatch (raced unlink/replace): close and retry at most max_reopen times
                with suppress(OSError):
                    fcntl.flock(fd, fcntl.LOCK_UN)
                with suppress(OSError):
                    os.close(fd)
                if reopens < self.max_reopen:
                    reopens += 1
                    continue
                raise KeybagIntegrityError(
                    f"Persistent .sync.pending.lock inode mismatch after {self.max_reopen} reopen(s) on {self.config_dir}"
                )
        except BaseException:
            if acquired_thread_lock:
                entry.owner_tid = None
                entry.depth = 0
                entry.thread_lock.release()
            self._release_registry_ref()
            raise

    def _release_registry_ref(self) -> None:
        entry = self._entry
        if entry is None:
            return
        with _SYNC_PENDING_LOCK_REGISTRY_LOCK:
            entry.refcount = max(0, entry.refcount - 1)
            if entry.refcount == 0 and _SYNC_PENDING_LOCK_REGISTRY.get(self._lock_key) is entry:
                _SYNC_PENDING_LOCK_REGISTRY.pop(self._lock_key, None)
        self._entry = None

    def __exit__(self, *_exc: object) -> None:
        entry = self._entry
        if entry is None:
            return
        try:
            _sync_pending_lock_held_tls.depth = max(
                0,
                int(getattr(_sync_pending_lock_held_tls, "depth", 1)) - 1,
            )
            if self._reentrant:
                entry.depth = max(0, entry.depth - 1)
            else:
                if self._fd is not None:
                    with suppress(OSError):
                        fcntl.flock(self._fd, fcntl.LOCK_UN)
                    with suppress(OSError):
                        os.close(self._fd)
                    self._fd = None
                entry.owner_tid = None
                entry.depth = 0
                entry.thread_lock.release()
        finally:
            self._release_registry_ref()


def _sync_pending_path(config_dir: str) -> str:
    return os.path.join(os.path.abspath(config_dir), SYNC_PENDING_FILENAME)


def _read_pending_marker_raw(config_dir: str) -> tuple[str | None, dict[str, Any] | None]:
    """Pure raw-I/O .sync.pending reader (safe under SyncPendingLock).

    Returns:
        (None, None) when absent,
        ("present_malformed", None) when present on disk but corrupt/symlink/invalid schema,
        (token_32hex, parsed_dict) when present and valid.
    """
    pending_path = _sync_pending_path(config_dir)
    if not os.path.lexists(pending_path):
        return None, None
    try:
        st = os.lstat(pending_path)
    except FileNotFoundError:
        return None, None
    except OSError:
        return "present_malformed", None
    if stat.S_ISLNK(st.st_mode) or not stat.S_ISREG(st.st_mode) or st.st_uid != os.getuid():
        return "present_malformed", None
    if st.st_size > 16384:
        return "present_malformed", None
    try:
        open_flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
        fd = os.open(pending_path, open_flags)
    except OSError:
        return "present_malformed", None
    fd_owned = True
    try:
        st_fd = os.fstat(fd)
        if not stat.S_ISREG(st_fd.st_mode) or st_fd.st_uid != os.getuid() or st_fd.st_size > 16384:
            return "present_malformed", None
        with os.fdopen(fd, "r", encoding="utf-8") as fp:
            fd_owned = False
            raw = fp.read(16385)
    except (OSError, UnicodeDecodeError):
        return "present_malformed", None
    finally:
        if fd_owned:
            with suppress(OSError):
                os.close(fd)
    try:
        obj = json.loads(raw)
    except ValueError:
        return "present_malformed", None
    if not isinstance(obj, dict):
        return "present_malformed", None
    tok = obj.get("token")
    if not isinstance(tok, str) or not _SYNC_PENDING_TOKEN_RE.fullmatch(tok):
        return "present_malformed", None
    return tok, obj


def _read_pending_token_raw(config_dir: str) -> str | None:
    """Return None, 'present_malformed', or 32-hex token string from raw .sync.pending."""
    tok, _obj = _read_pending_marker_raw(config_dir)
    return tok


def _write_pending_token_raw(
    config_dir: str,
    token: str,
    *,
    reason: str = "pending",
    retryable: bool = True,
    updated_at: str | None = None,
) -> str:
    """Pure raw-I/O atomic 0o600 writer for .sync.pending (safe under SyncPendingLock)."""
    if not isinstance(token, str) or not _SYNC_PENDING_TOKEN_RE.fullmatch(token):
        raise ValueError("Invalid 32-hex .sync.pending token")
    pending_path = _sync_pending_path(config_dir)
    if os.path.islink(pending_path):
        os.unlink(pending_path)
        _fsync_dir(os.path.dirname(pending_path))
    payload = {
        "token": token,
        "reason": str(reason or "pending"),
        "retryable": bool(retryable),
        "updated_at": updated_at or datetime.datetime.now(_UTC).isoformat(),
    }
    _atomic_write_0600_bytes(pending_path, json.dumps(payload, sort_keys=False).encode("utf-8"))
    return pending_path


def _unlink_pending_raw(config_dir: str) -> bool:
    """Pure raw-I/O unlinker for .sync.pending (safe under SyncPendingLock)."""
    pending_path = _sync_pending_path(config_dir)
    try:
        os.unlink(pending_path)
    except FileNotFoundError:
        return False
    _fsync_dir(os.path.dirname(pending_path))
    return True


class _BaseNamedDirFlock:
    """Bounded-timeout, post-flock inode-verified, reentrant flock helper for named dir lockfiles."""

    def __init__(
        self,
        config_dir: str,
        *,
        lock_filename: str,
        registry: dict[str, _VaultLockEntry],
        registry_lock: threading.Lock,
        timeout: float = DEFAULT_SYNC_PENDING_LOCK_TIMEOUT_SECONDS,
        non_blocking: bool = False,
        max_reopen: int = 1,
        tls_held_depth: threading.local | None = None,
        forbid_if_leaf_held: bool = False,
    ) -> None:
        self.config_dir = os.path.abspath(config_dir)
        self.lock_filename = lock_filename
        self.timeout = float(timeout)
        self.non_blocking = bool(non_blocking)
        self.max_reopen = max(0, int(max_reopen))
        self._registry = registry
        self._registry_lock = registry_lock
        self._tls_held_depth = tls_held_depth
        self._forbid_if_leaf_held = bool(forbid_if_leaf_held)
        self._lock_key = os.path.realpath(self.config_dir)
        self._lock_path = os.path.join(self.config_dir, lock_filename)
        self._entry: _VaultLockEntry | None = None
        self._fd: int | None = None
        self._reentrant = False

    def __enter__(self) -> _BaseNamedDirFlock:  # noqa: PYI034
        if self._forbid_if_leaf_held and (is_sync_pending_lock_held() or is_remote_sync_pending_lock_held()):
            raise RuntimeError(
                f"Leaf pending sync lock held: acquiring {self.lock_filename} is forbidden"
            )
        os.makedirs(self.config_dir, mode=0o700, exist_ok=True)
        if os.path.islink(self._lock_path):
            raise KeybagIntegrityError(
                f"Refusing symlink {self.lock_filename} at {self._lock_path}"
            )

        deadline = time.monotonic() + (0.0 if self.non_blocking else max(0.0, self.timeout))
        with self._registry_lock:
            entry = self._registry.get(self._lock_key)
            if entry is None:
                entry = _VaultLockEntry(self._lock_path)
                self._registry[self._lock_key] = entry
            entry.refcount += 1
            self._entry = entry

        tid = threading.get_ident()
        if entry.owner_tid == tid:
            entry.depth += 1
            self._reentrant = True
            if self._tls_held_depth is not None:
                self._tls_held_depth.depth = int(getattr(self._tls_held_depth, "depth", 0)) + 1
            return self

        acquired_thread_lock = False
        try:
            if self.non_blocking:
                acquired_thread_lock = entry.thread_lock.acquire(blocking=False)
            else:
                remaining = max(0.0, deadline - time.monotonic())
                acquired_thread_lock = entry.thread_lock.acquire(timeout=remaining)
            if not acquired_thread_lock:
                raise VaultLockBusyError(
                    f"Timed out waiting for {self.lock_filename} on {self.config_dir}"
                )

            open_flags = os.O_RDWR | os.O_CREAT | getattr(os, "O_NOFOLLOW", 0)
            reopens = 0
            while True:
                if os.path.islink(self._lock_path):
                    raise KeybagIntegrityError(
                        f"Refusing symlink {self.lock_filename} at {self._lock_path}"
                    )
                try:
                    fd = os.open(self._lock_path, open_flags, 0o600)
                except OSError as exc:
                    if exc.errno == errno.ELOOP:
                        raise KeybagIntegrityError(
                            f"Refusing symlink {self.lock_filename} at {self._lock_path}"
                        ) from None
                    raise
                try:
                    fst = os.fstat(fd)
                    if not stat.S_ISREG(fst.st_mode) or fst.st_uid != os.getuid():
                        raise KeybagIntegrityError(
                            f"Unsafe {self.lock_filename} file at {self._lock_path}"
                        )
                    if (fst.st_mode & 0o077) != 0:
                        os.fchmod(fd, 0o600)

                    while True:
                        try:
                            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                            break
                        except OSError as exc:
                            if exc.errno not in (errno.EAGAIN, errno.EACCES, errno.EWOULDBLOCK):
                                raise
                            if self.non_blocking or time.monotonic() >= deadline:
                                raise VaultLockBusyError(
                                    f"{self.lock_filename} is busy on {self.config_dir}"
                                ) from None
                            time.sleep(min(0.02, max(0.001, deadline - time.monotonic())))

                    try:
                        lst = os.lstat(self._lock_path)
                    except FileNotFoundError:
                        lst = None

                    if lst is not None and stat.S_ISLNK(lst.st_mode):
                        raise KeybagIntegrityError(
                            f"Symlink replaced {self.lock_filename} at {self._lock_path}"
                        )
                    if (
                        lst is not None
                        and stat.S_ISREG(lst.st_mode)
                        and (lst.st_dev, lst.st_ino) == (fst.st_dev, fst.st_ino)
                    ):
                        self._fd = fd
                        entry.owner_tid = tid
                        entry.depth = 1
                        if self._tls_held_depth is not None:
                            self._tls_held_depth.depth = (
                                int(getattr(self._tls_held_depth, "depth", 0)) + 1
                            )
                        return self
                except BaseException:
                    with suppress(OSError):
                        fcntl.flock(fd, fcntl.LOCK_UN)
                    with suppress(OSError):
                        os.close(fd)
                    raise

                with suppress(OSError):
                    fcntl.flock(fd, fcntl.LOCK_UN)
                with suppress(OSError):
                    os.close(fd)
                if reopens < self.max_reopen:
                    reopens += 1
                    continue
                raise KeybagIntegrityError(
                    f"Persistent {self.lock_filename} inode mismatch after {self.max_reopen} reopen(s) on {self.config_dir}"
                )
        except BaseException:
            if acquired_thread_lock:
                entry.owner_tid = None
                entry.depth = 0
                entry.thread_lock.release()
            self._release_registry_ref()
            raise

    def _release_registry_ref(self) -> None:
        entry = self._entry
        if entry is None:
            return
        with self._registry_lock:
            entry.refcount = max(0, entry.refcount - 1)
            if entry.refcount == 0 and self._registry.get(self._lock_key) is entry:
                self._registry.pop(self._lock_key, None)
        self._entry = None

    def __exit__(self, *_exc: object) -> None:
        entry = self._entry
        if entry is None:
            return
        try:
            if self._tls_held_depth is not None:
                self._tls_held_depth.depth = max(
                    0,
                    int(getattr(self._tls_held_depth, "depth", 1)) - 1,
                )
            if self._reentrant:
                entry.depth = max(0, entry.depth - 1)
            else:
                if self._fd is not None:
                    with suppress(OSError):
                        fcntl.flock(self._fd, fcntl.LOCK_UN)
                    with suppress(OSError):
                        os.close(self._fd)
                    self._fd = None
                entry.owner_tid = None
                entry.depth = 0
                entry.thread_lock.release()
        finally:
            self._release_registry_ref()


class RemoteSyncPendingLock(_BaseNamedDirFlock):
    """Strict leaf file lock (.remote_sync.pending.lock) guarding raw .remote_sync.pending I/O only."""

    def __init__(
        self,
        config_dir: str,
        *,
        timeout: float = DEFAULT_SYNC_PENDING_LOCK_TIMEOUT_SECONDS,
        non_blocking: bool = False,
        max_reopen: int = 1,
    ) -> None:
        super().__init__(
            config_dir,
            lock_filename=REMOTE_SYNC_PENDING_LOCK_FILENAME,
            registry=_REMOTE_SYNC_PENDING_LOCK_REGISTRY,
            registry_lock=_REMOTE_SYNC_PENDING_LOCK_REGISTRY_LOCK,
            timeout=timeout,
            non_blocking=non_blocking,
            max_reopen=max_reopen,
            tls_held_depth=_remote_sync_pending_lock_held_tls,
            forbid_if_leaf_held=False,
        )


class RemoteSyncUploadLock(_BaseNamedDirFlock):
    """Inter-process file lock (.remote_sync.upload.lock) serializing remote-user export + upload."""

    def __init__(
        self,
        config_dir: str,
        *,
        timeout: float = 30.0,
        non_blocking: bool = False,
        max_reopen: int = 1,
    ) -> None:
        super().__init__(
            config_dir,
            lock_filename=REMOTE_SYNC_UPLOAD_LOCK_FILENAME,
            registry=_REMOTE_SYNC_UPLOAD_LOCK_REGISTRY,
            registry_lock=_REMOTE_SYNC_UPLOAD_LOCK_REGISTRY_LOCK,
            timeout=timeout,
            non_blocking=non_blocking,
            max_reopen=max_reopen,
            tls_held_depth=None,
            forbid_if_leaf_held=True,
        )


def _remote_sync_pending_path(config_dir: str) -> str:
    return os.path.join(os.path.abspath(config_dir), REMOTE_SYNC_PENDING_FILENAME)


def _read_remote_pending_marker_raw(
    config_dir: str,
) -> tuple[int | str | None, dict[str, Any] | None]:
    """Pure raw-I/O .remote_sync.pending reader (safe under RemoteSyncPendingLock)."""
    pending_path = _remote_sync_pending_path(config_dir)
    if not os.path.lexists(pending_path):
        return None, None
    try:
        st = os.lstat(pending_path)
    except FileNotFoundError:
        return None, None
    except OSError:
        return "present_malformed", None
    if stat.S_ISLNK(st.st_mode) or not stat.S_ISREG(st.st_mode) or st.st_uid != os.getuid():
        return "present_malformed", None
    if st.st_size > 16384:
        return "present_malformed", None
    try:
        open_flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
        fd = os.open(pending_path, open_flags)
    except OSError:
        return "present_malformed", None
    fd_owned = True
    try:
        st_fd = os.fstat(fd)
        if not stat.S_ISREG(st_fd.st_mode) or st_fd.st_uid != os.getuid() or st_fd.st_size > 16384:
            return "present_malformed", None
        with os.fdopen(fd, "r", encoding="utf-8") as fp:
            fd_owned = False
            raw = fp.read(16385)
    except (OSError, UnicodeDecodeError):
        return "present_malformed", None
    finally:
        if fd_owned:
            with suppress(OSError):
                os.close(fd)
    try:
        obj = json.loads(raw)
    except ValueError:
        return "present_malformed", None
    if not isinstance(obj, dict):
        return "present_malformed", None
    seq = obj.get("seq")
    if isinstance(seq, bool) or not isinstance(seq, int) or seq < 1:
        return "present_malformed", None
    return seq, obj


def _build_remote_pending_payload(
    *,
    seq: int,
    reason: str,
    retryable: bool,
    auth_paused: bool,
) -> dict[str, Any]:
    return {
        "seq": int(seq),
        "ts": datetime.datetime.now(_UTC).isoformat(),
        "pid": os.getpid(),
        "reason": str(reason or "remote_mutation"),
        "retryable": bool(retryable),
        "auth_paused": bool(auth_paused),
    }


def _bump_remote_pending_marker_raw(
    config_dir: str,
    *,
    reason: str = "remote_mutation",
    retryable: bool = True,
    auth_paused: bool = False,
) -> int:
    """Atomically increment monotonic seq in .remote_sync.pending (safe under RemoteSyncPendingLock)."""
    pending_path = _remote_sync_pending_path(config_dir)
    if os.path.islink(pending_path):
        raise KeybagIntegrityError(f"Refusing symlink {REMOTE_SYNC_PENDING_FILENAME} at {pending_path}")
    cur_seq, _obj = _read_remote_pending_marker_raw(config_dir)
    next_seq = (cur_seq + 1) if isinstance(cur_seq, int) else 1
    payload = _build_remote_pending_payload(
        seq=next_seq,
        reason=reason,
        retryable=retryable,
        auth_paused=auth_paused,
    )
    _atomic_write_0600_bytes(pending_path, json.dumps(payload, sort_keys=False).encode("utf-8"))
    return next_seq


def _update_remote_pending_marker_raw(
    config_dir: str,
    *,
    expected_seq: int,
    reason: str,
    retryable: bool,
    auth_paused: bool = False,
) -> bool:
    """Update .remote_sync.pending metadata only if current disk seq matches expected_seq."""
    pending_path = _remote_sync_pending_path(config_dir)
    if os.path.islink(pending_path):
        raise KeybagIntegrityError(f"Refusing symlink {REMOTE_SYNC_PENDING_FILENAME} at {pending_path}")
    cur_seq, _obj = _read_remote_pending_marker_raw(config_dir)
    if cur_seq != expected_seq:
        return False
    payload = _build_remote_pending_payload(
        seq=expected_seq,
        reason=reason,
        retryable=retryable,
        auth_paused=auth_paused,
    )
    _atomic_write_0600_bytes(pending_path, json.dumps(payload, sort_keys=False).encode("utf-8"))
    return True


def _delete_remote_pending_marker_cas_raw(
    config_dir: str,
    expected_seq: int | None = None,
) -> bool:
    """CAS-delete .remote_sync.pending when expected_seq matches, or unconditionally if None."""
    pending_path = _remote_sync_pending_path(config_dir)
    if not os.path.lexists(pending_path):
        return False
    if os.path.islink(pending_path):
        if expected_seq is not None:
            raise KeybagIntegrityError(
                f"Refusing symlink {REMOTE_SYNC_PENDING_FILENAME} at {pending_path}"
            )
        try:
            os.unlink(pending_path)
        except FileNotFoundError:
            return False
        _fsync_dir(os.path.dirname(pending_path))
        return True
    if expected_seq is not None:
        cur_seq, _obj = _read_remote_pending_marker_raw(config_dir)
        if cur_seq != expected_seq:
            return False
    try:
        os.unlink(pending_path)
    except FileNotFoundError:
        return False
    _fsync_dir(os.path.dirname(pending_path))
    return True


def _assert_no_active_journals_locked(
    config_dir: str,
    *,
    allow_migrate_journal: bool = False,
    allow_server_migrate_journal: bool = False,
    allow_server_restore_fence: bool = False,
    vault_domain: str = "user",
) -> None:
    """Universal fail-closed journal gate checking domain migration/restore journals."""
    dom = _validate_vault_domain(vault_domain)
    abs_dir = os.path.abspath(config_dir)
    if dom == "server":
        if not allow_server_migrate_journal:
            srv_journal = os.path.join(abs_dir, SERVER_MIGRATE_JOURNAL_FILENAME)
            if os.path.lexists(srv_journal):
                raise InvalidConfigurationError(
                    f"Interrupted server config migration detected ({srv_journal}). "
                    "Run 'connpy server migrate --resume' or 'connpy server migrate --rollback'."
                )
        if not allow_server_restore_fence:
            check_server_restore_fence_locked(abs_dir)
        return
    restore_journal = os.path.join(abs_dir, RESTORE_JOURNAL_FILENAME)
    if os.path.lexists(restore_journal):
        raise InvalidConfigurationError(
            f"Interrupted Drive restore detected ({restore_journal}). "
            "Run 'connpy security restore-recover --resume', '--rollback', or '--abandon --yes'."
        )
    if not allow_migrate_journal:
        migrate_journal = os.path.join(abs_dir, MIGRATE_JOURNAL_FILENAME)
        if os.path.lexists(migrate_journal):
            raise InvalidConfigurationError(
                f"Interrupted vault migration detected ({migrate_journal}). "
                "Run 'connpy security migrate --resume' or 'connpy security migrate --rollback'."
            )


def sha256_or_none(path: str) -> str | None:
    """Compute SHA-256 hex digest of a regular non-symlink file, or None if absent."""
    if not os.path.lexists(path):
        return None
    st = os.lstat(path)
    if stat.S_ISLNK(st.st_mode) or not stat.S_ISREG(st.st_mode):
        raise KeybagIntegrityError(f"Expected regular non-symlink file: {path}")
    open_flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
    fd = os.open(path, open_flags)
    with os.fdopen(fd, "rb") as fp:
        return hashlib.sha256(fp.read()).hexdigest()


def _is_ignored_tree_artifact(name: str, is_dir: bool) -> bool:
    if name == "__pycache__":
        return True
    if not is_dir and name.endswith((".pyc", ".pyo")):
        return True
    return name in {".registry.lock", ".vault.lock", ".rename_from.tmp"}


def sha256_or_none_tree(dir_path: str) -> str | None:
    """Compute deterministic SHA-256 digest of a directory tree, ignoring __pycache__/ & *.pyc/*.pyo."""
    if not os.path.lexists(dir_path):
        return None
    root_st = os.lstat(dir_path)
    if stat.S_ISLNK(root_st.st_mode) or not stat.S_ISDIR(root_st.st_mode):
        raise KeybagIntegrityError(f"Expected non-symlink directory for tree hash: {dir_path}")

    entries: list[tuple[str, str, bytes]] = []

    def _walk(cur_dir: str, rel_prefix: str) -> None:
        names = sorted(os.listdir(cur_dir))
        for name in names:
            full = os.path.join(cur_dir, name)
            st = os.lstat(full)
            if stat.S_ISLNK(st.st_mode):
                raise KeybagIntegrityError(f"Symlink forbidden inside tree hash: {full}")
            is_dir = stat.S_ISDIR(st.st_mode)
            if _is_ignored_tree_artifact(name, is_dir):
                continue
            rel = f"{rel_prefix}/{name}" if rel_prefix else name
            if is_dir:
                entries.append(("D", rel, b""))
                _walk(full, rel)
            elif stat.S_ISREG(st.st_mode):
                open_flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
                fd = os.open(full, open_flags)
                with os.fdopen(fd, "rb") as fp:
                    file_sha = hashlib.sha256(fp.read()).hexdigest().encode("ascii")
                entries.append(("F", rel, file_sha))
            else:
                raise KeybagIntegrityError(f"Unsupported non-regular entry in tree: {full}")

    _walk(dir_path, "")
    h = hashlib.sha256()
    for kind, rel, val in entries:
        h.update(f"{kind}:{rel}:".encode())
        h.update(val)
        h.update(b"\n")
    return h.hexdigest()


SERVER_RESTORE_JOURNAL_STATES: frozenset[str] = frozenset({
    "staging",
    "committing",
    "post_commit_cleanup",
})
SERVER_RESTORE_ARTIFACTS: tuple[tuple[str, str, str, str, bool], ...] = (
    ("server_yaml", "server_yaml_pre_existed", "pre_server_yaml_sha256", SERVER_CONFIG_FILENAME, False),
    ("server_keybag", "server_keybag_pre_existed", "pre_server_keybag_sha256", SERVER_KEYBAG_FILENAME, False),
    ("server_keyset", "server_keyset_pre_existed", "pre_server_keyset_sha256", SERVER_VAULT_KEYSET_FILENAME, False),
    ("server_migrated", "server_migrated_pre_existed", "pre_server_migrated_sha256", SERVER_MIGRATED_FILENAME, False),
    ("users", "users_pre_existed", "pre_users_sha256", "users", True),
    ("shared_plugins", "shared_plugins_pre_existed", "pre_shared_plugins_sha256", "shared_plugins", True),
    ("certs", "certs_pre_existed", "pre_certs_sha256", "certs", True),
)


def read_server_restore_journal_strict(
    journal_path: str,
    *,
    server_root: str | None = None,
    for_rollback: bool = False,
) -> dict[str, Any]:
    """Strictly validate .server_restore.journal.json schema, pre_*_sha256 digests, and double-crash state."""
    eff_root = os.path.abspath(server_root or os.path.dirname(os.path.abspath(journal_path)))
    try:
        raw_text = _read_regular_0600_text(journal_path, strict_mode=True, max_bytes=262144)
    except FileNotFoundError:
        raise KeybagIntegrityError(f"Server restore journal not found: {journal_path}") from None
    try:
        doc = json.loads(raw_text)
    except ValueError as exc:
        raise KeybagIntegrityError(f"Corrupt server restore journal JSON: {exc}") from None
    if not isinstance(doc, dict):
        raise KeybagIntegrityError("Server restore journal root must be a JSON object")
    if type(doc.get("schema_version")) is not int or doc["schema_version"] != 1:
        raise KeybagIntegrityError(
            f"Unsupported server restore journal schema_version: {doc.get('schema_version')!r}"
        )
    state = doc.get("state")
    if state not in SERVER_RESTORE_JOURNAL_STATES:
        raise KeybagIntegrityError(f"Invalid server restore journal state: {state!r}")

    for art, existed_key, pre_sha_key, _fname, _is_dir in SERVER_RESTORE_ARTIFACTS:
        existed = doc.get(existed_key)
        if type(existed) is not bool:
            raise KeybagIntegrityError(f"Missing/invalid boolean {existed_key} in server restore journal")
        pre_sha = doc.get(pre_sha_key)
        if existed:
            if not isinstance(pre_sha, str) or not _SHA256_HEX_RE.fullmatch(pre_sha):
                raise KeybagIntegrityError(f"Missing/invalid {pre_sha_key} in server restore journal")
        elif pre_sha is not None:
            raise KeybagIntegrityError(f"Expected null {pre_sha_key} when {existed_key}=False")
        t_sha_key = f"target_{art}_sha256"
        if t_sha_key not in doc:
            raise KeybagIntegrityError(f"Missing {t_sha_key} in server restore journal")
        t_sha = doc[t_sha_key]
        if t_sha is not None and (not isinstance(t_sha, str) or not _SHA256_HEX_RE.fullmatch(t_sha)):
            raise KeybagIntegrityError(f"Invalid {t_sha_key} in server restore journal")

    if for_rollback and state == "post_commit_cleanup":
        raise InvalidConfigurationError(
            "Cannot rollback server restore after commit completed (state=post_commit_cleanup); "
            "run 'connpy server restore-recover --resume'."
        )

    if state == "post_commit_cleanup":
        return doc

    bak_dir = os.path.join(eff_root, SERVER_PRE_RESTORE_BAK_FILENAME)
    if for_rollback and state in {"staging", "committing"}:
        already_restored: dict[str, bool] = {}
        for art, existed_key, pre_sha_key, fname, is_dir in SERVER_RESTORE_ARTIFACTS:
            if not doc[existed_key]:
                already_restored[art] = False
                continue
            bak_path = os.path.join(bak_dir, fname)
            live_path = os.path.join(eff_root, fname)
            expected_sha = doc[pre_sha_key]
            hash_fn = sha256_or_none_tree if is_dir else sha256_or_none
            if os.path.lexists(bak_path):
                if hash_fn(bak_path) != expected_sha:
                    raise KeybagIntegrityError(
                        f"Server pre-restore backup digest mismatch for {fname}"
                    )
                already_restored[art] = False
            else:
                if hash_fn(live_path) != expected_sha:
                    raise KeybagIntegrityError(
                        f"Missing {SERVER_PRE_RESTORE_BAK_FILENAME}/{fname} and live {fname} does not match {pre_sha_key}"
                    )
                already_restored[art] = True
        out = dict(doc)
        out["_already_restored"] = already_restored
        return out

    return doc


def _validate_server_tar_member(member: tarfile.TarInfo) -> str:
    raw_name = member.name
    if not isinstance(raw_name, str) or not raw_name or "\x00" in raw_name:
        raise KeybagIntegrityError(f"Invalid server backup tar member name: {raw_name!r}")
    if member.issym() or member.islnk() or member.ischr() or member.isblk() or member.isfifo():
        raise KeybagIntegrityError(f"Forbidden non-regular/symlink server backup member: {raw_name!r}")
    if member.type not in (tarfile.REGTYPE, tarfile.AREGTYPE, tarfile.DIRTYPE):
        raise KeybagIntegrityError(f"Unsupported tar member type {member.type!r}: {raw_name!r}")
    norm = raw_name
    while norm.startswith("./"):
        norm = norm[2:]
    if member.isdir():
        norm = norm.rstrip("/")
    if not norm or norm == ".":
        if member.isdir():
            return "."
        raise KeybagIntegrityError("Invalid root regular file in server backup tar")
    if norm.startswith("/") or "\\" in norm:
        raise KeybagIntegrityError(f"Absolute or backslash path forbidden in server backup: {raw_name!r}")
    parts = norm.split("/")
    if any(p in ("", ".", "..") or p == "__pycache__" for p in parts):
        raise KeybagIntegrityError(f"Invalid path component in server backup: {raw_name!r}")
    if any(any(ord(c) < 32 or ord(c) == 127 for c in p) for p in parts):
        raise KeybagIntegrityError(f"Control character forbidden in server backup path: {raw_name!r}")
    top = parts[0]
    if top not in SERVER_BACKUP_TOPLEVEL_ALLOWLIST:
        raise KeybagIntegrityError(f"Non-allowlisted top-level path in server backup: {raw_name!r}")
    base = parts[-1]
    if base in SERVER_BACKUP_BLOCKED_FILENAMES or base.endswith((".pyc", ".pyo")):
        raise KeybagIntegrityError(f"Blocked runtime/cache file in server backup: {raw_name!r}")
    if member.isdir():
        if top not in {"users", "shared_plugins", "certs"}:
            raise KeybagIntegrityError(f"Directory forbidden for scalar config artifact: {raw_name!r}")
    elif top in {
        SERVER_CONFIG_FILENAME,
        SERVER_KEYBAG_FILENAME,
        SERVER_VAULT_KEYSET_FILENAME,
        SERVER_MIGRATED_FILENAME,
    } and len(parts) != 1:
        raise KeybagIntegrityError(f"Unexpected nested member under {top}: {raw_name!r}")
    if member.size < 0 or member.size > MAX_SERVER_BACKUP_TAR_BYTES:
        raise KeybagIntegrityError(f"Server backup member size exceeds cap: {raw_name!r}")
    return norm


def seal_server_backup_bundle(
    tar_bytes: bytes,
    passphrase: str,
    *,
    kdf_params: dict[str, int] | None = None,
    aad_meta: dict[str, Any] | None = None,
) -> bytes:
    """Encrypt an in-RAM <= 4 MiB server backup tar with Argon2id (MIN_SERVER_ADMIN_ARGON2_*) + AES-256-GCM."""
    if not isinstance(passphrase, str) or len(passphrase.strip()) < MIN_PASSPHRASE_STRIPPED_LEN:
        raise InvalidConfigurationError(
            f"Server backup passphrase must contain at least {MIN_PASSPHRASE_STRIPPED_LEN} non-whitespace characters"
        )
    if not isinstance(tar_bytes, (bytes, bytearray)) or len(tar_bytes) > MAX_SERVER_BACKUP_TAR_BYTES:
        raise InvalidConfigurationError(
            f"Server backup tar payload exceeds {MAX_SERVER_BACKUP_TAR_BYTES} bytes cap"
        )
    params = {
        "alg": "argon2id",
        "time_cost": int((kdf_params or {}).get("time_cost", MIN_SERVER_ADMIN_ARGON2_TIME_COST)),
        "memory_cost": int((kdf_params or {}).get("memory_cost", MIN_SERVER_ADMIN_ARGON2_MEMORY_KIB)),
        "parallelism": int((kdf_params or {}).get("parallelism", MIN_SERVER_ADMIN_ARGON2_PARALLELISM)),
    }
    validate_keybag_kdf_params(params, enforce_untrusted_ceilings=False)
    if (
        params["memory_cost"] < MIN_SERVER_ADMIN_ARGON2_MEMORY_KIB
        or params["time_cost"] < MIN_SERVER_ADMIN_ARGON2_TIME_COST
        or params["parallelism"] < MIN_SERVER_ADMIN_ARGON2_PARALLELISM
    ):
        raise InvalidConfigurationError(
            f"Server admin backup Argon2id cost below minimum floor "
            f"({MIN_SERVER_ADMIN_ARGON2_MEMORY_KIB} KiB / t={MIN_SERVER_ADMIN_ARGON2_TIME_COST} / p={MIN_SERVER_ADMIN_ARGON2_PARALLELISM})"
        )

    compressed = zlib.compress(bytes(tar_bytes), level=6)
    salt = secrets.token_bytes(16)
    kek = derive_argon2id_key(
        passphrase,
        salt,
        time_cost=params["time_cost"],
        memory_cost=params["memory_cost"],
        parallelism=params["parallelism"],
        enforce_untrusted_ceilings=False,
    )
    header_meta = dict(aad_meta or {})
    header = {
        "schema_version": 1,
        "scope": "server-admin",
        "kdf": params,
        "salt": _b64u_encode(salt),
        "meta": header_meta,
    }
    header_bytes = json.dumps(header, sort_keys=True, separators=(",", ":")).encode("utf-8")
    aad = b"connpy:server-backup:v1:" + hashlib.sha256(header_bytes).digest()
    nonce, ciphertext, tag = _aead_encrypt_raw(kek, compressed, aad)
    envelope = {
        "header": header,
        "nonce": _b64u_encode(nonce),
        "tag": _b64u_encode(tag),
        "ciphertext": _b64u_encode(ciphertext),
    }
    return SERVER_BACKUP_MAGIC + json.dumps(envelope, sort_keys=True, separators=(",", ":")).encode("utf-8")


def open_server_backup_bundle(
    bundle_bytes: bytes,
    passphrase: str,
    *,
    allow_high_kdf_cost: bool = False,
) -> tuple[dict[str, Any], list[tuple[tarfile.TarInfo, bytes]]]:
    """Decrypt and verify a server-admin backup bundle IN RAM, enforcing Argon2id ceilings & TarInfo allowlist."""
    if not isinstance(bundle_bytes, (bytes, bytearray)) or not bytes(bundle_bytes).startswith(SERVER_BACKUP_MAGIC):
        raise KeybagIntegrityError("Invalid server backup bundle header")
    if not isinstance(passphrase, str) or not passphrase:
        raise KeybagLockedError("Server backup passphrase is required")
    try:
        envelope = json.loads(bytes(bundle_bytes)[len(SERVER_BACKUP_MAGIC) :].decode("utf-8"))
    except (ValueError, UnicodeDecodeError, TypeError) as exc:
        raise KeybagIntegrityError(f"Corrupt server backup bundle JSON: {exc}") from None
    if not isinstance(envelope, dict) or not isinstance(envelope.get("header"), dict):
        raise KeybagIntegrityError("Malformed server backup bundle envelope")

    header = envelope["header"]
    if header.get("schema_version") != 1 or header.get("scope") != "server-admin":
        raise KeybagIntegrityError("Unsupported server backup schema/scope")
    kdf = validate_keybag_kdf_params(
        header.get("kdf"),
        enforce_untrusted_ceilings=not allow_high_kdf_cost,
    )
    try:
        salt = _b64u_decode(str(header["salt"]))
        nonce = _b64u_decode(str(envelope["nonce"]))
        tag = _b64u_decode(str(envelope["tag"]))
        ciphertext = _b64u_decode(str(envelope["ciphertext"]))
    except (ValueError, KeyError, TypeError) as exc:
        raise KeybagIntegrityError(f"Corrupt binary encoding in server backup bundle: {exc}") from None

    header_bytes = json.dumps(header, sort_keys=True, separators=(",", ":")).encode("utf-8")
    aad = b"connpy:server-backup:v1:" + hashlib.sha256(header_bytes).digest()
    kek = derive_argon2id_key(
        passphrase,
        salt,
        time_cost=kdf["time_cost"],
        memory_cost=kdf["memory_cost"],
        parallelism=kdf["parallelism"],
        enforce_untrusted_ceilings=not allow_high_kdf_cost,
    )
    try:
        compressed = _aead_decrypt_raw(kek, nonce, ciphertext, tag, aad)
    except (ValueError, KeyError, TypeError):
        raise KeybagLockedError("Invalid server backup passphrase or tampered ciphertext") from None

    dec = zlib.decompressobj()
    try:
        tar_bytes = dec.decompress(compressed, MAX_SERVER_BACKUP_TAR_BYTES + 1)
    except zlib.error as exc:
        raise KeybagIntegrityError(f"Corrupt compressed server backup stream: {exc}") from None
    if len(tar_bytes) > MAX_SERVER_BACKUP_TAR_BYTES or dec.unconsumed_tail:
        raise KeybagIntegrityError(
            f"Decompressed server backup exceeds {MAX_SERVER_BACKUP_TAR_BYTES} bytes cap"
        )
    tail = dec.flush()
    if len(tar_bytes) + len(tail) > MAX_SERVER_BACKUP_TAR_BYTES:
        raise KeybagIntegrityError(
            f"Decompressed server backup exceeds {MAX_SERVER_BACKUP_TAR_BYTES} bytes cap"
        )
    tar_bytes += tail

    entries: list[tuple[tarfile.TarInfo, bytes]] = []
    cumulative_bytes = 0
    with tarfile.open(fileobj=io.BytesIO(tar_bytes), mode="r:") as tf:
        for member in tf.getmembers():
            norm = _validate_server_tar_member(member)
            if norm == ".":
                continue
            member_copy = deepcopy(member)
            member_copy.name = norm
            if member.isdir():
                entries.append((member_copy, b""))
                continue
            cumulative_bytes += int(member.size)
            if cumulative_bytes > MAX_SERVER_BACKUP_TAR_BYTES:
                raise KeybagIntegrityError("Aggregate server backup tar members exceed 4 MiB ceiling")
            extracted = tf.extractfile(member)
            if extracted is None:
                raise KeybagIntegrityError(f"Failed to read server backup tar member: {norm}")
            data = extracted.read(MAX_SERVER_BACKUP_TAR_BYTES + 1)
            if len(data) > MAX_SERVER_BACKUP_TAR_BYTES:
                raise KeybagIntegrityError(f"Server backup tar member exceeds 4 MiB ceiling: {norm}")
            entries.append((member_copy, data))

    meta = dict(header.get("meta") or {}) if isinstance(header.get("meta"), dict) else {}
    return meta, entries


def file_fp(path: str) -> tuple[Any, ...]:
    """Return symlink-safe regular-file stat+sha256 fingerprint (or (False,) if absent)."""
    if not os.path.lexists(path):
        return (False,)
    st = os.lstat(path)
    if stat.S_ISLNK(st.st_mode) or not stat.S_ISREG(st.st_mode):
        raise KeybagIntegrityError(f"Expected regular non-symlink file for fingerprint: {path}")
    open_flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
    fd = os.open(path, open_flags)
    with os.fdopen(fd, "rb") as fp:
        fst = os.fstat(fp.fileno())
        digest = hashlib.sha256(fp.read()).hexdigest()
    return (
        True,
        int(fst.st_dev),
        int(fst.st_ino),
        int(fst.st_mtime_ns),
        int(fst.st_size),
        digest,
    )


def write_restore_journal_durable(journal_path: str, data: dict[str, Any]) -> None:
    """Persist .restore.journal.json durably (0o600, O_EXCL/O_NOFOLLOW tmp, fsync, replace, dir fsync)."""
    raw_bytes = json.dumps(data, indent=2, sort_keys=False).encode("utf-8")
    _atomic_write_0600_bytes(journal_path, raw_bytes)


def read_restore_journal_strict(
    journal_path: str,
    *,
    config_dir: str | None = None,
    for_rollback: bool = False,
) -> dict[str, Any]:
    """Strictly validate .restore.journal.json schema, pre-image hashes, and state-aware .bak rules.

    Note:
    - When state == "post_commit_cleanup": absent *.pre_restore.bak files are ALWAYS VALID
      (Step 3 cleanup may crash after unlinking any subset of .bak files; --resume checks live targets).
    - When for_rollback is True and state == "post_commit_cleanup": raises InvalidConfigurationError.
    - When for_rollback is True and state == "committing": validates existing .bak against pre_*_sha256,
      or allows absent .bak only as already_restored iff live file matches pre_*_sha256.
    """
    eff_dir = os.path.abspath(config_dir or os.path.dirname(os.path.abspath(journal_path)))
    try:
        raw_text = _read_regular_0600_text(journal_path, strict_mode=True, max_bytes=262144)
    except FileNotFoundError:
        raise KeybagIntegrityError(f"Restore journal not found: {journal_path}") from None
    try:
        doc = json.loads(raw_text)
    except ValueError as exc:
        raise KeybagIntegrityError(f"Corrupt restore journal JSON: {exc}") from None
    if not isinstance(doc, dict):
        raise KeybagIntegrityError("Restore journal root must be a JSON object")

    if type(doc.get("schema_version")) is not int or doc["schema_version"] != 1:
        raise KeybagIntegrityError(
            f"Unsupported restore journal schema_version: {doc.get('schema_version')!r}"
        )
    state = doc.get("state")
    if state not in RESTORE_JOURNAL_STATES:
        raise KeybagIntegrityError(f"Invalid restore journal state: {state!r}")
    branch = doc.get("branch")
    if not isinstance(branch, str) or not branch.strip():
        raise KeybagIntegrityError("Invalid restore journal branch")

    pre_existed_keys = (
        ("config", "config_pre_existed", "pre_config_sha256", "config.yaml"),
        ("keybag", "keybag_pre_existed", "pre_keybag_sha256", KEYBAG_FILENAME),
        ("keyset", "keyset_pre_existed", "pre_keyset_sha256", VAULT_KEYSET_FILENAME),
        (
            "pending_sidecar",
            "pending_sidecar_pre_existed",
            "pre_pending_sidecar_sha256",
            PORTABLE_KEYBAG_PENDING_FILENAME,
        ),
        ("osk", "osk_pre_existed", "pre_osk_sha256", ".osk"),
    )
    if type(doc.get("pre_osk_existed")) is not bool or type(doc.get("osk_pre_existed")) is not bool:
        raise KeybagIntegrityError("Missing pre_osk_existed / osk_pre_existed boolean in restore journal")
    if doc["pre_osk_existed"] is not doc["osk_pre_existed"]:
        raise KeybagIntegrityError("Mismatched pre_osk_existed vs osk_pre_existed in restore journal")

    for _art, existed_key, sha_key, _fname in pre_existed_keys:
        existed = doc.get(existed_key)
        if type(existed) is not bool:
            raise KeybagIntegrityError(f"Missing/invalid boolean {existed_key} in restore journal")
        pre_sha = doc.get(sha_key)
        if existed:
            if not isinstance(pre_sha, str) or not _SHA256_HEX_RE.fullmatch(pre_sha):
                raise KeybagIntegrityError(f"Missing/invalid 64-hex {sha_key} in restore journal")
        elif pre_sha is not None:
            raise KeybagIntegrityError(f"Expected null {sha_key} when {existed_key}=False")

    if type(doc.get("target_osk_absent")) is not bool:
        raise KeybagIntegrityError("Missing/invalid target_osk_absent in restore journal")
    t_cfg_sha = doc.get("target_config_sha256")
    if not isinstance(t_cfg_sha, str) or not _SHA256_HEX_RE.fullmatch(t_cfg_sha):
        raise KeybagIntegrityError("Missing/invalid target_config_sha256 in restore journal")
    for opt_tkey in ("target_keybag_sha256", "target_keyset_sha256", "target_pending_sidecar_sha256"):
        if opt_tkey not in doc:
            raise KeybagIntegrityError(f"Missing {opt_tkey} in restore journal")
        tval = doc[opt_tkey]
        if tval is not None and (not isinstance(tval, str) or not _SHA256_HEX_RE.fullmatch(tval)):
            raise KeybagIntegrityError(f"Invalid {opt_tkey} in restore journal")

    old_kr = doc.get("old_keyring_account")
    if old_kr is not None and (not isinstance(old_kr, str) or not old_kr.strip()):
        raise KeybagIntegrityError("Invalid old_keyring_account in restore journal")
    for kid_field in ("old_keyset_public_id", "new_keyset_public_id"):
        if kid_field not in doc:
            raise KeybagIntegrityError(f"Missing {kid_field} in restore journal")
        kval = doc[kid_field]
        if kval is not None and (not isinstance(kval, str) or not _KID_RE.fullmatch(kval)):
            raise KeybagIntegrityError(f"Invalid {kid_field} in restore journal")

    if for_rollback and state == "post_commit_cleanup":
        raise InvalidConfigurationError(
            "Cannot rollback restore after commit completed (state=post_commit_cleanup); "
            "run 'connpy security restore-recover --resume'."
        )

    if state == "post_commit_cleanup":
        # Absent *.pre_restore.bak files are ALWAYS VALID in post_commit_cleanup (Crit 1).
        return doc

    if for_rollback and state == "committing":
        already_restored: dict[str, bool] = {}
        for art, existed_key, sha_key, fname in pre_existed_keys:
            if not doc[existed_key]:
                already_restored[art] = False
                continue
            bak_path = os.path.join(eff_dir, f"{fname}.pre_restore.bak")
            live_path = os.path.join(eff_dir, fname)
            expected_sha = doc[sha_key]
            if os.path.lexists(bak_path):
                bak_sha = sha256_or_none(bak_path)
                if bak_sha != expected_sha:
                    raise KeybagIntegrityError(
                        f"Pre-restore backup SHA-256 mismatch for {fname}.pre_restore.bak"
                    )
                already_restored[art] = False
            else:
                live_sha = sha256_or_none(live_path)
                if live_sha != expected_sha:
                    raise KeybagIntegrityError(
                        f"Missing {fname}.pre_restore.bak and live {fname} does not match pre-image SHA-256"
                    )
                already_restored[art] = True
        doc = dict(doc)
        doc["_already_restored"] = already_restored

    return doc


def validate_portable_keybag_dict(
    data: Any,
    *,
    enforce_untrusted_ceilings: bool = False,
    allow_high_kdf_cost: bool | None = None,
) -> dict[str, Any]:
    """Validate a portable Zero-Knowledge keybag dict (no keyring/k8s device slots allowed)."""
    if allow_high_kdf_cost is not None:
        enforce_untrusted_ceilings = not bool(allow_high_kdf_cost)
    if not isinstance(data, dict):
        raise KeybagIntegrityError("Portable keybag root must be a JSON object")
    if type(data.get("version")) is not int or data["version"] != 2:
        raise KeybagIntegrityError(f"Unsupported portable keybag version: {data.get('version')!r}")
    if type(data.get("min_security_version")) is not int or data["min_security_version"] < 2:
        raise KeybagIntegrityError("Invalid portable keybag min_security_version")

    pub_id = data.get("keyset_public_id")
    active_kid = data.get("active_kid")
    kek_kid = data.get("kek_kid")
    if not isinstance(pub_id, str) or not _KID_RE.fullmatch(pub_id):
        raise KeybagIntegrityError("Invalid keyset_public_id in portable keybag")
    if not isinstance(active_kid, str) or not _KID_RE.fullmatch(active_kid):
        raise KeybagIntegrityError("Invalid active_kid in portable keybag")
    if kek_kid is not None and (not isinstance(kek_kid, str) or not _KID_RE.fullmatch(kek_kid)):
        raise KeybagIntegrityError("Invalid kek_kid in portable keybag")

    deks = data.get("deks")
    if not isinstance(deks, dict) or active_kid not in deks:
        raise KeybagIntegrityError("Portable keybag missing active_kid in deks")
    for kid, entry in deks.items():
        if not isinstance(kid, str) or not _KID_RE.fullmatch(kid) or not isinstance(entry, dict):
            raise KeybagIntegrityError("Invalid DEK entry in portable keybag")

    slots = data.get("slots")
    if not isinstance(slots, list) or not slots:
        raise KeybagIntegrityError("Portable keybag must contain at least one portable slot")
    for slot in slots:
        if not isinstance(slot, dict):
            raise KeybagIntegrityError("Invalid slot entry in portable keybag")
        stype = slot.get("type")
        if stype not in _PORTABLE_SLOT_TYPES:
            raise UnsupportedKeySlotError(
                f"Portable keybag contains non-portable or unsupported slot type: {stype!r}"
            )
        validate_keybag_kdf_params(
            slot.get("kdf"),
            enforce_untrusted_ceilings=enforce_untrusted_ceilings,
        )

    rev = data.get("revision")
    prev = data.get("portable_revision")
    if type(rev) is not int or rev < 1:
        raise KeybagIntegrityError("Invalid portable keybag revision")
    if type(prev) is not int or prev < 0:
        raise KeybagIntegrityError("Invalid portable keybag portable_revision")
    canary = data.get("canary")
    if not is_enc_v2_blob(canary):
        raise KeybagIntegrityError("Portable keybag missing valid enc:v2 canary")
    parse_enc_v2_header(canary)
    return deepcopy(data)


def export_portable_keybag_dict(header: dict[str, Any]) -> dict[str, Any]:
    """Strip local device slots (keyring/k8s) and validate portable ZK keybag representation."""
    portable_slots = [
        deepcopy(s)
        for s in header.get("slots", [])
        if isinstance(s, dict) and s.get("type") in _PORTABLE_SLOT_TYPES
    ]
    doc = {
        "version": int(header["version"]),
        "min_security_version": int(header["min_security_version"]),
        "keyset_public_id": header["keyset_public_id"],
        "active_kid": header["active_kid"],
        "kek_kid": header.get("kek_kid"),
        "revision": int(header["revision"]),
        "portable_revision": int(header["portable_revision"]),
        "s_pq_kem_reserved": header.get("s_pq_kem_reserved"),
        "canary": header["canary"],
        "deks": deepcopy(header["deks"]),
        "slots": portable_slots,
    }
    return validate_portable_keybag_dict(doc)


def read_portable_keybag(path: str) -> dict[str, Any]:
    """Read and validate a symlink-free 0o600 portable keybag JSON file."""
    try:
        raw_text = _read_regular_0600_text(path, strict_mode=True)
    except FileNotFoundError:
        raise KeybagIntegrityError(f"Portable keybag file not found: {path}") from None
    try:
        data = json.loads(raw_text)
    except ValueError as exc:
        raise KeybagIntegrityError(f"Corrupt portable keybag JSON at {path}: {exc}") from None
    return validate_portable_keybag_dict(data)


def write_portable_keybag_atomic(path: str, doc: dict[str, Any]) -> None:
    """Validate and atomically write a 0o600 portable keybag sidecar."""
    clean = validate_portable_keybag_dict(doc)
    _atomic_write_0600_bytes(path, json.dumps(clean, indent=2, sort_keys=False).encode("utf-8"))


class _EphemeralSecretStore:
    """Lock-free in-RAM enc:v2 keybag store for validating/decrypting untrusted portable archives."""

    def __init__(self, header: dict[str, Any], deks: dict[str, bytes]) -> None:
        self.header = deepcopy(header)
        self.keyset_public_id = str(header["keyset_public_id"])
        self.active_kid = str(header["active_kid"])
        self._deks = dict(deks)

    def decrypt(self, token: str, *, owner_scope: str, field_type: str) -> str:
        parsed = parse_enc_v2_header(token)
        kid = parsed["kid"]
        dek = self._deks.get(kid)
        if dek is None:
            raise KeybagIntegrityError(f"Ephemeral portable keybag missing DEK for kid {kid!r}")
        aad = _format_aad_bytes(self.keyset_public_id, kid, owner_scope, field_type)
        pt = _aead_decrypt_raw(dek, parsed["nonce"], parsed["ciphertext"], parsed["tag"], aad)
        return pt.decode("utf-8")


def unwrap_portable_keybag_ephemeral(
    portable_keybag: dict[str, Any],
    *,
    passphrase: str | None = None,
    recovery_key: str | None = None,
    allow_high_kdf_cost: bool = False,
) -> tuple[bytes, dict[str, bytes]]:
    """Unwrap portable keybag VMK & DEKs in RAM, enforcing untrusted (512 MiB) vs --allow-high-kdf-cost (2 GiB) caps."""
    hdr = validate_portable_keybag_dict(
        portable_keybag,
        enforce_untrusted_ceilings=not allow_high_kdf_cost,
        allow_high_kdf_cost=allow_high_kdf_cost,
    )
    if not passphrase and not recovery_key:
        raise KeybagLockedError("Passphrase or recovery key required to unwrap portable keybag")

    candidates: list[tuple[str, str]] = []
    if passphrase:
        candidates.append(("passphrase", passphrase))
    if recovery_key:
        candidates.append(("recovery", _normalize_recovery_key(recovery_key)))

    pub_id = hdr["keyset_public_id"]
    last_err: Exception | None = None
    for slot_type, secret_val in candidates:
        for slot in hdr["slots"]:
            if slot.get("type") != slot_type:
                continue
            kdf = validate_keybag_kdf_params(
                slot.get("kdf"),
                enforce_untrusted_ceilings=not allow_high_kdf_cost,
            )
            try:
                salt = _b64u_decode(str(slot["salt"]))
                kek32 = derive_argon2id_key(
                    secret_val,
                    salt,
                    time_cost=kdf["time_cost"],
                    memory_cost=kdf["memory_cost"],
                    parallelism=kdf["parallelism"],
                    enforce_untrusted_ceilings=not allow_high_kdf_cost,
                )
                slot_id = str(slot["slot_id"])
                aad = f"connpy:keybag:slot:{pub_id}:{slot_type}:{slot_id}"
                vmk = _unwrap_bytes_with_kek(kek32, slot["wrapped_vmk"], aad_str=aad)
                deks: dict[str, bytes] = {}
                for kid, entry in hdr["deks"].items():
                    deks[kid] = _unwrap_bytes_with_kek(
                        vmk,
                        entry,
                        aad_str=f"connpy:keybag:dek:{pub_id}:{kid}",
                    )
                c_parsed = parse_enc_v2_header(hdr["canary"])
                c_dek = deks.get(c_parsed["kid"])
                if c_dek is None:
                    raise KeybagIntegrityError("Canary DEK missing from portable keybag")
                c_aad = _format_aad_bytes(
                    pub_id,
                    c_parsed["kid"],
                    _INTERNAL_CANARY_SCOPE,
                    _INTERNAL_CANARY_FIELD,
                )
                c_pt = _aead_decrypt_raw(c_dek, c_parsed["nonce"], c_parsed["ciphertext"], c_parsed["tag"], c_aad)
                if c_pt != b"connpy:v2:canary":
                    raise KeybagIntegrityError("Portable keybag canary mismatch")
                return vmk, deks
            except SecretStoreDependencyError:
                raise
            except KeybagIntegrityError as exc:
                last_err = exc
            except Exception as exc:  # noqa: BLE001
                last_err = exc
    if isinstance(last_err, KeybagIntegrityError):
        raise last_err
    raise KeybagLockedError("Invalid passphrase or recovery key for portable keybag")


def build_ephemeral_secret_store_from_keybag(
    portable_keybag: dict[str, Any],
    *,
    passphrase: str | None = None,
    recovery_key: str | None = None,
    allow_high_kdf_cost: bool = False,
) -> _EphemeralSecretStore:
    """Create a lock-free ephemeral store capable of decrypting imported/transferred enc:v2 payloads."""
    _vmk, deks = unwrap_portable_keybag_ephemeral(
        portable_keybag,
        passphrase=passphrase,
        recovery_key=recovery_key,
        allow_high_kdf_cost=allow_high_kdf_cost,
    )
    return _EphemeralSecretStore(portable_keybag, deks)


def verify_live_vault_structural_coherence(config_dir: str) -> dict[str, Any]:
    """4-part secret-free structural coherence check for recovery abandon without DEK.

    Verifies:
      (a) keybag.json parses & passes full structural schema/floor/metadata checks (or clean v1);
      (b) .vault.keyset is a regular 0o600 file matching keybag.json['keyset_public_id'];
      (c) config.yaml is structurally valid, every enc:v2 kid exists in keybag.json, and 0
          RSA/plaintext secrets remain when min_security_version >= 2;
      (d) if .keybag.portable.pending.json exists, it is regular 0o600 portable keybag matching
          keyset_public_id with portable_revision >= keybag.json['portable_revision'].
    """
    eff_dir = os.path.abspath(config_dir)
    cfg_path = os.path.join(eff_dir, "config.yaml")
    kb_path = os.path.join(eff_dir, KEYBAG_FILENAME)
    ks_path = os.path.join(eff_dir, VAULT_KEYSET_FILENAME)
    sidecar_path = os.path.join(eff_dir, PORTABLE_KEYBAG_PENDING_FILENAME)

    try:
        cfg_raw = _read_regular_0600_text(cfg_path, strict_mode=True, max_bytes=16 * 1024 * 1024)
    except FileNotFoundError:
        raise KeybagIntegrityError(f"Live config.yaml missing at {cfg_path}") from None
    try:
        data = yaml.safe_load(cfg_raw)
    except yaml.YAMLError as exc:
        raise KeybagIntegrityError(f"Live config.yaml YAML parse error: {exc}") from None
    if not isinstance(data, dict) or not all(
        isinstance(data.get(sec), dict) for sec in ("config", "connections", "profiles")
    ):
        raise KeybagIntegrityError("Live config.yaml must contain config, connections, profiles mappings")

    cfg_sec = data["config"]
    raw_min = cfg_sec.get("min_security_version", 1)
    if isinstance(raw_min, bool) or not isinstance(raw_min, int) or raw_min < 1:
        raise KeybagIntegrityError(f"Invalid min_security_version in config.yaml: {raw_min!r}")

    found_v2_tokens: list[str] = []
    found_rsa = False
    found_plaintext: list[str] = []

    def _scan_secret_val(
        val: Any,
        *,
        field_label: str,
        allow_env_var: bool = False,
        allow_profile_ref: bool = True,
    ) -> None:
        nonlocal found_rsa
        if val in (None, ""):
            return
        if isinstance(val, list):
            for idx, item in enumerate(val):
                _scan_secret_val(
                    item,
                    field_label=f"{field_label}[{idx}]",
                    allow_env_var=allow_env_var,
                    allow_profile_ref=allow_profile_ref,
                )
            return
        if not isinstance(val, str):
            raise KeybagIntegrityError(f"Non-string secret entry at {field_label}")
        if allow_env_var and val.startswith("$"):
            return
        if allow_profile_ref and _is_profile_ref_token(val):
            return
        if is_rsa_blob(val):
            found_rsa = True
            return
        if is_compose_expression(val):
            tokens = _tokenize_compose_body(val.removeprefix("compose:"))
            for tok_type, tok_val in tokens:
                if tok_type == "rsa_blob":
                    found_rsa = True
                elif tok_type in ("bare_lit", "quoted_lit"):
                    if is_enc_v2_blob(tok_val):
                        found_v2_tokens.append(tok_val)
                    elif tok_val:
                        found_plaintext.append(field_label)
            return
        if is_enc_v2_blob(val):
            found_v2_tokens.append(val)
            return
        found_plaintext.append(field_label)

    def _scan_fallback(raw_fb: Any, *, prefix: str) -> None:
        if raw_fb in (None, "", []):
            return
        for item in validate_fallback_entries(raw_fb):
            if isinstance(item, str):
                _scan_secret_val(item, field_label=f"{prefix}.fallback")
            elif isinstance(item, dict):
                _scan_secret_val(item.get("password"), field_label=f"{prefix}.fallback.password")

    def _scan_entity(entry: dict[str, Any], *, prefix: str) -> None:
        _scan_secret_val(entry.get("password"), field_label=f"{prefix}.password")
        _scan_fallback(entry.get("fallback"), prefix=prefix)
        tags = entry.get("tags")
        if isinstance(tags, dict):
            for fk in ("fallback", "_fallback"):
                if fk in tags:
                    _scan_fallback(tags[fk], prefix=f"{prefix}.tags.{fk}")

    for k, v in data["connections"].items():
        if not isinstance(v, dict):
            raise KeybagIntegrityError(f"Invalid connections entry for {k!r}")
        etype = v.get("type", "connection")
        if etype == "connection":
            _scan_entity(v, prefix=f"node:{k}")
        elif etype == "folder":
            for k2, v2 in v.items():
                if k2 == "type" or not isinstance(v2, dict):
                    continue
                if v2.get("type", "connection") == "connection":
                    _scan_entity(v2, prefix=f"node:{k}/{k2}")
                elif v2.get("type") == "subfolder":
                    for k3, v3 in v2.items():
                        if k3 == "type" or not isinstance(v3, dict):
                            continue
                        if v3.get("type", "connection") == "connection":
                            _scan_entity(v3, prefix=f"node:{k}/{k2}/{k3}")

    for pname, pentry in data["profiles"].items():
        if not isinstance(pentry, dict):
            raise KeybagIntegrityError(f"Invalid profile entry {pname!r}")
        _scan_entity(pentry, prefix=f"profile:{pname}")

    ai_sec = cfg_sec.get("ai")
    if isinstance(ai_sec, dict):
        for key, field_label in (
            ("engineer_api_key", "ai.engineer.api_key"),
            ("architect_api_key", "ai.architect.api_key"),
        ):
            _scan_secret_val(
                ai_sec.get(key),
                field_label=field_label,
                allow_env_var=True,
            )
        for auth_key, field_label in (
            ("engineer_auth", "ai.engineer.api_key"),
            ("architect_auth", "ai.architect.api_key"),
        ):
            auth_cfg = ai_sec.get(auth_key)
            if isinstance(auth_cfg, dict):
                _scan_secret_val(
                    auth_cfg.get("api_key"),
                    field_label=field_label,
                    allow_env_var=True,
                )
    sso_sec = cfg_sec.get("sso")
    if isinstance(sso_sec, dict):
        providers = sso_sec.get("providers")
        if isinstance(providers, dict):
            for prov, pcfg in providers.items():
                if isinstance(pcfg, dict):
                    _scan_secret_val(
                        pcfg.get("secret"),
                        field_label=f"sso.{prov}.secret",
                        allow_env_var=True,
                        allow_profile_ref=False,
                    )

    kb_exists = os.path.lexists(kb_path)
    if not kb_exists:
        if raw_min >= 2 or found_v2_tokens:
            raise KeybagIntegrityError("enc:v2 config/tokens present without keybag.json")
        if os.path.lexists(ks_path):
            raise KeybagIntegrityError("Orphan .vault.keyset without keybag.json")
        if os.path.lexists(sidecar_path):
            raise KeybagIntegrityError("Orphan .keybag.portable.pending.json without keybag.json")
        return {
            "v2_active": False,
            "keyset_public_id": None,
            "active_kid": None,
            "has_pending_sidecar": False,
        }

    # (a) Validate keybag.json
    hdr = read_keybag_public_header(kb_path)
    pub_id = hdr["keyset_public_id"]
    declared_kids = set(hdr["deks"].keys()) | {hdr["active_kid"]}

    # (b) Validate .vault.keyset regular 0o600 matching keyset_public_id
    try:
        ks_raw = _read_regular_0600_text(ks_path, strict_mode=True, max_bytes=1024).strip()
    except FileNotFoundError:
        raise KeybagIntegrityError(f"Missing .vault.keyset at {ks_path}") from None
    if ks_raw != pub_id:
        raise KeybagIntegrityError(
            f".vault.keyset mismatch: expected {pub_id!r}, got {ks_raw!r}"
        )

    # (c) Validate config.yaml enc:v2 kids & absence of v1/plaintext secrets when min >= 2
    for tok in found_v2_tokens:
        parsed = parse_enc_v2_header(tok)
        if parsed["kid"] not in declared_kids:
            raise KeybagIntegrityError(
                f"config.yaml contains enc:v2 token for kid {parsed['kid']!r} absent from keybag.json"
            )
    if raw_min >= 2 or int(hdr["min_security_version"]) >= 2:
        if found_rsa:
            raise LegacyCiphertextRejectedError(
                "Legacy RSA ciphertext remains in live config.yaml under min_security_version >= 2"
            )
        if found_plaintext:
            raise PlaintextSecretRejectedError(
                f"Plaintext secret remains in live config.yaml at {found_plaintext[0]}"
            )

    # (d) Validate optional .keybag.portable.pending.json
    has_sidecar = os.path.lexists(sidecar_path)
    if has_sidecar:
        sidecar = read_portable_keybag(sidecar_path)
        if sidecar["keyset_public_id"] != pub_id:
            raise KeybagIntegrityError(
                "Pending portable sidecar keyset_public_id does not match keybag.json"
            )
        if int(sidecar["portable_revision"]) < int(hdr["portable_revision"]):
            raise KeybagIntegrityError(
                "Pending portable sidecar has older portable_revision than keybag.json"
            )

    return {
        "v2_active": True,
        "keyset_public_id": pub_id,
        "active_kid": hdr["active_kid"],
        "has_pending_sidecar": has_sidecar,
    }


def _sync_vault_keyset_locked(
    config_dir: str,
    keyset_public_id: str,
    *,
    allow_migrate_journal: bool = False,
    allow_server_migrate_journal: bool = False,
    vault_domain: str = "user",
) -> str:
    """Atomically write <config_dir>/<vault_keyset> (0o600) with keyset_public_id."""
    dom = _validate_vault_domain(vault_domain)
    _assert_no_active_journals_locked(
        config_dir,
        allow_migrate_journal=allow_migrate_journal,
        allow_server_migrate_journal=allow_server_migrate_journal,
        vault_domain=dom,
    )
    if not isinstance(keyset_public_id, str) or not keyset_public_id.strip():
        raise KeybagIntegrityError("Invalid keyset_public_id for vault keyset marker")
    target = os.path.join(os.path.abspath(config_dir), _vault_keyset_filename_for_domain(dom))
    _atomic_write_0600_bytes(target, (keyset_public_id.strip() + "\n").encode("utf-8"))
    return target


def read_keybag_public_header(keybag_path: str) -> dict[str, Any]:
    """Read and validate non-secret keybag.json public header without unlocking."""
    try:
        raw_text = _read_regular_0600_text(keybag_path, strict_mode=True)
    except FileNotFoundError:
        raise KeybagIntegrityError(f"Keybag file not found: {keybag_path}") from None
    try:
        data = json.loads(raw_text)
    except ValueError as exc:
        raise KeybagIntegrityError(f"Corrupt keybag JSON at {keybag_path}: {exc}") from None
    if not isinstance(data, dict):
        raise KeybagIntegrityError("keybag.json root must be a JSON object")
    if type(data.get("version")) is not int or data["version"] != 2:
        raise KeybagIntegrityError(f"Unsupported keybag version: {data.get('version')!r}")
    if type(data.get("min_security_version")) is not int or data["min_security_version"] < 2:
        raise KeybagIntegrityError("Invalid keybag min_security_version")

    pub_id = data.get("keyset_public_id")
    active_kid = data.get("active_kid")
    kek_kid = data.get("kek_kid")
    if not isinstance(pub_id, str) or not _KID_RE.fullmatch(pub_id):
        raise KeybagIntegrityError("Invalid keyset_public_id in keybag.json")
    if not isinstance(active_kid, str) or not _KID_RE.fullmatch(active_kid):
        raise KeybagIntegrityError("Invalid active_kid in keybag.json")
    if kek_kid is not None and (not isinstance(kek_kid, str) or not _KID_RE.fullmatch(kek_kid)):
        raise KeybagIntegrityError("Invalid kek_kid in keybag.json")

    deks = data.get("deks")
    if not isinstance(deks, dict) or active_kid not in deks:
        raise KeybagIntegrityError("keybag.json missing active_kid in deks")
    for kid, entry in deks.items():
        if not isinstance(kid, str) or not _KID_RE.fullmatch(kid) or not isinstance(entry, dict):
            raise KeybagIntegrityError("Invalid DEK entry in keybag.json")

    slots = data.get("slots")
    if not isinstance(slots, list) or not slots:
        raise KeybagIntegrityError("keybag.json must define at least one key slot")
    for slot in slots:
        if not isinstance(slot, dict):
            raise KeybagIntegrityError("Invalid key slot in keybag.json")
        if slot.get("type") not in _SUPPORTED_SLOT_TYPES:
            raise UnsupportedKeySlotError(f"Unsupported key slot type: {slot.get('type')!r}")

    rev = data.get("revision")
    prev = data.get("portable_revision")
    if type(rev) is not int or rev < 1:
        raise KeybagIntegrityError("Invalid keybag revision")
    if type(prev) is not int or prev < 0:
        raise KeybagIntegrityError("Invalid keybag portable_revision")
    canary = data.get("canary")
    if not is_enc_v2_blob(canary):
        raise KeybagIntegrityError("keybag.json missing valid enc:v2 canary")
    parse_enc_v2_header(canary)
    return data


def _aead_encrypt_raw(key32: bytes, plaintext: bytes, aad: bytes) -> tuple[bytes, bytes, bytes]:
    nonce = secrets.token_bytes(12)
    msg_key = HKDF(key32, 32, salt=nonce, hashmod=SHA384, context=b"connpy:enc:v2:aead")
    cipher = AES.new(msg_key, AES.MODE_GCM, nonce=nonce, mac_len=16)
    cipher.update(aad)
    ct, tag = cipher.encrypt_and_digest(plaintext)
    return nonce, ct, tag


def _aead_decrypt_raw(
    key32: bytes,
    nonce: bytes,
    ciphertext: bytes,
    tag: bytes,
    aad: bytes,
) -> bytes:
    msg_key = HKDF(key32, 32, salt=nonce, hashmod=SHA384, context=b"connpy:enc:v2:aead")
    cipher = AES.new(msg_key, AES.MODE_GCM, nonce=nonce, mac_len=16)
    cipher.update(aad)
    return cipher.decrypt_and_verify(ciphertext, tag)


def _format_aad_bytes(keyset_public_id: str, kid: str, owner_scope: str, field_type: str) -> bytes:
    return f"connpy:v2|{keyset_public_id}|{kid}|{owner_scope}|{field_type}".encode()


def _wrap_bytes_with_kek(
    kek32: bytes,
    secret_bytes: bytes,
    *,
    aad_str: str,
) -> dict[str, str]:
    nonce, ct, tag = _aead_encrypt_raw(kek32, secret_bytes, aad_str.encode("utf-8"))
    return {
        "nonce": _b64u_encode(nonce),
        "ciphertext": _b64u_encode(ct),
        "tag": _b64u_encode(tag),
    }


def _unwrap_bytes_with_kek(
    kek32: bytes,
    wrapped: dict[str, Any],
    *,
    aad_str: str,
) -> bytes:
    if not isinstance(wrapped, dict):
        raise KeybagIntegrityError("Wrapped key structure must be a dict")
    try:
        nonce = _b64u_decode(str(wrapped.get("nonce", "")))
        ct = _b64u_decode(str(wrapped.get("ciphertext", "")))
        tag = _b64u_decode(str(wrapped.get("tag", "")))
    except (ValueError, TypeError):
        raise KeybagIntegrityError("Corrupt wrapped key encoding") from None
    if len(nonce) != 12 or len(tag) != 16:
        raise KeybagIntegrityError("Invalid wrapped key nonce or tag")
    return _aead_decrypt_raw(kek32, nonce, ct, tag, aad_str.encode("utf-8"))


def _decode_raw_kek_material(raw_bytes: bytes) -> bytes:
    """Decode raw 32-byte, 64-hex, or 44-char base64 KEK material from file/secret."""
    if len(raw_bytes) == 32:
        return raw_bytes
    stripped = raw_bytes.strip()
    if len(stripped) == 32:
        return stripped
    text = stripped.decode("utf-8", errors="ignore")
    if re.fullmatch(r"[0-9a-fA-F]{64}", text):
        return bytes.fromhex(text)
    with suppress(Exception):
        dec = base64.b64decode(text, validate=True)
        if len(dec) == 32:
            return dec
    with suppress(Exception):
        dec_u = _b64u_decode(text)
        if len(dec_u) == 32:
            return dec_u
    if len(stripped) >= 16:
        return HKDF(stripped, 32, salt=b"connpy:k8s:kek:v2", hashmod=SHA384, context=b"kek")
    raise KeybagIntegrityError("K8s KEK material too short (minimum 16 bytes)")


def _normalize_recovery_key(raw: str) -> str:
    return re.sub(r"[\s-]+", "", str(raw or "")).upper()


class _K8sEscapeError(InvalidConfigurationError):
    """Internal marker subclass so K8s symlink-escape fails closed across unlock fallback."""


def validate_k8s_kek_path_containment(kpath: str, base_dir: str) -> str:
    """Resolve kpath across bounded Kubelet symlinks, rejecting any escape from base_dir fail-closed."""
    abs_base = os.path.abspath(base_dir)
    abs_kpath = os.path.abspath(kpath)
    if not os.path.isdir(abs_base):
        raise FileNotFoundError(f"K8s KEK base directory not found: {abs_base}")
    real_dir = os.path.realpath(abs_base)
    if not os.path.isdir(real_dir):
        raise FileNotFoundError(f"K8s KEK base directory not found: {real_dir}")
    try:
        if os.path.commonpath([abs_base, abs_kpath]) != abs_base or abs_kpath == abs_base:
            raise _K8sEscapeError(f"K8s KEK path outside allowed directory {abs_base}: {kpath}")
    except ValueError as exc:
        raise _K8sEscapeError(f"K8s KEK path outside allowed directory {abs_base}: {kpath}") from exc

    cur_base = abs_base
    rel = os.path.relpath(abs_kpath, abs_base)
    for part in rel.split(os.sep):
        if not part or part == ".":
            continue
        cur_base = os.path.join(cur_base, part)
        if os.path.islink(cur_base):
            step_real = os.path.realpath(cur_base)
            try:
                if os.path.commonpath([real_dir, step_real]) != real_dir:
                    raise _K8sEscapeError(
                        f"K8s KEK symlink escapes allowed directory {real_dir}: {cur_base} -> {step_real}"
                    )
            except ValueError as exc:
                raise _K8sEscapeError(
                    f"K8s KEK symlink escapes allowed directory {real_dir}: {cur_base}"
                ) from exc

    cur_path = abs_kpath
    for _ in range(16):
        if not os.path.islink(cur_path):
            break
        link_raw = os.readlink(cur_path)
        if not os.path.isabs(link_raw):
            step = os.path.dirname(cur_path)
            for part in link_raw.split(os.sep)[:-1]:
                if not part or part == ".":
                    continue
                step = os.path.realpath(os.path.join(step, part))
                try:
                    if os.path.commonpath([real_dir, step]) != real_dir:
                        raise _K8sEscapeError(
                            f"K8s KEK symlink component escapes {real_dir}: {cur_path} -> {link_raw}"
                        )
                except ValueError as exc:
                    raise _K8sEscapeError(
                        f"K8s KEK symlink component escapes {real_dir}: {cur_path}"
                    ) from exc
        next_abs = os.path.abspath(os.path.join(os.path.dirname(cur_path), link_raw))
        next_parent_real = os.path.realpath(os.path.dirname(next_abs))
        next_real = os.path.realpath(next_abs)
        try:
            if (
                os.path.commonpath([real_dir, next_parent_real]) != real_dir
                or os.path.commonpath([real_dir, next_real]) != real_dir
            ):
                raise _K8sEscapeError(
                    f"K8s KEK symlink escapes allowed directory {real_dir}: {cur_path} -> {next_abs}"
                )
        except ValueError as exc:
            raise _K8sEscapeError(
                f"K8s KEK symlink escapes allowed directory {real_dir}: {cur_path}"
            ) from exc
        cur_path = os.path.join(next_parent_real, os.path.basename(next_abs))
    else:
        raise _K8sEscapeError(f"Too many symlink levels resolving K8s KEK path: {kpath}")

    real_target = os.path.realpath(abs_kpath)
    try:
        common = os.path.commonpath([real_dir, real_target])
    except ValueError as exc:
        raise _K8sEscapeError(
            f"K8s KEK target resolves outside allowed directory {real_dir}: {kpath}"
        ) from exc
    if common != real_dir or real_target == real_dir:
        raise _K8sEscapeError(
            f"K8s KEK target escapes allowed directory {real_dir}: {kpath} -> {real_target}"
        )
    return real_target


def generate_recovery_key_string() -> str:
    """Generate a 200-bit (25-byte -> 40 base32 chars) formatted recovery key."""
    raw = secrets.token_bytes(25)
    b32 = base64.b32encode(raw).decode("ascii").rstrip("=")
    return "-".join(b32[i : i + 4] for i in range(0, len(b32), 4))


class SecretStore:
    """Manages enc:v2 envelope encryption, keybag.json multi-slot KEKs, and session caching."""

    def __init__(
        self,
        config_dir: str,
        *,
        keybag_path: str | None = None,
        config_settings_getter: Callable[[], dict[str, Any]] | None = None,
        vault_domain: Literal["user", "server"] = "user",
    ) -> None:
        self.vault_domain: Literal["user", "server"] = _validate_vault_domain(vault_domain)  # type: ignore[assignment]
        self.config_dir = os.path.abspath(config_dir)
        self.vault_keyset_filename = _vault_keyset_filename_for_domain(self.vault_domain)
        self.vault_lock_filename = _vault_lock_filename_for_domain(self.vault_domain)
        self.keybag_path = (
            os.path.abspath(keybag_path)
            if keybag_path
            else os.path.join(self.config_dir, _keybag_filename_for_domain(self.vault_domain))
        )
        self.pending_sidecar_path = os.path.join(
            self.config_dir, PORTABLE_KEYBAG_PENDING_FILENAME
        )
        self.restore_journal_path = os.path.join(
            self.config_dir, RESTORE_JOURNAL_FILENAME
        )
        self._state_lock = threading.RLock()
        self._unlocked_deks: dict[str, bytes] = {}
        self._vmk: bytes | None = None
        self._keyset_public_id: str | None = None
        self._active_kid: str | None = None
        self._kek_kid: str | None = None
        self._revision: int = 0
        self._portable_revision: int = 0
        self._portable_rekey_pending: bool = False
        self._unlock_source: str | None = None
        self._unlock_deadline_monotonic: float | None = None
        self._k8s_stat: tuple[str, str, tuple[int, int, int, int]] | tuple[str, tuple[int, int, int, int]] | None = None
        self._loaded_keybag_stat: tuple[int, int, int, int] | None = None
        self._config_settings_getter: Callable[[], dict[str, Any]] | None = config_settings_getter

    @property
    def dir_hash16(self) -> str:
        return compute_dir_hash16(self.config_dir)

    def _vault_lock(self, *, timeout: float = DEFAULT_VAULT_LOCK_TIMEOUT_SECONDS, non_blocking: bool = False) -> VaultFileLock:
        return VaultFileLock(
            self.config_dir,
            timeout=timeout,
            non_blocking=non_blocking,
            vault_domain=self.vault_domain,
        )

    def _derive_k8s_slot_kek(self, raw_kek32: bytes) -> bytes:
        """Bind server K8s KEK to (canonical_config_dir, 'server') via HKDF."""
        if self.vault_domain != "server":
            return raw_kek32
        canonical_dir = os.path.realpath(self.config_dir)
        info = f"connpy:v2:slot:s_k8s:{canonical_dir}:server".encode()
        return HKDF(raw_kek32, 32, salt=b"", hashmod=SHA384, context=info)

    def _sync_public_fields_locked(self, header: dict[str, Any]) -> None:
        self._keyset_public_id = header["keyset_public_id"]
        self._active_kid = header["active_kid"]
        self._kek_kid = header.get("kek_kid")
        self._revision = int(header["revision"])
        self._portable_revision = int(header["portable_revision"])
        self._portable_rekey_pending = bool(header.get("portable_rekey_pending", False))

    @property
    def keyset_public_id(self) -> str | None:
        with self._state_lock:
            if self._keyset_public_id is None and os.path.lexists(self.keybag_path):
                self._sync_public_fields_locked(read_keybag_public_header(self.keybag_path))
            return self._keyset_public_id

    @property
    def active_kid(self) -> str | None:
        with self._state_lock:
            if self._active_kid is None and os.path.lexists(self.keybag_path):
                self._sync_public_fields_locked(read_keybag_public_header(self.keybag_path))
            return self._active_kid

    @property
    def kek_kid(self) -> str | None:
        with self._state_lock:
            if self._kek_kid is None and os.path.lexists(self.keybag_path):
                self._sync_public_fields_locked(read_keybag_public_header(self.keybag_path))
            return self._kek_kid

    @property
    def revision(self) -> int:
        with self._state_lock:
            if self._revision == 0 and os.path.lexists(self.keybag_path):
                self._sync_public_fields_locked(read_keybag_public_header(self.keybag_path))
            return self._revision

    @property
    def portable_revision(self) -> int:
        with self._state_lock:
            if self._keyset_public_id is None and os.path.lexists(self.keybag_path):
                self._sync_public_fields_locked(read_keybag_public_header(self.keybag_path))
            return self._portable_revision

    def get_stamp(self) -> tuple[str | None, str | None, int, int]:
        hdr = read_keybag_public_header(self.keybag_path)
        with self._state_lock:
            self._sync_public_fields_locked(hdr)
        return (
            hdr["keyset_public_id"],
            hdr["active_kid"],
            int(hdr["revision"]),
            int(hdr["portable_revision"]),
        )

    def read_keybag_public_header(self) -> dict[str, Any]:
        hdr = read_keybag_public_header(self.keybag_path)
        with self._state_lock:
            self._sync_public_fields_locked(hdr)
        return hdr

    def _clear_ram_state_locked(self) -> None:
        self._unlocked_deks.clear()
        self._vmk = None
        self._unlock_source = None
        self._unlock_deadline_monotonic = None
        self._k8s_stat = None
        self._loaded_keybag_stat = None

    @staticmethod
    def _stat_tuple(path: str) -> tuple[int, int, int, int] | None:
        try:
            st = os.lstat(path)
        except OSError:
            return None
        if stat.S_ISLNK(st.st_mode) or not stat.S_ISREG(st.st_mode):
            return None
        return (int(st.st_dev), int(st.st_ino), int(st.st_mtime_ns), int(st.st_size))

    def _verify_canary_with_deks(self, header: dict[str, Any], deks: dict[str, bytes]) -> None:
        canary_tok = header["canary"]
        parsed = parse_enc_v2_header(canary_tok)
        kid = parsed["kid"]
        dek = deks.get(kid)
        if dek is None:
            raise SecretKeyMismatchError("Canary key ID missing from unlocked DEKs")
        aad = _format_aad_bytes(
            header["keyset_public_id"],
            kid,
            _INTERNAL_CANARY_SCOPE,
            _INTERNAL_CANARY_FIELD,
        )
        try:
            pt = _aead_decrypt_raw(dek, parsed["nonce"], parsed["ciphertext"], parsed["tag"], aad)
        except ValueError:
            raise KeybagIntegrityError("Keybag canary authentication failed") from None
        if pt != b"connpy:v2:canary":
            raise KeybagIntegrityError("Keybag canary plaintext mismatch")

    def _unwrap_deks_from_vmk(self, header: dict[str, Any], vmk: bytes) -> dict[str, bytes]:
        pub_id = header["keyset_public_id"]
        deks: dict[str, bytes] = {}
        for kid, wrapped in header["deks"].items():
            try:
                dek_bytes = _unwrap_bytes_with_kek(
                    vmk,
                    wrapped,
                    aad_str=f"connpy:keybag:dek:{pub_id}:{kid}",
                )
            except ValueError:
                raise KeybagIntegrityError(f"Failed to authenticate wrapped DEK {kid}") from None
            if len(dek_bytes) != 32:
                raise KeybagIntegrityError(f"Invalid unwrapped DEK length for {kid}")
            deks[kid] = dek_bytes
        self._verify_canary_with_deks(header, deks)
        return deks

    def _try_unlock_from_slot_kek(
        self,
        header: dict[str, Any],
        slot: dict[str, Any],
        kek32: bytes,
    ) -> tuple[bytes, dict[str, bytes]]:
        pub_id = header["keyset_public_id"]
        slot_id = str(slot.get("slot_id") or slot["type"])
        slot_type = str(slot["type"])
        aad_str = f"connpy:keybag:slot:{pub_id}:{slot_type}:{slot_id}"
        try:
            vmk = _unwrap_bytes_with_kek(kek32, slot["wrapped_vmk"], aad_str=aad_str)
        except ValueError:
            raise KeybagLockedError("Slot KEK authentication failed") from None
        if len(vmk) != 32:
            raise KeybagIntegrityError("Invalid unwrapped VMK length")
        deks = self._unwrap_deks_from_vmk(header, vmk)
        return vmk, deks

    def _try_libkeyutils_unlock_locked(self, header: dict[str, Any]) -> bool:
        pub_id = header["keyset_public_id"]
        raw = _read_keyutils_dek(self.dir_hash16, pub_id, vault_domain=self.vault_domain)
        if not raw:
            return False
        try:
            parsed = json.loads(raw.decode("utf-8"))
            if not isinstance(parsed, dict) or parsed.get("keyset_public_id") != pub_id:
                return False
            raw_deks = parsed.get("deks")
            if not isinstance(raw_deks, dict):
                return False
            deks = {str(k): _b64u_decode(str(v)) for k, v in raw_deks.items()}
            if header["active_kid"] not in deks:
                return False
            self._verify_canary_with_deks(header, deks)
        except Exception:  # noqa: BLE001
            return False

        self._unlocked_deks = deks
        self._vmk = None
        self._sync_public_fields_locked(header)
        self._unlock_source = "libkeyutils"
        self._k8s_stat = None
        self._loaded_keybag_stat = self._stat_tuple(self.keybag_path)
        self._unlock_deadline_monotonic = None
        return True

    @staticmethod
    def _open_verified_k8s_kek_fd(kpath: str, base_dir: str) -> tuple[int, tuple[int, int, int, int]]:
        real_target = validate_k8s_kek_path_containment(kpath, base_dir)
        open_flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
        fd = os.open(real_target, open_flags)
        try:
            st = os.fstat(fd)
            if not stat.S_ISREG(st.st_mode):
                raise InvalidConfigurationError(f"K8s KEK target is not a regular file: {kpath}")
            if (st.st_mode & 0o027) != 0:
                raise InvalidConfigurationError(f"K8s KEK target has unsafe permissions: {kpath}")
            if st.st_size <= 0 or st.st_size > 4096:
                raise InvalidConfigurationError(f"K8s KEK target has invalid size {st.st_size}: {kpath}")
            st_tup = (int(st.st_dev), int(st.st_ino), int(st.st_mtime_ns), int(st.st_size))
            return fd, st_tup
        except BaseException:
            with suppress(OSError):
                os.close(fd)
            raise

    @classmethod
    def _read_k8s_kek_bytes_and_stat(
        cls, kpath: str, base_dir: str
    ) -> tuple[bytes, tuple[int, int, int, int]]:
        fd, st_tup = cls._open_verified_k8s_kek_fd(kpath, base_dir)
        try:
            raw = os.read(fd, 4097)
        finally:
            with suppress(OSError):
                os.close(fd)
        if not raw or len(raw) > 4096:
            raise InvalidConfigurationError(f"K8s KEK target size exceeds bounds: {kpath}")
        return raw, st_tup

    @classmethod
    def _stat_k8s_kek_target(cls, kpath: str, base_dir: str) -> tuple[int, int, int, int] | None:
        try:
            fd, st_tup = cls._open_verified_k8s_kek_fd(kpath, base_dir)
        except (OSError, InvalidConfigurationError, ValueError):
            return None
        with suppress(OSError):
            os.close(fd)
        return st_tup

    def _resolve_k8s_kek_paths_with_base(self, slot: dict[str, Any]) -> list[tuple[str, str]]:
        if self.vault_domain == "server":
            srv_env_path = os.environ.get("CONNPY_SERVER_KEK_PATH", "").strip()
            if srv_env_path:
                abs_env = os.path.abspath(srv_env_path)
                parent = os.path.dirname(abs_env)
                return [(abs_env, parent), (os.path.join(parent, "kek.prev.key"), parent)]
            srv_env_dir = os.environ.get("CONNPY_SERVER_K8S_KEK_DIR", "").strip()
            kek_dir = (
                srv_env_dir
                or str(slot.get("kek_dir") or "").strip()
                or os.path.join(self.config_dir, "server_k8s_kek")
            )
            abs_dir = os.path.abspath(kek_dir)
            return [(os.path.join(abs_dir, "kek.key"), abs_dir), (os.path.join(abs_dir, "kek.prev.key"), abs_dir)]
        env_path = os.environ.get("CONNPY_KEK_PATH", "").strip()
        if env_path:
            abs_env = os.path.abspath(env_path)
            parent = os.path.dirname(abs_env)
            return [(abs_env, parent), (os.path.join(parent, "kek.prev.key"), parent)]
        env_dir = os.environ.get("CONNPY_K8S_KEK_DIR", "").strip()
        kek_dir = env_dir or str(slot.get("kek_dir") or "").strip() or os.path.join(self.config_dir, "k8s_kek")
        abs_dir = os.path.abspath(kek_dir)
        return [(os.path.join(abs_dir, "kek.key"), abs_dir), (os.path.join(abs_dir, "kek.prev.key"), abs_dir)]

    def _resolve_k8s_kek_paths(self, slot: dict[str, Any]) -> list[str]:
        return [kpath for kpath, _ in self._resolve_k8s_kek_paths_with_base(slot)]

    def _try_k8s_unlock_locked(self, header: dict[str, Any]) -> bool:
        k8s_slots = [s for s in header["slots"] if s.get("type") == "k8s"]
        for slot in k8s_slots:
            for kpath, base_dir in self._resolve_k8s_kek_paths_with_base(slot):
                if not os.path.lexists(kpath):
                    continue
                try:
                    raw, st_tup = self._read_k8s_kek_bytes_and_stat(kpath, base_dir)
                    raw_kek32 = _decode_raw_kek_material(raw)
                    kek32 = self._derive_k8s_slot_kek(raw_kek32)
                    vmk, deks = self._try_unlock_from_slot_kek(header, slot, kek32)
                except _K8sEscapeError:
                    raise
                except Exception:  # noqa: BLE001, S112
                    continue

                self._unlocked_deks = deks
                self._vmk = vmk
                self._sync_public_fields_locked(header)
                self._unlock_source = "k8s"
                self._unlock_deadline_monotonic = None
                self._k8s_stat = (kpath, base_dir, st_tup)
                self._loaded_keybag_stat = self._stat_tuple(self.keybag_path)
                return True
        return False

    def _keyring_account_for(self, keyset_public_id: str, revision: int) -> str:
        prefix = "server-keybag" if self.vault_domain == "server" else "keybag"
        return f"{prefix}://{self.dir_hash16}/{keyset_public_id}/r{int(revision)}"

    def _try_keyring_unlock_locked(self, header: dict[str, Any]) -> bool:
        kr_slots = [s for s in header["slots"] if s.get("type") == "keyring"]
        if not kr_slots:
            return False
        kr = TokenStore._get_secure_keyring_backend()
        if kr is None:
            return False

        pub_id = header["keyset_public_id"]
        for slot in kr_slots:
            rev = int(slot.get("revision") or header["revision"])
            account = str(slot.get("account") or self._keyring_account_for(pub_id, rev))
            try:
                raw_secret = TokenStore._call_keyring_with_timeout(
                    kr.get_password,
                    KEYRING_SERVICE_NAME,
                    account,
                )
            except Exception:  # noqa: BLE001, S112
                continue
            if not isinstance(raw_secret, str) or not raw_secret.strip():
                continue
            try:
                kek32 = _decode_raw_kek_material(raw_secret.strip().encode("utf-8"))
                vmk, deks = self._try_unlock_from_slot_kek(header, slot, kek32)
            except Exception:  # noqa: BLE001, S112
                continue

            self._unlocked_deks = deks
            self._vmk = vmk
            self._sync_public_fields_locked(header)
            self._unlock_source = "keyring"
            self._unlock_deadline_monotonic = None
            self._k8s_stat = None
            self._loaded_keybag_stat = self._stat_tuple(self.keybag_path)
            return True
        return False

    def revalidate_session_unlock(self) -> bool:
        """Verify cached RAM unlock against on-disk keybag fence, K8s stat, and TTL."""
        with self._state_lock:
            if not self._unlocked_deks:
                return False
            if not os.path.lexists(self.keybag_path):
                self._clear_ram_state_locked()
                return False
            cur_kb_stat = self._stat_tuple(self.keybag_path)
            if cur_kb_stat != self._loaded_keybag_stat:
                try:
                    hdr = read_keybag_public_header(self.keybag_path)
                except Exception:  # noqa: BLE001
                    self._clear_ram_state_locked()
                    return False
                if (
                    hdr["keyset_public_id"] != self._keyset_public_id
                    or hdr["active_kid"] != self._active_kid
                    or int(hdr["revision"]) != self._revision
                ):
                    self._clear_ram_state_locked()
                    return False
                self._loaded_keybag_stat = cur_kb_stat

            if self._unlock_source == "k8s":
                if self._k8s_stat is None:
                    self._clear_ram_state_locked()
                    return False
                if len(self._k8s_stat) == 3:
                    kpath, base_dir, prev_st = self._k8s_stat
                else:
                    kpath, prev_st = self._k8s_stat
                    base_dir = os.path.dirname(os.path.abspath(kpath))
                if self._stat_k8s_kek_target(kpath, base_dir) != prev_st:
                    self._clear_ram_state_locked()
                    return False

            if (
                self._unlock_deadline_monotonic is not None
                and time.monotonic() >= self._unlock_deadline_monotonic
            ):
                self._clear_ram_state_locked()
                return False

            return True

    def is_unlocked(self) -> bool:
        return self.revalidate_session_unlock()

    def copy_session_unlock_from(self, other: SecretStore) -> bool:
        """Clone validated RAM unlock session and TTL from another SecretStore in canonical lock order."""
        if self is other:
            return self.revalidate_session_unlock()
        if not isinstance(other, SecretStore):
            return False
        if not other.revalidate_session_unlock():
            return False
        if not os.path.lexists(self.keybag_path):
            return False
        try:
            self_hdr = self.read_keybag_public_header()
            other_pub = other.keyset_public_id
            other_kid = other.active_kid
            other_rev = other.revision
        except Exception:  # noqa: BLE001
            return False
        if (
            other_pub is None
            or str(self_hdr["keyset_public_id"]) != other_pub
            or str(self_hdr["active_kid"]) != other_kid
            or int(self_hdr["revision"]) != int(other_rev)
        ):
            return False

        first, second = (other, self) if id(other) < id(self) else (self, other)
        with first._state_lock, second._state_lock:
            if not other._unlocked_deks:
                return False
            if (
                other._unlock_deadline_monotonic is not None
                and time.monotonic() >= other._unlock_deadline_monotonic
            ):
                return False
            if (
                other._keyset_public_id is None
                or (self._keyset_public_id, self._active_kid, self._revision)
                != (other._keyset_public_id, other._active_kid, other._revision)
            ):
                return False
            self._unlocked_deks = dict(other._unlocked_deks)
            self._vmk = other._vmk
            self._unlock_source = other._unlock_source
            self._unlock_deadline_monotonic = other._unlock_deadline_monotonic
            self._k8s_stat = other._k8s_stat
            self._loaded_keybag_stat = other._loaded_keybag_stat
            self._keyset_public_id = other._keyset_public_id
            self._active_kid = other._active_kid
            self._kek_kid = other._kek_kid
            self._revision = other._revision
            self._portable_revision = other._portable_revision
            self._portable_rekey_pending = other._portable_rekey_pending
            return True

    def _cache_deks_to_keyutils_locked(self, ttl_seconds: int) -> bool:
        if ttl_seconds <= 0 or not self._unlocked_deks or not self._keyset_public_id:
            return False
        payload = json.dumps(
            {
                "v": 2,
                "keyset_public_id": self._keyset_public_id,
                "active_kid": self._active_kid,
                "deks": {k: _b64u_encode(v) for k, v in self._unlocked_deks.items()},
            },
            separators=(",", ":"),
        ).encode("utf-8")
        return _write_keyutils_dek(
            self.dir_hash16,
            self._keyset_public_id,
            payload,
            ttl_seconds,
            vault_domain=self.vault_domain,
        )

    def unlock_with_passphrase(
        self,
        passphrase: str,
        *,
        ttl_seconds: int | None = None,
        cache_session: bool = True,
        merge_sidecar: bool = True,
    ) -> bool:
        if not isinstance(passphrase, str) or not passphrase:
            raise KeybagLockedError("Passphrase cannot be empty")
        if merge_sidecar:
            with self._vault_lock():
                _assert_no_active_journals_locked(self.config_dir, vault_domain=self.vault_domain)
        hdr = read_keybag_public_header(self.keybag_path)
        slots = [s for s in hdr["slots"] if s.get("type") == "passphrase"]
        if not slots:
            raise KeybagLockedError("No passphrase slot configured in keybag.json")

        last_err: Exception | None = None
        matched_vmk: bytes | None = None
        matched_deks: dict[str, bytes] | None = None
        for slot in slots:
            try:
                kdf = slot.get("kdf") or {}
                salt = _b64u_decode(str(slot["salt"]))
                kek32 = derive_argon2id_key(
                    passphrase,
                    salt,
                    time_cost=int(kdf.get("time_cost", DEFAULT_ARGON2_TIME_COST)),
                    memory_cost=int(kdf.get("memory_cost", DEFAULT_ARGON2_MEMORY_COST)),
                    parallelism=int(kdf.get("parallelism", DEFAULT_ARGON2_PARALLELISM)),
                )
                matched_vmk, matched_deks = self._try_unlock_from_slot_kek(hdr, slot, kek32)
                break
            except Exception as exc:  # noqa: BLE001
                last_err = exc
        if matched_vmk is None or matched_deks is None:
            if isinstance(last_err, SecretStoreDependencyError):
                raise last_err
            raise KeybagLockedError("Invalid vault passphrase")

        cfg_dict = self._config_settings_getter() if self._config_settings_getter else {}
        eff_ttl = (
            parse_unlock_ttl(ttl_seconds)
            if ttl_seconds is not None
            else resolve_effective_unlock_ttl(cfg_dict)
        )

        def _commit_unlock_state() -> None:
            with self._state_lock:
                self._unlocked_deks = matched_deks
                self._vmk = matched_vmk
                self._sync_public_fields_locked(hdr)
                self._unlock_source = "passphrase"
                self._k8s_stat = None
                self._loaded_keybag_stat = self._stat_tuple(self.keybag_path)
                self._unlock_deadline_monotonic = (
                    time.monotonic() + eff_ttl if eff_ttl > 0 else None
                )
                if cache_session and eff_ttl > 0:
                    self._cache_deks_to_keyutils_locked(eff_ttl)

        if merge_sidecar:
            with self._vault_lock():
                _assert_no_active_journals_locked(self.config_dir, vault_domain=self.vault_domain)
                _commit_unlock_state()
                if os.path.lexists(self.pending_sidecar_path):
                    self._merge_pending_portable_sidecar_locked(matched_vmk)
        else:
            _commit_unlock_state()
        return True

    def unlock_with_recovery(
        self,
        recovery_key: str,
        *,
        ttl_seconds: int | None = None,
        cache_session: bool = False,
        merge_sidecar: bool = True,
    ) -> bool:
        norm = _normalize_recovery_key(recovery_key)
        if not norm:
            raise KeybagLockedError("Recovery key cannot be empty")
        if merge_sidecar:
            with self._vault_lock():
                _assert_no_active_journals_locked(self.config_dir, vault_domain=self.vault_domain)
        hdr = read_keybag_public_header(self.keybag_path)
        slots = [s for s in hdr["slots"] if s.get("type") == "recovery"]
        if not slots:
            raise KeybagLockedError("No recovery slot configured in keybag.json")

        matched_vmk: bytes | None = None
        matched_deks: dict[str, bytes] | None = None
        for slot in slots:
            try:
                kdf = slot.get("kdf") or {}
                salt = _b64u_decode(str(slot["salt"]))
                kek32 = derive_argon2id_key(
                    norm,
                    salt,
                    time_cost=int(kdf.get("time_cost", DEFAULT_ARGON2_TIME_COST)),
                    memory_cost=int(kdf.get("memory_cost", DEFAULT_ARGON2_MEMORY_COST)),
                    parallelism=int(kdf.get("parallelism", DEFAULT_ARGON2_PARALLELISM)),
                )
                matched_vmk, matched_deks = self._try_unlock_from_slot_kek(hdr, slot, kek32)
                break
            except SecretStoreDependencyError:
                raise
            except Exception:  # noqa: BLE001, S112
                continue
        if matched_vmk is None or matched_deks is None:
            raise KeybagLockedError("Invalid recovery key")

        cfg_dict = self._config_settings_getter() if self._config_settings_getter else {}
        eff_ttl = (
            parse_unlock_ttl(ttl_seconds)
            if ttl_seconds is not None
            else resolve_effective_unlock_ttl(cfg_dict)
        )

        def _commit_unlock_state() -> None:
            with self._state_lock:
                self._unlocked_deks = matched_deks
                self._vmk = matched_vmk
                self._sync_public_fields_locked(hdr)
                self._unlock_source = "recovery"
                self._k8s_stat = None
                self._loaded_keybag_stat = self._stat_tuple(self.keybag_path)
                self._unlock_deadline_monotonic = (
                    time.monotonic() + eff_ttl if eff_ttl > 0 else None
                )
                if cache_session and eff_ttl > 0:
                    self._cache_deks_to_keyutils_locked(eff_ttl)

        if merge_sidecar:
            with self._vault_lock():
                _assert_no_active_journals_locked(self.config_dir, vault_domain=self.vault_domain)
                _commit_unlock_state()
                if os.path.lexists(self.pending_sidecar_path):
                    self._merge_pending_portable_sidecar_locked(matched_vmk)
        else:
            _commit_unlock_state()
        return True

    def ensure_unlocked(
        self,
        *,
        interactive: bool = False,
        ttl_seconds: int | None = None,
        auto_cache: bool | None = None,
        passphrase_provider: Callable[[str], str] | None = None,
        merge_sidecar: bool = True,
        allow_keyring: bool = True,
    ) -> bool:
        """Ensure DEK is unlocked via RAM -> libkeyutils -> s_k8s -> s_keyring -> optional TTY."""
        if _is_readonly_mount(self.config_dir):
            merge_sidecar = False
        unlocked_ok = False
        if self.revalidate_session_unlock():
            unlocked_ok = True
        else:
            hdr = read_keybag_public_header(self.keybag_path)
            with self._state_lock:
                self._sync_public_fields_locked(hdr)
                unlocked_ok = bool(
                    self._try_libkeyutils_unlock_locked(hdr)
                    or self._try_k8s_unlock_locked(hdr)
                    or (allow_keyring and self._try_keyring_unlock_locked(hdr))
                )

        if not unlocked_ok and interactive:
            prompt_fn = passphrase_provider or getpass.getpass
            pw = prompt_fn("Vault passphrase: ")
            cfg_dict = self._config_settings_getter() if self._config_settings_getter else {}
            if auto_cache is None:
                auto_cache = bool(
                    cfg_dict.get("auto_cache_interactive_unlock", True)
                    if isinstance(cfg_dict, dict)
                    else True
                )
            return self.unlock_with_passphrase(
                pw,
                ttl_seconds=ttl_seconds,
                cache_session=bool(auto_cache),
                merge_sidecar=merge_sidecar,
            )

        if not unlocked_ok:
            hint_cmd = (
                "connpy security --server unlock"
                if self.vault_domain == "server"
                else "connpy security unlock"
            )
            raise KeybagLockedError(
                f"Vault is locked. Run '{hint_cmd}' or enroll K8s/keyring slot."
            )

        if merge_sidecar and os.path.lexists(self.pending_sidecar_path):
            with self._vault_lock():
                _assert_no_active_journals_locked(self.config_dir, vault_domain=self.vault_domain)
                with self._state_lock:
                    vmk = self._vmk
                if vmk is not None:
                    self._merge_pending_portable_sidecar_locked(vmk)
        return True

    def lock(self, *, local_only: bool = True, purge_all_dir: bool = True) -> None:
        """Clear RAM key state and optionally unlink domain-scoped libkeyutils session cache (local_only=False)."""
        with self._state_lock:
            pub_id = self._keyset_public_id
            self._clear_ram_state_locked()
        if not local_only:
            target_pub = None if purge_all_dir else pub_id
            if target_pub is not None or purge_all_dir:
                if self.vault_domain == "user":
                    purge_configdir_session_caches(self.config_dir, target_pub)
                else:
                    purge_configdir_session_caches(
                        self.config_dir,
                        target_pub,
                        vault_domain=self.vault_domain,
                    )

    def _merge_pending_portable_sidecar_locked(self, vmk: bytes) -> bool:
        """Merge .keybag.portable.pending.json into keybag.json under VaultFileLock."""
        _assert_no_active_journals_locked(self.config_dir, vault_domain=self.vault_domain)
        if not os.path.lexists(self.pending_sidecar_path):
            return False
        sidecar = read_portable_keybag(self.pending_sidecar_path)
        live_hdr = read_keybag_public_header(self.keybag_path)
        if sidecar["keyset_public_id"] != live_hdr["keyset_public_id"]:
            raise KeybagIntegrityError(
                "Pending portable sidecar keyset_public_id does not match live keybag.json"
            )
        if int(sidecar["portable_revision"]) < int(live_hdr["portable_revision"]):
            raise KeybagIntegrityError(
                "Pending portable sidecar has older portable_revision than live keybag.json"
            )
        sidecar_deks = self._unwrap_deks_from_vmk(sidecar, vmk)
        self._verify_canary_with_deks(sidecar, sidecar_deks)

        updated = deepcopy(live_hdr)
        local_device_slots = [
            deepcopy(s)
            for s in live_hdr.get("slots", [])
            if isinstance(s, dict) and s.get("type") not in _PORTABLE_SLOT_TYPES
        ]
        portable_slots = [deepcopy(s) for s in sidecar["slots"]]
        updated["slots"] = portable_slots + local_device_slots
        updated["deks"] = deepcopy(sidecar["deks"])
        updated["active_kid"] = sidecar["active_kid"]
        updated["canary"] = sidecar["canary"]
        updated["portable_revision"] = int(sidecar["portable_revision"])
        updated["revision"] = max(int(live_hdr["revision"]), int(sidecar["revision"])) + 1
        updated["portable_rekey_pending"] = False
        self._commit_updated_keybag_locked(updated)

        with suppress(FileNotFoundError):
            os.unlink(self.pending_sidecar_path)
        _fsync_dir(self.config_dir)

        with self._state_lock:
            self._unlocked_deks = sidecar_deks
            self._sync_public_fields_locked(updated)
            self._loaded_keybag_stat = self._stat_tuple(self.keybag_path)
        return True

    def reload_metadata_unlocked(self) -> dict[str, Any]:
        """Re-read non-secret keybag metadata under VaultFileLock after checking journals."""
        with self._vault_lock():
            _assert_no_active_journals_locked(self.config_dir, vault_domain=self.vault_domain)
            hdr = read_keybag_public_header(self.keybag_path)
            with self._state_lock:
                self._sync_public_fields_locked(hdr)
                self._loaded_keybag_stat = self._stat_tuple(self.keybag_path)
            return hdr

    def export_portable_keybag(self) -> dict[str, Any]:
        """Export zero-knowledge portable keybag stripped of keyring/k8s device slots."""
        hdr = read_keybag_public_header(self.keybag_path)
        return export_portable_keybag_dict(hdr)

    def encrypt(self, plaintext: str, *, owner_scope: str, field_type: str) -> str:
        """Seal plaintext into an enc:v2 envelope bound to (owner_scope, field_type)."""
        if not isinstance(plaintext, str):
            raise InvalidConfigurationError("Secret plaintext must be a string")
        if len(plaintext.encode("utf-8")) > MAX_ENCRYPT_VALUE_BYTES:
            raise InvalidConfigurationError(
                f"Secret value exceeds maximum allowed size ({MAX_ENCRYPT_VALUE_BYTES} bytes)"
            )
        validate_client_aad_pair(owner_scope, field_type)
        self.ensure_unlocked(interactive=False)

        with self._state_lock:
            if not self._unlocked_deks or not self._active_kid or not self._keyset_public_id:
                raise KeybagLockedError("Vault is locked")
            kid = self._active_kid
            pub_id = self._keyset_public_id
            dek = self._unlocked_deks[kid]

        aad = _format_aad_bytes(pub_id, kid, owner_scope, field_type)
        nonce, ct, tag = _aead_encrypt_raw(dek, plaintext.encode("utf-8"), aad)
        return f"{ENC_V2_PREFIX}{kid}:{_b64u_encode(nonce)}:{_b64u_encode(ct)}:{_b64u_encode(tag)}"

    def decrypt(
        self,
        token: Any,
        *,
        owner_scope: str,
        field_type: str,
        merge_sidecar: bool = True,
    ) -> str:
        """Decrypt and AEAD-verify an enc:v2 token against (owner_scope, field_type)."""
        if is_rsa_blob(token):
            raise LegacyCiphertextRejectedError(
                "Legacy RSA ciphertext is rejected under enc:v2 security policy"
            )
        if not is_enc_v2_blob(token):
            raise PlaintextSecretRejectedError(
                "Expected enc:v2 encrypted secret envelope, got unencrypted value"
            )
        validate_client_aad_pair(owner_scope, field_type)
        parsed = parse_enc_v2_header(token)
        hdr = self.read_keybag_public_header()
        kid = parsed["kid"]
        if kid not in hdr["deks"]:
            raise SecretKeyMismatchError(f"enc:v2 key ID {kid!r} does not belong to active keybag")

        self.ensure_unlocked(interactive=False, merge_sidecar=merge_sidecar)
        with self._state_lock:
            dek = self._unlocked_deks.get(kid)
            pub_id = self._keyset_public_id or hdr["keyset_public_id"]
        if dek is None:
            raise SecretKeyMismatchError(f"Unlocked DEK not found for key ID {kid!r}")

        aad = _format_aad_bytes(pub_id, kid, owner_scope, field_type)
        try:
            pt = _aead_decrypt_raw(dek, parsed["nonce"], parsed["ciphertext"], parsed["tag"], aad)
        except ValueError:
            raise AADOwnerMismatchError(
                f"enc:v2 envelope AAD authentication failed for ({owner_scope}, {field_type})"
            ) from None
        try:
            return pt.decode("utf-8")
        except UnicodeDecodeError:
            raise KeybagIntegrityError("Decrypted enc:v2 payload is not valid UTF-8") from None

    def verify_envelope(
        self,
        token: Any,
        *,
        owner_scope: str,
        field_type: str,
        check_active_kid: bool = False,
    ) -> dict[str, Any]:
        """Verify an enc:v2 token authenticates cleanly under (owner_scope, field_type)."""
        self.decrypt(token, owner_scope=owner_scope, field_type=field_type, merge_sidecar=False)
        parsed = parse_enc_v2_header(token)
        if check_active_kid and parsed["kid"] != self.active_kid:
            raise ActiveKeyMismatchError(
                f"Envelope key ID {parsed['kid']!r} does not match active_kid {self.active_kid!r}"
            )
        return parsed

    def check_vault_keyset_consistency(self) -> dict[str, Any]:
        """Compare keybag keyset_public_id against domain vault keyset marker."""
        hdr = read_keybag_public_header(self.keybag_path)
        expected = hdr["keyset_public_id"]
        keyset_path = os.path.join(self.config_dir, self.vault_keyset_filename)
        if not os.path.lexists(keyset_path):
            return {"consistent": False, "reason": "missing", "expected": expected, "actual": None}
        try:
            raw = _read_regular_0600_text(keyset_path, strict_mode=True, max_bytes=1024).strip()
        except Exception as exc:  # noqa: BLE001
            return {"consistent": False, "reason": f"invalid: {exc}", "expected": expected, "actual": None}
        return {
            "consistent": (raw == expected),
            "reason": "ok" if raw == expected else "mismatch",
            "expected": expected,
            "actual": raw,
        }

    def sync_vault_keyset_locked(
        self,
        *,
        allow_migrate_journal: bool = False,
        allow_server_migrate_journal: bool = False,
    ) -> str:
        """Self-repair domain vault keyset marker from keybag under VaultFileLock."""
        _assert_no_active_journals_locked(
            self.config_dir,
            allow_migrate_journal=allow_migrate_journal,
            allow_server_migrate_journal=allow_server_migrate_journal,
            vault_domain=self.vault_domain,
        )
        hdr = read_keybag_public_header(self.keybag_path)
        return _sync_vault_keyset_locked(
            self.config_dir,
            hdr["keyset_public_id"],
            allow_migrate_journal=allow_migrate_journal,
            allow_server_migrate_journal=allow_server_migrate_journal,
            vault_domain=self.vault_domain,
        )

    @staticmethod
    def build_initial_keybag_artifacts(
        *,
        passphrase: str,
        recovery_key: str | None = None,
        kdf_params: dict[str, int] | None = None,
    ) -> tuple[dict[str, Any], bytes, str, str]:
        """Pure Phase B helper creating (keybag_dict, vmk, active_kid, recovery_key)."""
        if not isinstance(passphrase, str) or len(passphrase.strip()) < MIN_PASSPHRASE_STRIPPED_LEN:
            raise InvalidConfigurationError(
                f"Passphrase must contain at least {MIN_PASSPHRASE_STRIPPED_LEN} non-whitespace characters"
            )
        eff_recovery = recovery_key or generate_recovery_key_string()
        norm_recovery = _normalize_recovery_key(eff_recovery)
        if len(norm_recovery) < 32:
            raise InvalidConfigurationError("Recovery key entropy too small")

        params = {
            "time_cost": int((kdf_params or {}).get("time_cost", DEFAULT_ARGON2_TIME_COST)),
            "memory_cost": int((kdf_params or {}).get("memory_cost", DEFAULT_ARGON2_MEMORY_COST)),
            "parallelism": int((kdf_params or {}).get("parallelism", DEFAULT_ARGON2_PARALLELISM)),
        }

        keyset_public_id = secrets.token_hex(16)
        active_kid = secrets.token_hex(16)
        kek_kid = secrets.token_hex(8)
        vmk = secrets.token_bytes(32)
        dek = secrets.token_bytes(32)

        pw_salt = secrets.token_bytes(16)
        pw_kek = derive_argon2id_key(passphrase, pw_salt, **params)
        pw_slot_id = secrets.token_hex(8)

        rec_salt = secrets.token_bytes(16)
        rec_kek = derive_argon2id_key(norm_recovery, rec_salt, **params)
        rec_slot_id = secrets.token_hex(8)

        canary_aad = _format_aad_bytes(
            keyset_public_id,
            active_kid,
            _INTERNAL_CANARY_SCOPE,
            _INTERNAL_CANARY_FIELD,
        )
        c_nonce, c_ct, c_tag = _aead_encrypt_raw(dek, b"connpy:v2:canary", canary_aad)
        canary_tok = (
            f"{ENC_V2_PREFIX}{active_kid}:{_b64u_encode(c_nonce)}:{_b64u_encode(c_ct)}:{_b64u_encode(c_tag)}"
        )

        wrapped_dek = _wrap_bytes_with_kek(
            vmk,
            dek,
            aad_str=f"connpy:keybag:dek:{keyset_public_id}:{active_kid}",
        )

        keybag_dict: dict[str, Any] = {
            "version": 2,
            "min_security_version": 2,
            "keyset_public_id": keyset_public_id,
            "active_kid": active_kid,
            "kek_kid": kek_kid,
            "revision": 1,
            "portable_revision": 1,
            "portable_rekey_pending": False,
            "s_pq_kem_reserved": None,
            "canary": canary_tok,
            "deks": {active_kid: wrapped_dek},
            "slots": [
                {
                    "slot_id": pw_slot_id,
                    "type": "passphrase",
                    "kek_kid": kek_kid,
                    "kdf": {"alg": "argon2id", **params},
                    "salt": _b64u_encode(pw_salt),
                    "wrapped_vmk": _wrap_bytes_with_kek(
                        pw_kek,
                        vmk,
                        aad_str=f"connpy:keybag:slot:{keyset_public_id}:passphrase:{pw_slot_id}",
                    ),
                },
                {
                    "slot_id": rec_slot_id,
                    "type": "recovery",
                    "kek_kid": kek_kid,
                    "kdf": {"alg": "argon2id", **params},
                    "salt": _b64u_encode(rec_salt),
                    "wrapped_vmk": _wrap_bytes_with_kek(
                        rec_kek,
                        vmk,
                        aad_str=f"connpy:keybag:slot:{keyset_public_id}:recovery:{rec_slot_id}",
                    ),
                },
            ],
        }
        return keybag_dict, dek, active_kid, eff_recovery

    @staticmethod
    def build_initial_migration_bundle(
        *,
        dir_hash16: str,
        passphrase: str,
        recovery_key: str | None = None,
        kdf_params: dict[str, int] | None = None,
        include_keyring_slot: bool = False,
        vault_domain: Literal["user", "server"] = "user",
    ) -> dict[str, Any]:
        """Pure Phase B helper producing keybag dict, VMK, DEK, active_kid, recovery key, and optional keyring material."""
        if not isinstance(passphrase, str) or len(passphrase.strip()) < MIN_PASSPHRASE_STRIPPED_LEN:
            raise InvalidConfigurationError(
                f"Passphrase must contain at least {MIN_PASSPHRASE_STRIPPED_LEN} non-whitespace characters"
            )
        eff_recovery = recovery_key or generate_recovery_key_string()
        norm_recovery = _normalize_recovery_key(eff_recovery)
        if len(norm_recovery) < 32:
            raise InvalidConfigurationError("Recovery key entropy too small")

        params = {
            "time_cost": int((kdf_params or {}).get("time_cost", DEFAULT_ARGON2_TIME_COST)),
            "memory_cost": int((kdf_params or {}).get("memory_cost", DEFAULT_ARGON2_MEMORY_COST)),
            "parallelism": int((kdf_params or {}).get("parallelism", DEFAULT_ARGON2_PARALLELISM)),
        }

        keyset_public_id = secrets.token_hex(16)
        active_kid = secrets.token_hex(16)
        kek_kid = secrets.token_hex(8)
        vmk = secrets.token_bytes(32)
        dek = secrets.token_bytes(32)

        pw_salt = secrets.token_bytes(16)
        pw_kek = derive_argon2id_key(passphrase, pw_salt, **params)
        pw_slot_id = secrets.token_hex(8)

        rec_salt = secrets.token_bytes(16)
        rec_kek = derive_argon2id_key(norm_recovery, rec_salt, **params)
        rec_slot_id = secrets.token_hex(8)

        canary_aad = _format_aad_bytes(
            keyset_public_id,
            active_kid,
            _INTERNAL_CANARY_SCOPE,
            _INTERNAL_CANARY_FIELD,
        )
        c_nonce, c_ct, c_tag = _aead_encrypt_raw(dek, b"connpy:v2:canary", canary_aad)
        canary_tok = (
            f"{ENC_V2_PREFIX}{active_kid}:{_b64u_encode(c_nonce)}:{_b64u_encode(c_ct)}:{_b64u_encode(c_tag)}"
        )

        wrapped_dek = _wrap_bytes_with_kek(
            vmk,
            dek,
            aad_str=f"connpy:keybag:dek:{keyset_public_id}:{active_kid}",
        )

        slots: list[dict[str, Any]] = [
            {
                "slot_id": pw_slot_id,
                "type": "passphrase",
                "kek_kid": kek_kid,
                "kdf": {"alg": "argon2id", **params},
                "salt": _b64u_encode(pw_salt),
                "wrapped_vmk": _wrap_bytes_with_kek(
                    pw_kek,
                    vmk,
                    aad_str=f"connpy:keybag:slot:{keyset_public_id}:passphrase:{pw_slot_id}",
                ),
            },
            {
                "slot_id": rec_slot_id,
                "type": "recovery",
                "kek_kid": kek_kid,
                "kdf": {"alg": "argon2id", **params},
                "salt": _b64u_encode(rec_salt),
                "wrapped_vmk": _wrap_bytes_with_kek(
                    rec_kek,
                    vmk,
                    aad_str=f"connpy:keybag:slot:{keyset_public_id}:recovery:{rec_slot_id}",
                ),
            },
        ]

        keyring_account: str | None = None
        keyring_secret: str | None = None
        if include_keyring_slot:
            kr_slot_id = secrets.token_hex(8)
            kr_kek_kid = secrets.token_hex(8)
            kr_kek = secrets.token_bytes(32)
            keyring_secret = _b64u_encode(kr_kek)
            acc_prefix = "server-keybag" if _validate_vault_domain(vault_domain) == "server" else "keybag"
            keyring_account = f"{acc_prefix}://{dir_hash16}/{keyset_public_id}/r1"
            slots.append(
                {
                    "slot_id": kr_slot_id,
                    "type": "keyring",
                    "kek_kid": kr_kek_kid,
                    "revision": 1,
                    "account": keyring_account,
                    "wrapped_vmk": _wrap_bytes_with_kek(
                        kr_kek,
                        vmk,
                        aad_str=f"connpy:keybag:slot:{keyset_public_id}:keyring:{kr_slot_id}",
                    ),
                }
            )
            kek_kid = kr_kek_kid

        keybag_dict: dict[str, Any] = {
            "version": 2,
            "min_security_version": 2,
            "keyset_public_id": keyset_public_id,
            "active_kid": active_kid,
            "kek_kid": kek_kid,
            "revision": 1,
            "portable_revision": 1,
            "portable_rekey_pending": False,
            "s_pq_kem_reserved": None,
            "canary": canary_tok,
            "deks": {active_kid: wrapped_dek},
            "slots": slots,
        }
        return {
            "keybag_dict": keybag_dict,
            "vmk": vmk,
            "dek": dek,
            "active_kid": active_kid,
            "keyset_public_id": keyset_public_id,
            "recovery_key": eff_recovery,
            "keyring_account": keyring_account,
            "keyring_secret": keyring_secret,
        }

    def _assert_unlocked_with_vmk_and_stamp_locked(
        self,
        pre_lock_stamp: tuple[str | None, str | None, int, int],
    ) -> tuple[dict[str, Any], bytes]:
        self.ensure_unlocked(interactive=False)
        hdr = read_keybag_public_header(self.keybag_path)
        cur_stamp = (
            hdr["keyset_public_id"],
            hdr["active_kid"],
            int(hdr["revision"]),
            int(hdr["portable_revision"]),
        )
        if cur_stamp != pre_lock_stamp:
            raise InvalidConfigurationError(
                "Keybag changed concurrently between unlock and commit; please retry"
            )
        with self._state_lock:
            vmk = self._vmk
        if vmk is None:
            raise KeybagLockedError(
                "Current unlock only has DEK (libkeyutils); passphrase/K8s/keyring slot is required for keybag maintenance"
            )
        return hdr, vmk

    def _require_maintenance_vmk_phase1(
        self,
        *,
        interactive: bool = False,
        passphrase_provider: Callable[[str], str] | None = None,
    ) -> tuple[str | None, str | None, int, int]:
        """Phase 1 lock-free unlock guaranteeing VMK is loaded (never holds locks during prompt)."""
        with self._vault_lock():
            _assert_no_active_journals_locked(self.config_dir, vault_domain=self.vault_domain)
        self.ensure_unlocked(interactive=interactive, passphrase_provider=passphrase_provider)
        with self._state_lock:
            has_vmk = self._vmk is not None
        if not has_vmk:
            # Session came from libkeyutils DEK cache only; try non-interactive slot unlock or prompt
            hdr = read_keybag_public_header(self.keybag_path)
            with self._state_lock:
                if not self._try_k8s_unlock_locked(hdr) and not self._try_keyring_unlock_locked(hdr):
                    has_vmk = False
                else:
                    has_vmk = self._vmk is not None
            if not has_vmk:
                if not interactive:
                    raise KeybagLockedError(
                        "Passphrase unlock required to modify keybag slots (VMK unavailable from DEK cache)"
                    )
                prompt_fn = passphrase_provider or getpass.getpass
                pw = prompt_fn("Vault passphrase: ")
                self.unlock_with_passphrase(pw, cache_session=False)
        return self.get_stamp()

    def _commit_updated_keybag_locked(self, updated: dict[str, Any]) -> None:
        raw_bytes = json.dumps(updated, indent=2, sort_keys=False).encode("utf-8")
        _atomic_write_0600_bytes(self.keybag_path, raw_bytes)
        _sync_vault_keyset_locked(
            self.config_dir,
            updated["keyset_public_id"],
            vault_domain=self.vault_domain,
        )
        with self._state_lock:
            self._sync_public_fields_locked(updated)
            self._loaded_keybag_stat = self._stat_tuple(self.keybag_path)

    def enroll_keyring(
        self,
        *,
        config_obj: Any = None,
        interactive: bool = True,
        passphrase_provider: Callable[[str], str] | None = None,
    ) -> dict[str, Any]:
        """Two-phase lock-free enroll-keyring with revision-versioned rollback."""
        kr = TokenStore._get_secure_keyring_backend()
        if kr is None:
            raise SecretStoreDependencyError(
                "No secure OS keyring backend available for keybag enrollment"
            )
        pre_stamp = self._require_maintenance_vmk_phase1(
            interactive=interactive,
            passphrase_provider=passphrase_provider,
        )

        cfg_lock = (
            config_obj._mutation_lock
            if (config_obj is not None and not _is_mock_obj(config_obj) and hasattr(config_obj, "_mutation_lock"))
            else None
        )

        def _do_commit() -> dict[str, Any]:
            with self._vault_lock():
                _assert_no_active_journals_locked(self.config_dir, vault_domain=self.vault_domain)
                hdr, vmk = self._assert_unlocked_with_vmk_and_stamp_locked(pre_stamp)
                pub_id = hdr["keyset_public_id"]
                old_rev = int(hdr["revision"])
                next_rev = old_rev + 1
                new_kek_kid = secrets.token_hex(8)
                new_slot_id = secrets.token_hex(8)
                raw_kek = secrets.token_bytes(32)
                secret_str = _b64u_encode(raw_kek)
                new_account = self._keyring_account_for(pub_id, next_rev)
                old_accounts = [
                    str(s.get("account") or self._keyring_account_for(pub_id, int(s.get("revision") or old_rev)))
                    for s in hdr["slots"]
                    if s.get("type") == "keyring"
                ]

                updated = deepcopy(hdr)
                updated["slots"] = [s for s in updated["slots"] if s.get("type") != "keyring"]
                updated["slots"].append(
                    {
                        "slot_id": new_slot_id,
                        "type": "keyring",
                        "kek_kid": new_kek_kid,
                        "revision": next_rev,
                        "account": new_account,
                        "wrapped_vmk": _wrap_bytes_with_kek(
                            raw_kek,
                            vmk,
                            aad_str=f"connpy:keybag:slot:{pub_id}:keyring:{new_slot_id}",
                        ),
                    }
                )
                updated["revision"] = next_rev
                updated["kek_kid"] = new_kek_kid
                updated["portable_rekey_pending"] = False

                TokenStore._call_keyring_with_timeout(
                    kr.set_password,
                    KEYRING_SERVICE_NAME,
                    new_account,
                    secret_str,
                    write_scope_uri=new_account,
                )
                try:
                    self._commit_updated_keybag_locked(updated)
                except BaseException:
                    with suppress(Exception):
                        TokenStore._call_keyring_with_timeout(
                            kr.delete_password,
                            KEYRING_SERVICE_NAME,
                            new_account,
                            write_scope_uri=new_account,
                        )
                    raise

                for old_acc in old_accounts:
                    if old_acc != new_account:
                        with suppress(Exception):
                            TokenStore._call_keyring_with_timeout(
                                kr.delete_password,
                                KEYRING_SERVICE_NAME,
                                old_acc,
                                write_scope_uri=old_acc,
                            )
                return {
                    "revision": next_rev,
                    "account": new_account,
                    "keyset_public_id": pub_id,
                }

        if cfg_lock is not None:
            with cfg_lock:
                return _do_commit()
        return _do_commit()

    def enroll_k8s(
        self,
        kek_dir: str | None = None,
        *,
        config_obj: Any = None,
        interactive: bool = True,
        passphrase_provider: Callable[[str], str] | None = None,
    ) -> dict[str, Any]:
        """Two-phase lock-free enroll-k8s reading kek.key from kek_dir or domain env."""
        if self.vault_domain == "server":
            srv_kek_path = os.environ.get("CONNPY_SERVER_KEK_PATH", "").strip()
            if kek_dir is None and srv_kek_path:
                kek_file = os.path.abspath(srv_kek_path)
                eff_dir = os.path.dirname(kek_file)
            else:
                eff_dir = os.path.abspath(
                    kek_dir
                    or os.environ.get("CONNPY_SERVER_K8S_KEK_DIR", "").strip()
                    or os.path.join(self.config_dir, "server_k8s_kek")
                )
                kek_file = os.path.join(eff_dir, "kek.key")
        else:
            eff_dir = os.path.abspath(
                kek_dir or os.environ.get("CONNPY_K8S_KEK_DIR", "").strip() or os.path.join(self.config_dir, "k8s_kek")
            )
            kek_file = os.path.join(eff_dir, "kek.key")
        if not os.path.lexists(kek_file):
            raise InvalidConfigurationError(f"K8s KEK file not found: {kek_file}")
        try:
            raw_bytes, _ = self._read_k8s_kek_bytes_and_stat(kek_file, eff_dir)
            raw_kek32 = _decode_raw_kek_material(raw_bytes)
            kek32 = self._derive_k8s_slot_kek(raw_kek32)
        except InvalidConfigurationError:
            raise
        except (FileNotFoundError, OSError, ValueError) as exc:
            raise InvalidConfigurationError(f"Invalid K8s KEK file '{kek_file}': {exc}") from exc

        pre_stamp = self._require_maintenance_vmk_phase1(
            interactive=interactive,
            passphrase_provider=passphrase_provider,
        )
        cfg_lock = (
            config_obj._mutation_lock
            if (config_obj is not None and not _is_mock_obj(config_obj) and hasattr(config_obj, "_mutation_lock"))
            else None
        )

        def _do_commit() -> dict[str, Any]:
            with self._vault_lock():
                _assert_no_active_journals_locked(self.config_dir, vault_domain=self.vault_domain)
                hdr, vmk = self._assert_unlocked_with_vmk_and_stamp_locked(pre_stamp)
                pub_id = hdr["keyset_public_id"]
                next_rev = int(hdr["revision"]) + 1
                new_kek_kid = secrets.token_hex(8)
                new_slot_id = secrets.token_hex(8)

                updated = deepcopy(hdr)
                updated["slots"] = [s for s in updated["slots"] if s.get("type") != "k8s"]
                updated["slots"].append(
                    {
                        "slot_id": new_slot_id,
                        "type": "k8s",
                        "kek_kid": new_kek_kid,
                        "kek_dir": eff_dir,
                        "wrapped_vmk": _wrap_bytes_with_kek(
                            kek32,
                            vmk,
                            aad_str=f"connpy:keybag:slot:{pub_id}:k8s:{new_slot_id}",
                        ),
                    }
                )
                updated["revision"] = next_rev
                updated["kek_kid"] = new_kek_kid
                updated["portable_rekey_pending"] = False
                self._commit_updated_keybag_locked(updated)
                return {
                    "revision": next_rev,
                    "kek_dir": eff_dir,
                    "keyset_public_id": pub_id,
                }

        if cfg_lock is not None:
            with cfg_lock:
                return _do_commit()
        return _do_commit()

    @classmethod
    def register_on_portable_slot_updated(cls, callback: Callable[..., Any]) -> None:
        with _PORTABLE_SLOT_UPDATED_HOOKS_LOCK:
            if callback not in _PORTABLE_SLOT_UPDATED_HOOKS:
                _PORTABLE_SLOT_UPDATED_HOOKS.append(callback)

    @classmethod
    def unregister_on_portable_slot_updated(cls, callback: Callable[..., Any]) -> None:
        with _PORTABLE_SLOT_UPDATED_HOOKS_LOCK:
            _PORTABLE_SLOT_UPDATED_HOOKS[:] = [
                cb for cb in _PORTABLE_SLOT_UPDATED_HOOKS if cb != callback
            ]

    def _emit_portable_slot_updated(
        self,
        *,
        config_obj: Any,
        event: dict[str, Any],
        extra_callback: Callable[..., Any] | None = None,
    ) -> None:
        callbacks: list[Callable[..., Any]] = []
        if extra_callback is not None:
            callbacks.append(extra_callback)
        cfg_cb = getattr(config_obj, "_on_portable_slot_updated", None) if config_obj is not None else None
        if callable(cfg_cb) and cfg_cb not in callbacks:
            callbacks.append(cfg_cb)
        with _PORTABLE_SLOT_UPDATED_HOOKS_LOCK:
            for cb in _PORTABLE_SLOT_UPDATED_HOOKS:
                if cb not in callbacks:
                    callbacks.append(cb)
        for cb in callbacks:
            try:
                cb(self, config_obj, event)
            except Exception as exc:  # noqa: BLE001
                try:
                    from . import printer

                    printer.warning(
                        f"Post-slot-update sync hook warning: {sanitize_log_message(str(exc))}"
                    )
                except Exception as warn_exc:  # noqa: BLE001
                    sys.stderr.write(f"Post-slot-update warning error: {warn_exc}\n")

    def change_passphrase(
        self,
        new_passphrase: str | None = None,
        *,
        config_obj: Any = None,
        interactive: bool = True,
        passphrase_provider: Callable[[str], str] | None = None,
        new_passphrase_provider: Callable[[], str] | None = None,
        kdf_params: dict[str, int] | None = None,
        on_portable_slot_updated: Callable[..., Any] | None = None,
    ) -> dict[str, Any]:
        """Two-phase lock-free passphrase rotation (all prompts and Argon2id KDF before locks)."""
        pre_stamp = self._require_maintenance_vmk_phase1(
            interactive=interactive,
            passphrase_provider=passphrase_provider,
        )
        if new_passphrase is None:
            if new_passphrase_provider is not None:
                pw_new = new_passphrase_provider()
            elif interactive:
                pw1 = getpass.getpass("New vault passphrase: ")
                pw2 = getpass.getpass("Confirm new vault passphrase: ")
                if pw1 != pw2:
                    raise InvalidConfigurationError("New passphrases do not match")
                pw_new = pw1
            else:
                raise InvalidConfigurationError("New passphrase is required")
        else:
            pw_new = new_passphrase

        if not isinstance(pw_new, str) or len(pw_new.strip()) < MIN_PASSPHRASE_STRIPPED_LEN:
            raise InvalidConfigurationError(
                f"Passphrase must contain at least {MIN_PASSPHRASE_STRIPPED_LEN} non-whitespace characters"
            )

        params = {
            "time_cost": int((kdf_params or {}).get("time_cost", DEFAULT_ARGON2_TIME_COST)),
            "memory_cost": int((kdf_params or {}).get("memory_cost", DEFAULT_ARGON2_MEMORY_COST)),
            "parallelism": int((kdf_params or {}).get("parallelism", DEFAULT_ARGON2_PARALLELISM)),
        }
        pw_salt = secrets.token_bytes(16)
        pw_kek = derive_argon2id_key(pw_new, pw_salt, **params)

        cfg_lock = (
            config_obj._mutation_lock
            if (config_obj is not None and not _is_mock_obj(config_obj) and hasattr(config_obj, "_mutation_lock"))
            else None
        )

        def _do_commit() -> dict[str, Any]:
            with self._vault_lock():
                _assert_no_active_journals_locked(self.config_dir, vault_domain=self.vault_domain)
                hdr, vmk = self._assert_unlocked_with_vmk_and_stamp_locked(pre_stamp)
                pub_id = hdr["keyset_public_id"]
                next_rev = int(hdr["revision"]) + 1
                next_port_rev = int(hdr["portable_revision"]) + 1
                new_kek_kid = secrets.token_hex(8)
                new_slot_id = secrets.token_hex(8)

                updated = deepcopy(hdr)
                updated["slots"] = [s for s in updated["slots"] if s.get("type") != "passphrase"]
                updated["slots"].append(
                    {
                        "slot_id": new_slot_id,
                        "type": "passphrase",
                        "kek_kid": new_kek_kid,
                        "kdf": {"alg": "argon2id", **params},
                        "salt": _b64u_encode(pw_salt),
                        "wrapped_vmk": _wrap_bytes_with_kek(
                            pw_kek,
                            vmk,
                            aad_str=f"connpy:keybag:slot:{pub_id}:passphrase:{new_slot_id}",
                        ),
                    }
                )
                updated["revision"] = next_rev
                updated["portable_revision"] = next_port_rev
                updated["kek_kid"] = new_kek_kid
                self._commit_updated_keybag_locked(updated)
                return {
                    "revision": next_rev,
                    "portable_revision": next_port_rev,
                    "keyset_public_id": pub_id,
                }

        if cfg_lock is not None:
            with cfg_lock:
                res = _do_commit()
        else:
            res = _do_commit()
        self._emit_portable_slot_updated(
            config_obj=config_obj,
            event={"slot_type": "passphrase", **res},
            extra_callback=on_portable_slot_updated,
        )
        return res

    def rotate_recovery(
        self,
        *,
        config_obj: Any = None,
        interactive: bool = True,
        passphrase_provider: Callable[[str], str] | None = None,
        confirm_provider: Callable[[str], str] | None = None,
        kdf_params: dict[str, int] | None = None,
        on_portable_slot_updated: Callable[..., Any] | None = None,
    ) -> dict[str, Any]:
        """Two-phase lock-free recovery key rotation (all prompts and Argon2id KDF before locks)."""
        pre_stamp = self._require_maintenance_vmk_phase1(
            interactive=interactive,
            passphrase_provider=passphrase_provider,
        )
        new_recovery = generate_recovery_key_string()
        if confirm_provider is not None:
            entered = confirm_provider(new_recovery)
            norm_expected = _normalize_recovery_key(new_recovery)
            norm_entered = _normalize_recovery_key(entered)
            if norm_entered not in (norm_expected, norm_expected[-8:]):
                raise InvalidConfigurationError("Recovery key confirmation did not match")

        params = {
            "time_cost": int((kdf_params or {}).get("time_cost", DEFAULT_ARGON2_TIME_COST)),
            "memory_cost": int((kdf_params or {}).get("memory_cost", DEFAULT_ARGON2_MEMORY_COST)),
            "parallelism": int((kdf_params or {}).get("parallelism", DEFAULT_ARGON2_PARALLELISM)),
        }
        rec_salt = secrets.token_bytes(16)
        rec_kek = derive_argon2id_key(_normalize_recovery_key(new_recovery), rec_salt, **params)

        cfg_lock = (
            config_obj._mutation_lock
            if (config_obj is not None and not _is_mock_obj(config_obj) and hasattr(config_obj, "_mutation_lock"))
            else None
        )

        def _do_commit() -> dict[str, Any]:
            with self._vault_lock():
                _assert_no_active_journals_locked(self.config_dir, vault_domain=self.vault_domain)
                hdr, vmk = self._assert_unlocked_with_vmk_and_stamp_locked(pre_stamp)
                pub_id = hdr["keyset_public_id"]
                next_rev = int(hdr["revision"]) + 1
                next_port_rev = int(hdr["portable_revision"]) + 1
                new_kek_kid = secrets.token_hex(8)
                new_slot_id = secrets.token_hex(8)

                updated = deepcopy(hdr)
                updated["slots"] = [s for s in updated["slots"] if s.get("type") != "recovery"]
                updated["slots"].append(
                    {
                        "slot_id": new_slot_id,
                        "type": "recovery",
                        "kek_kid": new_kek_kid,
                        "kdf": {"alg": "argon2id", **params},
                        "salt": _b64u_encode(rec_salt),
                        "wrapped_vmk": _wrap_bytes_with_kek(
                            rec_kek,
                            vmk,
                            aad_str=f"connpy:keybag:slot:{pub_id}:recovery:{new_slot_id}",
                        ),
                    }
                )
                updated["revision"] = next_rev
                updated["portable_revision"] = next_port_rev
                updated["kek_kid"] = new_kek_kid
                self._commit_updated_keybag_locked(updated)
                return {
                    "revision": next_rev,
                    "portable_revision": next_port_rev,
                    "keyset_public_id": pub_id,
                    "recovery_key": new_recovery,
                }

        if cfg_lock is not None:
            with cfg_lock:
                res = _do_commit()
        else:
            res = _do_commit()
        self._emit_portable_slot_updated(
            config_obj=config_obj,
            event={
                "slot_type": "recovery",
                "revision": res["revision"],
                "portable_revision": res["portable_revision"],
                "keyset_public_id": res["keyset_public_id"],
            },
            extra_callback=on_portable_slot_updated,
        )
        return res

    def get_status(
        self,
        *,
        repair_keyset: bool = False,
        allow_keyring: bool = True,
    ) -> dict[str, Any]:
        """Return non-secret vault security status, optionally self-repairing vault keyset marker."""
        mig_name = (
            SERVER_MIGRATE_JOURNAL_FILENAME
            if self.vault_domain == "server"
            else MIGRATE_JOURNAL_FILENAME
        )
        migrate_journal_path = os.path.join(self.config_dir, mig_name)
        restore_journal_path = os.path.join(self.config_dir, RESTORE_JOURNAL_FILENAME)
        has_migrate_journal = os.path.lexists(migrate_journal_path)
        has_restore_journal = False if self.vault_domain == "server" else os.path.lexists(restore_journal_path)
        has_journal = has_migrate_journal or has_restore_journal
        has_sidecar = False if self.vault_domain == "server" else os.path.lexists(self.pending_sidecar_path)
        if not os.path.lexists(self.keybag_path):
            return {
                "v2_active": False,
                "keybag_exists": False,
                "vault_domain": self.vault_domain,
                "migration_journal_present": has_migrate_journal,
                "restore_journal_present": has_restore_journal,
                "pending_sidecar_present": has_sidecar,
                "unlocked": False,
                "unlock_source": None,
                "keyutils_ttl_remaining": None,
                "slots": [],
                "vault_keyset_repaired": False,
            }
        hdr = self.read_keybag_public_header()
        consistency = self.check_vault_keyset_consistency()
        repaired = False
        if repair_keyset and not has_journal and not consistency["consistent"]:
            with suppress(VaultLockBusyError), self._vault_lock():
                has_migrate_journal = os.path.lexists(migrate_journal_path)
                has_restore_journal = (
                    False if self.vault_domain == "server" else os.path.lexists(restore_journal_path)
                )
                has_journal = has_migrate_journal or has_restore_journal
                consistency = self.check_vault_keyset_consistency()
                if not has_journal and not consistency["consistent"]:
                    self.sync_vault_keyset_locked()
                    consistency = self.check_vault_keyset_consistency()
                    repaired = True

        unlocked = False
        unlock_source: str | None = None
        try:
            unlocked = self.ensure_unlocked(
                interactive=False,
                merge_sidecar=False,
                allow_keyring=allow_keyring,
            )
            with self._state_lock:
                unlock_source = self._unlock_source
        except KeybagLockedError:
            unlocked = False

        keyutils_ttl_remaining: str | None = None
        if unlocked and unlock_source == "libkeyutils":
            keyutils_ttl_remaining = query_keyutils_remaining_ttl(
                self.config_dir,
                hdr["keyset_public_id"],
                vault_domain=self.vault_domain,
            )

        return {
            "v2_active": True,
            "keybag_exists": True,
            "vault_domain": self.vault_domain,
            "migration_journal_present": has_migrate_journal,
            "restore_journal_present": has_restore_journal,
            "pending_sidecar_present": has_sidecar,
            "keyset_public_id": hdr["keyset_public_id"],
            "active_kid": hdr["active_kid"],
            "kek_kid": hdr.get("kek_kid"),
            "revision": hdr["revision"],
            "portable_revision": hdr["portable_revision"],
            "portable_rekey_pending": bool(hdr.get("portable_rekey_pending", False)),
            "slots": [s.get("type") for s in hdr["slots"]],
            "unlocked": unlocked,
            "unlock_source": unlock_source,
            "keyutils_ttl_remaining": keyutils_ttl_remaining,
            "vault_keyset_consistent": consistency["consistent"],
            "vault_keyset_repaired": repaired,
        }


def _collect_persisted_tokens_for_owner(
    entry: Any,
    *,
    owner_scope: str,
) -> dict[tuple[str, str], set[str]]:
    """Collect persisted enc:v2 token strings per (owner_scope, field_type) on an entity."""
    found: dict[tuple[str, str], set[str]] = {
        (owner_scope, "node.password"): set(),
        (owner_scope, "node.fallback"): set(),
        (owner_scope, "jumphost.password"): set(),
        (owner_scope, "compose"): set(),
    }
    if not isinstance(entry, dict):
        return found

    def _scan_compose(expr: str) -> None:
        if not is_compose_expression(expr):
            return
        body = expr.removeprefix("compose:")
        if not body.strip():
            return
        with suppress(Exception):
            for tok_type, tok_val in _tokenize_compose_body(body):
                if tok_type in ("bare_lit", "quoted_lit") and is_enc_v2_blob(tok_val):
                    found[(owner_scope, "compose")].add(tok_val)

    def _scan_scalar(val: Any, ftype: str) -> None:
        if isinstance(val, str):
            if is_compose_expression(val):
                _scan_compose(val)
            elif is_enc_v2_blob(val):
                found[(owner_scope, ftype)].add(val)
        elif isinstance(val, (list, tuple)):
            for item in val:
                _scan_scalar(item, ftype)

    _scan_scalar(entry.get("password"), "node.password")
    fb_sources: list[Any] = [entry.get("fallback")]
    if isinstance(entry.get("tags"), dict):
        fb_sources.append(entry["tags"].get("fallback"))
        fb_sources.append(entry["tags"].get("_fallback"))
    for raw_fb in fb_sources:
        if raw_fb in (None, "", []):
            continue
        with suppress(Exception):
            for fb_item in validate_fallback_entries(raw_fb):
                if isinstance(fb_item, str):
                    _scan_scalar(fb_item, "node.fallback")
                elif isinstance(fb_item, dict):
                    _scan_scalar(fb_item.get("password"), "node.fallback")
    return found


def _is_profile_ref_token(val: Any) -> bool:
    return (
        isinstance(val, str)
        and not is_compose_expression(val)
        and val.startswith("@")
        and not val.startswith("@@")
        and bool(_PROFILE_REF_BODY_RE.fullmatch(val[1:]))
    )


def _process_secret_scalar(
    val: Any,
    *,
    store: SecretStore,
    owner_scope: str,
    field_type: str,
    unlocked: bool,
    active_kid: str,
    persisted_tokens: dict[tuple[str, str], set[str]],
) -> Any:
    if val in (None, ""):
        return val
    if not isinstance(val, str):
        raise InvalidConfigurationError(f"Secret value for {field_type} must be a string")
    if _is_profile_ref_token(val):
        return val
    if is_rsa_blob(val):
        raise LegacyCiphertextRejectedError(
            f"Legacy RSA ciphertext is prohibited in {owner_scope} ({field_type})"
        )
    if is_compose_expression(val):
        body = val.removeprefix("compose:")
        tokens = _tokenize_compose_body(body)
        for tok_type, tok_val in tokens:
            if tok_type == "rsa_blob":
                raise LegacyCiphertextRejectedError(
                    f"Legacy RSA ciphertext in compose expression is prohibited in {owner_scope}"
                )
            if tok_type in ("bare_lit", "quoted_lit") and is_enc_v2_blob(tok_val):
                if unlocked:
                    store.verify_envelope(tok_val, owner_scope=owner_scope, field_type="compose")
                else:
                    parsed = parse_enc_v2_header(tok_val)
                    if parsed["kid"] != active_kid:
                        raise SecretKeyMismatchError(
                            f"enc:v2 key ID {parsed['kid']!r} does not match active_kid"
                        )
                    if tok_val not in persisted_tokens.get((owner_scope, "compose"), ()):
                        raise KeybagLockedError(
                            f"Cannot add or transfer enc:v2 compose secret on {owner_scope} while vault is locked"
                        )
        return val

    if is_enc_v2_blob(val):
        if unlocked:
            store.verify_envelope(val, owner_scope=owner_scope, field_type=field_type)
            return val
        parsed = parse_enc_v2_header(val)
        if parsed["kid"] != active_kid:
            raise SecretKeyMismatchError(
                f"enc:v2 key ID {parsed['kid']!r} does not match active_kid"
            )
        if val not in persisted_tokens.get((owner_scope, field_type), ()):
            raise KeybagLockedError(
                f"Cannot write or transfer enc:v2 secret on {owner_scope} ({field_type}) while vault is locked"
            )
        return val

    # Plaintext secret
    if not unlocked:
        raise KeybagLockedError(
            f"Cannot write plaintext secret for {owner_scope} ({field_type}) while vault is locked"
        )
    return store.encrypt(val, owner_scope=owner_scope, field_type=field_type)


def _process_fallback_value(
    raw_fb: Any,
    *,
    store: SecretStore,
    owner_scope: str,
    unlocked: bool,
    active_kid: str,
    persisted_tokens: dict[tuple[str, str], set[str]],
) -> Any:
    if raw_fb in (None, "", []):
        return raw_fb
    if isinstance(raw_fb, str):
        stripped = raw_fb.strip()
        if not stripped:
            return raw_fb
        if _is_profile_ref_token(stripped):
            return raw_fb
        if (
            stripped.startswith("@")
            and not stripped.startswith("@@")
            and "," in stripped
            and all(_is_profile_ref_token(p.strip()) for p in stripped.split(","))
        ):
            return raw_fb
        if is_compose_expression(stripped):
            return _process_secret_scalar(
                stripped,
                store=store,
                owner_scope=owner_scope,
                field_type="node.fallback",
                unlocked=unlocked,
                active_kid=active_kid,
                persisted_tokens=persisted_tokens,
            )
        if not stripped.startswith(("[", "{")):
            return _process_secret_scalar(
                raw_fb,
                store=store,
                owner_scope=owner_scope,
                field_type="node.fallback",
                unlocked=unlocked,
                active_kid=active_kid,
                persisted_tokens=persisted_tokens,
            )

    entries = validate_fallback_entries(raw_fb)
    processed: list[Any] = []
    for item in entries:
        if isinstance(item, str):
            processed.append(
                _process_secret_scalar(
                    item,
                    store=store,
                    owner_scope=owner_scope,
                    field_type="node.fallback",
                    unlocked=unlocked,
                    active_kid=active_kid,
                    persisted_tokens=persisted_tokens,
                )
            )
        elif isinstance(item, dict):
            new_item = deepcopy(item)
            pw = new_item.get("password")
            if isinstance(pw, list):
                new_item["password"] = [
                    _process_secret_scalar(
                        p_it,
                        store=store,
                        owner_scope=owner_scope,
                        field_type="node.fallback",
                        unlocked=unlocked,
                        active_kid=active_kid,
                        persisted_tokens=persisted_tokens,
                    )
                    for p_it in pw
                ]
            elif pw not in (None, ""):
                new_item["password"] = _process_secret_scalar(
                    pw,
                    store=store,
                    owner_scope=owner_scope,
                    field_type="node.fallback",
                    unlocked=unlocked,
                    active_kid=active_kid,
                    persisted_tokens=persisted_tokens,
                )
            processed.append(new_item)
    return processed


def enforce_v2_entity_secrets_post_cas(
    cfg: Any,
    entry: dict[str, Any],
    *,
    owner_scope: str,
    existing_entry: dict[str, Any] | None,
) -> dict[str, Any]:
    """Uniform post-CAS validator & sealer for node/profile entries when v2 is active."""
    store = getattr(cfg, "secret_store", None)
    if store is None:
        raise KeybagIntegrityError("enc:v2 vault is active but SecretStore is not initialized")

    hdr = store.read_keybag_public_header()
    active_kid = hdr["active_kid"]
    try:
        unlocked = store.ensure_unlocked(interactive=False)
    except KeybagLockedError:
        unlocked = False

    persisted_tokens = _collect_persisted_tokens_for_owner(existing_entry, owner_scope=owner_scope)
    out = deepcopy(entry)

    pw = out.get("password")
    if isinstance(pw, list):
        out["password"] = [
            _process_secret_scalar(
                item,
                store=store,
                owner_scope=owner_scope,
                field_type="node.password",
                unlocked=unlocked,
                active_kid=active_kid,
                persisted_tokens=persisted_tokens,
            )
            for item in pw
        ]
    elif pw not in (None, ""):
        out["password"] = _process_secret_scalar(
            pw,
            store=store,
            owner_scope=owner_scope,
            field_type="node.password",
            unlocked=unlocked,
            active_kid=active_kid,
            persisted_tokens=persisted_tokens,
        )

    if "fallback" in out and out["fallback"] not in (None, "", []):
        out["fallback"] = _process_fallback_value(
            out["fallback"],
            store=store,
            owner_scope=owner_scope,
            unlocked=unlocked,
            active_kid=active_kid,
            persisted_tokens=persisted_tokens,
        )

    tags = out.get("tags")
    if isinstance(tags, dict):
        for fk in ("fallback", "_fallback"):
            if fk in tags and tags[fk] not in (None, "", []):
                tags[fk] = _process_fallback_value(
                    tags[fk],
                    store=store,
                    owner_scope=owner_scope,
                    unlocked=unlocked,
                    active_kid=active_kid,
                    persisted_tokens=persisted_tokens,
                )

    return out


def validate_locked_vault_write_post_cas(
    cfg: Any,
    entry: dict[str, Any],
    *,
    owner_scope: str,
    existing_entry: dict[str, Any] | None,
) -> dict[str, Any]:
    """Alias enforcing uniform post-CAS locked-vault secret invariant and unlocked AEAD check."""
    return enforce_v2_entity_secrets_post_cas(
        cfg,
        entry,
        owner_scope=owner_scope,
        existing_entry=existing_entry,
    )
