"""Post-quantum-ready enc:v2 AES-256-GCM envelope encryption, keybag.json, and session cache."""

from __future__ import annotations

import base64
import ctypes
import ctypes.util
import datetime
import errno
import fcntl
import getpass
import hashlib
import json
import os
import re
import secrets
import stat
import sys
import threading
import time
from collections.abc import Callable
from contextlib import suppress
from copy import deepcopy
from typing import Any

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
from .services.exceptions import (
    AADOwnerMismatchError,
    ActiveKeyMismatchError,
    InvalidConfigurationError,
    KeybagIntegrityError,
    KeybagLockedError,
    LegacyCiphertextRejectedError,
    PlaintextSecretRejectedError,
    SecretKeyMismatchError,
    SecretStoreDependencyError,
    UnsupportedKeySlotError,
    VaultLockBusyError,
)

_UTC = datetime.timezone.utc  # noqa: UP017

ENC_V2_PREFIX = "enc:v2:"
KEYBAG_FILENAME = "keybag.json"
VAULT_KEYSET_FILENAME = ".vault.keyset"
VAULT_LOCK_FILENAME = ".vault.lock"
MIGRATE_JOURNAL_FILENAME = ".migrate.journal.json"
KEYRING_SERVICE_NAME = "connpy"

DEFAULT_VAULT_LOCK_TIMEOUT_SECONDS = 5.0
DEFAULT_UNLOCK_TTL_SECONDS = 86400
MIN_UNLOCK_TTL_SECONDS = 60
MAX_UNLOCK_TTL_SECONDS = 30 * 86400
CONNPY_UNLOCK_TTL = "CONNPY_UNLOCK_TTL"
MAX_ENCRYPT_VALUE_BYTES = 16384
MIN_PASSPHRASE_STRIPPED_LEN = 12

DEFAULT_ARGON2_TIME_COST = 3
DEFAULT_ARGON2_MEMORY_COST = 65536
DEFAULT_ARGON2_PARALLELISM = 4
MIN_ARGON2_TIME_COST = 1
MAX_ARGON2_TIME_COST = 20
MIN_ARGON2_MEMORY_COST = 8192
MAX_ARGON2_MEMORY_COST = 524288
MIN_ARGON2_PARALLELISM = 1
MAX_ARGON2_PARALLELISM = 16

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


def parse_cli_bootstrap_args(
    argv: list[str] | tuple[str, ...] | None = None,
) -> tuple[str | None, bool]:
    """Extract global --config-dir and detect security recovery mode before configfile() init."""
    if argv is None or argv is sys.argv:
        tokens = list(sys.argv[1:])
    else:
        tokens = list(argv)
        if tokens and os.path.basename(str(tokens[0])) in (
            "connpy",
            "python",
            "python3",
            "__main__.py",
        ):
            tokens = tokens[1:]
    config_dir: str | None = None
    positional: list[str] = []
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
    }

    while i < len(tokens):
        tok = str(tokens[i])
        if tok == "--":
            positional.extend(str(x) for x in tokens[i + 1 :])
            break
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
            if st.st_uid != os.getuid():
                raise InvalidConfigurationError(f"--config-dir is not owned by current user: {config_dir!r}")
        conf_path = os.path.join(abs_dir, "config.yaml")

    recovery_mode = bool(positional and positional[0] == "security")
    return conf_path, recovery_mode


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


def derive_argon2id_key(
    secret: bytes | str,
    salt: bytes,
    *,
    time_cost: int = DEFAULT_ARGON2_TIME_COST,
    memory_cost: int = DEFAULT_ARGON2_MEMORY_COST,
    parallelism: int = DEFAULT_ARGON2_PARALLELISM,
    hash_len: int = 32,
) -> bytes:
    """Derive a raw 256-bit key using Argon2id via argon2-cffi or libargon2.so.1."""
    for name, val, lo, hi in (
        ("time_cost", time_cost, MIN_ARGON2_TIME_COST, MAX_ARGON2_TIME_COST),
        ("memory_cost", memory_cost, MIN_ARGON2_MEMORY_COST, MAX_ARGON2_MEMORY_COST),
        ("parallelism", parallelism, MIN_ARGON2_PARALLELISM, MAX_ARGON2_PARALLELISM),
        ("hash_len", hash_len, 16, 64),
    ):
        if type(val) is not int or val < lo or val > hi:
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


def _keyutils_desc(dir_hash16: str, keyset_public_id: str) -> bytes:
    return f"connpy:v2:dek:{dir_hash16}:{keyset_public_id}".encode("ascii")


def _write_keyutils_dek(
    dir_hash16: str,
    keyset_public_id: str,
    payload: bytes,
    ttl_seconds: int,
) -> bool:
    if ttl_seconds <= 0:
        return False
    lib = _load_libkeyutils()
    if lib is None:
        return False
    desc = _keyutils_desc(dir_hash16, keyset_public_id)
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


def _read_keyutils_dek(dir_hash16: str, keyset_public_id: str) -> bytes | None:
    lib = _load_libkeyutils()
    if lib is None:
        return None
    desc = _keyutils_desc(dir_hash16, keyset_public_id)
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


def purge_session_caches(config_dir: str, keyset_public_id: str | None = None) -> int:
    """Unlink cached libkeyutils session keys for config_dir (recovery-safe)."""
    lib = _load_libkeyutils()
    if lib is None:
        return 0
    dir_hash16 = (
        config_dir
        if (len(config_dir) == 16 and re.fullmatch(r"[0-9a-f]{16}", config_dir))
        else compute_dir_hash16(config_dir)
    )
    candidates: list[str] = []
    if keyset_public_id:
        candidates.append(keyset_public_id)
    else:
        for fname in (KEYBAG_FILENAME, VAULT_KEYSET_FILENAME):
            fpath = os.path.join(config_dir, fname)
            with suppress(OSError, ValueError):
                raw = _read_regular_0600_text(fpath, strict_mode=False)
                if fname == KEYBAG_FILENAME:
                    pub = json.loads(raw).get("keyset_public_id")
                else:
                    pub = raw.strip()
                if isinstance(pub, str) and pub and pub not in candidates:
                    candidates.append(pub)

    removed = 0
    for pub_id in candidates:
        desc = _keyutils_desc(dir_hash16, pub_id)
        for keyring_id in (KEY_SPEC_SESSION_KEYRING, KEY_SPEC_USER_SESSION_KEYRING):
            ctypes.set_errno(0)
            kid = int(lib.keyctl_search(ctypes.c_int32(keyring_id), b"user", desc, 0))
            if (
                kid > 0
                and int(lib.keyctl_unlink(ctypes.c_int32(kid), ctypes.c_int32(keyring_id))) == 0
            ):
                removed += 1
    return removed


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
    ) -> None:
        self.config_dir = os.path.abspath(config_dir)
        self.timeout = float(timeout)
        self.non_blocking = bool(non_blocking)
        self._lock_key = os.path.realpath(self.config_dir)
        self._lock_path = os.path.join(self.config_dir, VAULT_LOCK_FILENAME)
        self._entry: _VaultLockEntry | None = None
        self._fd: int | None = None
        self._reentrant = False

    def __enter__(self) -> VaultFileLock:  # noqa: PYI034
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
            self._release_registry_ref()


def _sync_vault_keyset_locked(config_dir: str, keyset_public_id: str) -> str:
    """Atomically write <config_dir>/.vault.keyset (0o600) with keyset_public_id."""
    if not isinstance(keyset_public_id, str) or not keyset_public_id.strip():
        raise KeybagIntegrityError("Invalid keyset_public_id for .vault.keyset")
    target = os.path.join(os.path.abspath(config_dir), VAULT_KEYSET_FILENAME)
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
    ) -> None:
        self.config_dir = os.path.abspath(config_dir)
        self.keybag_path = (
            os.path.abspath(keybag_path)
            if keybag_path
            else os.path.join(self.config_dir, KEYBAG_FILENAME)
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
        self._k8s_stat: tuple[str, tuple[int, int, int, int]] | None = None
        self._loaded_keybag_stat: tuple[int, int, int, int] | None = None
        self._config_settings_getter: Callable[[], dict[str, Any]] | None = config_settings_getter

    @property
    def dir_hash16(self) -> str:
        return compute_dir_hash16(self.config_dir)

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
        raw = _read_keyutils_dek(self.dir_hash16, pub_id)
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

    def _resolve_k8s_kek_paths(self, slot: dict[str, Any]) -> list[str]:
        env_path = os.environ.get("CONNPY_KEK_PATH", "").strip()
        if env_path:
            parent = os.path.dirname(os.path.abspath(env_path))
            return [os.path.abspath(env_path), os.path.join(parent, "kek.prev.key")]
        env_dir = os.environ.get("CONNPY_K8S_KEK_DIR", "").strip()
        kek_dir = env_dir or str(slot.get("kek_dir") or "").strip() or os.path.join(self.config_dir, "k8s_kek")
        abs_dir = os.path.abspath(kek_dir)
        return [os.path.join(abs_dir, "kek.key"), os.path.join(abs_dir, "kek.prev.key")]

    def _try_k8s_unlock_locked(self, header: dict[str, Any]) -> bool:
        k8s_slots = [s for s in header["slots"] if s.get("type") == "k8s"]
        for slot in k8s_slots:
            for kpath in self._resolve_k8s_kek_paths(slot):
                if not os.path.lexists(kpath):
                    continue
                try:
                    open_flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
                    fd = os.open(kpath, open_flags)
                    try:
                        st = os.fstat(fd)
                        if not stat.S_ISREG(st.st_mode) or (st.st_mode & 0o027) != 0:
                            continue
                        raw = os.read(fd, 4096)
                    finally:
                        with suppress(OSError):
                            os.close(fd)
                    kek32 = _decode_raw_kek_material(raw)
                    vmk, deks = self._try_unlock_from_slot_kek(header, slot, kek32)
                except Exception:  # noqa: BLE001, S112
                    continue

                self._unlocked_deks = deks
                self._vmk = vmk
                self._sync_public_fields_locked(header)
                self._unlock_source = "k8s"
                self._unlock_deadline_monotonic = None
                st_tup = self._stat_tuple(kpath)
                self._k8s_stat = (kpath, st_tup) if st_tup is not None else None
                self._loaded_keybag_stat = self._stat_tuple(self.keybag_path)
                return True
        return False

    def _keyring_account_for(self, keyset_public_id: str, revision: int) -> str:
        return f"keybag://{self.dir_hash16}/{keyset_public_id}/r{int(revision)}"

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
                kpath, prev_st = self._k8s_stat
                if self._stat_tuple(kpath) != prev_st:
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
        return _write_keyutils_dek(self.dir_hash16, self._keyset_public_id, payload, ttl_seconds)

    def unlock_with_passphrase(
        self,
        passphrase: str,
        *,
        ttl_seconds: int | None = None,
        cache_session: bool = True,
    ) -> bool:
        if not isinstance(passphrase, str) or not passphrase:
            raise KeybagLockedError("Passphrase cannot be empty")
        hdr = read_keybag_public_header(self.keybag_path)
        slots = [s for s in hdr["slots"] if s.get("type") == "passphrase"]
        if not slots:
            raise KeybagLockedError("No passphrase slot configured in keybag.json")

        last_err: Exception | None = None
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
                vmk, deks = self._try_unlock_from_slot_kek(hdr, slot, kek32)
                with self._state_lock:
                    self._unlocked_deks = deks
                    self._vmk = vmk
                    self._sync_public_fields_locked(hdr)
                    self._unlock_source = "passphrase"
                    self._k8s_stat = None
                    self._loaded_keybag_stat = self._stat_tuple(self.keybag_path)
                    cfg_dict = self._config_settings_getter() if self._config_settings_getter else {}
                    eff_ttl = (
                        parse_unlock_ttl(ttl_seconds)
                        if ttl_seconds is not None
                        else resolve_effective_unlock_ttl(cfg_dict)
                    )
                    self._unlock_deadline_monotonic = (
                        time.monotonic() + eff_ttl if eff_ttl > 0 else None
                    )
                    if cache_session and eff_ttl > 0:
                        self._cache_deks_to_keyutils_locked(eff_ttl)
                return True
            except Exception as exc:  # noqa: BLE001
                last_err = exc
        if isinstance(last_err, SecretStoreDependencyError):
            raise last_err
        raise KeybagLockedError("Invalid vault passphrase")

    def unlock_with_recovery(
        self,
        recovery_key: str,
        *,
        ttl_seconds: int | None = None,
        cache_session: bool = False,
    ) -> bool:
        norm = _normalize_recovery_key(recovery_key)
        if not norm:
            raise KeybagLockedError("Recovery key cannot be empty")
        hdr = read_keybag_public_header(self.keybag_path)
        slots = [s for s in hdr["slots"] if s.get("type") == "recovery"]
        if not slots:
            raise KeybagLockedError("No recovery slot configured in keybag.json")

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
                vmk, deks = self._try_unlock_from_slot_kek(hdr, slot, kek32)
                with self._state_lock:
                    self._unlocked_deks = deks
                    self._vmk = vmk
                    self._sync_public_fields_locked(hdr)
                    self._unlock_source = "recovery"
                    self._k8s_stat = None
                    self._loaded_keybag_stat = self._stat_tuple(self.keybag_path)
                    cfg_dict = self._config_settings_getter() if self._config_settings_getter else {}
                    eff_ttl = (
                        parse_unlock_ttl(ttl_seconds)
                        if ttl_seconds is not None
                        else resolve_effective_unlock_ttl(cfg_dict)
                    )
                    self._unlock_deadline_monotonic = (
                        time.monotonic() + eff_ttl if eff_ttl > 0 else None
                    )
                    if cache_session and eff_ttl > 0:
                        self._cache_deks_to_keyutils_locked(eff_ttl)
                return True
            except SecretStoreDependencyError:
                raise
            except Exception:  # noqa: BLE001, S112
                continue
        raise KeybagLockedError("Invalid recovery key")

    def ensure_unlocked(
        self,
        *,
        interactive: bool = False,
        ttl_seconds: int | None = None,
        auto_cache: bool | None = None,
        passphrase_provider: Callable[[str], str] | None = None,
    ) -> bool:
        """Ensure DEK is unlocked via RAM -> libkeyutils -> s_k8s -> s_keyring -> optional TTY."""
        if self.revalidate_session_unlock():
            return True

        hdr = read_keybag_public_header(self.keybag_path)
        with self._state_lock:
            self._sync_public_fields_locked(hdr)
            if self._try_libkeyutils_unlock_locked(hdr):
                return True
            if self._try_k8s_unlock_locked(hdr):
                return True
            if self._try_keyring_unlock_locked(hdr):
                return True

        if interactive:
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
            )

        raise KeybagLockedError(
            "Vault is locked. Run 'connpy security unlock' or enroll K8s/keyring slot."
        )

    def lock(self, *, purge_all_dir: bool = True) -> None:
        """Clear RAM key state and unlink libkeyutils session cache (recovery-safe)."""
        with self._state_lock:
            pub_id = self._keyset_public_id
            self._clear_ram_state_locked()
        if purge_all_dir:
            purge_session_caches(self.config_dir, None)
        elif pub_id:
            purge_session_caches(self.config_dir, pub_id)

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

    def decrypt(self, token: Any, *, owner_scope: str, field_type: str) -> str:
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

        self.ensure_unlocked(interactive=False)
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
        self.decrypt(token, owner_scope=owner_scope, field_type=field_type)
        parsed = parse_enc_v2_header(token)
        if check_active_kid and parsed["kid"] != self.active_kid:
            raise ActiveKeyMismatchError(
                f"Envelope key ID {parsed['kid']!r} does not match active_kid {self.active_kid!r}"
            )
        return parsed

    def check_vault_keyset_consistency(self) -> dict[str, Any]:
        """Compare keybag.json keyset_public_id against <config_dir>/.vault.keyset."""
        hdr = read_keybag_public_header(self.keybag_path)
        expected = hdr["keyset_public_id"]
        keyset_path = os.path.join(self.config_dir, VAULT_KEYSET_FILENAME)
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

    def sync_vault_keyset_locked(self) -> str:
        """Self-repair <config_dir>/.vault.keyset from keybag.json under VaultFileLock."""
        hdr = read_keybag_public_header(self.keybag_path)
        return _sync_vault_keyset_locked(self.config_dir, hdr["keyset_public_id"])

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
            keyring_account = f"keybag://{dir_hash16}/{keyset_public_id}/r1"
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
        _sync_vault_keyset_locked(self.config_dir, updated["keyset_public_id"])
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
            with VaultFileLock(self.config_dir):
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
        """Two-phase lock-free enroll-k8s reading kek.key from kek_dir or CONNPY_K8S_KEK_DIR."""
        eff_dir = os.path.abspath(
            kek_dir or os.environ.get("CONNPY_K8S_KEK_DIR", "").strip() or os.path.join(self.config_dir, "k8s_kek")
        )
        kek_file = os.path.join(eff_dir, "kek.key")
        if not os.path.lexists(kek_file):
            raise InvalidConfigurationError(f"K8s KEK file not found: {kek_file}")
        raw_text = _read_regular_0600_text(kek_file, strict_mode=True, allow_group_read=True, max_bytes=4096)
        kek32 = _decode_raw_kek_material(raw_text.encode("utf-8"))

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
            with VaultFileLock(self.config_dir):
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

    def change_passphrase(
        self,
        new_passphrase: str | None = None,
        *,
        config_obj: Any = None,
        interactive: bool = True,
        passphrase_provider: Callable[[str], str] | None = None,
        new_passphrase_provider: Callable[[], str] | None = None,
        kdf_params: dict[str, int] | None = None,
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
            with VaultFileLock(self.config_dir):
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
                return _do_commit()
        return _do_commit()

    def rotate_recovery(
        self,
        *,
        config_obj: Any = None,
        interactive: bool = True,
        passphrase_provider: Callable[[str], str] | None = None,
        confirm_provider: Callable[[str], str] | None = None,
        kdf_params: dict[str, int] | None = None,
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
            with VaultFileLock(self.config_dir):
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
                return _do_commit()
        return _do_commit()

    def get_status(self, *, repair_keyset: bool = False) -> dict[str, Any]:
        """Return non-secret vault security status, optionally self-repairing .vault.keyset."""
        journal_path = os.path.join(self.config_dir, MIGRATE_JOURNAL_FILENAME)
        has_journal = os.path.lexists(journal_path)
        if not os.path.lexists(self.keybag_path):
            return {
                "v2_active": False,
                "keybag_exists": False,
                "migration_journal_present": has_journal,
                "unlocked": False,
                "slots": [],
                "vault_keyset_repaired": False,
            }
        hdr = self.read_keybag_public_header()
        consistency = self.check_vault_keyset_consistency()
        repaired = False
        if repair_keyset and not has_journal and not consistency["consistent"]:
            with VaultFileLock(self.config_dir):
                self.sync_vault_keyset_locked()
                consistency = self.check_vault_keyset_consistency()
                repaired = True

        unlocked = False
        unlock_source: str | None = None
        try:
            unlocked = self.ensure_unlocked(interactive=False)
            with self._state_lock:
                unlock_source = self._unlock_source
        except KeybagLockedError:
            unlocked = False

        return {
            "v2_active": True,
            "keybag_exists": True,
            "migration_journal_present": has_journal,
            "keyset_public_id": hdr["keyset_public_id"],
            "active_kid": hdr["active_kid"],
            "kek_kid": hdr.get("kek_kid"),
            "revision": hdr["revision"],
            "portable_revision": hdr["portable_revision"],
            "portable_rekey_pending": bool(hdr.get("portable_rekey_pending", False)),
            "slots": [s.get("type") for s in hdr["slots"]],
            "unlocked": unlocked,
            "unlock_source": unlock_source,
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
