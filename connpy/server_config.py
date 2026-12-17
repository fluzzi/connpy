"""Dedicated multi-user server configuration (server.yaml, server.keybag.json, shared_plugins/)."""

from __future__ import annotations

import datetime
import errno
import fcntl
import getpass
import hashlib
import io
import json
import os
import re
import shutil
import socket
import stat
import tarfile
import threading
import time
import urllib.parse
from collections.abc import Callable
from contextlib import suppress
from copy import deepcopy
from types import MappingProxyType
from typing import Any, Literal

import yaml

from . import printer
from .auth_token_store import TokenStore, _is_mock_obj
from .auth_utils import is_enc_v2_blob, is_rsa_blob
from .configfile import (
    ConcurrentModificationError,
    normalize_hostname_for_sync_instance,
    validate_sync_instance,
    validate_sync_retention,
)
from .login_rate_limit import validate_login_rate_limit_section
from .secret_store import (
    KEYRING_SERVICE_NAME,
    MAX_SERVER_BACKUP_TAR_BYTES,
    MIN_PASSPHRASE_STRIPPED_LEN,
    SERVER_BACKUP_BLOCKED_FILENAMES,
    SERVER_CONFIG_FILENAME,
    SERVER_KEYBAG_FILENAME,
    SERVER_LOCK_FILENAME,
    SERVER_MIGRATE_JOURNAL_FILENAME,
    SERVER_MIGRATED_FILENAME,
    SERVER_PRE_RESTORE_BAK_FILENAME,
    SERVER_RESTART_REQUIRED_FILENAME,
    SERVER_RESTORE_ARTIFACTS,
    SERVER_RESTORE_JOURNAL_FILENAME,
    SERVER_RESTORE_STAGED_DIRNAME,
    SERVER_SERVE_LOCK_FILENAME,
    SERVER_VAULT_KEYSET_FILENAME,
    RegistryFileLock,
    SecretStore,
    ServerRestoreFenceError,
    VaultFileLock,
    _aead_decrypt_raw,
    _atomic_write_0600_bytes,
    _decode_raw_kek_material,
    _format_aad_bytes,
    _fsync_dir,
    _sync_vault_keyset_locked,
    _unwrap_bytes_with_kek,
    check_server_restore_fence_locked,
    compute_dir_hash16,
    delete_keyring_entry,
    enter_server_recovery_write_scope,
    open_server_backup_bundle,
    purge_configdir_session_caches,
    read_keybag_public_header,
    read_server_restore_journal_strict,
    seal_server_backup_bundle,
    seal_value_with_raw_dek,
    sha256_or_none,
    sha256_or_none_tree,
    validate_client_aad_pair,
    validate_sso_provider_name,
)
from .services.exceptions import (
    InvalidConfigurationError,
    KeybagIntegrityError,
    LegacyCiphertextRejectedError,
    PlaintextSecretRejectedError,
    VaultLockBusyError,
)

_UTC = datetime.timezone.utc  # noqa: UP017

DEFAULT_SERVER_LOCK_TIMEOUT_SECONDS = 5.0
SHARED_PLUGINS_DIRNAME = "shared_plugins"
PERSONAL_CONFIG_FILENAME = "config.yaml"
CONFIG_CACHE_FILENAME = ".config.cache.json"
SERVER_MIGRATE_BAK_FILENAME = "config.yaml.server_migrate.bak"
SERVER_YAML_STAGED_FILENAME = ".server.yaml.staged"
SERVER_KEYBAG_STAGED_FILENAME = ".server.keybag.json.staged"
CONFIG_YAML_SERVER_STAGED_FILENAME = ".config.yaml.server_staged"
SHARED_PLUGINS_STAGED_DIRNAME = ".shared_plugins.staged"

ALLOWED_SERVER_TOP_LEVEL_KEYS: frozenset[str] = frozenset(
    {
        "schema_version",
        "min_security_version",
        "require_auth",
        "allow_remote_admin_backup",
        "server_instance",
        "sync_retention",
        "tls",
        "sso",
        "ai",
        "login_rate_limit",
        "grpc_max_workers",
        "sftp",
    }
)
ALLOWED_SERVER_TLS_KEYS: frozenset[str] = frozenset(
    {"cert", "key", "client_ca_cert", "require_client_cert"}
)
ALLOWED_CLIENT_TLS_KEYS: frozenset[str] = frozenset(
    {"ca_cert", "client_cert", "client_key", "server_name"}
)
LEGACY_SERVER_TOP_LEVEL_KEYS: frozenset[str] = frozenset({"require_auth", "sso"})
SERVER_ONLY_SETTING_KEYS: frozenset[str] = frozenset(
    {
        "require_auth",
        "sso",
        "allow_remote_admin_backup",
        "login_rate_limit",
        "grpc_max_workers",
        "sftp",
    }
)
POST_MIGRATION_EVIDENCE_NAMES: tuple[str, ...] = (
    SERVER_MIGRATED_FILENAME,
    SERVER_KEYBAG_FILENAME,
    SERVER_VAULT_KEYSET_FILENAME,
    SHARED_PLUGINS_DIRNAME,
    SERVER_MIGRATE_JOURNAL_FILENAME,
    SERVER_RESTORE_JOURNAL_FILENAME,
    SERVER_PRE_RESTORE_BAK_FILENAME,
    SERVER_RESTART_REQUIRED_FILENAME,
)

_SSO_PROVIDER_NAME_RE = re.compile(r"^[^\s:/\\\x00-\x1f\x7f]{1,128}$")
_PLUGIN_FILENAME_RE = re.compile(r"^([a-z]{1,15})\.py(?:\.bkp)?$")
_MCP_CREDENTIAL_FIELDS: frozenset[str] = frozenset(
    {"token", "api_key", "bearer_token", "secret", "password"}
)
_URL_CREDENTIAL_QUERY_KEYS: frozenset[str] = frozenset(
    {
        "token",
        "api_key",
        "apikey",
        "access_token",
        "bearer_token",
        "secret",
        "password",
        "auth",
        "key",
    }
)
_AI_SECRET_FIELD_BY_ROLE: dict[str, str] = {
    "engineer": "ai.engineer.api_key",
    "architect": "ai.architect.api_key",
}
_DEFAULT_MAX_YAML_BYTES = 4 * 1024 * 1024

_WARNED_ROOT_RESIDUAL_PATHS: set[str] = set()
_WARNED_STATE_B_ROOTS: set[str] = set()
_WARN_LOCK = threading.Lock()


class ServerConfigError(InvalidConfigurationError):
    """Raised fail-closed on server.yaml / server vault integrity or schema violations."""


class _ServerLockEntry:
    def __init__(self, lock_path: str) -> None:
        self.lock_path = lock_path
        self.thread_lock = threading.Lock()
        self.refcount = 0
        self.owner_tid: int | None = None
        self.depth = 0


_SERVER_LOCK_REGISTRY_LOCK = threading.Lock()
_SERVER_LOCK_REGISTRY: dict[str, _ServerLockEntry] = {}


class ServerFileLock:
    """Thread-reentrant + cross-process flock mutex on <server_root>/.server.lock (5.0s)."""

    def __init__(
        self,
        server_root: str,
        *,
        timeout: float = DEFAULT_SERVER_LOCK_TIMEOUT_SECONDS,
        non_blocking: bool = False,
        lock_filename: str = SERVER_LOCK_FILENAME,
    ) -> None:
        self.server_root = os.path.abspath(server_root)
        self.timeout = float(timeout)
        self.non_blocking = bool(non_blocking)
        allowed_lock_filenames = {SERVER_LOCK_FILENAME, SERVER_SERVE_LOCK_FILENAME}
        if not isinstance(lock_filename, str) or lock_filename not in allowed_lock_filenames:
            raise ValueError(f"Unsupported server lock filename: {lock_filename!r}")
        self.lock_filename = lock_filename
        self._lock_key = f"{os.path.realpath(self.server_root)}::{lock_filename}"
        self._lock_path = os.path.join(self.server_root, lock_filename)
        self._entry: _ServerLockEntry | None = None
        self._fd: int | None = None
        self._reentrant = False

    def __enter__(self) -> ServerFileLock:  # noqa: PYI034
        os.makedirs(self.server_root, mode=0o700, exist_ok=True)
        deadline = time.monotonic() + (0.0 if self.non_blocking else max(0.0, self.timeout))
        with _SERVER_LOCK_REGISTRY_LOCK:
            entry = _SERVER_LOCK_REGISTRY.get(self._lock_key)
            if entry is None:
                entry = _ServerLockEntry(self._lock_path)
                _SERVER_LOCK_REGISTRY[self._lock_key] = entry
            entry.refcount += 1
            self._entry = entry

        tid = threading.get_ident()
        if entry.owner_tid == tid:
            entry.depth += 1
            self._reentrant = True
            return self

        acquired_thread = False
        try:
            if self.non_blocking:
                acquired_thread = entry.thread_lock.acquire(blocking=False)
            else:
                remaining = deadline - time.monotonic()
                if remaining > 0:
                    acquired_thread = entry.thread_lock.acquire(timeout=remaining)
                else:
                    acquired_thread = entry.thread_lock.acquire(blocking=False)
            if not acquired_thread:
                raise VaultLockBusyError(
                    f"Server lock busy: could not acquire thread lock for {self._lock_path}"
                )

            open_flags = os.O_WRONLY | os.O_CREAT | getattr(os, "O_NOFOLLOW", 0)
            while True:
                if os.path.islink(self._lock_path):
                    raise ServerConfigError(f"Refusing symlink server lock file: {self._lock_path}")
                fd = os.open(self._lock_path, open_flags, 0o600)
                try:
                    st_fd = os.fstat(fd)
                    st_path = os.lstat(self._lock_path)
                    if (
                        not stat.S_ISREG(st_fd.st_mode)
                        or st_fd.st_dev != st_path.st_dev
                        or st_fd.st_ino != st_path.st_ino
                    ):
                        raise ServerConfigError(f"Invalid server lock file inode: {self._lock_path}")
                    if st_fd.st_uid != os.getuid():
                        raise ServerConfigError(
                            f"Refusing server lock file owned by UID {st_fd.st_uid}: {self._lock_path}"
                        )
                    if (st_fd.st_mode & 0o077) != 0:
                        os.fchmod(fd, 0o600)

                    try:
                        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                    except BlockingIOError:
                        if self.non_blocking or time.monotonic() >= deadline:
                            raise VaultLockBusyError(
                                f"Server lock busy: timed out waiting on {self._lock_path}"
                            ) from None
                        os.close(fd)
                        fd = -1
                        time.sleep(min(0.05, max(0.005, deadline - time.monotonic())))
                        continue

                    post_st = os.lstat(self._lock_path)
                    if post_st.st_dev != st_fd.st_dev or post_st.st_ino != st_fd.st_ino:
                        raise ServerConfigError(f"Server lock file replaced concurrently: {self._lock_path}")
                    self._fd = fd
                    entry.owner_tid = tid
                    entry.depth = 1
                    return self
                except BaseException:
                    if fd >= 0:
                        with suppress(OSError):
                            os.close(fd)
                    raise
        except BaseException:
            if acquired_thread:
                entry.owner_tid = None
                entry.depth = 0
                entry.thread_lock.release()
            with _SERVER_LOCK_REGISTRY_LOCK:
                entry.refcount -= 1
                if entry.refcount <= 0 and _SERVER_LOCK_REGISTRY.get(self._lock_key) is entry:
                    _SERVER_LOCK_REGISTRY.pop(self._lock_key, None)
            raise

    def __exit__(self, exc_type: object, exc: object, tb: object) -> None:
        entry = self._entry
        if entry is None:
            return
        try:
            if self._reentrant:
                entry.depth -= 1
                return
            fd = self._fd
            self._fd = None
            entry.owner_tid = None
            entry.depth = 0
            if fd is not None:
                with suppress(OSError):
                    fcntl.flock(fd, fcntl.LOCK_UN)
                with suppress(OSError):
                    os.close(fd)
            entry.thread_lock.release()
        finally:
            with _SERVER_LOCK_REGISTRY_LOCK:
                entry.refcount -= 1
                if entry.refcount <= 0 and _SERVER_LOCK_REGISTRY.get(self._lock_key) is entry:
                    _SERVER_LOCK_REGISTRY.pop(self._lock_key, None)


def has_post_migration_evidence(server_root: str) -> bool:
    """Return True if any post-migration server artifact/marker exists under server_root."""
    root = os.path.abspath(server_root)
    return any(os.path.lexists(os.path.join(root, name)) for name in POST_MIGRATION_EVIDENCE_NAMES)


def _is_env_var_ref(val: Any) -> bool:
    return isinstance(val, str) and val.startswith("$") and len(val) > 1


def _warn_once(cache_set: set[str], key: str, message: str) -> None:
    with _WARN_LOCK:
        if key in cache_set:
            return
        cache_set.add(key)
    printer.warning(message)


def read_regular_0600_server_yaml_bytes(path: str, *, max_bytes: int = _DEFAULT_MAX_YAML_BYTES) -> bytes:
    """Open regular 0o600 UID-owned server.yaml without following symlinks and emit K8s diagnostics."""
    open_flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
    try:
        fd = os.open(path, open_flags)
    except OSError as exc:
        if exc.errno == errno.ENOENT:
            raise FileNotFoundError(exc.errno, os.strerror(exc.errno), path) from exc
        if exc.errno == errno.ELOOP:
            raise ServerConfigError(
                f"Refusing to load symlinked or non-regular server.yaml at '{path}'; "
                "in Kubernetes, mount via subPath or copy onto an RWO PVC as a regular 0600 file."
            ) from exc
        raise ServerConfigError(f"Unable to open server.yaml at '{path}': {exc}") from exc

    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise ServerConfigError(
                f"Refusing to load symlinked or non-regular server.yaml at '{path}'; "
                "in Kubernetes, mount via subPath or copy onto an RWO PVC as a regular 0600 file."
            )
        expected_uid = os.getuid()
        if st.st_uid != expected_uid:
            raise ServerConfigError(
                f"Refusing to load server.yaml at '{path}' owned by UID {st.st_uid} "
                f"(expected process UID {expected_uid}); fix with 'chown {expected_uid} {path}' "
                "or set matching pod securityContext.runAsUser."
            )
        mode_bits = stat.S_IMODE(st.st_mode)
        if (st.st_mode & 0o077) != 0:
            raise ServerConfigError(
                f"Refusing to load server.yaml at '{path}' with insecure permissions {oct(mode_bits)} "
                f"(expected 0o600); fix with 'chmod 600 {path}' or set Secret defaultMode: 0600 (384)."
            )
        if st.st_size > max_bytes:
            raise ServerConfigError(f"server.yaml at '{path}' exceeds {max_bytes} byte safety limit")
        with os.fdopen(fd, "rb") as fp:
            fd = -1
            data = fp.read(max_bytes + 1)
        if len(data) > max_bytes:
            raise ServerConfigError(f"server.yaml at '{path}' exceeds {max_bytes} byte safety limit")
        return data
    finally:
        if fd >= 0:
            with suppress(OSError):
                os.close(fd)


def _read_regular_0600_bytes(path: str, *, strict_mode: bool = True, max_bytes: int = _DEFAULT_MAX_YAML_BYTES) -> bytes:
    """Read a regular UID-owned 0o600 non-symlink file safely."""
    open_flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
    try:
        fd = os.open(path, open_flags)
    except OSError as exc:
        if exc.errno == errno.ENOENT:
            raise FileNotFoundError(exc.errno, os.strerror(exc.errno), path) from exc
        if exc.errno == errno.ELOOP:
            raise ServerConfigError(f"Refusing symlink file: {path}") from exc
        raise ServerConfigError(f"Unable to read '{path}': {exc}") from exc

    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise ServerConfigError(f"Expected regular file: {path}")
        if st.st_uid != os.getuid():
            raise ServerConfigError(f"File '{path}' not owned by current user (UID {os.getuid()})")
        if strict_mode and (st.st_mode & 0o077) != 0:
            raise ServerConfigError(
                f"File '{path}' has insecure permissions {oct(stat.S_IMODE(st.st_mode))} (expected 0o600)"
            )
        if st.st_size > max_bytes:
            raise ServerConfigError(f"File '{path}' exceeds maximum size {max_bytes} bytes")
        with os.fdopen(fd, "rb") as fp:
            fd = -1
            data = fp.read(max_bytes + 1)
        if len(data) > max_bytes:
            raise ServerConfigError(f"File '{path}' exceeds maximum size {max_bytes} bytes")
        return data
    finally:
        if fd >= 0:
            with suppress(OSError):
                os.close(fd)


def _verify_regular_0700_dir(path: str, *, create_if_missing: bool = False) -> None:
    target = os.path.abspath(path)
    if not os.path.lexists(target):
        if not create_if_missing:
            return
        os.makedirs(target, mode=0o700, exist_ok=True)
    st = os.lstat(target)
    if stat.S_ISLNK(st.st_mode) or not stat.S_ISDIR(st.st_mode):
        raise ServerConfigError(f"Expected regular directory at '{target}' (symlink refused)")
    if st.st_uid != os.getuid():
        raise ServerConfigError(f"Directory '{target}' not owned by current user (UID {os.getuid()})")
    if (st.st_mode & 0o077) != 0:
        raise ServerConfigError(
            f"Directory '{target}' has insecure permissions {oct(stat.S_IMODE(st.st_mode))} (expected 0o700)"
        )


def _ensure_secure_0700_dir(path: str) -> None:
    target = os.path.abspath(path)
    if not os.path.lexists(target):
        os.makedirs(target, mode=0o700, exist_ok=True)
        _fsync_dir(os.path.dirname(target))
    st = os.lstat(target)
    if stat.S_ISLNK(st.st_mode) or not stat.S_ISDIR(st.st_mode):
        raise ServerConfigError(f"Expected regular directory at '{target}' (symlink refused)")
    if st.st_uid != os.getuid():
        raise ServerConfigError(f"Directory '{target}' not owned by current user (UID {os.getuid()})")
    if (st.st_mode & 0o077) != 0:
        os.chmod(target, 0o700)


def _rmtree_safe(path: str) -> None:
    target = os.path.abspath(path)
    if not os.path.lexists(target):
        return
    st = os.lstat(target)
    if stat.S_ISLNK(st.st_mode) or not stat.S_ISDIR(st.st_mode):
        with suppress(FileNotFoundError):
            os.unlink(target)
        return
    shutil.rmtree(target)


def _stat_fp_or_none(path: str) -> tuple[int, int, int, int] | None:
    try:
        st = os.lstat(path)
    except OSError:
        return None
    if stat.S_ISLNK(st.st_mode) or not stat.S_ISREG(st.st_mode):
        return None
    return (int(st.st_dev), int(st.st_ino), int(st.st_size), int(st.st_mtime_ns))


def check_v2_secret_scalar(val: Any, context_label: str, *, allow_env_var: bool = True) -> None:
    """Enforce enc:v2 or optional $ENV_VAR on secret scalars when v2 security is active."""
    if val in (None, ""):
        return
    if not isinstance(val, str):
        raise PlaintextSecretRejectedError(
            f"{context_label} must be an enc:v2 token or $ENV_VAR string"
        )
    if allow_env_var and _is_env_var_ref(val):
        return
    if is_enc_v2_blob(val):
        return
    if is_rsa_blob(val):
        raise LegacyCiphertextRejectedError(
            f"Legacy encrypted secret rejected in {context_label}; enc:v2 required"
        )
    raise PlaintextSecretRejectedError(
        f"Plaintext secret rejected in {context_label}; enc:v2 or $ENV_VAR required"
    )


def validate_mcp_server_credentials(
    srv_name: str,
    srv_cfg: Any,
    *,
    require_v2: bool,
) -> None:
    """Validate structure and credential fields for one ai.mcp_servers.<name> entry."""
    if not isinstance(srv_cfg, dict):
        raise ServerConfigError(f"ai.mcp_servers.{srv_name} must be a mapping")
    url_val = srv_cfg.get("url")
    if url_val not in (None, "") and not isinstance(url_val, str):
        raise ServerConfigError(f"ai.mcp_servers.{srv_name}.url must be a string")
    if require_v2 and isinstance(url_val, str) and url_val.strip():
        parsed = urllib.parse.urlsplit(url_val.strip())
        if parsed.username or parsed.password:
            raise PlaintextSecretRejectedError(
                f"Embedded URL credentials in ai.mcp_servers.{srv_name}.url rejected under enc:v2; "
                "use headers with enc:v2 or $ENV_VAR"
            )
        for qk, qv in urllib.parse.parse_qsl(parsed.query, keep_blank_values=True):
            if qk.lower() in _URL_CREDENTIAL_QUERY_KEYS and qv:
                check_v2_secret_scalar(
                    qv,
                    f"ai.mcp_servers.{srv_name}.url?{qk}",
                    allow_env_var=True,
                )

    headers = srv_cfg.get("headers")
    if headers is not None and not isinstance(headers, dict):
        raise ServerConfigError(f"ai.mcp_servers.{srv_name}.headers must be a mapping")

    if require_v2:
        for fk in _MCP_CREDENTIAL_FIELDS:
            if fk in srv_cfg:
                check_v2_secret_scalar(srv_cfg.get(fk), f"ai.mcp_servers.{srv_name}.{fk}")
        if isinstance(headers, dict):
            for hk, hv in headers.items():
                check_v2_secret_scalar(hv, f"ai.mcp_servers.{srv_name}.headers[{hk!r}]")


def _has_any_enc_v2_in_obj(obj: Any) -> bool:
    if isinstance(obj, str):
        return is_enc_v2_blob(obj)
    if isinstance(obj, dict):
        return any(_has_any_enc_v2_in_obj(v) for v in obj.values())
    if isinstance(obj, list):
        return any(_has_any_enc_v2_in_obj(v) for v in obj)
    return False


def _validate_sso_section(sso_raw: Any, *, require_v2: bool) -> dict[str, Any]:
    if sso_raw is None:
        return {"providers": {}}
    if not isinstance(sso_raw, dict):
        raise ServerConfigError("server.yaml 'sso' must be a mapping")
    unknown_sso = set(sso_raw.keys()) - {"providers"}
    if unknown_sso:
        raise ServerConfigError(f"Unknown keys under server.yaml 'sso': {sorted(unknown_sso)}")
    providers_raw = sso_raw.get("providers")
    if providers_raw is None:
        return {"providers": {}}
    if not isinstance(providers_raw, dict):
        raise ServerConfigError("server.yaml 'sso.providers' must be a mapping")

    clean_providers: dict[str, Any] = {}
    for pname, pcfg in providers_raw.items():
        if not isinstance(pname, str) or pname in (".", "..") or not _SSO_PROVIDER_NAME_RE.fullmatch(pname):
            raise ServerConfigError(f"Invalid SSO provider identifier: {pname!r}")
        if not isinstance(pcfg, dict):
            raise ServerConfigError(f"server.yaml 'sso.providers.{pname}' must be a mapping")
        p_copy = deepcopy(pcfg)
        if "secret" in p_copy and require_v2:
            check_v2_secret_scalar(p_copy.get("secret"), f"sso.providers.{pname}.secret")
        clean_providers[pname] = p_copy
    return {"providers": clean_providers}


def _validate_ai_section(ai_raw: Any, *, require_v2: bool) -> dict[str, Any] | None:
    if ai_raw is None:
        return None
    if not isinstance(ai_raw, dict):
        raise ServerConfigError("server.yaml 'ai' must be a mapping")
    if not ai_raw:
        return None
    ai_copy = deepcopy(ai_raw)

    if require_v2:
        for role_name, field_type in _AI_SECRET_FIELD_BY_ROLE.items():
            flat_key = f"{role_name}_api_key"
            if flat_key in ai_copy:
                check_v2_secret_scalar(ai_copy.get(flat_key), f"ai.{flat_key}")
            auth_key = f"{role_name}_auth"
            if isinstance(ai_copy.get(auth_key), dict) and "api_key" in ai_copy[auth_key]:
                check_v2_secret_scalar(ai_copy[auth_key].get("api_key"), f"ai.{auth_key}.api_key")
            if isinstance(ai_copy.get(role_name), dict) and "api_key" in ai_copy[role_name]:
                check_v2_secret_scalar(ai_copy[role_name].get("api_key"), f"ai.{role_name}.api_key")
            _ = field_type

    mcp_raw = ai_copy.get("mcp_servers")
    if mcp_raw is not None:
        if not isinstance(mcp_raw, dict):
            raise ServerConfigError("server.yaml 'ai.mcp_servers' must be a mapping")
        for srv_name, srv_cfg in mcp_raw.items():
            if not isinstance(srv_name, str) or not srv_name:
                raise ServerConfigError("server.yaml 'ai.mcp_servers' keys must be non-empty strings")
            validate_mcp_server_credentials(srv_name, srv_cfg, require_v2=require_v2)

    return ai_copy


def _validate_tls_section(tls_raw: Any) -> dict[str, Any]:
    if tls_raw is None:
        return {}
    if not isinstance(tls_raw, dict):
        raise ServerConfigError("server.yaml 'tls' must be a mapping")
    unknown = set(tls_raw.keys()) - ALLOWED_SERVER_TLS_KEYS
    if unknown:
        raise ServerConfigError(
            f"Unsupported keys under server.yaml 'tls': {sorted(unknown)}; "
            f"allowed keys are {sorted(ALLOWED_SERVER_TLS_KEYS)}"
        )
    out: dict[str, Any] = {}
    for k, v in tls_raw.items():
        if k == "require_client_cert":
            if v is not None and not isinstance(v, bool):
                raise ServerConfigError("server.yaml 'tls.require_client_cert' must be a boolean")
            if v is not None:
                out[k] = bool(v)
        else:
            if v is not None and not isinstance(v, str):
                raise ServerConfigError(f"server.yaml 'tls.{k}' must be a string path")
            if v is not None:
                out[k] = v
    return out


def validate_server_doc(
    doc: Any,
    *,
    server_root: str,
    check_keybag_header: bool = True,
) -> dict[str, Any]:
    """Strictly validate server.yaml against the closed schema and server keybag integrity."""
    if not isinstance(doc, dict):
        raise ServerConfigError("server.yaml root document must be a YAML mapping")

    unknown = set(doc.keys()) - ALLOWED_SERVER_TOP_LEVEL_KEYS
    if unknown:
        raise ServerConfigError(f"Unknown top-level keys in server.yaml: {sorted(unknown)}")

    schema_ver = doc.get("schema_version", 1)
    if type(schema_ver) is not int or schema_ver != 1:
        raise ServerConfigError(f"Unsupported server.yaml schema_version: {schema_ver!r} (expected 1)")

    msv = doc.get("min_security_version", 1)
    if type(msv) is not int or msv not in (1, 2):
        raise ServerConfigError(
            f"Unsupported server.yaml min_security_version: {msv!r} (expected 1 or 2)"
        )

    require_auth = doc.get("require_auth", False)
    if not isinstance(require_auth, bool):
        raise ServerConfigError("server.yaml 'require_auth' must be a boolean")

    allow_backup = doc.get("allow_remote_admin_backup", False)
    if not isinstance(allow_backup, bool):
        raise ServerConfigError("server.yaml 'allow_remote_admin_backup' must be a boolean")

    srv_instance = doc.get("server_instance")
    if srv_instance is not None:
        srv_instance = validate_sync_instance(srv_instance)

    sync_ret = doc.get("sync_retention")
    if sync_ret is not None:
        sync_ret = validate_sync_retention(sync_ret)

    keybag_path = os.path.join(os.path.abspath(server_root), SERVER_KEYBAG_FILENAME)
    keybag_exists = os.path.lexists(keybag_path)
    v2_active = bool(keybag_exists or msv >= 2 or _has_any_enc_v2_in_obj(doc))

    if v2_active and check_keybag_header:
        if not keybag_exists:
            raise KeybagIntegrityError(
                f"server.yaml requires enc:v2 but '{keybag_path}' does not exist"
            )
        read_keybag_public_header(keybag_path)

    clean_tls = _validate_tls_section(doc.get("tls"))
    clean_sso = _validate_sso_section(doc.get("sso"), require_v2=v2_active)
    clean_ai = _validate_ai_section(doc.get("ai"), require_v2=v2_active)
    raw_lrl = doc.get("login_rate_limit")
    clean_lrl = (
        validate_login_rate_limit_section(raw_lrl, error_cls=ServerConfigError)
        if raw_lrl is not None
        else None
    )
    from .services.sftp_service import (
        validate_grpc_max_workers,
        validate_sftp_config_section,
    )

    raw_gmw = doc.get("grpc_max_workers")
    clean_gmw = (
        validate_grpc_max_workers(raw_gmw, error_cls=ServerConfigError)
        if raw_gmw is not None
        else None
    )
    raw_sftp = doc.get("sftp")
    clean_sftp = (
        validate_sftp_config_section(raw_sftp, error_cls=ServerConfigError)
        if raw_sftp is not None
        else None
    )

    normalized: dict[str, Any] = {
        "schema_version": 1,
        "min_security_version": 2 if v2_active and msv < 2 else msv,
        "require_auth": require_auth,
        "allow_remote_admin_backup": allow_backup,
        "tls": clean_tls,
        "sso": clean_sso,
    }
    if srv_instance is not None:
        normalized["server_instance"] = srv_instance
    if sync_ret is not None:
        normalized["sync_retention"] = sync_ret
    if clean_ai is not None:
        normalized["ai"] = clean_ai
    if clean_lrl is not None:
        normalized["login_rate_limit"] = clean_lrl
    if clean_gmw is not None:
        normalized["grpc_max_workers"] = clean_gmw
    if clean_sftp is not None:
        normalized["sftp"] = clean_sftp
    return normalized


def compute_plugins_dir_manifest(plugins_dir: str) -> list[list[str]]:
    """Return sorted [(filename, sha256)] manifest of regular plugin files under plugins_dir."""
    root = os.path.abspath(plugins_dir)
    if not os.path.lexists(root):
        return []
    st_dir = os.lstat(root)
    if stat.S_ISLNK(st_dir.st_mode) or not stat.S_ISDIR(st_dir.st_mode):
        raise ServerConfigError(f"Expected regular plugins directory: {root}")
    entries: list[list[str]] = []
    for fname in sorted(os.listdir(root)):
        m = _PLUGIN_FILENAME_RE.fullmatch(fname)
        if not m:
            continue
        fpath = os.path.join(root, fname)
        st = os.lstat(fpath)
        if stat.S_ISLNK(st.st_mode) or not stat.S_ISREG(st.st_mode):
            raise ServerConfigError(f"Refusing non-regular plugin file during manifest check: {fpath}")
        digest = sha256_or_none(fpath)
        if digest is not None:
            entries.append([fname, digest])
    return entries


def extract_legacy_daemon_keys_from_config_dict(raw_root_doc: dict[str, Any] | None) -> tuple[dict[str, Any], list[str]]:
    """Inspect a parsed config.yaml dict and return (extracted_server_fields, present_legacy_key_names)."""
    if not isinstance(raw_root_doc, dict):
        return {}, []
    cfg_sec = raw_root_doc.get("config")
    if not isinstance(cfg_sec, dict):
        return {}, []
    present: list[str] = []
    extracted: dict[str, Any] = {}
    if "require_auth" in cfg_sec:
        present.append("require_auth")
        extracted["require_auth"] = bool(cfg_sec["require_auth"])
    if "sso" in cfg_sec:
        present.append("sso")
        extracted["sso"] = deepcopy(cfg_sec["sso"]) if isinstance(cfg_sec["sso"], dict) else {}
    if "allow_remote_admin_backup" in cfg_sec:
        present.append("allow_remote_admin_backup")
    if "login_rate_limit" in cfg_sec:
        present.append("login_rate_limit")
    if "grpc_max_workers" in cfg_sec:
        present.append("grpc_max_workers")
    if "sftp" in cfg_sec:
        present.append("sftp")
    tls_sec = cfg_sec.get("tls")
    if isinstance(tls_sec, dict):
        srv_tls = {k: tls_sec[k] for k in ALLOWED_SERVER_TLS_KEYS if k in tls_sec}
        if srv_tls:
            present.extend(f"tls.{k}" for k in sorted(srv_tls))
            extracted["tls"] = srv_tls
    return extracted, present


def strip_legacy_daemon_keys_in_place(cfg_sec: dict[str, Any], *, strip_ai: bool = False) -> bool:
    """Remove server-daemon keys (and optionally shared ai) from a personal config dict. Return True if changed."""
    changed = False
    for k in (
        "require_auth",
        "sso",
        "allow_remote_admin_backup",
        "login_rate_limit",
        "grpc_max_workers",
        "sftp",
    ):
        if k in cfg_sec:
            cfg_sec.pop(k, None)
            changed = True
    tls_sec = cfg_sec.get("tls")
    if isinstance(tls_sec, dict):
        for k in ALLOWED_SERVER_TLS_KEYS:
            if k in tls_sec:
                tls_sec.pop(k, None)
                changed = True
        if not tls_sec:
            cfg_sec.pop("tls", None)
    if strip_ai and "ai" in cfg_sec:
        cfg_sec.pop("ai", None)
        changed = True
    return changed


def _seal_server_doc_secrets_with_store(
    doc: dict[str, Any],
    store: SecretStore,
    *,
    decrypt_legacy_fn: Callable[[str, str, str], str] | None = None,
) -> dict[str, Any]:
    """Encrypt plaintext/legacy secrets in server.yaml doc into enc:v2 using server SecretStore."""
    out = deepcopy(doc)

    def _seal_scalar(raw_val: Any, owner_scope: str, field_type: str) -> Any:
        if raw_val in (None, "") or not isinstance(raw_val, str):
            return raw_val
        if _is_env_var_ref(raw_val):
            return raw_val
        if is_enc_v2_blob(raw_val):
            # Verify it already decrypts under target server store cleanly; if from source store, re-seal!
            try:
                store.decrypt(raw_val, owner_scope=owner_scope, field_type=field_type)
                return raw_val
            except Exception:
                if decrypt_legacy_fn is None:
                    raise
                pt = decrypt_legacy_fn(raw_val, owner_scope, field_type)
                return store.encrypt(pt, owner_scope=owner_scope, field_type=field_type)
        if is_rsa_blob(raw_val):
            if decrypt_legacy_fn is None:
                raise LegacyCiphertextRejectedError(
                    f"Cannot migrate legacy secret in {owner_scope}/{field_type} without source vault"
                )
            pt = decrypt_legacy_fn(raw_val, owner_scope, field_type)
            return store.encrypt(pt, owner_scope=owner_scope, field_type=field_type)
        return store.encrypt(raw_val, owner_scope=owner_scope, field_type=field_type)

    sso_sec = out.get("sso")
    if isinstance(sso_sec, dict) and isinstance(sso_sec.get("providers"), dict):
        for pname, pcfg in list(sso_sec["providers"].items()):
            if isinstance(pcfg, dict) and pcfg.get("secret") not in (None, ""):
                validate_sso_provider_name(pname)
                pcfg["secret"] = _seal_scalar(pcfg["secret"], f"sso:{pname}", "sso.secret")

    ai_sec = out.get("ai")
    if isinstance(ai_sec, dict):
        for role_name, field_type in _AI_SECRET_FIELD_BY_ROLE.items():
            fk = f"{role_name}_api_key"
            if ai_sec.get(fk) not in (None, ""):
                ai_sec[fk] = _seal_scalar(ai_sec[fk], "global:ai", field_type)
            auth_k = f"{role_name}_auth"
            if isinstance(ai_sec.get(auth_k), dict) and ai_sec[auth_k].get("api_key") not in (None, ""):
                ai_sec[auth_k]["api_key"] = _seal_scalar(ai_sec[auth_k]["api_key"], "global:ai", field_type)
            if isinstance(ai_sec.get(role_name), dict) and ai_sec[role_name].get("api_key") not in (None, ""):
                ai_sec[role_name]["api_key"] = _seal_scalar(ai_sec[role_name]["api_key"], "global:ai", field_type)

        mcp_servers = ai_sec.get("mcp_servers")
        if isinstance(mcp_servers, dict):
            for srv_name, srv_cfg in mcp_servers.items():
                if not isinstance(srv_cfg, dict):
                    continue
                url_val = srv_cfg.get("url")
                if isinstance(url_val, str) and url_val.strip():
                    parsed = urllib.parse.urlsplit(url_val.strip())
                    if parsed.username or parsed.password:
                        raise PlaintextSecretRejectedError(
                            f"Embedded URL credentials in ai.mcp_servers.{srv_name}.url must be removed "
                            "before enc:v2 migration; move credentials into headers or $ENV_VAR"
                        )
                    for qk, qv in urllib.parse.parse_qsl(parsed.query, keep_blank_values=True):
                        if qk.lower() in _URL_CREDENTIAL_QUERY_KEYS and qv and not _is_env_var_ref(qv):
                            raise PlaintextSecretRejectedError(
                                f"Plaintext query credential '{qk}' in ai.mcp_servers.{srv_name}.url cannot be "
                                "sealed in place; use $ENV_VAR or move to headers"
                            )
                for fk in _MCP_CREDENTIAL_FIELDS:
                    if srv_cfg.get(fk) not in (None, ""):
                        srv_cfg[fk] = _seal_scalar(srv_cfg[fk], "global:ai", "ai.engineer.api_key")
                if isinstance(srv_cfg.get("headers"), dict):
                    for hk, hv in list(srv_cfg["headers"].items()):
                        if hv not in (None, ""):
                            srv_cfg["headers"][hk] = _seal_scalar(hv, "global:ai", "ai.engineer.api_key")
    return out


class ServerConfig:
    """Manages <server_root>/server.yaml, server.keybag.json, shared_plugins/, and State A/B/C matrix."""

    def __init__(
        self,
        server_root: str,
        *,
        has_mode_b_at_root: bool = False,
        ever_loaded_state_a: bool = False,
        raise_on_error: bool = True,
        preloaded_bytes: bytes | None = None,
        recovery_mode: bool = False,
    ) -> None:
        self.defaultdir = os.path.abspath(server_root)
        self.anchor_path = self.defaultdir
        self.server_file = os.path.join(self.defaultdir, SERVER_CONFIG_FILENAME)
        self.migrated_marker_path = os.path.join(self.defaultdir, SERVER_MIGRATED_FILENAME)
        self.migrate_journal_path = os.path.join(self.defaultdir, SERVER_MIGRATE_JOURNAL_FILENAME)
        self.restore_journal_path = os.path.join(self.defaultdir, SERVER_RESTORE_JOURNAL_FILENAME)
        self.pre_restore_bak_path = os.path.join(self.defaultdir, SERVER_PRE_RESTORE_BAK_FILENAME)
        self.restart_required_path = os.path.join(self.defaultdir, SERVER_RESTART_REQUIRED_FILENAME)
        self.shared_plugins_dir = os.path.join(self.defaultdir, SHARED_PLUGINS_DIRNAME)
        self.keybag_path = os.path.join(self.defaultdir, SERVER_KEYBAG_FILENAME)
        self.personal_config_path = os.path.join(self.defaultdir, PERSONAL_CONFIG_FILENAME)

        self._lock = threading.RLock()
        self._mutation_lock = threading.RLock()
        self.connections: MappingProxyType[str, Any] = MappingProxyType({})
        self.profiles: MappingProxyType[str, Any] = MappingProxyType({})

        self._recovery_mode: bool = bool(recovery_mode)
        self._has_mode_b_at_root: bool = bool(has_mode_b_at_root)
        self._ever_loaded_state_a: bool = bool(ever_loaded_state_a)
        self._state: Literal["A", "B", "C"] = "B"
        self._config: dict[str, Any] = {
            "schema_version": 1,
            "min_security_version": 1,
            "require_auth": False,
            "allow_remote_admin_backup": False,
            "tls": {},
            "sso": {"providers": {}},
        }
        self._loaded_fp: tuple[Any, ...] = ()
        self._secret_store = SecretStore(
            self.defaultdir,
            keybag_path=self.keybag_path,
            config_settings_getter=self._snapshot_config_for_store,
            vault_domain="server",
        )
        self._last_keybag_stamp: tuple[str | None, str | None, int, int] | None = None

        try:
            self._load_unlocked(preloaded_bytes=preloaded_bytes)
        except Exception:
            self._state = "C"
            self._secret_store.lock(local_only=True)
            if raise_on_error:
                raise

    def _snapshot_config_for_store(self) -> dict[str, Any]:
        with self._lock:
            return dict(self._config)

    @property
    def has_mode_b_at_root(self) -> bool:
        return self._has_mode_b_at_root

    @has_mode_b_at_root.setter
    def has_mode_b_at_root(self, value: bool) -> None:
        self._has_mode_b_at_root = bool(value)

    @property
    def file(self) -> str | None:
        return self.server_file if self._state == "A" or os.path.lexists(self.server_file) else None

    @property
    def plugins_dir(self) -> str:
        return self.shared_plugins_dir

    @property
    def config(self) -> dict[str, Any]:
        return self._config

    @config.setter
    def config(self, value: dict[str, Any]) -> None:
        self._config = value if isinstance(value, dict) else {}

    @property
    def secret_store(self) -> SecretStore:
        return self._secret_store

    @property
    def privatekey(self) -> Any:
        raise ServerConfigError(
            "Legacy RSA .osk decryption is not supported on ServerConfig; use enc:v2 server.keybag.json"
        )

    @property
    def state(self) -> Literal["A", "B", "C"]:
        return self._state

    @classmethod
    def load_validated_snapshot(
        cls,
        server_path: str,
        *,
        raw_bytes: bytes | None = None,
        has_mode_b_at_root: bool = False,
        ever_loaded_state_a: bool = False,
    ) -> ServerConfig:
        """Load a coherent ServerConfig snapshot for reloader / request contexts."""
        abs_path = os.path.abspath(server_path)
        if os.path.basename(abs_path) in (SERVER_CONFIG_FILENAME, PERSONAL_CONFIG_FILENAME):
            root = os.path.dirname(abs_path)
        else:
            root = abs_path
        return cls(
            root,
            has_mode_b_at_root=has_mode_b_at_root,
            ever_loaded_state_a=ever_loaded_state_a,
            raise_on_error=True,
            preloaded_bytes=raw_bytes,
        )

    def _compute_artifact_fingerprint(self) -> tuple[Any, ...]:
        return (
            _stat_fp_or_none(self.server_file),
            os.path.lexists(self.server_file),
            os.path.lexists(self.migrated_marker_path),
            _stat_fp_or_none(self.keybag_path),
            _stat_fp_or_none(os.path.join(self.defaultdir, SERVER_VAULT_KEYSET_FILENAME)),
            os.path.lexists(self.migrate_journal_path),
            os.path.lexists(self.restore_journal_path),
            os.path.lexists(self.pre_restore_bak_path),
            os.path.lexists(self.restart_required_path),
            os.path.lexists(self.shared_plugins_dir),
            _stat_fp_or_none(self.personal_config_path),
            bool(self._has_mode_b_at_root),
            bool(self._ever_loaded_state_a),
        )

    def _check_restore_fence_locked(self) -> None:
        check_server_restore_fence_locked(self.defaultdir, recovery_mode=self._recovery_mode)

    def _reconcile_secret_store_on_reload(self) -> None:
        if not os.path.lexists(self.keybag_path):
            if self._last_keybag_stamp is not None or self._secret_store._unlocked_deks:
                self._secret_store.lock(local_only=True)
            self._last_keybag_stamp = None
            return
        cur_stamp = self._secret_store.get_stamp()
        if self._last_keybag_stamp is not None and cur_stamp != self._last_keybag_stamp:
            self._secret_store.lock(local_only=True)
        self._last_keybag_stamp = cur_stamp

    def _read_personal_config_dict_for_fallback(self) -> dict[str, Any]:
        if not os.path.lexists(self.personal_config_path):
            return {}
        try:
            raw_bytes = _read_regular_0600_bytes(self.personal_config_path, strict_mode=False)
            parsed = yaml.safe_load(raw_bytes.decode("utf-8"))
        except (OSError, UnicodeDecodeError, yaml.YAMLError, ServerConfigError) as exc:
            raise ServerConfigError(
                f"Failed to read legacy config.yaml fallback at '{self.personal_config_path}': {exc}"
            ) from exc
        if parsed is None:
            return {}
        if not isinstance(parsed, dict):
            raise ServerConfigError(
                f"Root of config.yaml fallback at '{self.personal_config_path}' must be a mapping"
            )
        return parsed

    def _warn_post_migration_residual_personal_keys(self) -> None:
        if not os.path.lexists(self.personal_config_path):
            return
        try:
            raw_bytes = _read_regular_0600_bytes(self.personal_config_path, strict_mode=False)
            parsed = yaml.safe_load(raw_bytes.decode("utf-8"))
        except Exception:  # noqa: BLE001
            return
        _, present = extract_legacy_daemon_keys_from_config_dict(parsed)
        if present:
            _warn_once(
                _WARNED_ROOT_RESIDUAL_PATHS,
                self.personal_config_path,
                f"Ignoring legacy server keys {present} in personal '{self.personal_config_path}' "
                f"because '{self.server_file}' is active.",
            )

    def _load_unlocked(self, *, preloaded_bytes: bytes | None = None) -> None:
        if os.path.lexists(self.migrate_journal_path):
            raise ServerConfigError(
                f"Interrupted server config migration detected ({self.migrate_journal_path}). "
                "Run 'connpy server migrate --resume' or 'connpy server migrate --rollback'."
            )
        self._check_restore_fence_locked()

        if os.path.lexists(self.server_file):
            raw_bytes = (
                preloaded_bytes
                if preloaded_bytes is not None
                else read_regular_0600_server_yaml_bytes(self.server_file)
            )
            try:
                parsed = yaml.safe_load(raw_bytes.decode("utf-8"))
            except (UnicodeDecodeError, yaml.YAMLError) as exc:
                raise ServerConfigError(f"Invalid YAML in server.yaml '{self.server_file}': {exc}") from exc
            if parsed is None:
                parsed = {"schema_version": 1}
            normalized = validate_server_doc(parsed, server_root=self.defaultdir, check_keybag_header=True)
            self._reconcile_secret_store_on_reload()
            self._config = normalized
            self._ever_loaded_state_a = True
            self._state = "A"
            self._loaded_fp = self._compute_artifact_fingerprint()
            self._warn_post_migration_residual_personal_keys()
            return

        if self._ever_loaded_state_a or has_post_migration_evidence(self.defaultdir):
            raise ServerConfigError(
                f"Missing server.yaml at '{self.server_file}' in post-migration State C "
                "(fail-closed; restore server.yaml rather than falling back to config.yaml)."
            )

        # State B — guarded pre-migration fallback
        self._secret_store.lock(local_only=True)
        self._last_keybag_stamp = None
        root_doc = self._read_personal_config_dict_for_fallback()
        cfg_sec = root_doc.get("config") if isinstance(root_doc.get("config"), dict) else {}
        extracted, present = extract_legacy_daemon_keys_from_config_dict(root_doc)
        if present:
            _warn_once(
                _WARNED_STATE_B_ROOTS,
                self.defaultdir,
                f"Loading legacy server settings from '{self.personal_config_path}' (State B fallback); "
                "run 'connpy server migrate' to create server.yaml.",
            )
        req_auth = extracted.get("require_auth", False)
        if "require_auth" in cfg_sec and not isinstance(cfg_sec["require_auth"], bool):
            raise ServerConfigError("Legacy config.yaml 'require_auth' must be a boolean")
        sso_sec = _validate_sso_section(extracted.get("sso"), require_v2=False)
        tls_sec = _validate_tls_section(extracted.get("tls"))

        fallback_doc: dict[str, Any] = {
            "schema_version": 1,
            "min_security_version": 1,
            "require_auth": bool(req_auth),
            "allow_remote_admin_backup": False,
            "tls": tls_sec,
            "sso": sso_sec,
        }
        if not self._has_mode_b_at_root and isinstance(cfg_sec.get("ai"), dict) and cfg_sec["ai"]:
            fallback_doc["ai"] = deepcopy(cfg_sec["ai"])

        self._config = fallback_doc
        self._state = "B"
        self._loaded_fp = self._compute_artifact_fingerprint()

    def refresh_if_needed(self, *, has_mode_b_at_root: bool | None = None) -> bool:
        """Reload server configuration iff on-disk artifacts or has_mode_b_at_root changed."""
        with self._lock:
            mode_b_changed = False
            if has_mode_b_at_root is not None:
                new_val = bool(has_mode_b_at_root)
                if new_val != self._has_mode_b_at_root:
                    self._has_mode_b_at_root = new_val
                    mode_b_changed = True
            cur_fp = self._compute_artifact_fingerprint()
            if not mode_b_changed and self._loaded_fp == cur_fp and self._state != "C":
                return False
            try:
                self._load_unlocked()
            except Exception:
                self._state = "C"
                raise
            return True

    def is_v2_security_active(self) -> bool:
        with self._lock:
            if self._state == "B":
                return False
            return bool(
                os.path.lexists(self.keybag_path)
                or int(self._config.get("min_security_version") or 1) >= 2
                or _has_any_enc_v2_in_obj(self._config)
            )

    def _is_v2_security_active(self) -> bool:
        return self.is_v2_security_active()

    def encrypt(self, plaintext: str, *, owner_scope: str = "", field_type: str = "") -> str:
        if not owner_scope or not field_type:
            raise ServerConfigError("owner_scope and field_type are required for ServerConfig.encrypt")
        validate_client_aad_pair(owner_scope, field_type)
        if not os.path.lexists(self.keybag_path):
            raise KeybagIntegrityError(
                f"Server vault not initialized ('{self.keybag_path}' missing); run 'connpy server init-vault'"
            )
        self._secret_store.ensure_unlocked(interactive=False)
        return self._secret_store.encrypt(plaintext, owner_scope=owner_scope, field_type=field_type)

    def decrypt(self, token: str, *, owner_scope: str = "", field_type: str = "") -> str:
        if not owner_scope or not field_type:
            raise ServerConfigError("owner_scope and field_type are required for ServerConfig.decrypt")
        if not os.path.lexists(self.keybag_path):
            raise KeybagIntegrityError(f"Server vault not initialized ('{self.keybag_path}' missing)")
        self._secret_store.ensure_unlocked(interactive=False)
        return self._secret_store.decrypt(token, owner_scope=owner_scope, field_type=field_type)

    def get_effective_setting(self, key: str, default: Any = None) -> Any:
        with self._lock:
            if key in self._config:
                return deepcopy(self._config[key])
            return default

    def _write_server_yaml_and_marker_locked(
        self,
        normalized_doc: dict[str, Any],
        *,
        _fault_hook: Callable[[str], None] | None = None,
    ) -> None:
        """Publish server.yaml STRICTLY FIRST, then .server_migrated STRICTLY SECOND."""
        yaml_text = yaml.safe_dump(normalized_doc, sort_keys=False)
        _atomic_write_0600_bytes(self.server_file, yaml_text.encode("utf-8"))
        if _fault_hook is not None:
            _fault_hook("after_server_yaml_replace")
        marker_payload = json.dumps(
            {
                "version": 1,
                "migrated_at": datetime.datetime.now(_UTC).isoformat(),
            },
            sort_keys=True,
        ).encode("utf-8")
        _atomic_write_0600_bytes(self.migrated_marker_path, marker_payload)
        _fsync_dir(self.defaultdir)

    def _pre_write_bootstrap_checks_locked(self) -> None:
        """Fail closed if active migration journal, State C missing server.yaml, or legacy config.yaml keys."""
        if os.path.lexists(self.migrate_journal_path):
            raise ServerConfigError(
                f"Interrupted server config migration detected ({self.migrate_journal_path}). "
                "Run 'connpy server migrate --resume' or 'connpy server migrate --rollback'."
            )
        self._check_restore_fence_locked()
        if not os.path.lexists(self.server_file):
            if self._ever_loaded_state_a or has_post_migration_evidence(self.defaultdir):
                raise ServerConfigError(
                    f"Refusing to recreate missing server.yaml at '{self.server_file}' in post-migration State C."
                )
            root_doc = self._read_personal_config_dict_for_fallback()
            _, present = extract_legacy_daemon_keys_from_config_dict(root_doc)
            if present:
                raise InvalidConfigurationError(
                    f"Legacy server configuration keys {present} exist in '{self.personal_config_path}'. "
                    "Run 'connpy server migrate' first before creating or modifying server artifacts."
                )
            _ensure_secure_0700_dir(self.defaultdir)

    def ensure_bootstrapped_locked(self) -> bool:
        """Guarantee valid State A (server.yaml -> .server_migrated) before any non-migrate server write.

        Caller MUST hold self._lock and ServerFileLock(self.defaultdir).
        """
        self._pre_write_bootstrap_checks_locked()

        if os.path.lexists(self.server_file):
            raw_bytes = read_regular_0600_server_yaml_bytes(self.server_file)
            try:
                parsed = yaml.safe_load(raw_bytes.decode("utf-8"))
            except (UnicodeDecodeError, yaml.YAMLError) as exc:
                raise ServerConfigError(f"Invalid YAML in server.yaml '{self.server_file}': {exc}") from exc
            normalized = validate_server_doc(
                parsed or {"schema_version": 1},
                server_root=self.defaultdir,
                check_keybag_header=True,
            )
            if not os.path.lexists(self.migrated_marker_path):
                marker_payload = json.dumps(
                    {
                        "version": 1,
                        "migrated_at": datetime.datetime.now(_UTC).isoformat(),
                    },
                    sort_keys=True,
                ).encode("utf-8")
                _atomic_write_0600_bytes(self.migrated_marker_path, marker_payload)
                _fsync_dir(self.defaultdir)
            self._reconcile_secret_store_on_reload()
            self._config = normalized
            self._ever_loaded_state_a = True
            self._state = "A"
            self._loaded_fp = self._compute_artifact_fingerprint()
            return False

        default_doc: dict[str, Any] = {
            "schema_version": 1,
            "min_security_version": 1,
            "require_auth": False,
            "allow_remote_admin_backup": False,
            "tls": {},
            "sso": {"providers": {}},
        }
        self._write_server_yaml_and_marker_locked(default_doc)
        self._config = default_doc
        self._ever_loaded_state_a = True
        self._state = "A"
        self._loaded_fp = self._compute_artifact_fingerprint()
        return True

    def bootstrap_if_virgin(self) -> bool:
        """Safely bootstrap a virgin or personal-only root into State A (server.yaml -> .server_migrated)."""
        with self._lock, ServerFileLock(self.defaultdir):
            return self.ensure_bootstrapped_locked()

    def save(
        self,
        new_doc: dict[str, Any],
        *,
        _fault_hook: Callable[[str], None] | None = None,
    ) -> dict[str, Any]:
        """Validate and atomically publish server.yaml FIRST then .server_migrated SECOND."""
        with self._lock, ServerFileLock(self.defaultdir):
            self._pre_write_bootstrap_checks_locked()
            normalized = validate_server_doc(
                new_doc,
                server_root=self.defaultdir,
                check_keybag_header=True,
            )
            self._write_server_yaml_and_marker_locked(normalized, _fault_hook=_fault_hook)
            self._reconcile_secret_store_on_reload()
            self._config = normalized
            self._ever_loaded_state_a = True
            self._state = "A"
            self._loaded_fp = self._compute_artifact_fingerprint()
            return deepcopy(normalized)

    def mutate(
        self,
        mutator: Callable[[dict[str, Any], SecretStore | None], dict[str, Any]],
        *,
        unlock_vault: bool = False,
        interactive: bool = False,
        passphrase_provider: Callable[[str], str] | None = None,
    ) -> dict[str, Any]:
        """Execute a two-phase lock-safe read-modify-write mutation on server.yaml."""
        # Phase 1: pre-unlock vault if needed before acquiring locks
        with self._lock:
            has_kb = os.path.lexists(self.keybag_path)
        if unlock_vault and has_kb:
            self._secret_store.ensure_unlocked(
                interactive=interactive,
                passphrase_provider=passphrase_provider,
            )

        with self._lock, ServerFileLock(self.defaultdir):
            self.ensure_bootstrapped_locked()
            store_for_mut: SecretStore | None = None
            if os.path.lexists(self.keybag_path):
                with VaultFileLock(self.defaultdir, vault_domain="server"):
                    working = deepcopy(self._config)
                    updated = mutator(working, self._secret_store)
                    store_for_mut = self._secret_store
                    if store_for_mut.is_unlocked():
                        updated = _seal_server_doc_secrets_with_store(updated, store_for_mut)
                    normalized = validate_server_doc(
                        updated,
                        server_root=self.defaultdir,
                        check_keybag_header=True,
                    )
                    self._write_server_yaml_and_marker_locked(normalized)
            else:
                working = deepcopy(self._config)
                updated = mutator(working, None)
                normalized = validate_server_doc(
                    updated,
                    server_root=self.defaultdir,
                    check_keybag_header=True,
                )
                self._write_server_yaml_and_marker_locked(normalized)
            self._reconcile_secret_store_on_reload()
            self._config = normalized
            self._ever_loaded_state_a = True
            self._state = "A"
            self._loaded_fp = self._compute_artifact_fingerprint()
            return deepcopy(normalized)

    def init_vault(
        self,
        *,
        passphrase: str | None = None,
        interactive: bool = True,
        passphrase_provider: Callable[[str], str] | None = None,
        enroll_keyring: bool = False,
        kdf_params: dict[str, int] | None = None,
    ) -> dict[str, Any]:
        """Initialize server.keybag.json in deterministic order: server.yaml v1 -> .server_migrated -> keybag -> server.yaml v2."""
        # Phase 1: check preconditions & prompt/derive Argon2id outside locks
        with self._lock:
            if os.path.lexists(self.migrate_journal_path):
                raise ServerConfigError(
                    f"Interrupted server migration detected ({self.migrate_journal_path})."
                )
            if os.path.lexists(self.keybag_path):
                raise ServerConfigError(f"Server keybag already exists at '{self.keybag_path}'")

        if passphrase is None:
            if passphrase_provider is not None:
                pw = passphrase_provider("New server vault passphrase: ")
            elif interactive:
                pw1 = getpass.getpass("New server vault passphrase: ")
                pw2 = getpass.getpass("Confirm server vault passphrase: ")
                if pw1 != pw2:
                    raise InvalidConfigurationError("Server vault passphrases do not match")
                pw = pw1
            else:
                raise InvalidConfigurationError(
                    "Passphrase is required to initialize server.keybag.json non-interactively"
                )
        else:
            pw = passphrase

        bundle = SecretStore.build_initial_migration_bundle(
            dir_hash16=compute_dir_hash16(self.defaultdir),
            passphrase=pw,
            kdf_params=kdf_params,
            include_keyring_slot=bool(enroll_keyring),
            vault_domain="server",
        )
        keybag_dict = bundle["keybag_dict"]
        pub_id = bundle["keyset_public_id"]
        recovery_key = bundle["recovery_key"]
        keyring_account = bundle["keyring_account"]
        keyring_secret = bundle["keyring_secret"]

        if enroll_keyring and keyring_account and keyring_secret:
            kr = TokenStore._get_secure_keyring_backend()
            if kr is None:
                raise ServerConfigError("No secure OS keyring backend available for --enroll-keyring")
            TokenStore._call_keyring_with_timeout(
                kr.set_password,
                KEYRING_SERVICE_NAME,
                keyring_account,
                keyring_secret,
                write_scope_uri=keyring_account,
            )

        try:
            with self._lock, ServerFileLock(self.defaultdir):
                # Step 1 & 2: server.yaml v1 -> .server_migrated
                self.ensure_bootstrapped_locked()
                if os.path.lexists(self.keybag_path):
                    raise ServerConfigError(f"Server keybag appeared concurrently at '{self.keybag_path}'")

                # Step 3: write server.keybag.json & .server.vault.keyset under VaultFileLock("server")
                with VaultFileLock(self.defaultdir, vault_domain="server"):
                    kb_bytes = json.dumps(keybag_dict, indent=2, sort_keys=False).encode("utf-8")
                    _atomic_write_0600_bytes(self.keybag_path, kb_bytes)
                    _sync_vault_keyset_locked(
                        self.defaultdir,
                        pub_id,
                        vault_domain="server",
                    )

                    # Step 4: unlock fresh store with DEK in RAM and seal server.yaml -> v2
                    self._secret_store.unlock_with_passphrase(pw, cache_session=False, merge_sidecar=False)
                    sealed_doc = _seal_server_doc_secrets_with_store(self._config, self._secret_store)
                    sealed_doc["min_security_version"] = 2
                    normalized = validate_server_doc(
                        sealed_doc,
                        server_root=self.defaultdir,
                        check_keybag_header=True,
                    )
                    self._write_server_yaml_and_marker_locked(normalized)
                    self._reconcile_secret_store_on_reload()
                    self._config = normalized
                    self._ever_loaded_state_a = True
                    self._state = "A"
                    self._loaded_fp = self._compute_artifact_fingerprint()
        except BaseException:
            if enroll_keyring and keyring_account:
                with suppress(Exception):
                    delete_keyring_entry(keyring_account)
            raise

        return {
            "status": "initialized",
            "server_yaml": self.server_file,
            "keybag_path": self.keybag_path,
            "keyset_public_id": pub_id,
            "recovery_key": recovery_key,
            "keyring_account": keyring_account,
        }

    # ------------------------------------------------------------------
    # Journaled Migration (connpy server migrate [--resume | --rollback])
    # ------------------------------------------------------------------

    def _read_and_validate_journal(self) -> dict[str, Any]:
        raw = _read_regular_0600_bytes(self.migrate_journal_path, strict_mode=True)
        try:
            doc = json.loads(raw.decode("utf-8"))
        except ValueError as exc:
            raise ServerConfigError(f"Corrupt server migration journal JSON: {exc}") from exc
        if not isinstance(doc, dict):
            raise ServerConfigError("Server migration journal must be a JSON object")
        required = {
            "version",
            "state",
            "config_pre_existed",
            "source_config_sha256",
            "phase_a_has_mode_b",
            "source_crypto_fp",
            "source_plugins_manifest_sha256",
            "staged_plugins_sha256",
            "server_keybag_created",
            "shared_plugins_dir_pre_existed",
            "keyring_enabled",
            "keyring_pre_existed",
            "keyring_account",
            "server_keyset_public_id",
            "target_server_yaml_sha256",
            "target_server_keybag_sha256",
            "target_config_sha256",
        }
        missing = sorted(required - set(doc.keys()))
        if missing:
            raise ServerConfigError(f"Server migration journal missing required fields: {missing}")
        if doc.get("state") not in ("staging", "committing", "post_commit_cleanup"):
            raise ServerConfigError(f"Invalid server migration journal state: {doc.get('state')!r}")
        if not isinstance(doc.get("config_pre_existed"), bool):
            raise ServerConfigError("Server migration journal 'config_pre_existed' must be a boolean")
        return doc

    def _verify_staged_artifacts_for_journal(self, journal: dict[str, Any]) -> None:
        staged_srv = os.path.join(self.defaultdir, SERVER_YAML_STAGED_FILENAME)
        if sha256_or_none(staged_srv) != journal["target_server_yaml_sha256"]:
            raise ServerConfigError(
                "Staged server.yaml hash mismatch or missing during --resume; run 'connpy server migrate --rollback'."
            )
        if journal["server_keybag_created"]:
            staged_kb = os.path.join(self.defaultdir, SERVER_KEYBAG_STAGED_FILENAME)
            if sha256_or_none(staged_kb) != journal["target_server_keybag_sha256"]:
                raise ServerConfigError(
                    "Staged server.keybag.json hash mismatch or missing; run 'connpy server migrate --rollback'."
                )
        if journal["config_pre_existed"]:
            staged_cfg = os.path.join(self.defaultdir, CONFIG_YAML_SERVER_STAGED_FILENAME)
            if sha256_or_none(staged_cfg) != journal["target_config_sha256"]:
                raise ServerConfigError(
                    "Staged config.yaml hash mismatch or missing; run 'connpy server migrate --rollback'."
                )
        staged_plug_dir = os.path.join(self.defaultdir, SHARED_PLUGINS_STAGED_DIRNAME)
        for fname, expected_sha in (journal.get("staged_plugins_sha256") or {}).items():
            spath = os.path.join(staged_plug_dir, fname)
            if sha256_or_none(spath) != expected_sha:
                raise ServerConfigError(
                    f"Staged plugin '{fname}' missing or hash mismatch; run 'connpy server migrate --rollback'."
                )

    def _write_journal_atomic_locked(self, journal: dict[str, Any]) -> None:
        payload = json.dumps(journal, indent=2, sort_keys=False).encode("utf-8")
        _atomic_write_0600_bytes(self.migrate_journal_path, payload)

    def _execute_committing_and_cleanup_locked(
        self,
        journal: dict[str, Any],
        *,
        resume_mode: bool = False,
        _fault_hook: Callable[[str], None] | None = None,
    ) -> dict[str, Any]:
        """Run committing -> post_commit_cleanup under Branch 2 locks."""
        if journal["state"] == "staging":
            journal["state"] = "committing"
            self._write_journal_atomic_locked(journal)
            if _fault_hook is not None:
                _fault_hook("after_journal_committing")

        if journal["state"] == "committing":
            if journal["server_keybag_created"]:
                staged_kb = os.path.join(self.defaultdir, SERVER_KEYBAG_STAGED_FILENAME)
                if sha256_or_none(self.keybag_path) != journal["target_server_keybag_sha256"]:
                    if sha256_or_none(staged_kb) != journal["target_server_keybag_sha256"]:
                        raise ServerConfigError("Staged server.keybag.json invalid during commit")
                    _atomic_write_0600_bytes(self.keybag_path, _read_regular_0600_bytes(staged_kb))
                pub_id = journal["server_keyset_public_id"]
                if pub_id:
                    _sync_vault_keyset_locked(
                        self.defaultdir,
                        pub_id,
                        allow_server_migrate_journal=True,
                        vault_domain="server",
                    )

            staged_plugs = journal.get("staged_plugins_sha256") or {}
            if staged_plugs:
                _ensure_secure_0700_dir(self.shared_plugins_dir)
                staged_plug_dir = os.path.join(self.defaultdir, SHARED_PLUGINS_STAGED_DIRNAME)
                for fname, expected_sha in staged_plugs.items():
                    dst = os.path.join(self.shared_plugins_dir, fname)
                    if sha256_or_none(dst) != expected_sha:
                        src_staged = os.path.join(staged_plug_dir, fname)
                        raw_p = _read_regular_0600_bytes(src_staged, strict_mode=False)
                        if hashlib.sha256(raw_p).hexdigest() != expected_sha:
                            raise ServerConfigError(f"Staged plugin '{fname}' hash mismatch during commit")
                        _atomic_write_0600_bytes(dst, raw_p)
                    if sha256_or_none(dst) != expected_sha:
                        raise ServerConfigError(f"Destination plugin '{fname}' verification failed after write")

            staged_srv = os.path.join(self.defaultdir, SERVER_YAML_STAGED_FILENAME)
            if sha256_or_none(self.server_file) != journal["target_server_yaml_sha256"]:
                srv_bytes = _read_regular_0600_bytes(staged_srv)
                if hashlib.sha256(srv_bytes).hexdigest() != journal["target_server_yaml_sha256"]:
                    raise ServerConfigError("Staged server.yaml hash mismatch during commit")
                _atomic_write_0600_bytes(self.server_file, srv_bytes)
                if _fault_hook is not None:
                    _fault_hook("after_server_yaml_commit")

            marker_payload = json.dumps(
                {"version": 1, "migrated_at": datetime.datetime.now(_UTC).isoformat()},
                sort_keys=True,
            ).encode("utf-8")
            _atomic_write_0600_bytes(self.migrated_marker_path, marker_payload)
            _fsync_dir(self.defaultdir)

            if journal["config_pre_existed"]:
                staged_cfg = os.path.join(self.defaultdir, CONFIG_YAML_SERVER_STAGED_FILENAME)
                if sha256_or_none(self.personal_config_path) != journal["target_config_sha256"]:
                    cfg_bytes = _read_regular_0600_bytes(staged_cfg)
                    if hashlib.sha256(cfg_bytes).hexdigest() != journal["target_config_sha256"]:
                        raise ServerConfigError("Staged config.yaml hash mismatch during commit")
                    _atomic_write_0600_bytes(self.personal_config_path, cfg_bytes)
                    _fsync_dir(self.defaultdir)
                if _fault_hook is not None:
                    _fault_hook("after_config_commit")

            # Verify live destinations match targets before moving to cleanup
            if sha256_or_none(self.server_file) != journal["target_server_yaml_sha256"]:
                raise ServerConfigError("server.yaml destination verification failed post-commit")
            if journal["server_keybag_created"] and sha256_or_none(self.keybag_path) != journal["target_server_keybag_sha256"]:
                raise ServerConfigError("server.keybag.json destination verification failed post-commit")
            if journal["config_pre_existed"] and sha256_or_none(self.personal_config_path) != journal["target_config_sha256"]:
                raise ServerConfigError("config.yaml destination verification failed post-commit")

            journal["state"] = "post_commit_cleanup"
            self._write_journal_atomic_locked(journal)
            if _fault_hook is not None:
                _fault_hook("after_journal_cleanup_state")

        if journal["state"] == "post_commit_cleanup":
            staged_plugs = journal.get("staged_plugins_sha256") or {}
            user_plugins_dir = os.path.join(self.defaultdir, "plugins")
            for fname, expected_sha in staged_plugs.items():
                dst = os.path.join(self.shared_plugins_dir, fname)
                if sha256_or_none(dst) != expected_sha:
                    raise ServerConfigError(
                        f"Refusing to remove '{fname}' from plugins/: shared_plugins copy hash mismatch"
                    )
                src_orig = os.path.join(user_plugins_dir, fname)
                with suppress(FileNotFoundError):
                    os.unlink(src_orig)
            if _fault_hook is not None:
                _fault_hook("after_plugins_unlink")

            _rmtree_safe(os.path.join(self.defaultdir, SHARED_PLUGINS_STAGED_DIRNAME))
            for temp_name in (
                SERVER_MIGRATE_BAK_FILENAME,
                SERVER_YAML_STAGED_FILENAME,
                SERVER_KEYBAG_STAGED_FILENAME,
                CONFIG_YAML_SERVER_STAGED_FILENAME,
                CONFIG_CACHE_FILENAME,
            ):
                with suppress(FileNotFoundError):
                    os.unlink(os.path.join(self.defaultdir, temp_name))
            _fsync_dir(self.defaultdir)
            if _fault_hook is not None:
                _fault_hook("before_journal_unlink")

            with suppress(FileNotFoundError):
                os.unlink(self.migrate_journal_path)
            _fsync_dir(self.defaultdir)

        self._secret_store.lock(local_only=True)
        self._load_unlocked()
        return {
            "status": "resumed" if resume_mode else "migrated",
            "server_yaml": self.server_file,
            "keybag_created": bool(journal["server_keybag_created"]),
            "migrated_plugins": sorted((journal.get("staged_plugins_sha256") or {}).keys()),
        }

    def migrate(
        self,
        *,
        has_mode_b_at_root: bool,
        registry_fp: tuple[int, int, int, int] | None,
        registry_path: str | None = None,
        include_shared_ai: bool = False,
        include_shared_plugins: bool = False,
        passphrase: str | None = None,
        passphrase_provider: Callable[[str], str] | None = None,
        interactive: bool = False,
        enroll_keyring: bool = False,
        source_passphrase: str | None = None,
        source_configfile: Any = None,
        _fault_hook: Callable[[str], None] | None = None,
    ) -> dict[str, Any]:
        """Execute 4-part CAS crash-journaled migration from personal config.yaml/plugins to server.yaml."""
        # Fast pre-check for active journal or already-migrated State A
        with self._lock:
            if os.path.lexists(self.migrate_journal_path):
                raise ServerConfigError(
                    f"Interrupted server config migration detected ({self.migrate_journal_path}). "
                    "Run 'connpy server migrate --resume' or 'connpy server migrate --rollback'."
                )
            if os.path.lexists(self.server_file):
                raw_root = self._read_personal_config_dict_for_fallback()
                _, residual = extract_legacy_daemon_keys_from_config_dict(raw_root)
                if not residual:
                    self._load_unlocked()
                    return {
                        "status": "already_migrated",
                        "already_migrated": True,
                        "message": "Server configuration is already migrated to server.yaml (nothing to migrate).",
                    }
                raise ServerConfigError(
                    f"server.yaml already exists at '{self.server_file}' while legacy keys {residual} "
                    f"remain in '{self.personal_config_path}'; refuse automatic overwrite."
                )

        # Phase A: Coherent read snapshot under Branch 2 locks
        with self._lock, ServerFileLock(self.defaultdir):
            if os.path.lexists(self.migrate_journal_path):
                raise ServerConfigError(
                    f"Interrupted server migration detected ({self.migrate_journal_path})."
                )
            if os.path.lexists(self.server_file):
                raw_root = self._read_personal_config_dict_for_fallback()
                _, residual = extract_legacy_daemon_keys_from_config_dict(raw_root)
                if not residual:
                    return {
                        "status": "already_migrated",
                        "already_migrated": True,
                        "message": "Server configuration is already migrated to server.yaml (nothing to migrate).",
                    }
                raise ServerConfigError("server.yaml already exists; refuse overwrite")

            config_pre_existed = os.path.lexists(self.personal_config_path)
            source_config_bytes: bytes | None = None
            source_config_sha256: str | None = None
            root_doc: dict[str, Any] = {}
            if config_pre_existed:
                source_config_bytes = _read_regular_0600_bytes(
                    self.personal_config_path,
                    strict_mode=False,
                )
                source_config_sha256 = hashlib.sha256(source_config_bytes).hexdigest()
                try:
                    parsed = yaml.safe_load(source_config_bytes.decode("utf-8"))
                except (UnicodeDecodeError, yaml.YAMLError) as exc:
                    raise ServerConfigError(f"Invalid source config.yaml: {exc}") from exc
                root_doc = parsed if isinstance(parsed, dict) else {}

            keybag_user_path = os.path.join(self.defaultdir, "keybag.json")
            osk_path = os.path.join(self.defaultdir, ".osk")
            source_crypto_fp = [sha256_or_none(keybag_user_path), sha256_or_none(osk_path)]
            user_plugins_dir = os.path.join(self.defaultdir, "plugins")
            source_plugins_manifest = compute_plugins_dir_manifest(user_plugins_dir)
            shared_plugins_dir_pre_existed = os.path.lexists(self.shared_plugins_dir)

        # Compute migration plan & run KDF/unlock cleanly outside locks (Phase B)
        cfg_sec = root_doc.get("config") if isinstance(root_doc.get("config"), dict) else {}
        conns_sec = root_doc.get("connections") if isinstance(root_doc.get("connections"), dict) else {}
        extracted, _ = extract_legacy_daemon_keys_from_config_dict(root_doc)

        dedicate_host = (not has_mode_b_at_root) and (len(conns_sec) == 0)
        migrate_ai = bool(include_shared_ai or (dedicate_host and isinstance(cfg_sec.get("ai"), dict) and cfg_sec["ai"]))
        migrate_plugins = bool(include_shared_plugins or dedicate_host)

        server_doc: dict[str, Any] = {
            "schema_version": 1,
            "min_security_version": 1,
            "require_auth": bool(extracted.get("require_auth", False)),
            "allow_remote_admin_backup": False,
            "tls": _validate_tls_section(extracted.get("tls")),
            "sso": _validate_sso_section(extracted.get("sso"), require_v2=False),
        }
        if migrate_ai and isinstance(cfg_sec.get("ai"), dict) and cfg_sec["ai"]:
            server_doc["ai"] = deepcopy(cfg_sec["ai"])

        user_msv = int(cfg_sec.get("min_security_version") or 1) if not isinstance(cfg_sec.get("min_security_version"), bool) else 1
        user_v2_active = bool(source_crypto_fp[0] is not None or user_msv >= 2)
        has_secrets_or_v2 = bool(
            user_v2_active
            or passphrase is not None
            or _has_any_enc_v2_in_obj(server_doc)
            or any(
                isinstance(pcfg, dict) and pcfg.get("secret") not in (None, "")
                for pcfg in server_doc.get("sso", {}).get("providers", {}).values()
            )
            or (isinstance(server_doc.get("ai"), dict) and _has_server_ai_secrets(server_doc["ai"]))
        )

        decrypt_legacy_fn: Callable[[str, str, str], str] | None = None
        if user_v2_active or _has_any_enc_v2_in_obj(server_doc) or any(
            isinstance(pcfg, dict) and is_rsa_blob(str(pcfg.get("secret") or ""))
            for pcfg in server_doc.get("sso", {}).get("providers", {}).values()
        ):
            user_store: SecretStore | None = None
            if source_crypto_fp[0] is not None:
                if source_configfile is not None and hasattr(source_configfile, "secret_store"):
                    user_store = source_configfile.secret_store
                else:
                    user_store = SecretStore(self.defaultdir, vault_domain="user")
                if not user_store.is_unlocked():
                    if source_passphrase is not None:
                        user_store.unlock_with_passphrase(source_passphrase, cache_session=False)
                    else:
                        user_store.ensure_unlocked(
                            interactive=interactive,
                            passphrase_provider=passphrase_provider,
                        )

            def _decrypt_legacy(raw_tok: str, owner_scope: str, field_type: str) -> str:
                if is_enc_v2_blob(raw_tok):
                    if user_store is None:
                        raise KeybagIntegrityError("User keybag.json unavailable to decrypt source enc:v2 token")
                    return user_store.decrypt(raw_tok, owner_scope=owner_scope, field_type=field_type)
                if is_rsa_blob(raw_tok) and source_configfile is not None and hasattr(source_configfile, "decrypt"):
                    return source_configfile.decrypt(raw_tok)
                raise LegacyCiphertextRejectedError(
                    f"Cannot decrypt legacy ciphertext in {owner_scope}/{field_type} during server migrate"
                )

            decrypt_legacy_fn = _decrypt_legacy

        staged_keybag_bytes: bytes | None = None
        server_keybag_created = False
        server_keyset_public_id: str | None = None
        target_server_keybag_sha256: str | None = None
        keyring_enabled = False
        keyring_pre_existed = False
        keyring_account: str | None = None
        keyring_secret: str | None = None
        recovery_key: str | None = None

        need_new_server_vault = bool(
            has_secrets_or_v2 and not os.path.lexists(self.keybag_path) and (
                passphrase is not None or passphrase_provider is not None or interactive
            )
        )
        # Check whether server.keybag.json must exist because enc:v2 / v2 secrets are present
        if (user_v2_active or _has_any_enc_v2_in_obj(server_doc)) and not os.path.lexists(self.keybag_path) and not need_new_server_vault:
            raise InvalidConfigurationError(
                "Server secrets / v2 security require initializing server.keybag.json; "
                "provide a passphrase for the server vault."
            )

        if need_new_server_vault:
            if passphrase is None:
                if passphrase_provider is not None:
                    pw_new = passphrase_provider("New server vault passphrase: ")
                else:
                    pw1 = getpass.getpass("New server vault passphrase: ")
                    pw2 = getpass.getpass("Confirm server vault passphrase: ")
                    if pw1 != pw2:
                        raise InvalidConfigurationError("Server vault passphrases do not match")
                    pw_new = pw1
            else:
                pw_new = passphrase

            if len(str(pw_new).strip()) < MIN_PASSPHRASE_STRIPPED_LEN:
                raise InvalidConfigurationError(
                    f"Server vault passphrase must contain at least {MIN_PASSPHRASE_STRIPPED_LEN} non-whitespace characters"
                )

            bundle = SecretStore.build_initial_migration_bundle(
                dir_hash16=compute_dir_hash16(self.defaultdir),
                passphrase=pw_new,
                include_keyring_slot=bool(enroll_keyring),
                vault_domain="server",
            )
            server_keybag_created = True
            server_keyset_public_id = bundle["keyset_public_id"]
            recovery_key = bundle["recovery_key"]
            keyring_account = bundle["keyring_account"]
            keyring_secret = bundle["keyring_secret"]
            keyring_enabled = bool(enroll_keyring and keyring_account and keyring_secret)
            kb_dict = bundle["keybag_dict"]
            staged_keybag_bytes = json.dumps(kb_dict, indent=2, sort_keys=False).encode("utf-8")
            target_server_keybag_sha256 = hashlib.sha256(staged_keybag_bytes).hexdigest()

            if keyring_enabled and keyring_account:
                kr = TokenStore._get_secure_keyring_backend()
                if kr is None:
                    raise ServerConfigError("No secure OS keyring backend available for --enroll-keyring")
                with suppress(Exception):
                    existing = TokenStore._call_keyring_with_timeout(
                        kr.get_password, KEYRING_SERVICE_NAME, keyring_account
                    )
                    keyring_pre_existed = bool(isinstance(existing, str) and existing.strip())

            # Seal secrets strictly in-memory against the staged keyset header
            # without calling SecretStore.encrypt() (which calls ensure_unlocked()
            # -> revalidate_session_unlock() and fails while server.keybag.json
            # is not yet persisted on disk during Phase B).
            dek = bundle["dek"]
            active_kid = str(bundle["active_kid"])
            server_keyset_id = str(kb_dict["keyset_public_id"])

            class _PrePersistSealer:
                def encrypt(self, plaintext: str, *, owner_scope: str, field_type: str) -> str:
                    return seal_value_with_raw_dek(
                        keyset_public_id=server_keyset_id,
                        kid=active_kid,
                        dek=dek,
                        plaintext=plaintext,
                        owner_scope=owner_scope,
                        field_type=field_type,
                    )

                def decrypt(self, ciphertext: str, *, owner_scope: str, field_type: str) -> str:
                    raise KeybagIntegrityError("Server keybag is not persisted yet during staging")

            server_doc = _seal_server_doc_secrets_with_store(
                server_doc,
                _PrePersistSealer(),  # type: ignore[arg-type]
                decrypt_legacy_fn=decrypt_legacy_fn,
            )
            server_doc["min_security_version"] = 2

        # Strip legacy keys from personal config.yaml if pre-existed
        target_config_bytes: bytes | None = None
        target_config_sha256: str | None = None
        if config_pre_existed:
            new_root = deepcopy(root_doc)
            if not isinstance(new_root.get("config"), dict):
                new_root["config"] = {}
            strip_legacy_daemon_keys_in_place(new_root["config"], strip_ai=migrate_ai)
            target_config_bytes = yaml.safe_dump(new_root, sort_keys=False).encode("utf-8")
            target_config_sha256 = hashlib.sha256(target_config_bytes).hexdigest()

        validated_srv = validate_server_doc(
            server_doc,
            server_root=self.defaultdir,
            check_keybag_header=False,
        )
        if need_new_server_vault:
            validated_srv["min_security_version"] = 2
        target_server_bytes = yaml.safe_dump(validated_srv, sort_keys=False).encode("utf-8")
        target_server_yaml_sha256 = hashlib.sha256(target_server_bytes).hexdigest()

        # Prepare plugin staged map
        staged_plugins_bytes: dict[str, bytes] = {}
        staged_plugins_sha256: dict[str, str] = {}
        if migrate_plugins and source_plugins_manifest:
            for fname, exp_sha in source_plugins_manifest:
                fpath = os.path.join(self.defaultdir, "plugins", fname)
                raw_p = _read_regular_0600_bytes(fpath, strict_mode=False)
                if hashlib.sha256(raw_p).hexdigest() != exp_sha:
                    raise ConcurrentModificationError(f"Plugin '{fname}' changed during migration planning")
                staged_plugins_bytes[fname] = raw_p
                staged_plugins_sha256[fname] = exp_sha

        # Phase C: Strict Branch 2 Lock Order (.server.lock -> .server.vault.lock -> config_mutation_lock -> .vault.lock)
        eff_reg_path = registry_path or os.path.join(self.defaultdir, "users", "registry.yaml")
        cfg_mut_lock = (
            source_configfile._mutation_lock
            if (source_configfile is not None and hasattr(source_configfile, "_mutation_lock"))
            else None
        )

        def _enter_phase_c_and_commit() -> dict[str, Any]:
            with (
                self._lock,
                ServerFileLock(self.defaultdir),
                VaultFileLock(self.defaultdir, vault_domain="server"),
            ):
                if cfg_mut_lock is not None:
                    with cfg_mut_lock, VaultFileLock(self.defaultdir, vault_domain="user"):
                        return _verify_cas_and_commit()
                with VaultFileLock(self.defaultdir, vault_domain="user"):
                    return _verify_cas_and_commit()

        def _verify_cas_and_commit() -> dict[str, Any]:
            if os.path.lexists(self.migrate_journal_path):
                raise ServerConfigError("Active server migration journal appeared concurrently")
            if os.path.lexists(self.server_file):
                raise ConcurrentModificationError("server.yaml appeared concurrently before migration commit")

            # Check 4-part CAS invariants
            if os.path.lexists(self.personal_config_path) != config_pre_existed:
                raise ConcurrentModificationError("config.yaml existence changed concurrently during migration")
            if sha256_or_none(self.personal_config_path) != source_config_sha256:
                raise ConcurrentModificationError("config.yaml modified concurrently during migration")
            cur_reg_fp = _stat_fp_or_none(eff_reg_path)
            if cur_reg_fp != registry_fp:
                raise ConcurrentModificationError("users/registry.yaml modified concurrently during migration")
            cur_crypto_fp = [
                sha256_or_none(os.path.join(self.defaultdir, "keybag.json")),
                sha256_or_none(os.path.join(self.defaultdir, ".osk")),
            ]
            if cur_crypto_fp != source_crypto_fp:
                raise ConcurrentModificationError("Root crypto material modified concurrently during migration")
            cur_plug_manifest = compute_plugins_dir_manifest(os.path.join(self.defaultdir, "plugins"))
            if cur_plug_manifest != source_plugins_manifest:
                raise ConcurrentModificationError("plugins/ modified concurrently during migration")

            # Stage files cleanly without deleting any source plugins or committing targets yet
            _ensure_secure_0700_dir(self.defaultdir)
            if config_pre_existed and source_config_bytes is not None and target_config_bytes is not None:
                _atomic_write_0600_bytes(
                    os.path.join(self.defaultdir, SERVER_MIGRATE_BAK_FILENAME),
                    source_config_bytes,
                )
                _atomic_write_0600_bytes(
                    os.path.join(self.defaultdir, CONFIG_YAML_SERVER_STAGED_FILENAME),
                    target_config_bytes,
                )
            _atomic_write_0600_bytes(
                os.path.join(self.defaultdir, SERVER_YAML_STAGED_FILENAME),
                target_server_bytes,
            )
            if staged_keybag_bytes is not None:
                _atomic_write_0600_bytes(
                    os.path.join(self.defaultdir, SERVER_KEYBAG_STAGED_FILENAME),
                    staged_keybag_bytes,
                )
            if staged_plugins_bytes:
                staged_p_dir = os.path.join(self.defaultdir, SHARED_PLUGINS_STAGED_DIRNAME)
                _ensure_secure_0700_dir(staged_p_dir)
                for fname, raw_p in staged_plugins_bytes.items():
                    _atomic_write_0600_bytes(os.path.join(staged_p_dir, fname), raw_p)

            journal: dict[str, Any] = {
                "version": 1,
                "state": "staging",
                "config_pre_existed": bool(config_pre_existed),
                "source_config_sha256": source_config_sha256,
                "phase_a_has_mode_b": bool(has_mode_b_at_root),
                "phase_a_registry_fp": list(registry_fp) if registry_fp is not None else None,
                "source_crypto_fp": source_crypto_fp,
                "source_plugins_manifest_sha256": source_plugins_manifest,
                "staged_plugins_sha256": staged_plugins_sha256,
                "server_keybag_created": bool(server_keybag_created),
                "shared_plugins_dir_pre_existed": bool(shared_plugins_dir_pre_existed),
                "keyring_enabled": bool(keyring_enabled),
                "keyring_pre_existed": bool(keyring_pre_existed),
                "keyring_account": keyring_account,
                "server_keyset_public_id": server_keyset_public_id,
                "target_server_yaml_sha256": target_server_yaml_sha256,
                "target_server_keybag_sha256": target_server_keybag_sha256,
                "target_config_sha256": target_config_sha256,
            }
            # Write journal BEFORE keyring write!
            self._write_journal_atomic_locked(journal)
            _fsync_dir(self.defaultdir)
            if _fault_hook is not None:
                _fault_hook("after_journal_staging")

            if keyring_enabled and keyring_account and keyring_secret:
                kr = TokenStore._get_secure_keyring_backend()
                if kr is None:
                    raise ServerConfigError("Secure OS keyring unavailable during migration commit")
                TokenStore._call_keyring_with_timeout(
                    kr.set_password,
                    KEYRING_SERVICE_NAME,
                    keyring_account,
                    keyring_secret,
                    write_scope_uri=keyring_account,
                )

            if _fault_hook is not None:
                _fault_hook("before_committing_journal")

            result = self._execute_committing_and_cleanup_locked(
                journal,
                resume_mode=False,
                _fault_hook=_fault_hook,
            )
            if recovery_key is not None:
                result["recovery_key"] = recovery_key
            return result

        return _enter_phase_c_and_commit()

    def resume_migration(
        self,
        *,
        registry_fp: tuple[int, int, int, int] | None = None,
        registry_path: str | None = None,
        source_configfile: Any = None,
        _fault_hook: Callable[[str], None] | None = None,
    ) -> dict[str, Any]:
        """Resume an interrupted server config migration across staging, committing, or post_commit_cleanup."""
        with self._lock:
            if not os.path.lexists(self.migrate_journal_path):
                if os.path.lexists(self.server_file):
                    self._load_unlocked()
                    return {
                        "status": "noop",
                        "message": "No active server migration journal found; server.yaml is healthy (State A).",
                    }
                raise ServerConfigError(
                    "No active server migration journal found and server.yaml is missing."
                )
            journal = self._read_and_validate_journal()

        # Pre-check OS keyring entry outside locks if resuming from "staging"
        if journal["state"] == "staging" and journal.get("keyring_enabled"):
            kr = TokenStore._get_secure_keyring_backend()
            acc = journal.get("keyring_account")
            staged_kb_path = os.path.join(self.defaultdir, SERVER_KEYBAG_STAGED_FILENAME)
            if kr is None or not acc:
                raise ServerConfigError(
                    "OS keyring unavailable while resuming from staging; run 'connpy server migrate --rollback'."
                )
            try:
                raw_sec = TokenStore._call_keyring_with_timeout(kr.get_password, KEYRING_SERVICE_NAME, acc)
                if not isinstance(raw_sec, str) or not raw_sec.strip():
                    raise ValueError("Missing keyring entry")
                kek32 = _decode_raw_kek_material(raw_sec.strip().encode("utf-8"))
                hdr = read_keybag_public_header(staged_kb_path)
                kr_slots = [s for s in hdr["slots"] if s.get("type") == "keyring"]
                if not kr_slots:
                    raise ValueError("Missing keyring slot")
                slot = kr_slots[0]
                pub_id = hdr["keyset_public_id"]
                slot_id = str(slot.get("slot_id") or "keyring")
                vmk = _unwrap_bytes_with_kek(
                    kek32,
                    slot["wrapped_vmk"],
                    aad_str=f"connpy:keybag:slot:{pub_id}:keyring:{slot_id}",
                )
                deks: dict[str, bytes] = {}
                for kid, wrapped in hdr["deks"].items():
                    deks[kid] = _unwrap_bytes_with_kek(
                        vmk,
                        wrapped,
                        aad_str=f"connpy:keybag:dek:{pub_id}:{kid}",
                    )
                canary = hdr["canary"]
                from .secret_store import parse_enc_v2_header

                parsed_c = parse_enc_v2_header(canary)
                c_aad = _format_aad_bytes(pub_id, parsed_c["kid"], "global:keybag", "canary")
                pt = _aead_decrypt_raw(
                    deks[parsed_c["kid"]],
                    parsed_c["nonce"],
                    parsed_c["ciphertext"],
                    parsed_c["tag"],
                    c_aad,
                )
                if pt != b"connpy:v2:canary":
                    raise ValueError("Canary mismatch")
            except Exception as exc:
                raise ServerConfigError(
                    f"Server keyring verification failed while resuming from staging ({exc}); "
                    "run 'connpy server migrate --rollback'."
                ) from exc

        eff_reg_path = registry_path or os.path.join(self.defaultdir, "users", "registry.yaml")
        cfg_mut_lock = (
            source_configfile._mutation_lock
            if (source_configfile is not None and hasattr(source_configfile, "_mutation_lock"))
            else None
        )

        def _do_resume() -> dict[str, Any]:
            j = self._read_and_validate_journal()
            if j["state"] == "staging":
                # Verify 4-part CAS & staged hashes before entering committing
                if os.path.lexists(self.personal_config_path) != j["config_pre_existed"]:
                    raise ServerConfigError(
                        "config.yaml existence changed since staging; run 'connpy server migrate --rollback'."
                    )
                if sha256_or_none(self.personal_config_path) != j["source_config_sha256"]:
                    raise ServerConfigError(
                        "config.yaml modified since staging; run 'connpy server migrate --rollback'."
                    )
                exp_reg_fp = tuple(j["phase_a_registry_fp"]) if j.get("phase_a_registry_fp") is not None else None
                cur_reg_fp = registry_fp if registry_fp is not None else _stat_fp_or_none(eff_reg_path)
                if exp_reg_fp is not None and cur_reg_fp != exp_reg_fp:
                    raise ServerConfigError(
                        "users/registry.yaml changed since staging; run 'connpy server migrate --rollback'."
                    )
                cur_crypto = [
                    sha256_or_none(os.path.join(self.defaultdir, "keybag.json")),
                    sha256_or_none(os.path.join(self.defaultdir, ".osk")),
                ]
                if cur_crypto != j["source_crypto_fp"]:
                    raise ServerConfigError(
                        "Root crypto changed since staging; run 'connpy server migrate --rollback'."
                    )
                cur_plugs = compute_plugins_dir_manifest(os.path.join(self.defaultdir, "plugins"))
                if cur_plugs != j["source_plugins_manifest_sha256"]:
                    raise ServerConfigError(
                        "plugins/ changed since staging; run 'connpy server migrate --rollback'."
                    )
                self._verify_staged_artifacts_for_journal(j)
            elif j["state"] == "committing":
                # Verify staged files exist when their live destination isn't updated yet
                if sha256_or_none(self.server_file) != j["target_server_yaml_sha256"]:
                    staged_srv = os.path.join(self.defaultdir, SERVER_YAML_STAGED_FILENAME)
                    if sha256_or_none(staged_srv) != j["target_server_yaml_sha256"]:
                        raise ServerConfigError("Both live and staged server.yaml invalid during --resume")
                if j["server_keybag_created"] and sha256_or_none(self.keybag_path) != j["target_server_keybag_sha256"]:
                    staged_kb = os.path.join(self.defaultdir, SERVER_KEYBAG_STAGED_FILENAME)
                    if sha256_or_none(staged_kb) != j["target_server_keybag_sha256"]:
                        raise ServerConfigError("Both live and staged server.keybag.json invalid during --resume")
                if j["config_pre_existed"] and sha256_or_none(self.personal_config_path) != j["target_config_sha256"]:
                    staged_cfg = os.path.join(self.defaultdir, CONFIG_YAML_SERVER_STAGED_FILENAME)
                    if sha256_or_none(staged_cfg) != j["target_config_sha256"]:
                        raise ServerConfigError("Both live and staged config.yaml invalid during --resume")
            elif j["state"] == "post_commit_cleanup":
                if sha256_or_none(self.server_file) != j["target_server_yaml_sha256"]:
                    raise ServerConfigError("Live server.yaml hash mismatch in post_commit_cleanup")
                if j["server_keybag_created"] and sha256_or_none(self.keybag_path) != j["target_server_keybag_sha256"]:
                    raise ServerConfigError("Live server.keybag.json hash mismatch in post_commit_cleanup")
                if j["config_pre_existed"] and sha256_or_none(self.personal_config_path) != j["target_config_sha256"]:
                    raise ServerConfigError("Live config.yaml hash mismatch in post_commit_cleanup")

            return self._execute_committing_and_cleanup_locked(
                j,
                resume_mode=True,
                _fault_hook=_fault_hook,
            )

        with (
            self._lock,
            ServerFileLock(self.defaultdir),
            VaultFileLock(self.defaultdir, vault_domain="server"),
        ):
            if cfg_mut_lock is not None:
                with cfg_mut_lock, VaultFileLock(self.defaultdir, vault_domain="user"):
                    return _do_resume()
            with VaultFileLock(self.defaultdir, vault_domain="user"):
                return _do_resume()

    def rollback_migration(
        self,
        *,
        source_configfile: Any = None,
        _fault_hook: Callable[[str], None] | None = None,
    ) -> dict[str, Any]:
        """Execute crash-idempotent 5-step rollback across all migration states."""
        with self._lock:
            if not os.path.lexists(self.migrate_journal_path):
                return {
                    "status": "noop",
                    "message": "No active server migration journal found (nothing to roll back).",
                }

        cfg_mut_lock = (
            source_configfile._mutation_lock
            if (source_configfile is not None and hasattr(source_configfile, "_mutation_lock"))
            else None
        )

        def _do_rollback() -> dict[str, Any]:
            if not os.path.lexists(self.migrate_journal_path):
                return {
                    "status": "noop",
                    "message": "No active server migration journal found (nothing to roll back).",
                }
            journal = self._read_and_validate_journal()
            bak_path = os.path.join(self.defaultdir, SERVER_MIGRATE_BAK_FILENAME)

            # Step 1: Restore or virgin-unlink config.yaml FIRST
            if journal["config_pre_existed"]:
                expected_cfg_sha = journal["source_config_sha256"]
                cur_cfg_sha = sha256_or_none(self.personal_config_path)
                if cur_cfg_sha != expected_cfg_sha:
                    if not os.path.lexists(bak_path):
                        raise ServerConfigError(
                            "Cannot rollback config.yaml: backup missing and live config.yaml does not match source hash; "
                            "run 'connpy server migrate --resume'."
                        )
                    bak_bytes = _read_regular_0600_bytes(bak_path)
                    if hashlib.sha256(bak_bytes).hexdigest() != expected_cfg_sha:
                        raise ServerConfigError(
                            "Backup config.yaml hash mismatch during rollback; run 'connpy server migrate --resume'."
                        )
                    _atomic_write_0600_bytes(self.personal_config_path, bak_bytes)
                    _fsync_dir(self.defaultdir)
                    if sha256_or_none(self.personal_config_path) != expected_cfg_sha:
                        raise ServerConfigError("Restored config.yaml failed post-write SHA-256 verification")
            else:
                with suppress(FileNotFoundError):
                    os.unlink(self.personal_config_path)
                _fsync_dir(self.defaultdir)
            if _fault_hook is not None:
                _fault_hook("rollback_step1_after_config")

            # Step 2: Restore missing/altered plugins/<fname> SECOND (before touching shared_plugins)
            staged_plugs = journal.get("staged_plugins_sha256") or {}
            user_plugins_dir = os.path.join(self.defaultdir, "plugins")
            staged_plug_dir = os.path.join(self.defaultdir, SHARED_PLUGINS_STAGED_DIRNAME)
            for fname, expected_sha in staged_plugs.items():
                target_plugin = os.path.join(user_plugins_dir, fname)
                if sha256_or_none(target_plugin) != expected_sha:
                    candidate_bytes: bytes | None = None
                    for cand_dir in (self.shared_plugins_dir, staged_plug_dir):
                        cand_path = os.path.join(cand_dir, fname)
                        if os.path.lexists(cand_path):
                            raw_b = _read_regular_0600_bytes(cand_path, strict_mode=False)
                            if hashlib.sha256(raw_b).hexdigest() == expected_sha:
                                candidate_bytes = raw_b
                                break
                    if candidate_bytes is None:
                        raise ServerConfigError(
                            f"Cannot restore plugin '{fname}': no verified source matches SHA-256"
                        )
                    _ensure_secure_0700_dir(user_plugins_dir)
                    _atomic_write_0600_bytes(target_plugin, candidate_bytes)
                    _fsync_dir(user_plugins_dir)
                    if sha256_or_none(target_plugin) != expected_sha:
                        raise ServerConfigError(
                            f"Restored plugin '{fname}' failed post-write SHA-256 verification"
                        )
            if _fault_hook is not None:
                _fault_hook("rollback_step2_after_plugins")

            # Step 3: Unlink newly created server artifacts & session caches THIRD
            with suppress(FileNotFoundError):
                os.unlink(self.server_file)
            with suppress(FileNotFoundError):
                os.unlink(self.migrated_marker_path)
            if journal.get("server_keybag_created"):
                with suppress(FileNotFoundError):
                    os.unlink(self.keybag_path)
                with suppress(FileNotFoundError):
                    os.unlink(os.path.join(self.defaultdir, SERVER_VAULT_KEYSET_FILENAME))
            for fname in staged_plugs:
                with suppress(FileNotFoundError):
                    os.unlink(os.path.join(self.shared_plugins_dir, fname))
            if not journal.get("shared_plugins_dir_pre_existed", False):
                with suppress(FileNotFoundError, OSError):
                    os.rmdir(self.shared_plugins_dir)
            if journal.get("keyring_enabled") and not journal.get("keyring_pre_existed", False):
                acc = journal.get("keyring_account")
                if acc:
                    with suppress(Exception):
                        delete_keyring_entry(acc)

            self._secret_store.lock(local_only=False)
            if journal.get("server_keyset_public_id"):
                purge_configdir_session_caches(
                    self.defaultdir,
                    journal["server_keyset_public_id"],
                    vault_domain="server",
                )
            _fsync_dir(self.defaultdir)
            if _fault_hook is not None:
                _fault_hook("rollback_step3_after_server_unlink")

            # Step 4: Remove .bak & staging artifacts FOURTH
            with suppress(FileNotFoundError):
                os.unlink(bak_path)
            for temp_name in (
                SERVER_YAML_STAGED_FILENAME,
                SERVER_KEYBAG_STAGED_FILENAME,
                CONFIG_YAML_SERVER_STAGED_FILENAME,
                CONFIG_CACHE_FILENAME,
            ):
                with suppress(FileNotFoundError):
                    os.unlink(os.path.join(self.defaultdir, temp_name))
            _rmtree_safe(staged_plug_dir)
            _fsync_dir(self.defaultdir)
            if _fault_hook is not None:
                _fault_hook("rollback_step4_after_cleanup")

            # Step 5: Unlink .server_migrate.journal.json STRICTLY LAST
            with suppress(FileNotFoundError):
                os.unlink(self.migrate_journal_path)
            _fsync_dir(self.defaultdir)

            self._ever_loaded_state_a = False
            self._last_keybag_stamp = None
            with suppress(Exception):
                self._load_unlocked()
            return {
                "status": "rolled_back",
                "config_restored": bool(journal["config_pre_existed"]),
                "restored_plugins": sorted(staged_plugs.keys()),
            }

        with (
            self._lock,
            ServerFileLock(self.defaultdir),
            VaultFileLock(self.defaultdir, vault_domain="server"),
        ):
            if cfg_mut_lock is not None:
                with cfg_mut_lock, VaultFileLock(self.defaultdir, vault_domain="user"):
                    return _do_rollback()
            with VaultFileLock(self.defaultdir, vault_domain="user"):
                return _do_rollback()

    def get_effective_server_instance(self) -> str | None:
        """Return pinned server_instance from server.yaml or non-generic host-derived name."""
        with self._lock:
            pinned = self._config.get("server_instance")
            if isinstance(pinned, str) and pinned.strip():
                return validate_sync_instance(pinned)
        return normalize_hostname_for_sync_instance(socket.gethostname())

    def is_server_vault_ready_noninteractive(self) -> bool:
        """Return True iff server is healthy in State A with server.keybag.json unlocked/unlockable non-interactively."""
        with self._lock:
            try:
                self._check_restore_fence_locked()
            except ServerRestoreFenceError:
                return False
            if self._state != "A" or not os.path.lexists(self.keybag_path):
                return False
            try:
                return bool(self._secret_store.ensure_unlocked(interactive=False))
            except Exception:  # noqa: BLE001
                return False

    @staticmethod
    def _clear_dir_preserving_lock(dir_path: str, *, keep_names: frozenset[str] = frozenset()) -> None:
        if not os.path.lexists(dir_path):
            return
        st = os.lstat(dir_path)
        if stat.S_ISLNK(st.st_mode) or not stat.S_ISDIR(st.st_mode):
            _rmtree_safe(dir_path)
            return
        for entry in list(os.listdir(dir_path)):
            if entry in keep_names:
                continue
            _rmtree_safe(os.path.join(dir_path, entry))
        if not keep_names or not os.listdir(dir_path):
            _rmtree_safe(dir_path)

    @staticmethod
    def _copy_tree_filtered(src_dir: str, dst_dir: str) -> None:
        if not os.path.lexists(src_dir):
            return
        src_st = os.lstat(src_dir)
        if stat.S_ISLNK(src_st.st_mode) or not stat.S_ISDIR(src_st.st_mode):
            raise ServerConfigError(f"Expected non-symlink directory: {src_dir}")
        os.makedirs(dst_dir, mode=0o700, exist_ok=True)
        with suppress(OSError):
            os.chmod(dst_dir, 0o700)
        for name in sorted(os.listdir(src_dir)):
            if name == "__pycache__" or name.endswith((".pyc", ".pyo")) or name in SERVER_BACKUP_BLOCKED_FILENAMES:
                continue
            s_item = os.path.join(src_dir, name)
            d_item = os.path.join(dst_dir, name)
            st = os.lstat(s_item)
            if stat.S_ISLNK(st.st_mode):
                raise ServerConfigError(f"Symlink forbidden inside server backup tree: {s_item}")
            if stat.S_ISDIR(st.st_mode):
                ServerConfig._copy_tree_filtered(s_item, d_item)
            elif stat.S_ISREG(st.st_mode):
                open_flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
                fd = os.open(s_item, open_flags)
                with os.fdopen(fd, "rb") as fp:
                    _atomic_write_0600_bytes(d_item, fp.read())
            else:
                raise ServerConfigError(f"Unsupported non-regular file inside server tree: {s_item}")
        _fsync_dir(dst_dir)

    @staticmethod
    def _append_path_to_tar(tf: tarfile.TarFile, disk_path: str, arc_prefix: str) -> None:
        st = os.lstat(disk_path)
        if stat.S_ISLNK(st.st_mode):
            raise ServerConfigError(f"Symlink forbidden inside server backup export: {disk_path}")
        if stat.S_ISDIR(st.st_mode):
            d_info = tarfile.TarInfo(name=arc_prefix)
            d_info.type = tarfile.DIRTYPE
            d_info.mode = 0o700
            d_info.uid = 0
            d_info.gid = 0
            d_info.uname = ""
            d_info.gname = ""
            d_info.mtime = 0
            tf.addfile(d_info)
            for name in sorted(os.listdir(disk_path)):
                if name == "__pycache__" or name.endswith((".pyc", ".pyo")) or name in SERVER_BACKUP_BLOCKED_FILENAMES:
                    continue
                ServerConfig._append_path_to_tar(
                    tf,
                    os.path.join(disk_path, name),
                    f"{arc_prefix}/{name}",
                )
        elif stat.S_ISREG(st.st_mode):
            open_flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
            fd = os.open(disk_path, open_flags)
            with os.fdopen(fd, "rb") as fp:
                raw = fp.read()
            f_info = tarfile.TarInfo(name=arc_prefix)
            f_info.type = tarfile.REGTYPE
            f_info.size = len(raw)
            f_info.mode = 0o600
            f_info.uid = 0
            f_info.gid = 0
            f_info.uname = ""
            f_info.gname = ""
            f_info.mtime = 0
            tf.addfile(f_info, io.BytesIO(raw))
        else:
            raise ServerConfigError(f"Unsupported file type in server backup export: {disk_path}")

    def export_encrypted_server_backup(
        self,
        passphrase: str,
        *,
        server_instance: str | None = None,
        kdf_params: dict[str, int] | None = None,
    ) -> dict[str, Any]:
        """Snapshot allowlisted server artifacts in RAM (<= 4 MiB, ignoring __pycache__) and seal with Argon2id."""
        with self._lock, ServerFileLock(self.defaultdir):
            self._check_restore_fence_locked()
            if os.path.lexists(self.migrate_journal_path):
                raise ServerConfigError(
                    f"Interrupted server config migration detected ({self.migrate_journal_path})."
                )
            self.refresh_if_needed()
            if self._state != "A":
                raise ServerConfigError(
                    f"Server backup export requires healthy State A server.yaml (current state={self._state})"
                )
            eff_inst = (
                validate_sync_instance(server_instance)
                if server_instance is not None
                else self.get_effective_server_instance()
            )
            tar_buf = io.BytesIO()
            with tarfile.open(fileobj=tar_buf, mode="w:") as tf:
                for rel in (
                    SERVER_CONFIG_FILENAME,
                    SERVER_KEYBAG_FILENAME,
                    SERVER_VAULT_KEYSET_FILENAME,
                    SERVER_MIGRATED_FILENAME,
                    "users",
                    SHARED_PLUGINS_DIRNAME,
                    "certs",
                ):
                    p = os.path.join(self.defaultdir, rel)
                    if os.path.lexists(p):
                        self._append_path_to_tar(tf, p, rel)
            tar_bytes = tar_buf.getvalue()
            if len(tar_bytes) > MAX_SERVER_BACKUP_TAR_BYTES:
                raise InvalidConfigurationError(
                    f"Server backup tar payload size ({len(tar_bytes)} bytes) exceeds 4 MiB "
                    f"({MAX_SERVER_BACKUP_TAR_BYTES} bytes) limit before sealing"
                )
            created_epoch = int(time.time())
            manifest = {
                "schema_version": 1,
                "scope": "server-admin",
                "server_instance": eff_inst,
                "tar_bytes": len(tar_bytes),
                "created_epoch": created_epoch,
            }
            bundle_bytes = seal_server_backup_bundle(
                tar_bytes,
                passphrase,
                kdf_params=kdf_params,
                aad_meta=manifest,
            )
            bundle_sha256 = hashlib.sha256(bundle_bytes).hexdigest()
            return {
                "bundle_bytes": bundle_bytes,
                "bundle_sha256": bundle_sha256,
                "manifest": manifest,
                "server_instance": eff_inst or "",
                "created_epoch": created_epoch,
            }

    @staticmethod
    def _materialize_staged_dir(staged_dir: str, entries: list[tuple[tarfile.TarInfo, bytes]]) -> None:
        _rmtree_safe(staged_dir)
        os.makedirs(staged_dir, mode=0o700, exist_ok=True)
        for member, data in entries:
            rel = member.name
            target = os.path.join(staged_dir, *rel.split("/"))
            if member.isdir():
                os.makedirs(target, mode=0o700, exist_ok=True)
                with suppress(OSError):
                    os.chmod(target, 0o700)
            else:
                parent = os.path.dirname(target)
                os.makedirs(parent, mode=0o700, exist_ok=True)
                _atomic_write_0600_bytes(target, data)
        _fsync_dir(staged_dir)

    def _run_server_restore_pass2_and_pass3_locked(
        self,
        journal: dict[str, Any],
        *,
        _fault_hook: Callable[[str], None] | None = None,
    ) -> dict[str, Any]:
        staged_dir = os.path.join(self.defaultdir, SERVER_RESTORE_STAGED_DIRNAME)
        bak_dir = os.path.join(self.defaultdir, SERVER_PRE_RESTORE_BAK_FILENAME)
        state = journal["state"]

        if state == "committing":
            for art, _ek, _pk, fname, is_dir in SERVER_RESTORE_ARTIFACTS:
                st_path = os.path.join(staged_dir, fname)
                live_path = os.path.join(self.defaultdir, fname)
                t_sha = journal[f"target_{art}_sha256"]
                hash_fn = sha256_or_none_tree if is_dir else sha256_or_none
                if t_sha is None:
                    if os.path.lexists(live_path):
                        if fname == "users":
                            self._clear_dir_preserving_lock(live_path, keep_names=frozenset({".registry.lock"}))
                        elif is_dir:
                            _rmtree_safe(live_path)
                        else:
                            with suppress(FileNotFoundError):
                                os.unlink(live_path)
                else:
                    if hash_fn(st_path) != t_sha:
                        raise KeybagIntegrityError(
                            f"Staged server restore artifact corrupted for {fname} (expected {t_sha})"
                        )
                    if is_dir:
                        if fname == "users":
                            self._clear_dir_preserving_lock(live_path, keep_names=frozenset({".registry.lock"}))
                        elif os.path.lexists(live_path):
                            _rmtree_safe(live_path)
                        self._copy_tree_filtered(st_path, live_path)
                    else:
                        open_flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
                        fd = os.open(st_path, open_flags)
                        with os.fdopen(fd, "rb") as fp:
                            _atomic_write_0600_bytes(live_path, fp.read())
                if _fault_hook is not None:
                    _fault_hook(f"pass2_after_{art}")

            restart_payload = json.dumps(
                {
                    "version": 1,
                    "restored_at": datetime.datetime.now(_UTC).isoformat(),
                    "server_instance": journal.get("server_instance"),
                },
                sort_keys=True,
            ).encode("utf-8")
            _atomic_write_0600_bytes(self.restart_required_path, restart_payload)
            if _fault_hook is not None:
                _fault_hook("pass2_after_restart_marker")

            journal["state"] = "post_commit_cleanup"
            journal["updated_at"] = datetime.datetime.now(_UTC).isoformat()
            _atomic_write_0600_bytes(
                self.restore_journal_path,
                json.dumps(journal, indent=2, sort_keys=False).encode("utf-8"),
            )
            if _fault_hook is not None:
                _fault_hook("pass2_after_post_commit_journal")

        # Pass 3: Idempotent cleanup of .bak and staged dirs (NEVER removes .server_restart_required!)
        _rmtree_safe(bak_dir)
        if _fault_hook is not None:
            _fault_hook("pass3_after_bak_cleanup")
        _rmtree_safe(staged_dir)
        self._secret_store.lock(local_only=True)
        self._last_keybag_stamp = None
        _fsync_dir(self.defaultdir)
        with suppress(FileNotFoundError):
            os.unlink(self.restore_journal_path)
        _fsync_dir(self.defaultdir)
        if _fault_hook is not None:
            _fault_hook("pass3_after_journal_unlink")

        with enter_server_recovery_write_scope(self.defaultdir):
            self._load_unlocked()
        return {
            "status": "restored",
            "restart_required": os.path.lexists(self.restart_required_path),
            "server_instance": self.get_effective_server_instance(),
        }

    def restore_encrypted_server_backup(
        self,
        bundle_bytes: bytes,
        passphrase: str,
        *,
        allow_high_kdf_cost: bool = False,
        _fault_hook: Callable[[str], None] | None = None,
    ) -> dict[str, Any]:
        """Restore server-admin DR bundle in 3 crash-safe passes under ServerFileLock -> RegistryFileLock -> VaultFileLock."""
        meta, entries = open_server_backup_bundle(
            bundle_bytes,
            passphrase,
            allow_high_kdf_cost=allow_high_kdf_cost,
        )
        entry_map = {m.name: (m, data) for m, data in entries}
        srv_yaml_pair = entry_map.get(SERVER_CONFIG_FILENAME)
        if srv_yaml_pair is None or srv_yaml_pair[0].isdir():
            raise KeybagIntegrityError("Server backup bundle missing server.yaml")
        try:
            parsed_srv = yaml.safe_load(srv_yaml_pair[1].decode("utf-8"))
        except (UnicodeDecodeError, yaml.YAMLError) as exc:
            raise ServerConfigError(f"Invalid server.yaml in backup bundle: {exc}") from None
        validate_server_doc(parsed_srv, server_root=self.defaultdir, check_keybag_header=False)
        kb_pair = entry_map.get(SERVER_KEYBAG_FILENAME)
        if kb_pair is not None:
            try:
                kb_doc = json.loads(kb_pair[1].decode("utf-8"))
            except (UnicodeDecodeError, ValueError) as exc:
                raise KeybagIntegrityError(f"Invalid server.keybag.json in backup bundle: {exc}") from None
            if not isinstance(kb_doc, dict) or "slots" not in kb_doc or "deks" not in kb_doc:
                raise KeybagIntegrityError("Malformed server.keybag.json in backup bundle")

        staged_dir = os.path.join(self.defaultdir, SERVER_RESTORE_STAGED_DIRNAME)
        bak_dir = os.path.join(self.defaultdir, SERVER_PRE_RESTORE_BAK_FILENAME)
        users_dir = os.path.join(self.defaultdir, "users")

        with (
            enter_server_recovery_write_scope(self.defaultdir),
            self._lock,
            ServerFileLock(self.defaultdir),
        ):
            users_initially_existed = os.path.lexists(users_dir)
            with RegistryFileLock(users_dir), VaultFileLock(self.defaultdir, vault_domain="server"):
                if os.path.lexists(self.migrate_journal_path):
                    raise ServerConfigError(
                        f"Interrupted server config migration detected ({self.migrate_journal_path})."
                    )
                if os.path.lexists(self.restore_journal_path) or os.path.lexists(bak_dir):
                    raise ServerRestoreFenceError(
                        "Existing interrupted server restore artifacts detected; run 'connpy server restore-recover --resume' or '--rollback'."
                    )

                _ensure_secure_0700_dir(self.defaultdir)
                self._materialize_staged_dir(staged_dir, entries)

                journal: dict[str, Any] = {
                    "schema_version": 1,
                    "state": "staging",
                    "server_instance": meta.get("server_instance"),
                    "created_at": datetime.datetime.now(_UTC).isoformat(),
                }
                for art, existed_key, pre_sha_key, fname, is_dir in SERVER_RESTORE_ARTIFACTS:
                    live_p = os.path.join(self.defaultdir, fname)
                    st_p = os.path.join(staged_dir, fname)
                    hash_fn = sha256_or_none_tree if is_dir else sha256_or_none
                    pre_existed = users_initially_existed if fname == "users" else os.path.lexists(live_p)
                    journal[existed_key] = pre_existed
                    journal[pre_sha_key] = hash_fn(live_p) if pre_existed else None
                    journal[f"target_{art}_sha256"] = hash_fn(st_p) if os.path.lexists(st_p) else None

                _atomic_write_0600_bytes(
                    self.restore_journal_path,
                    json.dumps(journal, indent=2, sort_keys=False).encode("utf-8"),
                )
                if _fault_hook is not None:
                    _fault_hook("pass1_after_staging_journal")

                _rmtree_safe(bak_dir)
                os.makedirs(bak_dir, mode=0o700, exist_ok=True)
                for art, existed_key, _pre_sha_key, fname, is_dir in SERVER_RESTORE_ARTIFACTS:
                    if not journal[existed_key]:
                        continue
                    live_p = os.path.join(self.defaultdir, fname)
                    bak_p = os.path.join(bak_dir, fname)
                    if is_dir:
                        self._copy_tree_filtered(live_p, bak_p)
                    else:
                        open_flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
                        fd = os.open(live_p, open_flags)
                        with os.fdopen(fd, "rb") as fp:
                            _atomic_write_0600_bytes(bak_p, fp.read())
                _fsync_dir(bak_dir)
                if _fault_hook is not None:
                    _fault_hook("pass1_after_bak_snapshot")

                journal["state"] = "committing"
                journal["updated_at"] = datetime.datetime.now(_UTC).isoformat()
                _atomic_write_0600_bytes(
                    self.restore_journal_path,
                    json.dumps(journal, indent=2, sort_keys=False).encode("utf-8"),
                )
                if _fault_hook is not None:
                    _fault_hook("pass1_after_committing_journal")

                return self._run_server_restore_pass2_and_pass3_locked(journal, _fault_hook=_fault_hook)

    def recover_server_restore(
        self,
        *,
        resume: bool = False,
        rollback: bool = False,
        clear_restart_marker: bool = True,
        _fault_hook: Callable[[str], None] | None = None,
    ) -> dict[str, Any]:
        """Recover an interrupted server restore (--resume or --rollback) and manage .server_restart_required."""
        if resume and rollback:
            raise InvalidConfigurationError("Specify at most one of --resume or --rollback")

        staged_dir = os.path.join(self.defaultdir, SERVER_RESTORE_STAGED_DIRNAME)
        bak_dir = os.path.join(self.defaultdir, SERVER_PRE_RESTORE_BAK_FILENAME)
        users_dir = os.path.join(self.defaultdir, "users")

        with (
            enter_server_recovery_write_scope(self.defaultdir),
            self._lock,
        ):
            serve_lock = ServerFileLock(
                self.defaultdir,
                lock_filename=SERVER_SERVE_LOCK_FILENAME,
                non_blocking=True,
            )
            try:
                serve_lock.__enter__()
            except VaultLockBusyError as exc:
                raise ServerRestoreFenceError(
                    "Active server holds '.server.serve.lock'; stop 'connpy serve' and scale Kubernetes "
                    "replicas to 0 before running 'connpy server restore-recover'."
                ) from exc
            try:
                with (
                    ServerFileLock(self.defaultdir),
                    RegistryFileLock(users_dir),
                    VaultFileLock(self.defaultdir, vault_domain="server"),
                ):
                    return self._recover_server_restore_locked(
                        resume=resume,
                        rollback=rollback,
                        clear_restart_marker=clear_restart_marker,
                        staged_dir=staged_dir,
                        bak_dir=bak_dir,
                        _fault_hook=_fault_hook,
                    )
            finally:
                with suppress(Exception):
                    serve_lock.__exit__(None, None, None)

    def _recover_server_restore_locked(
        self,
        *,
        resume: bool,
        rollback: bool,
        clear_restart_marker: bool,
        staged_dir: str,
        bak_dir: str,
        _fault_hook: Callable[[str], None] | None,
    ) -> dict[str, Any]:
        for _one_shot in (0,):
            has_journal = os.path.lexists(self.restore_journal_path)
            has_bak = os.path.lexists(bak_dir)
            has_restart = os.path.lexists(self.restart_required_path)
            need_clear = False
            need_lock_reload = False
            res_out: dict[str, Any] = {"status": "clean"}

            for _ in (0,):
                if not has_journal:
                    if has_bak:
                        if rollback:
                            _rmtree_safe(bak_dir)
                            _rmtree_safe(staged_dir)
                            need_clear = True
                            res_out = {"status": "cleaned_orphan_bak"}
                            break
                        raise KeybagIntegrityError(
                            f"Orphan {SERVER_PRE_RESTORE_BAK_FILENAME} exists without {SERVER_RESTORE_JOURNAL_FILENAME}; pass --rollback."
                        )
                    if has_restart:
                        if rollback:
                            raise InvalidConfigurationError(
                                "Server restore already committed; cannot --rollback .server_restart_required"
                            )
                        if clear_restart_marker:
                            need_clear = True
                            need_lock_reload = True
                            res_out = {"status": "cleared_restart_required"}
                    break

                journal = read_server_restore_journal_strict(
                    self.restore_journal_path,
                    server_root=self.defaultdir,
                    for_rollback=rollback,
                )
                state = journal["state"]

                if rollback:
                    already_restored = dict(journal.get("_already_restored") or {})
                    for art, existed_key, _pre_sha_key, fname, is_dir in SERVER_RESTORE_ARTIFACTS:
                        if already_restored.get(art):
                            continue
                        live_p = os.path.join(self.defaultdir, fname)
                        bak_p = os.path.join(bak_dir, fname)
                        if not journal[existed_key]:
                            if fname == "users":
                                self._clear_dir_preserving_lock(live_p, keep_names=frozenset({".registry.lock"}))
                            elif is_dir:
                                _rmtree_safe(live_p)
                            else:
                                with suppress(FileNotFoundError):
                                    os.unlink(live_p)
                        else:
                            if is_dir:
                                if fname == "users":
                                    self._clear_dir_preserving_lock(live_p, keep_names=frozenset({".registry.lock"}))
                                else:
                                    _rmtree_safe(live_p)
                                self._copy_tree_filtered(bak_p, live_p)
                            else:
                                open_flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
                                fd = os.open(bak_p, open_flags)
                                with os.fdopen(fd, "rb") as fp:
                                    _atomic_write_0600_bytes(live_p, fp.read())
                        if _fault_hook is not None:
                            _fault_hook(f"rollback_after_{art}")

                    _rmtree_safe(bak_dir)
                    _rmtree_safe(staged_dir)
                    _fsync_dir(self.defaultdir)
                    if _fault_hook is not None:
                        _fault_hook("rollback_after_bak_cleanup")
                    with suppress(FileNotFoundError):
                        os.unlink(self.restore_journal_path)
                    need_clear = True
                    need_lock_reload = True
                    res_out = {"status": "rolled_back", "state": state}
                    break

                if not resume:
                    raise ServerRestoreFenceError(
                        f"Interrupted server restore (state={state}); specify --resume or --rollback."
                    )

                if state == "staging":
                    raise InvalidConfigurationError(
                        "Server restore interrupted before pre-image snapshot completed (state=staging); "
                        "run 'connpy server restore-recover --rollback'."
                    )

                res_out = self._run_server_restore_pass2_and_pass3_locked(journal, _fault_hook=_fault_hook)
                res_out["status"] = "resumed"
                need_clear = True
                if clear_restart_marker:
                    res_out["restart_required"] = False

            if need_clear and clear_restart_marker:
                with suppress(FileNotFoundError):
                    os.unlink(self.restart_required_path)
                _fsync_dir(self.defaultdir)
                if need_lock_reload:
                    self._secret_store.lock(local_only=True)
                    self._last_keybag_stamp = None
                self._load_unlocked()
            elif need_clear:
                _fsync_dir(self.defaultdir)
                if need_lock_reload:
                    self._secret_store.lock(local_only=True)
                    self._last_keybag_stamp = None
                self._load_unlocked()
            return res_out


def _has_server_ai_secrets(ai_dict: dict[str, Any]) -> bool:
    for role_name in ("engineer", "architect"):
        if ai_dict.get(f"{role_name}_api_key") not in (None, ""):
            return True
        if isinstance(ai_dict.get(f"{role_name}_auth"), dict) and ai_dict[f"{role_name}_auth"].get("api_key") not in (None, ""):
            return True
        if isinstance(ai_dict.get(role_name), dict) and ai_dict[role_name].get("api_key") not in (None, ""):
            return True
    mcp_servers = ai_dict.get("mcp_servers")
    if isinstance(mcp_servers, dict):
        for srv_cfg in mcp_servers.values():
            if not isinstance(srv_cfg, dict):
                continue
            for fk in _MCP_CREDENTIAL_FIELDS:
                if srv_cfg.get(fk) not in (None, ""):
                    return True
            if isinstance(srv_cfg.get("headers"), dict) and any(v not in (None, "") for v in srv_cfg["headers"].values()):
                return True
    return False


def is_server_config_instance(obj: Any) -> bool:
    return isinstance(obj, ServerConfig) and not _is_mock_obj(obj)
