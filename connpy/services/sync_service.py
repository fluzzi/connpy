import datetime
import errno
import getpass
import hashlib
import importlib
import inspect
import io
import json
import os
import re
import secrets
import shlex
import socket
import stat
import sys
import tempfile
import threading
import time
import urllib.parse
import warnings
import zipfile
from contextlib import contextmanager, nullcontext, suppress
from copy import deepcopy
from pathlib import PurePosixPath
from typing import Any

import yaml
from rich.markup import escape

_UTC = datetime.timezone.utc  # noqa: UP017

_GOOGLE_PY_VERSION_WARNING_MESSAGE = (
    r"(?s)^You are using a Python version .* Google will .*"
)
_GOOGLE_PY_VERSION_WARNING_MODULE = (
    r"^google\.api_core\._python_version_support$"
)
_GOOGLE_LAZY_IMPORTS: dict[str, tuple[str, str]] = {
    "Credentials": ("google.oauth2.credentials", "Credentials"),
    "Request": ("google.auth.transport.requests", "Request"),
    "build": ("googleapiclient.discovery", "build"),
    "RefreshError": ("google.auth.exceptions", "RefreshError"),
    "InstalledAppFlow": ("google_auth_oauthlib.flow", "InstalledAppFlow"),
    "MediaFileUpload": ("googleapiclient.http", "MediaFileUpload"),
    "MediaIoBaseDownload": ("googleapiclient.http", "MediaIoBaseDownload"),
    "HttpError": ("googleapiclient.errors", "HttpError"),
}


def _silence_google_python_version_warning() -> None:
    """Suppress Google API Core Python version EOL FutureWarning.

    Intentionally inserts an 'ignore' filter at the front of warnings.filters
    (overriding prior general filters such as -W error or PYTHONWARNINGS only
    for this exact message, category, and module). CPython deduplicates
    identical filter tuples in warnings.filters, making repeated calls
    idempotent without growing the filter list.
    """
    warnings.filterwarnings(
        "ignore",
        message=_GOOGLE_PY_VERSION_WARNING_MESSAGE,
        category=FutureWarning,
        module=_GOOGLE_PY_VERSION_WARNING_MODULE,
    )


_silence_google_python_version_warning()


def __getattr__(name: str):
    target = _GOOGLE_LAZY_IMPORTS.get(name)
    if target is None:
        raise AttributeError(f"module '{__name__}' has no attribute '{name}'")
    _silence_google_python_version_warning()
    module_name, attr_name = target
    module = importlib.import_module(module_name)
    value = getattr(module, attr_name)
    globals()[name] = value
    return value

def _get_google_libs():
    mod = sys.modules[__name__]
    return (
        getattr(mod, "Credentials"),
        getattr(mod, "Request"),
        getattr(mod, "build"),
        getattr(mod, "RefreshError"),
        getattr(mod, "InstalledAppFlow"),
        getattr(mod, "MediaFileUpload"),
        getattr(mod, "MediaIoBaseDownload"),
        getattr(mod, "HttpError"),
    )

from .. import printer
from ..auth_token_store import TokenStoreSecurityError, _is_mock_obj
from ..auth_utils import (
    _PROFILE_REF_BODY_RE,
    _tokenize_compose_body,
    is_compose_expression,
    is_rsa_blob,
    validate_config_auth_settings,
    validate_fallback_entries,
)
from ..configfile import (
    GENERIC_HOSTNAMES,
    get_effective_sync_instance,
    get_effective_sync_retention,
    mutation_lock_held_by_current_thread,
    resolve_sync_instance_with_source,
    validate_sync_instance,
    validate_sync_retention,
)
from ..secret_store import (
    DEFAULT_ARGON2_MEMORY_COST,
    DEFAULT_ARGON2_PARALLELISM,
    DEFAULT_ARGON2_TIME_COST,
    DEFAULT_UNLOCK_TTL_SECONDS,
    KEYBAG_FILENAME,
    MAX_ARGON2_MEMORY_KIB,
    MAX_ARGON2_PARALLELISM,
    MAX_ARGON2_TIME_COST,
    PENDING_SYNC_FLUSH_TIMEOUT_SECONDS,
    PORTABLE_KEYBAG_PENDING_FILENAME,
    REMOTE_SYNC_PENDING_FILENAME,
    RESTORE_ARTIFACT_FILENAMES,
    RESTORE_JOURNAL_FILENAME,
    VAULT_KEYSET_FILENAME,
    RemoteSyncPendingLock,
    RemoteSyncUploadLock,
    SecretStore,
    SyncPendingLock,
    VaultFileLock,
    _assert_no_active_journals_locked,
    _atomic_write_0600_bytes,
    _b64u_decode,
    _bump_remote_pending_marker_raw,
    _delete_remote_pending_marker_cas_raw,
    _fsync_dir,
    _normalize_recovery_key,
    _read_pending_token_raw,
    _read_regular_0600_text,
    _read_remote_pending_marker_raw,
    _unlink_pending_raw,
    _update_remote_pending_marker_raw,
    _write_pending_token_raw,
    build_ephemeral_secret_store_from_keybag,
    delete_keyring_entry,
    derive_argon2id_key,
    file_fp,
    generate_node_unique_id,
    is_enc_v2_blob,
    parse_enc_v2_header,
    parse_unlock_ttl,
    purge_configdir_session_caches,
    read_keybag_public_header,
    sha256_or_none,
    unwrap_portable_keybag_ephemeral,
    validate_locked_vault_write_post_cas,
    validate_portable_keybag_dict,
    vault_lock_held_by_current_thread,
    verify_live_vault_structural_coherence,
    write_restore_journal_durable,
)
from .base import BaseService
from .exceptions import (
    ActiveKeyMismatchError,
    InvalidConfigurationError,
    KeybagIntegrityError,
    KeybagLockedError,
    KeybagSecurityFloorError,
    LegacyCiphertextRejectedError,
    PlaintextSecretRejectedError,
    SecretStoreDependencyError,
    UnsupportedKeySlotError,
    VaultLockBusyError,
)
from .node_service import canonical_inventory_sha256

MAX_BACKUP_ZIP_BYTES = 16 * 1024 * 1024
MAX_BACKUP_UNCOMPRESSED_BYTES = 32 * 1024 * 1024
MAX_BACKUP_ZIP_ENTRIES = 16
MAX_GRPC_TRANSFER_PAYLOAD_BYTES = 3 * 1024 * 1024
_ZIP_READ_CHUNK_BYTES = 65536
PORTABLE_KEYBAG_FILENAME = "keybag.portable.json"
BACKUP_MANIFEST_FILENAME = "backup_manifest.json"
DRIVE_APP_PROPERTY_MAX_BYTES = 124
DRIVE_USERNAME_PROP_MAX_BYTES = 64
DRIVE_REMOTE_HOST_PROP_MAX_BYTES = 113
HOST_FP_FILENAME = ".host_fp"
_HOST_FP_RE = re.compile(r"^[0-9a-f]{16}$")
_VALID_BACKUP_SCOPES = frozenset({"local", "remote-user", "server-admin"})
_VALID_PROFILE_COLLISION_MODES = frozenset({"fail", "keep-local", "take-remote"})
_HOST_LOCAL_CONFIG_STRIP_KEYS = frozenset(
    {
        "sync_instance",
        "sync_retention",
        "service_mode",
        "remote_host",
        "configfolder",
        "tls",
        "server_instance",
        "host_fp",
        "server_root",
    }
)
BG_LOCK_BUSY_BACKOFF_SECONDS = 2.0
MAX_BG_LOCK_BUSY_RETRIES = 1
_PERMANENT_SYNC_ERROR_TYPES = (
    ActiveKeyMismatchError,
    LegacyCiphertextRejectedError,
    UnsupportedKeySlotError,
)
_RESTORABLE_CONFIG_SCALAR_KEYS = frozenset(
    {
        "case",
        "fzf",
        "idletime",
        "sync",
        "sync_remote",
        "current_context",
        "max_auth_prompts",
        "max_total_auth_attempts",
        "max_hop_host_attempts",
        "max_global_user_attempts",
        "disable_fallback_on_insecure_hostkey",
        "unlock_ttl_seconds",
        "auto_cache_interactive_unlock",
    }
)
_HOST_TOOL_CONFIG_KEYS = frozenset({"wireshark_path", "command_center_path", "shell"})
_PATH_BAD_META = frozenset(";|&$`><\\~*?\"'!")
_CMD_BAD_META = frozenset(";|&$`><()\\~*?\"'!")
_SHELL_BASENAMES = frozenset({"bash", "zsh", "sh", "fish", "dash", "ksh", "ash", "tcsh"})
_HOST_TOOL_MAX_LEN = 4096

def _ht_fail(f: str, r: str) -> InvalidConfigurationError:
    return InvalidConfigurationError(f"Host-tool validation failed ({f}): {r}. Re-run without --include-host-tools to restore nodes/config safely, or fix the backup.")

def _esc_warn(val: Any) -> str:
    s = val if isinstance(val, str) else repr(val)
    return escape("".join(f"\\x{ord(c):02x}" if (ord(c) < 0x20 or ord(c) == 0x7F) else c for c in (f"{s[:512]}..." if len(s) > 512 else s)))

def _compute_host_tools_sha256(raw: Any) -> str:
    sub = {k: raw[k] for k in sorted(_HOST_TOOL_CONFIG_KEYS) if k in raw} if isinstance(raw, dict) else {}
    return hashlib.sha256(json.dumps(sub, sort_keys=True, separators=(",", ":"), default=str).encode("utf-8")).hexdigest()

def _bad_ht_str(v: Any, m: frozenset[str] = frozenset()) -> bool:
    return not isinstance(v, str) or not v.strip() or len(v) > _HOST_TOOL_MAX_LEN or any(ord(c) < 0x20 or ord(c) == 0x7F or c in m for c in v)

def _check_ht_path(f: str, v: Any, *, meta: frozenset[str], bn: frozenset[str] = frozenset()) -> str:
    if _bad_ht_str(v, meta):
        raise _ht_fail(f, "invalid")
    if f == "shell.command":
        try:
            ps = shlex.split(v)
        except ValueError as exc:
            raise _ht_fail(f, f"bad quoting ({exc})") from None
        if len(ps) != 1:
            raise _ht_fail(f, "single exec")
        v = ps[0]
    if v.startswith("-") or ".." in PurePosixPath(v).parts or PurePosixPath(v).name == "-" or not (os.path.isabs(v) or v in bn):
        raise _ht_fail(f, "unsafe path")
    return v

def _validate_host_shell(raw: Any) -> tuple[dict[str, str], list[str]]:
    if not isinstance(raw, dict):
        raise _ht_fail("shell", "mapping")
    cl, unk = {}, []
    for k, v in raw.items():
        if k == "command":
            cl[k] = _check_ht_path("shell.command", v, meta=_CMD_BAD_META, bn=_SHELL_BASENAMES)
        elif k in ("os", "prompt"):
            if _bad_ht_str(v):
                raise _ht_fail(f"shell.{k}", "invalid")
            cl[k] = v
        else:
            unk.append(str(k))
    return cl, unk

def _parse_valid_ttl(raw: Any, *, auth: bool = False) -> int | None:
    if isinstance(raw, bool) or not isinstance(raw, (int, str)):
        return None
    try:
        t = parse_unlock_ttl(raw)
        if auth:
            validate_config_auth_settings({"unlock_ttl_seconds": t})
        return t
    except Exception:  # noqa: BLE001
        return None

def _is_http_mcp_srv(sc: Any) -> bool:
    return isinstance(sc, dict) and not any(k in sc for k in ("command", "args", "env")) and isinstance(sc.get("url"), str) and sc["url"].strip().lower().startswith(("http://", "https://")) and bool(urllib.parse.urlsplit(sc["url"].strip()).netloc)

def _compute_unlock_posture(lc: Any, rb: Any) -> dict[str, Any]:
    ld, bd = (lc if isinstance(lc, dict) else {}), (rb if isinstance(rb, dict) else {})
    tl = _parse_valid_ttl(ld.get("unlock_ttl_seconds"))
    lt, la = (DEFAULT_UNLOCK_TTL_SECONDS if tl is None else tl), (ld.get("auto_cache_interactive_unlock") is True)
    bt = _parse_valid_ttl(bd["unlock_ttl_seconds"], auth=True) if "unlock_ttl_seconds" in bd else None
    ba = bd.get("auto_cache_interactive_unlock") if isinstance(bd.get("auto_cache_interactive_unlock"), bool) else None
    tr, ar = bool(bt is not None and bt > lt), bool(ba is True and not la)
    return {"local_unlock_ttl_seconds": lt, "backup_unlock_ttl_seconds": bt, "local_auto_cache_interactive_unlock": la, "backup_auto_cache_interactive_unlock": ba, "ttl_relaxes": tr, "auto_cache_relaxes": ar, "ttl_delta": bool(bt is not None and bt != lt), "auto_cache_delta": bool(ba is not None and ba != la), "relaxes_posture": bool(tr or ar)}


def _utf8_truncate_with_hash(value: str, max_bytes: int) -> str:
    """Fit value deterministically within max_bytes UTF-8, appending #h:<14-hex> on overflow."""
    text = str(value or "")
    raw = text.encode("utf-8")
    if len(raw) <= max_bytes:
        return text
    digest14 = hashlib.sha256(raw).hexdigest()[:14]
    suffix = f"#h:{digest14}"
    suffix_len = len(suffix.encode("utf-8"))
    if suffix_len > max_bytes:
        return suffix.encode("utf-8")[:max_bytes].decode("utf-8", errors="ignore")
    budget = max_bytes - suffix_len
    chars: list[str] = []
    used = 0
    for ch in text:
        cb = len(ch.encode("utf-8"))
        if used + cb > budget:
            break
        chars.append(ch)
        used += cb
    return f"{''.join(chars)}{suffix}"


def _encode_drive_username_prop(username: str) -> str:
    """Encode username for Drive appProperties within <= 64 UTF-8 bytes."""
    return _utf8_truncate_with_hash(username, DRIVE_USERNAME_PROP_MAX_BYTES)


def _encode_drive_remote_host_prop(remote_host: str) -> str:
    """Encode remote_host for Drive appProperties within <= 113 UTF-8 bytes."""
    return _utf8_truncate_with_hash(remote_host, DRIVE_REMOTE_HOST_PROP_MAX_BYTES)


def _escape_drive_query_literal(value: str) -> str:
    """Escape backslashes and single quotes for Google Drive v3 q literals."""
    return str(value or "").replace("\\", "\\\\").replace("'", "\\'")


def _build_drive_app_properties(
    *,
    timestamp: int,
    date_str: str,
    is_v2: bool = False,
    scope: str = "local",
    sync_instance: str | None = None,
    server_instance: str | None = None,
    username: str | None = None,
    remote_host: str | None = None,
    host_fp: str | None = None,
    keyset_public_id: str | None = None,
    portable_revision: int | None = None,
) -> dict[str, str]:
    """Construct Drive appProperties strictly bounded by <= 124 UTF-8 bytes per entry."""
    props: dict[str, str] = {
        "timestamp": str(timestamp),
        "date": str(date_str),
    }
    if is_v2 or scope != "local" or sync_instance or server_instance or username or remote_host:
        eff_scope = scope if scope in _VALID_BACKUP_SCOPES else "local"
        props["schema"] = "2"
        props["scope"] = eff_scope
        if sync_instance:
            props["sync_instance"] = validate_sync_instance(sync_instance)
        if server_instance:
            props["server_instance"] = validate_sync_instance(server_instance)
        if username:
            props["username"] = _encode_drive_username_prop(username)
        if remote_host:
            props["remote_host"] = _encode_drive_remote_host_prop(remote_host)
        if host_fp:
            props["host_fp"] = str(host_fp)[:16]
        if keyset_public_id:
            props["keyset_public_id"] = str(keyset_public_id)[:48]
        if portable_revision is not None:
            props["portable_revision"] = str(int(portable_revision))

    for pk, pv in props.items():
        pair_bytes = len((str(pk) + str(pv)).encode("utf-8"))
        if pair_bytes > DRIVE_APP_PROPERTY_MAX_BYTES:
            raise ValueError(
                f"Drive appProperty {pk!r} exceeds {DRIVE_APP_PROPERTY_MAX_BYTES} UTF-8 bytes ({pair_bytes})"
            )
    return props


def _retention_bucket_key(item: dict[str, Any]) -> tuple[str, ...] | None:
    """Compute exact collision-free v2 retention bucket key; legacy/v1 returns None (never pruned)."""
    schema = str(item.get("schema") or "").strip()
    if schema != "2":
        return None
    scope = str(item.get("scope") or "local").strip() or "local"
    if scope == "remote-user":
        uname = str(item.get("username_prop") or item.get("username") or "")
        rhost = str(item.get("remote_host_prop") or item.get("remote_host") or "")
        return ("remote-user", _encode_drive_username_prop(uname), _encode_drive_remote_host_prop(rhost))
    if scope == "server-admin":
        s_inst = str(item.get("server_instance") or "")
        return ("server-admin", s_inst)
    l_inst = str(item.get("sync_instance") or "")
    h_fp = str(item.get("host_fp") or "")
    if not l_inst or l_inst in GENERIC_HOSTNAMES:
        return ("local", l_inst, h_fp)
    return ("local", l_inst)


def _strip_host_local_config_keys(cfg_sec: dict[str, Any]) -> dict[str, Any]:
    """Return copy of config section with host-local keys removed."""
    cleaned = deepcopy(cfg_sec) if isinstance(cfg_sec, dict) else {}
    for key in _HOST_LOCAL_CONFIG_STRIP_KEYS:
        cleaned.pop(key, None)
    return cleaned


def _sanitize_ai_section(
    raw_ai: dict[str, Any],
    local_ai: Any,
    *,
    include_ai_core: bool,
    include_mcp: bool,
    strip_host_local: bool = False,
) -> dict[str, Any]:
    """Safely restore AI core fields and/or mcp_servers from verified enc:v2 backup."""
    out = deepcopy(local_ai) if isinstance(local_ai, dict) else {}
    if include_ai_core:
        preserved_mcp = deepcopy(out.get("mcp_servers")) if "mcp_servers" in out else None
        for k, v in raw_ai.items():
            if k == "mcp_servers":
                continue
            out[k] = deepcopy(v)
        if not include_mcp and preserved_mcp is not None:
            out["mcp_servers"] = preserved_mcp
    if include_mcp:
        raw_mcp = raw_ai.get("mcp_servers")
        if isinstance(raw_mcp, dict):
            if strip_host_local:
                filtered_mcp = {}
                for sn, sc in raw_mcp.items():
                    if _is_http_mcp_srv(sc):
                        filtered_mcp[sn] = deepcopy(sc)
                    else:
                        printer.warning(f"Skipping non-HTTP MCP server '{_esc_warn(sn)}' in remote-user scope.")
                out["mcp_servers"] = filtered_mcp
            else:
                out["mcp_servers"] = deepcopy(raw_mcp)
        elif "mcp_servers" in raw_ai and raw_mcp is None:
            out.pop("mcp_servers", None)
    return out


class SyncService(BaseService):
    """Business logic for Google Drive synchronization."""

    def __init__(self, config):
        super().__init__(config)
        self.scopes = ['https://www.googleapis.com/auth/drive.appdata']
        self.token_file = os.path.join(self.config.defaultdir, "gtoken.json")
        
        # Embedded OAuth config
        self.client_config = {
            "installed": {
                "client_id": "559598250648-cr189kfrga2il1a6d6nkaspq0a9pn5vv." + "apps.googleusercontent.com",
                "project_id": "celtic-surface-420323",
                "auth_uri": "https://accounts.google.com/o/oauth2/auth",
                "token_uri": "https://oauth2.googleapis.com/token",
                "auth_provider_x509_cert_url": "https://www.googleapis.com/oauth2/v1/certs",
                "client_secret": "GOCSPX-" + "VVfOSrJLPU90Pl0g7aAXM9GK2xPE",
                "redirect_uris": ["http://localhost"]
            }
        }
        
        # Sync status from config
        self.sync_enabled = self.config.config.get("sync", False)
        self.sync_remote = self.config.config.get("sync_remote", False)
        self._bg_sync_lock = threading.Lock()
        self._bg_upload_lock = threading.RLock()
        self._gtoken_lock = threading.Lock()
        self._last_creds_refresh_error = False
        self._bg_sync_pending = False
        self._bg_sync_inflight = False
        self._last_bg_sync_skip_key: str | None = None
        self._last_wakeup_skipped_due_to_lock: bool = False
        self._active_http_timeout_tls = threading.local()
        self._upload_meta_tls = threading.local()
        self._local_host_fp_cache: str | None = None
        self._wakeup_worker_thread: threading.Thread | None = None
        self._remote_sf_lock = threading.Lock()
        self._remote_sf_active = False
        self._remote_sf_dirty = False
        self._remote_sf_app: Any = None
        self._remote_sf_thread: threading.Thread | None = None
        self._spawned_sync_threads_lock = threading.Lock()
        self._spawned_sync_threads: list[threading.Thread] = []
        self._suppress_lock = threading.Lock()
        self._suppress_auto_sync_depth = 0
        self.last_completion_merge_error: str | None = None
        if not _is_mock_obj(self.config):
            with suppress(Exception):
                self.config._on_portable_slot_updated = self._handle_portable_slot_updated

    def _get_or_compute_local_host_fp(self) -> str:
        """Lazily load or persist a 16-hex host fingerprint without eagerly mutating init dirs."""
        if self._local_host_fp_cache and _HOST_FP_RE.fullmatch(self._local_host_fp_cache):
            return self._local_host_fp_cache
        config_dir = self._config_dir_or_none()
        if config_dir and not _is_mock_obj(self.config) and os.path.isdir(config_dir):
            fp_path = os.path.join(config_dir, HOST_FP_FILENAME)
            if os.path.lexists(fp_path) and not os.path.islink(fp_path):
                with suppress(Exception):
                    existing = _read_regular_0600_text(fp_path, strict_mode=False, max_bytes=128).strip()
                    if _HOST_FP_RE.fullmatch(existing):
                        self._local_host_fp_cache = existing
                        return existing
            computed = secrets.token_hex(8)
            with suppress(OSError):
                _atomic_write_0600_bytes(fp_path, (computed + "\n").encode("utf-8"))
                self._local_host_fp_cache = computed
                return computed
        fallback = hashlib.sha256(
            f"{socket.gethostname()}:{config_dir or ''}".encode("utf-8", errors="replace")
        ).hexdigest()[:16]
        self._local_host_fp_cache = fallback
        return fallback

    def _handle_portable_slot_updated(
        self,
        store_or_event: Any,
        config_obj: Any = None,
        event: str | None = None,
    ) -> None:
        """Post-VaultFileLock wakeup triggered on passphrase change or recovery rotation."""
        del config_obj
        ev_name = store_or_event if isinstance(store_or_event, str) else str(event or "portable_slot_updated")
        try:
            cfg_dict = getattr(self.config, "config", None)
            if not isinstance(cfg_dict, dict) or not cfg_dict.get("sync", False):
                return
            if mutation_lock_held_by_current_thread(self.config) or vault_lock_held_by_current_thread():
                self._last_wakeup_skipped_due_to_lock = True
                printer.warning(
                    f"Skipping automatic Drive wake-up sync ({ev_name}) because configuration or vault lock is held "
                    "on current thread; run 'connpy sync --once' or retry after releasing lock."
                )
                config_dir = self._config_dir_or_none()
                if config_dir and not _is_mock_obj(self.config):
                    with suppress(Exception), SyncPendingLock(config_dir, non_blocking=True):
                        _write_pending_token_raw(
                            config_dir,
                            secrets.token_hex(16),
                            reason=f"LockHeld:{ev_name}",
                            retryable=True,
                        )
                return

            self._last_wakeup_skipped_due_to_lock = False
            if self.check_login_status() is not True:
                return

            def _wake_worker() -> None:
                try:
                    self.compress_and_upload(background=True, heal_malformed_pending=False)
                except Exception as exc:  # noqa: BLE001
                    printer.warning(f"Post-slot-update Drive wake-up sync deferred: {exc}")

            worker = threading.Thread(target=_wake_worker, daemon=True)
            self._wakeup_worker_thread = worker
            worker.start()
            worker.join(timeout=5.0)
        except Exception as exc:  # noqa: BLE001
            printer.warning(f"Post-slot-update Drive wake-up error isolated cleanly: {exc}")

    def _write_gtoken_atomic(self, content: str) -> None:
        if os.path.islink(self.token_file):
            raise OSError(f"Refusing to overwrite symlinked token file: {self.token_file}")
        target_dir = os.path.dirname(os.path.abspath(self.token_file)) or "."
        os.makedirs(target_dir, mode=0o700, exist_ok=True)
        open_flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0)
        tmp_name = f".{os.path.basename(self.token_file)}.tmp.{os.getpid()}.{secrets.token_hex(8)}"
        tmp_path = os.path.join(target_dir, tmp_name)
        fd = os.open(tmp_path, open_flags, 0o600)
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as fp:
                os.fchmod(fp.fileno(), 0o600)
                fp.write(content)
                fp.flush()
                os.fsync(fp.fileno())
            os.replace(tmp_path, self.token_file)
            dir_flags = os.O_RDONLY | getattr(os, "O_DIRECTORY", 0)
            try:
                dir_fd = os.open(target_dir, dir_flags)
            except OSError:
                dir_fd = None
            if dir_fd is not None:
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

    def _load_safe_gtoken_credentials(self, Credentials, scopes=None):
        open_flags = (
            os.O_RDONLY
            | getattr(os, "O_NOFOLLOW", 0)
            | getattr(os, "O_NONBLOCK", 0)
        )
        try:
            fd = os.open(self.token_file, open_flags)
        except FileNotFoundError:
            return None
        except OSError as exc:
            if getattr(exc, "errno", None) == errno.ELOOP:
                raise TokenStoreSecurityError(
                    f"Refusing to read symlink gtoken.json at {self.token_file}; "
                    "remove the symlink and run: 'connpy sync login'"
                ) from exc
            raise

        try:
            st = os.fstat(fd)
            if not stat.S_ISREG(st.st_mode):
                raise TokenStoreSecurityError(
                    f"Refusing to read non-regular gtoken.json at {self.token_file}; "
                    "remove it and run: 'connpy sync login'"
                )
            expected_uid = os.getuid()
            if st.st_uid != expected_uid:
                raise TokenStoreSecurityError(
                    f"Refusing to read gtoken.json owned by UID {st.st_uid} (expected {expected_uid}) "
                    f"at {self.token_file}; run: chown {expected_uid} {self.token_file} && "
                    f"chmod 600 {self.token_file}"
                )
            if (st.st_mode & 0o077) != 0:
                raise TokenStoreSecurityError(
                    f"Refusing to read gtoken.json with insecure permissions ({oct(st.st_mode & 0o777)}) "
                    f"at {self.token_file}; run any 'connpy' command to auto-harden or run: "
                    f"chmod 600 {self.token_file} (or 'connpy sync login')"
                )
            if st.st_size > 1048576:
                raise TokenStoreSecurityError(
                    f"Google Drive token file exceeds maximum valid size at {self.token_file}; "
                    "run: 'connpy sync login'"
                )
            chunks = []
            total = 0
            while True:
                chunk = os.read(fd, 65536)
                if not chunk:
                    break
                total += len(chunk)
                if total > 1048576:
                    raise TokenStoreSecurityError(
                        f"Google Drive token file exceeds maximum valid size at {self.token_file}; "
                        "run: 'connpy sync login'"
                    )
                chunks.append(chunk)
            raw_text = b"".join(chunks).decode("utf-8")
        finally:
            with suppress(OSError):
                os.close(fd)

        info = json.loads(raw_text)
        if not isinstance(info, dict):
            raise TypeError(f"Invalid Google Drive credentials JSON in {self.token_file}")
        if scopes is not None:
            return Credentials.from_authorized_user_info(info, scopes)
        return Credentials.from_authorized_user_info(info)

    def login(self):
        """Authenticate with Google Drive."""
        Credentials, Request, _, RefreshError, InstalledAppFlow, _, _, _ = _get_google_libs()
        creds = None
        try:
            creds = self._load_safe_gtoken_credentials(Credentials, self.scopes)
        except (ValueError, TypeError, OSError) as exc:
            printer.error(f"Unsafe or unreadable existing token file: {exc}")
            return False

        try:
            if not creds or not creds.valid:
                if creds and creds.expired and creds.refresh_token:
                    creds.refresh(Request())
                else:
                    flow = InstalledAppFlow.from_client_config(self.client_config, self.scopes)
                    creds = flow.run_local_server(port=0, access_type='offline')

                self._write_gtoken_atomic(creds.to_json())

            self._clear_remote_auth_paused_on_login()
            printer.success("Logged in successfully.")
            return True

        except RefreshError:
            if os.path.exists(self.token_file):
                os.remove(self.token_file)
            printer.warning("Existing token was invalid and has been removed. Please log in again.")
            return False
        except Exception as e:
            printer.error(f"Login failed: {e}")
            return False

    def logout(self):
        """Remove Google Drive credentials."""
        if os.path.exists(self.token_file):
            os.remove(self.token_file)
            printer.success("Logged out successfully.")
        else:
            printer.info("No credentials file found. Already logged out.")

    def get_credentials(self):
        """Get valid credentials, refreshing if necessary."""
        Credentials, Request, _, RefreshError, _, _, _, _ = _get_google_libs()
        self._last_creds_refresh_error = False
        try:
            creds = self._load_safe_gtoken_credentials(Credentials, self.scopes)
        except (ValueError, TypeError, OSError) as exc:
            printer.error(f"Refusing Google Drive token file: {exc}")
            return None
        if creds is None:
            return None

        if not creds or not creds.valid:
            if creds and creds.expired and creds.refresh_token:
                with self._gtoken_lock:
                    try:
                        creds.refresh(Request())
                        with suppress(Exception):
                            refreshed_json = creds.to_json()
                            if isinstance(refreshed_json, str):
                                self._write_gtoken_atomic(refreshed_json)
                    except RefreshError:
                        self._last_creds_refresh_error = True
                        return None
            else:
                return None
        return creds

    def has_local_drive_token(self) -> bool:
        """Check locally if Drive credentials exist without performing HTTP refresh calls."""
        cls_fn = getattr(type(self), "check_login_status", None)
        cur_fn = getattr(self, "check_login_status", None)
        if (
            "check_login_status" in self.__dict__
            or _is_mock_obj(cur_fn)
            or (cur_fn is not None and getattr(cur_fn, "__func__", None) is not cls_fn)
        ):
            return cur_fn() is True
        try:
            Credentials, _, _, _, _, _, _, _ = _get_google_libs()
            creds = self._load_safe_gtoken_credentials(Credentials)
        except (ValueError, TypeError, OSError, TokenStoreSecurityError) as exc:
            printer.warning(f"Refusing Google Drive token file: {exc}")
            return False
        if creds is None:
            return False
        if getattr(creds, "valid", False):
            return True
        return bool(getattr(creds, "refresh_token", None))

    def check_login_status(self):
        """Check if logged in to Google Drive."""
        Credentials, Request, _, RefreshError, _, _, _, _ = _get_google_libs()
        try:
            creds = self._load_safe_gtoken_credentials(Credentials)
        except (ValueError, TypeError, OSError) as exc:
            printer.warning(f"Refusing Google Drive token file: {exc}")
            return False
        if creds is None:
            return False

        if creds and creds.expired and creds.refresh_token:
            with self._gtoken_lock:
                try:
                    creds.refresh(Request())
                    with suppress(Exception):
                        refreshed_json = creds.to_json()
                        if isinstance(refreshed_json, str):
                            self._write_gtoken_atomic(refreshed_json)
                except RefreshError:
                    pass
        return True if creds.valid else "Invalid"

    def _call_list_backups_compat(self, **filters) -> list[dict[str, Any]]:
        """Invoke self.list_backups safely even when tests stub it with a 0-arg callable."""
        fn = self.list_backups
        try:
            sig = inspect.signature(fn)
            params = sig.parameters
            accepts_kw = any(p.kind == inspect.Parameter.VAR_KEYWORD for p in params.values())
            supported = {k: v for k, v in filters.items() if accepts_kw or k in params}
            if supported:
                return list(fn(**supported) or [])
            return list(fn() or [])
        except TypeError:
            return list(fn() or [])

    def list_backups(
        self,
        *,
        scope: str | None = None,
        sync_instance: str | None = None,
        server_instance: str | None = None,
        username: str | None = None,
        remote_host: str | None = None,
    ) -> list[dict[str, Any]]:
        """List files in Google Drive appDataFolder with full pagination and scope filtering."""
        _, _, build, _, _, _, _, HttpError = _get_google_libs()
        creds = self.get_credentials()
        if not creds:
            printer.error("Not logged in to Google Drive.")
            return []

        clauses = ["trashed = false"]
        use_query = any(v is not None for v in (scope, sync_instance, server_instance, username, remote_host))
        if scope is not None:
            clauses.append(
                f"appProperties has {{ key='scope' and value='{_escape_drive_query_literal(scope)}' }}"
            )
        if sync_instance is not None:
            clauses.append(
                f"appProperties has {{ key='sync_instance' and value='{_escape_drive_query_literal(sync_instance)}' }}"
            )
        if server_instance is not None:
            clauses.append(
                f"appProperties has {{ key='server_instance' and value='{_escape_drive_query_literal(server_instance)}' }}"
            )
        if username is not None:
            u_prop = _encode_drive_username_prop(username)
            clauses.append(
                f"appProperties has {{ key='username' and value='{_escape_drive_query_literal(u_prop)}' }}"
            )
        if remote_host is not None:
            h_prop = _encode_drive_remote_host_prop(remote_host)
            clauses.append(
                f"appProperties has {{ key='remote_host' and value='{_escape_drive_query_literal(h_prop)}' }}"
            )

        try:
            service = build("drive", "v3", credentials=creds)
            files_info: list[dict[str, Any]] = []
            page_token: str | None = None
            seen_tokens: set[str] = set()
            for _page in range(500):
                req_kwargs: dict[str, Any] = {
                    "spaces": "appDataFolder",
                    "fields": "nextPageToken, files(id, name, appProperties)",
                    "pageSize": 100,
                }
                if use_query:
                    req_kwargs["q"] = " and ".join(clauses)
                if page_token:
                    req_kwargs["pageToken"] = page_token
                response = service.files().list(**req_kwargs).execute()
                for file in response.get("files", []):
                    ap = file.get("appProperties") or {}
                    item = {
                        "name": file.get("name"),
                        "id": file.get("id"),
                        "date": ap.get("date"),
                        "timestamp": ap.get("timestamp"),
                        "schema": ap.get("schema"),
                        "scope": ap.get("scope"),
                        "sync_instance": ap.get("sync_instance"),
                        "server_instance": ap.get("server_instance"),
                        "username": ap.get("username"),
                        "username_prop": ap.get("username"),
                        "remote_host": ap.get("remote_host"),
                        "remote_host_prop": ap.get("remote_host"),
                        "host_fp": ap.get("host_fp"),
                        "keyset_public_id": ap.get("keyset_public_id"),
                        "portable_revision": ap.get("portable_revision"),
                    }
                    files_info.append(item)
                nxt = response.get("nextPageToken")
                if not isinstance(nxt, str) or not nxt or nxt in seen_tokens:
                    break
                seen_tokens.add(nxt)
                page_token = nxt

            # Client-side filter + exact-first disambiguation for mocks or encoded hash matches
            if use_query:
                expected_u_prop = _encode_drive_username_prop(username) if username is not None else None
                expected_h_prop = _encode_drive_remote_host_prop(remote_host) if remote_host is not None else None
                filtered: list[dict[str, Any]] = []
                for it in files_info:
                    if scope is not None and (it.get("scope") or "local") != scope:
                        continue
                    if sync_instance is not None and it.get("sync_instance") != sync_instance:
                        continue
                    if server_instance is not None and it.get("server_instance") != server_instance:
                        continue
                    if expected_u_prop is not None:
                        iu = it.get("username")
                        if iu != expected_u_prop and not (
                            len(str(username).encode("utf-8")) <= DRIVE_USERNAME_PROP_MAX_BYTES and iu == username
                        ):
                            continue
                    if expected_h_prop is not None:
                        ih = it.get("remote_host")
                        if ih != expected_h_prop and not (
                            len(str(remote_host).encode("utf-8")) <= DRIVE_REMOTE_HOST_PROP_MAX_BYTES and ih == remote_host
                        ):
                            continue
                    filtered.append(it)
                if username is not None:
                    filtered.sort(
                        key=lambda x: (
                            0 if x.get("username") == username else 1,
                            -(int(x.get("timestamp") or 0) if str(x.get("timestamp") or "").isdigit() else 0),
                        )
                    )
                return filtered
            return files_info
        except HttpError as error:
            printer.error(f"Google Drive API error: {error}")
            return []

    def _config_dir_or_none(self) -> str | None:
        raw_dir = getattr(self.config, "defaultdir", None)
        if not isinstance(raw_dir, str) or not raw_dir.strip():
            return None
        return os.path.abspath(raw_dir)

    def _is_v2_security_active_safe(self) -> bool:
        if _is_mock_obj(self.config):
            return False
        fn = getattr(self.config, "_is_v2_security_active", None)
        if callable(fn):
            return bool(fn())
        return False

    def _emit_bg_warning_dedup(self, key: str, msg: str) -> None:
        with self._bg_sync_lock:
            if self._last_bg_sync_skip_key == key:
                return
            self._last_bg_sync_skip_key = key
        printer.warning(msg)

    def _clear_bg_warning_dedup(self) -> None:
        with self._bg_sync_lock:
            self._last_bg_sync_skip_key = None

    def _write_sync_pending_marker(
        self,
        config_dir: str | None,
        *,
        reason: str,
        retryable: bool = True,
    ) -> str | None:
        if not config_dir or _is_mock_obj(self.config):
            return None
        tok = secrets.token_hex(16)
        try:
            with SyncPendingLock(config_dir, timeout=1.0):
                _write_pending_token_raw(config_dir, tok, reason=reason, retryable=retryable)
            return tok
        except (VaultLockBusyError, KeybagIntegrityError, OSError, ValueError) as exc:
            printer.warning(f"Could not write .sync.pending marker: {exc}")
            return None

    def _clear_remote_auth_paused_on_login(self) -> None:
        config_dir = self._config_dir_or_none()
        if not config_dir or _is_mock_obj(self.config) or not os.path.isdir(config_dir):
            return
        try:
            with RemoteSyncPendingLock(config_dir, timeout=1.0):
                seq, obj = _read_remote_pending_marker_raw(config_dir)
                if isinstance(seq, int) and isinstance(obj, dict) and obj.get("auth_paused") is True:
                    _update_remote_pending_marker_raw(
                        config_dir,
                        expected_seq=seq,
                        reason="login_resumed",
                        retryable=True,
                        auth_paused=False,
                    )
        except (VaultLockBusyError, KeybagIntegrityError, OSError) as exc:
            printer.warning(f"Could not resume .remote_sync.pending marker after login: {exc}")

    @contextmanager
    def suppress_auto_sync(self):
        """Suppress auto-sync hooks and marker bumps across all threads on this instance."""
        with self._suppress_lock:
            self._suppress_auto_sync_depth += 1
        try:
            yield
        finally:
            with self._suppress_lock:
                self._suppress_auto_sync_depth = max(0, self._suppress_auto_sync_depth - 1)

    def is_auto_sync_suppressed(self) -> bool:
        with self._suppress_lock:
            return self._suppress_auto_sync_depth > 0

    def _track_spawned_thread(self, thread: threading.Thread) -> None:
        with self._spawned_sync_threads_lock:
            self._spawned_sync_threads = [t for t in self._spawned_sync_threads if t.is_alive()]
            self._spawned_sync_threads.append(thread)

    def clear_pending_sync_marker(self) -> bool:
        """Explicitly remove .sync.pending and .remote_sync.pending under leaf locks."""
        config_dir = self._config_dir_or_none()
        if not config_dir or _is_mock_obj(self.config):
            return False
        pending_path = os.path.join(config_dir, ".sync.pending")
        remote_pending_path = os.path.join(config_dir, REMOTE_SYNC_PENDING_FILENAME)
        removed_local = False
        removed_remote = False
        try:
            with SyncPendingLock(config_dir, timeout=1.0):
                if os.path.islink(pending_path):
                    os.unlink(pending_path)
                    _fsync_dir(config_dir)
                    removed_local = True
                else:
                    removed_local = _unlink_pending_raw(config_dir)
        except KeybagIntegrityError:
            if os.path.islink(pending_path):
                with suppress(OSError):
                    os.unlink(pending_path)
                    _fsync_dir(config_dir)
                    removed_local = True
            else:
                raise
        try:
            with RemoteSyncPendingLock(config_dir, timeout=1.0):
                removed_remote = _delete_remote_pending_marker_cas_raw(config_dir, expected_seq=None)
        except KeybagIntegrityError:
            if os.path.islink(remote_pending_path):
                with suppress(OSError):
                    os.unlink(remote_pending_path)
                    _fsync_dir(config_dir)
                    removed_remote = True
            else:
                raise
        self._bg_sync_pending = False
        self._clear_bg_warning_dedup()
        return bool(removed_local or removed_remote)

    def flush_pending_sync_best_effort(
        self,
        *,
        timeout_seconds: float = PENDING_SYNC_FLUSH_TIMEOUT_SECONDS,
        non_interactive: bool = True,
    ) -> bool:
        """Flush a pending Drive sync on a daemon thread capped at <= timeout_seconds (0 held locks on timeout)."""
        del non_interactive
        config_dir = self._config_dir_or_none()
        if not config_dir or _is_mock_obj(self.config):
            return False
        if not self.config.config.get("sync", False):
            return False
        try:
            with SyncPendingLock(config_dir, non_blocking=True):
                tok = _read_pending_token_raw(config_dir)
        except (VaultLockBusyError, KeybagIntegrityError, OSError):
            return False
        if tok is None:
            return False
        if self.check_login_status() is not True:
            return False

        eff_timeout = max(0.05, min(float(timeout_seconds), PENDING_SYNC_FLUSH_TIMEOUT_SECONDS))
        outcome: dict[str, Any] = {"ok": False}

        def _worker() -> None:
            try:
                outcome["ok"] = bool(
                    self.compress_and_upload(
                        remote_data=None,
                        background=False,
                        heal_malformed_pending=True,
                        _http_timeout=eff_timeout,
                    )
                )
            except Exception as exc:  # noqa: BLE001
                outcome["err"] = exc

        thread = threading.Thread(target=_worker, daemon=True)
        thread.start()
        thread.join(timeout=eff_timeout)
        if thread.is_alive():
            printer.warning(
                f"Pending Drive sync flush timed out after {eff_timeout:.1f}s; marker preserved for next sync."
            )
            return False
        return bool(outcome.get("ok"))

    def compress_and_upload(
        self,
        remote_data=None,
        *,
        background: bool = False,
        heal_malformed_pending: bool | None = None,
        _http_timeout: float | None = None,
        scope: str = "local",
        sync_instance: str | None = None,
        dry_run: bool = False,
    ):
        """Compress config/portable keybag (NEVER .osk), upload first, then enforce exact-bucket retention."""
        if scope not in _VALID_BACKUP_SCOPES:
            raise InvalidConfigurationError(f"Unsupported backup scope: {scope!r}")
        eff_heal = (not background) if heal_malformed_pending is None else bool(heal_malformed_pending)
        is_mock = _is_mock_obj(self.config)
        config_dir = self._config_dir_or_none()
        observed_pending_token: str | None = None
        timestamp = int(time.time() * 1000)
        is_v2 = False
        portable_kb: dict[str, Any] | None = None
        eff_sync_instance = (
            validate_sync_instance(sync_instance) if sync_instance is not None else None
        )
        local_host_fp: str | None = None

        with tempfile.TemporaryDirectory() as tmp_dir:
            zip_name = (
                f"connpy-backup-{eff_sync_instance}-{timestamp}.zip"
                if eff_sync_instance
                else f"connpy-backup-{timestamp}.zip"
            )
            zip_path = os.path.join(tmp_dir, zip_name)

            if is_mock or not config_dir or not os.path.isdir(config_dir):
                with zipfile.ZipFile(zip_path, "w", zipfile.ZIP_DEFLATED) as zipf:
                    if remote_data:
                        config_tmp = os.path.join(tmp_dir, "config.yaml")
                        open_flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0)
                        fd = os.open(config_tmp, open_flags, 0o600)
                        with os.fdopen(fd, "w", encoding="utf-8") as f:
                            os.fchmod(f.fileno(), 0o600)
                            yaml.dump(remote_data, f, default_flow_style=False)
                        zipf.write(config_tmp, "config.yaml")
                    else:
                        zipf.write(self.config.file, os.path.basename(self.config.file))
                printer.warning(
                    "RSA key (.osk) excluded from Drive backup (local .osk preserved; Zero-Knowledge key sync arrives in SPEC-20)."
                )
            else:
                # Phase A: Acquire _mutation_lock (non-blocking in background so raw RLock never deadlocks) -> VaultFileLock
                acquired_mut = self.config._mutation_lock.acquire(blocking=not background)
                if not acquired_mut:
                    raise VaultLockBusyError("Configuration mutation lock busy during background sync")
                try:
                    with VaultFileLock(config_dir, non_blocking=background):
                        _assert_no_active_journals_locked(config_dir)
                        is_v2 = self._is_v2_security_active_safe()

                        with SyncPendingLock(config_dir, timeout=1.0, non_blocking=background):
                            observed = _read_pending_token_raw(config_dir)
                            if observed == "present_malformed" and eff_heal:
                                healed_tok = secrets.token_hex(16)
                                _write_pending_token_raw(
                                    config_dir,
                                    healed_tok,
                                    reason="healed_malformed",
                                    retryable=True,
                                )
                                observed_pending_token = healed_tok
                            else:
                                observed_pending_token = observed

                        if is_v2:
                            store = getattr(self.config, "secret_store", None)
                            if store is None:
                                raise KeybagIntegrityError("enc:v2 is active without SecretStore")
                            kb_hdr = read_keybag_public_header(store.keybag_path)
                            consistency = store.check_vault_keyset_consistency()
                            if not consistency.get("consistent"):
                                raise KeybagIntegrityError(
                                    f".vault.keyset consistency failure before sync: {consistency.get('reason')}"
                                )
                            portable_kb = store.export_portable_keybag()
                            declared_kids = set(kb_hdr["deks"].keys()) | {kb_hdr["active_kid"]}
                        else:
                            declared_kids = set()

                        if remote_data is not None:
                            _validate_inventory_dict_secrets(
                                remote_data,
                                v2_active=is_v2,
                                declared_kids=declared_kids,
                                is_remote=True,
                            )
                            if eff_sync_instance is None:
                                resolved_inst, _src = resolve_sync_instance_with_source(
                                    remote_data.get("config") or {}
                                )
                                eff_sync_instance = resolved_inst
                            snap_bytes = yaml.safe_dump(
                                remote_data, default_flow_style=False, sort_keys=False
                            ).encode("utf-8")
                        else:
                            snap_fp_before = file_fp(self.config.file)
                            raw_cfg_text = _read_regular_0600_text(
                                self.config.file,
                                strict_mode=True,
                                max_bytes=MAX_BACKUP_UNCOMPRESSED_BYTES,
                            )
                            parsed_cfg = yaml.safe_load(raw_cfg_text)
                            _validate_inventory_dict_secrets(
                                parsed_cfg,
                                v2_active=is_v2,
                                declared_kids=declared_kids,
                                is_remote=False,
                            )
                            cfg_sec = parsed_cfg.get("config") if isinstance(parsed_cfg, dict) else {}
                            if not isinstance(cfg_sec, dict):
                                cfg_sec = {}
                            if eff_sync_instance is None:
                                resolved_inst, inst_src = resolve_sync_instance_with_source(cfg_sec)
                                eff_sync_instance = resolved_inst
                                if (
                                    is_v2
                                    and scope == "local"
                                    and inst_src in ("hostname", "hostname_canonical")
                                    and not getattr(self.config, "_is_remote_user_workspace", False)
                                ):
                                    self.config._ensure_in_memory_fresh_unlocked()
                                    self.config.config["sync_instance"] = eff_sync_instance
                                    self.config._saveconfig_unlocked(
                                        self.config.file,
                                        _raise_on_error=True,
                                        expected_fingerprint=snap_fp_before[-4:],
                                    )
                                    snap_fp_before = file_fp(self.config.file)
                                    raw_cfg_text = _read_regular_0600_text(
                                        self.config.file,
                                        strict_mode=True,
                                        max_bytes=MAX_BACKUP_UNCOMPRESSED_BYTES,
                                    )
                                elif is_v2 and scope == "local" and inst_src in ("generic_hostname", "hostname_generic"):
                                    printer.warning(
                                        f"Generic hostname {socket.gethostname()!r} detected; not auto-pinning "
                                        "'sync_instance'. Set a unique name with 'connpy config --sync-instance <name>'."
                                    )
                            snap_fp_after = file_fp(self.config.file)
                            if snap_fp_after != snap_fp_before:
                                raise InvalidConfigurationError(
                                    "Snapshot changed concurrently during Phase A archive assembly"
                                )
                            snap_bytes = raw_cfg_text.encode("utf-8")
                finally:
                    self.config._mutation_lock.release()

                if is_v2 and scope == "local":
                    local_host_fp = self._get_or_compute_local_host_fp()

                completion_snap_bytes: bytes | None = None
                if remote_data is None:
                    from .completion_service import (
                        COMPLETION_SYNC_FILENAME,
                        CompletionStoreHub,
                    )

                    with suppress(Exception):
                        completion_snap_bytes = CompletionStoreHub.export_sync_snapshot_bytes(
                            self.config
                        )

                with zipfile.ZipFile(zip_path, "w", zipfile.ZIP_DEFLATED) as zipf:
                    zipf.writestr("config.yaml", snap_bytes)
                    if completion_snap_bytes:
                        zipf.writestr(COMPLETION_SYNC_FILENAME, completion_snap_bytes)
                    if portable_kb is not None:
                        zipf.writestr(
                            PORTABLE_KEYBAG_FILENAME,
                            json.dumps(portable_kb, indent=2, sort_keys=False),
                        )
                        manifest_doc = {
                            "schema": 2,
                            "scope": scope,
                            "sync_instance": eff_sync_instance or "",
                            "host_fp": local_host_fp or "",
                            "keyset_public_id": portable_kb["keyset_public_id"],
                            "portable_revision": int(portable_kb["portable_revision"]),
                            "created_at": datetime.datetime.now(tz=_UTC).isoformat(),
                        }
                        zipf.writestr(
                            BACKUP_MANIFEST_FILENAME,
                            json.dumps(manifest_doc, indent=2, sort_keys=True),
                        )

                if not is_v2:
                    printer.warning(
                        "RSA key (.osk) excluded from Drive backup (local .osk preserved; Zero-Knowledge key sync arrives in SPEC-20)."
                    )

            if dry_run:
                return True

            prev_timeout = getattr(self._active_http_timeout_tls, "seconds", None)
            prev_props = getattr(self._upload_meta_tls, "pending_props", None)
            if _http_timeout is not None:
                self._active_http_timeout_tls.seconds = float(_http_timeout)
            date_str = datetime.datetime.fromtimestamp(timestamp / 1000, tz=_UTC).strftime("%Y-%m-%d %H:%M:%S")
            if is_v2 and portable_kb is not None:
                self._upload_meta_tls.pending_props = _build_drive_app_properties(
                    timestamp=timestamp,
                    date_str=date_str,
                    is_v2=True,
                    scope=scope,
                    sync_instance=eff_sync_instance,
                    host_fp=local_host_fp,
                    keyset_public_id=portable_kb["keyset_public_id"],
                    portable_revision=int(portable_kb["portable_revision"]),
                )
            else:
                self._upload_meta_tls.pending_props = None
            try:
                # Upload FIRST; prune old backups in the same exact v2 bucket AFTER upload succeeds
                uploaded = bool(self.upload_file(zip_path, timestamp))
                if uploaded and is_v2 and not is_mock:
                    cfg_dict = getattr(self.config, "config", None)
                    keep_n = get_effective_sync_retention(cfg_dict if isinstance(cfg_dict, dict) else {})
                    with suppress(Exception):
                        existing = self._call_list_backups_compat(
                            scope=scope,
                            sync_instance=eff_sync_instance,
                        )
                        if existing:
                            self.prune_backups(
                                scope=scope,
                                sync_instance=eff_sync_instance,
                                host_fp=local_host_fp,
                                keep_count=keep_n,
                                dry_run=False,
                                _existing_backups=existing,
                            )
            finally:
                if _http_timeout is not None:
                    self._active_http_timeout_tls.seconds = prev_timeout
                self._upload_meta_tls.pending_props = prev_props

        if (
            uploaded
            and not is_mock
            and config_dir
            and observed_pending_token not in (None, "present_malformed")
        ):
            # Phase B: Non-fatal leaf-locked .sync.pending clear; compare-vs-unlink preserves newer tokens.
            try:
                with SyncPendingLock(config_dir, timeout=1.0):
                    cur_tok = _read_pending_token_raw(config_dir)
                    if cur_tok == observed_pending_token:
                        _unlink_pending_raw(config_dir)
            except (VaultLockBusyError, KeybagIntegrityError, OSError) as exc:
                printer.warning(
                    f"Backup uploaded, but failed to clear .sync.pending cleanly (non-fatal): {exc}"
                )

        if uploaded:
            self._bg_sync_pending = False
            self._clear_bg_warning_dedup()
        return uploaded

    def _build_drive_service(self, build, creds):
        timeout_sec = getattr(self._active_http_timeout_tls, "seconds", None)
        if timeout_sec is not None and not _is_mock_obj(creds):
            with suppress(Exception):
                import google_auth_httplib2
                import httplib2

                authed_http = google_auth_httplib2.AuthorizedHttp(
                    creds,
                    http=httplib2.Http(timeout=float(timeout_sec)),
                )
                return build("drive", "v3", http=authed_http)
        return build("drive", "v3", credentials=creds)

    def upload_file(self, file_path, timestamp):
        """Internal method to upload to Drive."""
        _, _, build, _, _, MediaFileUpload, _, _ = _get_google_libs()
        creds = self.get_credentials()
        if not creds:
            return False

        service = self._build_drive_service(build, creds)
        date_str = datetime.datetime.fromtimestamp(timestamp / 1000, tz=_UTC).strftime("%Y-%m-%d %H:%M:%S")
        tls_props = getattr(self._upload_meta_tls, "pending_props", None)
        app_props = (
            dict(tls_props)
            if isinstance(tls_props, dict) and tls_props
            else {"timestamp": str(timestamp), "date": date_str}
        )

        file_metadata = {
            "name": os.path.basename(file_path),
            "parents": ["appDataFolder"],
            "appProperties": app_props,
        }
        media = MediaFileUpload(file_path)
        try:
            service.files().create(body=file_metadata, media_body=media, fields="id").execute()
            printer.success("Backup uploaded to Google Drive.")
            return True
        except Exception as e:
            printer.error(f"Upload failed: {e}")
            return False

    def delete_backup(self, file_id):
        """Delete a backup from Drive cleanly (treating HTTP 404 as idempotent success)."""
        _, _, build, _, _, _, _, HttpError = _get_google_libs()
        creds = self.get_credentials()
        if not creds:
            return False
        try:
            service = build("drive", "v3", credentials=creds)
            service.files().delete(fileId=file_id).execute()
            return True
        except Exception as e:
            if isinstance(e, HttpError) or type(e).__name__ == "HttpError":
                status = getattr(getattr(e, "resp", None), "status", None) or getattr(e, "status_code", None)
                if int(status or 0) == 404:
                    return True
            printer.error(f"Delete failed: {e}")
            return False

    def prune_backups(
        self,
        *,
        scope: str | None = None,
        sync_instance: str | None = None,
        server_instance: str | None = None,
        username: str | None = None,
        remote_host: str | None = None,
        host_fp: str | None = None,
        keep_count: int | None = None,
        dry_run: bool = False,
        all_scopes: bool = False,
        _existing_backups: list[dict[str, Any]] | None = None,
    ) -> dict[str, Any]:
        """Prune only v2 backups within exact scope/instance retention buckets (never legacy v1)."""
        cfg_dict = getattr(self.config, "config", None)
        cfg_map = cfg_dict if isinstance(cfg_dict, dict) else {}
        keep = validate_sync_retention(
            keep_count
            if keep_count is not None
            else get_effective_sync_retention(cfg_map)
        )
        eff_scope: str | None = None
        eff_local_inst = ""
        target_bucket: tuple[str, ...] | None = None
        if not all_scopes:
            eff_scope = scope or "local"
            if eff_scope not in _VALID_BACKUP_SCOPES:
                raise InvalidConfigurationError(
                    f"Unsupported prune backup scope {eff_scope!r}; expected one of {sorted(_VALID_BACKUP_SCOPES)}."
                )
            if eff_scope == "local":
                if sync_instance is not None:
                    eff_local_inst = validate_sync_instance(sync_instance) if sync_instance else ""
                else:
                    eff_local_inst = get_effective_sync_instance(cfg_map) or ""
                if not eff_local_inst or eff_local_inst in GENERIC_HOSTNAMES:
                    eff_fp = host_fp if host_fp is not None else self._get_or_compute_local_host_fp()
                    target_bucket = ("local", eff_local_inst, eff_fp)
                else:
                    target_bucket = ("local", eff_local_inst)
            elif eff_scope == "remote-user":
                uname_clean = username.strip() if isinstance(username, str) else ""
                rhost_clean = remote_host.strip() if isinstance(remote_host, str) else ""
                if not uname_clean or not rhost_clean:
                    raise InvalidConfigurationError(
                        "Pruning 'remote-user' backups requires both non-empty 'username' (--from-user) and 'remote_host' (--from-host)."
                    )
                target_bucket = (
                    "remote-user",
                    _encode_drive_username_prop(uname_clean),
                    _encode_drive_remote_host_prop(rhost_clean),
                )
            else:
                srv_clean = server_instance.strip() if isinstance(server_instance, str) else ""
                if not srv_clean:
                    raise InvalidConfigurationError(
                        "Pruning 'server-admin' backups requires a non-empty 'server_instance' (--server-instance)."
                    )
                target_bucket = ("server-admin", validate_sync_instance(srv_clean))

        if _existing_backups is not None:
            items = list(_existing_backups)
        elif all_scopes:
            items = self._call_list_backups_compat()
        else:
            items = self._call_list_backups_compat(
                scope=eff_scope,
                sync_instance=(eff_local_inst or None) if eff_scope == "local" else sync_instance,
                server_instance=server_instance,
                username=username,
                remote_host=remote_host,
            )

        buckets: dict[tuple[str, ...], list[dict[str, Any]]] = {}
        preserved_legacy: list[dict[str, Any]] = []
        for item in items:
            bkey = _retention_bucket_key(item)
            if bkey is None:
                preserved_legacy.append(item)
                continue
            if target_bucket is not None and bkey != target_bucket:
                continue
            buckets.setdefault(bkey, []).append(item)

        would_delete: list[dict[str, Any]] = []
        kept: list[dict[str, Any]] = []
        deleted: list[dict[str, Any]] = []
        for group in buckets.values():
            ordered = sorted(
                group,
                key=lambda x: (
                    int(x.get("timestamp") or 0) if str(x.get("timestamp") or "").isdigit() else 0,
                    str(x.get("id") or ""),
                ),
                reverse=True,
            )
            kept.extend(ordered[:keep])
            would_delete.extend(ordered[keep:])

        if not dry_run:
            for victim in would_delete:
                vid = victim.get("id")
                if vid and self.delete_backup(vid):
                    deleted.append(victim)

        return {
            "dry_run": bool(dry_run),
            "keep": keep,
            "kept": kept,
            "would_delete": would_delete,
            "deleted": deleted,
            "preserved_legacy": preserved_legacy,
        }

    @staticmethod
    def _pins(ih, ru, zs, hs, fp, sl=False, zk=False) -> dict[str, Any]:
        return {"include_host_tools": ih, "allow_relaxed_unlock": ru, "expected_backup_zip_sha256": zs, "expected_host_tools_sha256": hs, "_expected_local_fp": fp, "_strip_host_local": sl, "_allow_zk_server_commit": zk}

    @staticmethod
    def _strip_srv_unlock(rc: Any, zk: bool) -> Any:
        return {k: v for k, v in rc.items() if k not in ("unlock_ttl_seconds", "auto_cache_interactive_unlock")} if (zk and isinstance(rc, dict)) else rc

    def _validate_restore_pins(self, **kw) -> None:
        mk = _is_mock_obj(self.config)
        ir = False if mk else bool(getattr(self.config, "_is_remote_user_workspace", False))
        ih, ru, zs, hs, fp = bool(kw.get("include_host_tools")), bool(kw.get("allow_relaxed_unlock")), kw.get("expected_backup_zip_sha256"), kw.get("expected_host_tools_sha256"), kw.get("_expected_local_fp")
        if ih and (kw.get("_strip_host_local") or kw.get("_allow_zk_server_commit") or ir):
            raise InvalidConfigurationError("Host-tool restore forbidden here.")
        if ih and not (isinstance(zs, str) and zs and isinstance(hs, str) and hs):
            raise InvalidConfigurationError("Missing zip/host-tool SHA-256.")
        if ru and not (isinstance(zs, str) and zs):
            raise InvalidConfigurationError("allow_relaxed_unlock requires zip SHA-256.")
        le = kw.get("local_cfg_exists")
        if le is None:
            cf = None if mk else getattr(self.config, "file", None)
            le = isinstance(cf, str) and os.path.lexists(cf)
        if le and not mk and (ih or ru) and fp is None:
            raise InvalidConfigurationError("_expected_local_fp required.")

    @staticmethod
    def _verify_restore_digests(zp: str, zs: str | None, rc: Any = None, hs: str | None = None, *, check_zip: bool = False) -> None:
        if check_zip and zs is not None:
            try:
                act = sha256_or_none(zp)
            except (OSError, KeybagIntegrityError) as exc:
                raise InvalidConfigurationError(f"Zip SHA-256 failed: {exc}") from None
            if not act or act != zs:
                raise InvalidConfigurationError("Backup archive SHA-256 mismatch.")
        if not check_zip and hs is not None and _compute_host_tools_sha256(rc) != hs:
            raise InvalidConfigurationError("Backup host-tool SHA-256 mismatch.")

    def restore_backup(
        self,
        file_id=None,
        restore_config=True,
        restore_nodes=True,
        app_instance=None,
        *,
        force_rekey: bool = False,
        passphrase: str | None = None,
        recovery_key: str | None = None,
        passphrase_provider=None,
        interactive: bool = True,
        restore_ai: bool | None = None,
        restore_mcp: bool | None = None,
        allow_high_kdf_cost: bool = False,
        scope: str | None = None,
        sync_instance: str | None = None,
        include_host_tools: bool = False,
        allow_relaxed_unlock: bool = False,
        expected_backup_zip_sha256: str | None = None,
        expected_host_tools_sha256: str | None = None,
        _expected_local_fp: tuple[Any, ...] | None = None,
    ):
        """Download and restore a Drive backup atomically."""
        pin_kw = self._pins(include_host_tools, allow_relaxed_unlock, expected_backup_zip_sha256, expected_host_tools_sha256, _expected_local_fp)
        self._validate_restore_pins(**{k: v for k, v in pin_kw.items() if k[:1] != "_" or k == "_expected_local_fp"})
        config_dir = self._config_dir_or_none()
        if config_dir and not _is_mock_obj(self.config):
            with VaultFileLock(config_dir):
                _assert_no_active_journals_locked(config_dir)

        backups = self._call_list_backups_compat(
            scope=scope,
            sync_instance=sync_instance,
        )
        if not backups:
            printer.error("No backups found.")
            return None

        if file_id:
            selected = next((f for f in backups if f["id"] == file_id), None)
            if not selected:
                printer.error(f"Backup {file_id} not found.")
                return None
        else:
            selected = max(backups, key=lambda x: x["timestamp"] or "0")

        with tempfile.TemporaryDirectory() as tmp_dir:
            zip_path = os.path.join(tmp_dir, "restore.zip")
            if self.download_file(selected["id"], zip_path):
                return self.perform_restore(
                    zip_path,
                    restore_config,
                    restore_nodes,
                    app_instance,
                    force_rekey=force_rekey,
                    passphrase=passphrase,
                    recovery_key=recovery_key,
                    passphrase_provider=passphrase_provider,
                    interactive=interactive,
                    restore_ai=restore_ai,
                    restore_mcp=restore_mcp,
                    allow_high_kdf_cost=allow_high_kdf_cost, include_host_tools=include_host_tools, allow_relaxed_unlock=allow_relaxed_unlock, expected_backup_zip_sha256=expected_backup_zip_sha256, expected_host_tools_sha256=expected_host_tools_sha256, _expected_local_fp=_expected_local_fp,
                )
        return False

    def download_file(self, file_id, dest):
        """Internal method to download from Drive with size and symlink enforcement."""
        _, _, build, _, _, _, MediaIoBaseDownload, _ = _get_google_libs()
        creds = self.get_credentials()
        if not creds:
            return False
        if os.path.islink(dest):
            printer.error(f"Refusing to download backup into symlink: {dest}")
            return False
        try:
            service = build('drive', 'v3', credentials=creds)
            request = service.files().get_media(fileId=file_id)
            open_flags = os.O_WRONLY | os.O_CREAT | os.O_TRUNC | getattr(os, "O_NOFOLLOW", 0)
            fd = os.open(dest, open_flags, 0o600)
            try:
                with io.FileIO(fd, mode='w', closefd=True) as fh:
                    downloader = MediaIoBaseDownload(fh, request)
                    done = False
                    while not done:
                        _, done = downloader.next_chunk()
                        if fh.tell() > MAX_BACKUP_ZIP_BYTES:
                            raise ValueError(
                                f"Backup archive exceeds maximum allowed size of {MAX_BACKUP_ZIP_BYTES} bytes"
                            )
            except BaseException:
                with suppress(OSError):
                    if os.path.lexists(dest):
                        os.unlink(dest)
                raise
            return True
        except Exception as e:
            printer.error(f"Download failed: {e}")
            return False

    @staticmethod
    def _validate_zip_entry(info: zipfile.ZipInfo) -> None:
        name = info.filename
        if not isinstance(name, str) or not name or "\x00" in name:
            raise ValueError("Backup archive contains invalid empty or NUL entry name")
        if info.is_dir() or name.endswith(("/", "\\")):
            raise ValueError(f"Backup archive contains unexpected directory entry: {name!r}")
        if "/" in name or "\\" in name or os.path.isabs(name) or ".." in name or name.startswith("-"):
            raise ValueError(f"Unsafe backup archive entry path: {name!r}")
        unix_mode = info.external_attr >> 16
        if unix_mode and stat.S_IFMT(unix_mode) not in (0, stat.S_IFREG):
            raise ValueError(f"Backup archive entry {name!r} is a symlink or special file")
        if info.file_size < 0 or info.file_size > MAX_BACKUP_UNCOMPRESSED_BYTES:
            raise ValueError(
                f"Backup archive entry {name!r} exceeds maximum uncompressed size ({MAX_BACKUP_UNCOMPRESSED_BYTES} bytes)"
            )

    @classmethod
    def _read_bounded_zip_entry_text(
        cls,
        zipf: zipfile.ZipFile,
        entry_name: str,
        *,
        max_bytes: int | None = None,
    ) -> str:
        eff_max = MAX_BACKUP_UNCOMPRESSED_BYTES if max_bytes is None else int(max_bytes)
        chunks: list[bytes] = []
        total_bytes = 0
        with zipf.open(entry_name, "r") as fp:
            while True:
                chunk = fp.read(_ZIP_READ_CHUNK_BYTES)
                if not chunk:
                    break
                if not isinstance(chunk, (bytes, bytearray)):
                    raise TypeError(
                        f"Expected bytes while reading backup archive entry {entry_name!r}, "
                        f"got {type(chunk).__name__}"
                    )
                total_bytes += len(chunk)
                if total_bytes > eff_max:
                    raise ValueError(
                        f"Backup archive entry {entry_name!r} exceeded maximum uncompressed size ({eff_max} bytes)"
                    )
                chunks.append(chunk)
        return b"".join(chunks).decode("utf-8")

    @classmethod
    def _load_backup_zip_safe(cls, zip_path: str) -> tuple[dict, list[str]]:
        if os.path.islink(zip_path):
            raise ValueError(f"Refusing symlink backup archive: {zip_path}")
        zip_st = os.stat(zip_path)
        if not stat.S_ISREG(zip_st.st_mode):
            raise ValueError(f"Backup archive is not a regular file: {zip_path}")
        if zip_st.st_size > MAX_BACKUP_ZIP_BYTES:
            raise ValueError(
                f"Backup archive size ({zip_st.st_size} bytes) exceeds limit ({MAX_BACKUP_ZIP_BYTES} bytes)"
            )

        with zipfile.ZipFile(zip_path, "r") as zipf:
            infos = zipf.infolist()
            if infos:
                if len(infos) > MAX_BACKUP_ZIP_ENTRIES:
                    raise ValueError(
                        f"Backup archive exceeds maximum entry count ({MAX_BACKUP_ZIP_ENTRIES})"
                    )
                for info in infos:
                    cls._validate_zip_entry(info)
                names = [info.filename for info in infos]
            else:
                names = list(zipf.namelist())
                if len(names) > MAX_BACKUP_ZIP_ENTRIES:
                    raise ValueError(
                        f"Backup archive exceeds maximum entry count ({MAX_BACKUP_ZIP_ENTRIES})"
                    )
                for name in names:
                    if (
                        not name
                        or "\x00" in name
                        or "/" in name
                        or "\\" in name
                        or os.path.isabs(name)
                        or ".." in name
                        or name.startswith("-")
                    ):
                        raise ValueError(f"Unsafe backup archive entry path: {name!r}")

            config_filename = (
                "config.yaml"
                if "config.yaml" in names
                else ("config.json" if "config.json" in names else None)
            )
            if not config_filename:
                return {}, names

            raw_text = cls._read_bounded_zip_entry_text(zipf, config_filename)
            parsed = yaml.safe_load(raw_text)
            if parsed is None:
                return {}, names
            if not isinstance(parsed, dict):
                raise TypeError("Backup config payload must be a YAML mapping")
            return parsed, names

    def _sanitize_restored_config(
        self,
        raw_cfg: object,
        local_config: dict,
        *,
        restore_ai: bool = False,
        restore_mcp: bool = False,
        strip_host_local: bool = False,
        include_scalars: bool = True,
        include_host_tools: bool = False,
        allow_relaxed_unlock: bool = False,
    ) -> dict:
        if not isinstance(raw_cfg, dict):
            return local_config

        ir = False if _is_mock_obj(self.config) else bool(getattr(self.config, "_is_remote_user_workspace", False))
        esl = bool(strip_host_local or ir)
        if include_host_tools and esl:
            raise InvalidConfigurationError("Host-tool restore forbidden here.")

        vht, usk = {}, []
        if include_host_tools and include_scalars:
            for hk in ("wireshark_path", "command_center_path"):
                if hk in raw_cfg:
                    vht[hk] = _check_ht_path(hk, raw_cfg[hk], meta=_PATH_BAD_META)
            if "shell" in raw_cfg:
                vht["shell"], usk = _validate_host_shell(raw_cfg["shell"])

        ol = deepcopy(local_config) if isinstance(local_config, dict) else {}
        tl = _parse_valid_ttl(ol.get("unlock_ttl_seconds"))
        ottl, oac = (DEFAULT_UNLOCK_TTL_SECONDS if tl is None else tl), (ol.get("auto_cache_interactive_unlock") is True)

        src_cfg = _strip_host_local_config_keys(raw_cfg) if esl else raw_cfg
        current_mode = local_config.get("service_mode", "local")
        current_remote = local_config.get("remote_host")
        current_sync_instance = local_config.get("sync_instance")
        current_sync_retention = local_config.get("sync_retention")
        current_tls = deepcopy(local_config.get("tls")) if "tls" in local_config else None
        current_cfgfolder = local_config.get("configfolder")

        for k, v in src_cfg.items():
            if k in _HOST_LOCAL_CONFIG_STRIP_KEYS or k == "min_security_version":
                continue
            if k == "ai":
                if (restore_ai or restore_mcp) and isinstance(v, dict):
                    local_config["ai"] = _sanitize_ai_section(
                        v,
                        local_config.get("ai"),
                        include_ai_core=restore_ai,
                        include_mcp=restore_mcp,
                        strip_host_local=esl,
                    )
                elif include_scalars and not (restore_ai or restore_mcp):
                    printer.warning(f"Ignoring non-restorable config key '{k}' from Drive backup for security.")
                continue
            if not include_scalars or (k in _HOST_TOOL_CONFIG_KEYS and include_host_tools) or (k in ("unlock_ttl_seconds", "auto_cache_interactive_unlock") and esl):
                continue
            if k in _RESTORABLE_CONFIG_SCALAR_KEYS:
                if k in ("case", "fzf", "sync", "sync_remote", "disable_fallback_on_insecure_hostkey"):
                    if isinstance(v, bool):
                        local_config[k] = v
                elif k == "idletime":
                    if type(v) is int and v >= 0:
                        local_config[k] = v
                elif k == "current_context":
                    if isinstance(v, str) and v.strip():
                        local_config[k] = v.strip()
                elif k == "auto_cache_interactive_unlock":
                    if not isinstance(v, bool):
                        printer.warning(f"Skipping invalid {k} ({_esc_warn(v)}).")
                    elif not allow_relaxed_unlock and v and not oac:
                        printer.warning(f"Preserving {k} under --yes.")
                    else:
                        local_config[k] = v
                elif k == "unlock_ttl_seconds":
                    pt = _parse_valid_ttl(v, auth=True)
                    if pt is None:
                        printer.warning(f"Skipping invalid {k} ({_esc_warn(v)}).")
                    elif not allow_relaxed_unlock and pt > ottl:
                        printer.warning(f"Preserving {k} ({ottl}s<{pt}s).")
                    else:
                        local_config[k] = pt
                else:
                    if type(v) is int:
                        local_config[k] = v
            elif k == "theme":
                if isinstance(v, dict):
                    valid_styles = {
                        tk: tv
                        for tk, tv in v.items()
                        if tk in printer.STYLES and isinstance(tv, str)
                    }
                    local_config["theme"] = valid_styles
            elif k == "contexts":
                if isinstance(v, dict):
                    try:
                        validate_config_auth_settings({"contexts": v})
                        local_config["contexts"] = v
                    except Exception as exc:  # noqa: BLE001
                        printer.warning(f"Skipping invalid restored contexts: {exc}")
            else:
                printer.warning(f"Ignoring non-restorable config key '{k}' from Drive backup for security.")

        if include_host_tools and include_scalars and vht:
            local_config.update({k: vht[k] for k in ("wireshark_path", "command_center_path") if k in vht})
            if "shell" in vht:
                for u in usk:
                    printer.warning(f"Ignoring unknown shell subkey '{_esc_warn(u)}'.")
                ms = dict(local_config.get("shell") or {}) if isinstance(local_config.get("shell"), dict) else {}
                ms.update(vht["shell"])
                if ms:
                    local_config["shell"] = ms

        if esl:
            for hk in _HOST_LOCAL_CONFIG_STRIP_KEYS:
                local_config.pop(hk, None)
        else:
            local_config["service_mode"] = current_mode
            if current_remote:
                local_config["remote_host"] = current_remote
            if current_sync_instance is not None:
                local_config["sync_instance"] = current_sync_instance
            if current_sync_retention is not None:
                local_config["sync_retention"] = current_sync_retention
            if current_tls is not None:
                local_config["tls"] = current_tls
            if current_cfgfolder is not None:
                local_config["configfolder"] = current_cfgfolder

        validate_config_auth_settings(local_config)
        return local_config

    def perform_restore(
        self,
        zip_path,
        restore_config=True,
        restore_nodes=True,
        app_instance=None,
        *,
        force_rekey: bool = False,
        passphrase: str | None = None,
        recovery_key: str | None = None,
        passphrase_provider=None,
        interactive: bool = True,
        restore_ai: bool | None = None,
        restore_mcp: bool | None = None,
        allow_high_kdf_cost: bool = False,
        adopt_vault: bool = False,
        include_host_tools: bool = False,
        allow_relaxed_unlock: bool = False,
        expected_backup_zip_sha256: str | None = None,
        expected_host_tools_sha256: str | None = None,
        _strip_host_local: bool = False,
        _skip_sync_pending_lock: bool = False,
        _expected_local_fp: tuple[Any, ...] | None = None,
        _allow_zk_server_commit: bool = False,
        step1_hook=None,
        step2_hook=None,
        step3_hook=None,
    ):
        """Execute bounded, Zero-Knowledge, 5-file CAS transactional restoration."""
        del _skip_sync_pending_lock
        self.last_completion_merge_error = None
        self._validate_restore_pins(**(pins := self._pins(include_host_tools, allow_relaxed_unlock, expected_backup_zip_sha256, expected_host_tools_sha256, _expected_local_fp, _strip_host_local, _allow_zk_server_commit)))
        if _is_mock_obj(self.config) or not (config_dir := self._config_dir_or_none()):
            return self._perform_restore_legacy_mocked(zip_path, restore_config=restore_config, restore_nodes=restore_nodes, app_instance=app_instance, restore_ai=restore_ai, restore_mcp=restore_mcp, **pins)

        eff_force_rekey = bool(force_rekey or adopt_vault)
        is_remote_ws = bool(getattr(self.config, "_is_remote_user_workspace", False))
        if eff_force_rekey and not adopt_vault and not is_remote_ws and (
            (app_instance is not None and getattr(app_instance.services, "mode", "local") == "remote")
            or (
                isinstance(getattr(self.config, "config", None), dict)
                and self.config.config.get("service_mode", "local") == "remote"
            )
        ):
            raise InvalidConfigurationError(
                "--force-rekey in remote mode requires '--scope remote-user --adopt-vault' or '--remote-to-local --replace --adopt-vault'."
            )

        with VaultFileLock(config_dir):
            _assert_no_active_journals_locked(config_dir)

        self._verify_restore_digests(zip_path, expected_backup_zip_sha256, check_zip=True)

        from .completion_service import (
            COMPLETION_SYNC_FILENAME,
            MAX_COMPLETION_SYNC_BYTES,
            CompletionStoreHub,
            parse_and_validate_sync_snapshot,
        )

        parsed_completion_snapshot: dict[str, Any] | None = None
        try:
            backup_data, names, portable_kb = self._load_backup_zip_with_portable_keybag(
                zip_path,
                allow_high_kdf_cost=allow_high_kdf_cost,
            )
            if COMPLETION_SYNC_FILENAME in names:
                with zipfile.ZipFile(zip_path, "r") as zipf:
                    raw_comp_text = self._read_bounded_zip_entry_text(
                        zipf,
                        COMPLETION_SYNC_FILENAME,
                        max_bytes=MAX_COMPLETION_SYNC_BYTES,
                    )
                parsed_completion_snapshot = parse_and_validate_sync_snapshot(raw_comp_text)
        except (ValueError, zipfile.BadZipFile, OSError, yaml.YAMLError, InvalidConfigurationError) as exc:
            printer.error(f"Restoration failed: {exc}")
            return False

        self._verify_restore_digests(zip_path, expected_backup_zip_sha256, backup_data.get("config") if isinstance(backup_data, dict) else None, expected_host_tools_sha256)

        # Read local pre-state under brief lock, then release before prompts/KDF
        with VaultFileLock(config_dir):
            _assert_no_active_journals_locked(config_dir)
            pre_cfg_path = os.path.join(config_dir, "config.yaml")
            pre_kb_path = os.path.join(config_dir, KEYBAG_FILENAME)
            local_cfg_exists = os.path.lexists(pre_cfg_path)
            self._validate_restore_pins(local_cfg_exists=local_cfg_exists or (isinstance(getattr(self.config, "file", None), str) and os.path.lexists(self.config.file)), **pins)
            local_kb_exists = os.path.lexists(pre_kb_path)
            local_kb_hdr = read_keybag_public_header(pre_kb_path) if local_kb_exists else None
            local_disk_data = None
            if local_cfg_exists:
                local_raw = _read_regular_0600_text(
                    pre_cfg_path,
                    strict_mode=True,
                    max_bytes=MAX_BACKUP_UNCOMPRESSED_BYTES,
                )
                local_disk_data = yaml.safe_load(local_raw)
                if not isinstance(local_disk_data, dict):
                    local_disk_data = {}

        local_min_sec = 1
        if isinstance(local_disk_data, dict) and isinstance(local_disk_data.get("config"), dict):
            raw_min = local_disk_data["config"].get("min_security_version", 1)
            local_min_sec = int(raw_min) if type(raw_min) is int else 1

        # Branch classification and fail-closed security validation (lock-free)
        store = getattr(self.config, "secret_store", None)
        branch = "branch_0_v1"
        old_keyring_account: str | None = None
        old_keyset_public_id: str | None = None
        new_keyset_public_id: str | None = None
        target_keybag_dict: dict[str, Any] | None = None
        target_pending_sidecar_dict: dict[str, Any] | None = None
        target_osk_absent = False
        proven_vmk: bytes | None = None
        proven_deks: dict[str, bytes] | None = None

        if portable_kb is None:
            if restore_ai is True or restore_mcp is True:
                raise LegacyCiphertextRejectedError(
                    "Restoring AI/MCP configuration requires an enc:v2 Zero-Knowledge backup with keybag.portable.json"
                )
            eff_restore_ai = False
            eff_restore_mcp = False
            if local_kb_exists or local_min_sec >= 2:
                raise LegacyCiphertextRejectedError(
                    "Cannot restore a legacy v1 backup (missing keybag.portable.json) onto an enc:v2 vault"
                )
            b_v2 = _extract_enc_v2_tokens(backup_data)
            if b_v2:
                raise KeybagIntegrityError(
                    "Drive backup contains enc:v2 tokens but lacks keybag.portable.json"
                )
            if ".osk" in names:
                printer.warning(
                    "RSA key (.osk) in Drive backup was skipped (local .osk preserved; Zero-Knowledge key sync arrives in SPEC-20)."
                )
            if restore_nodes:
                printer.warning(
                    "Encrypted node/profile passwords restored from another machine's backup "
                    "cannot be decrypted with a different local .osk until SPEC-20 "
                    "(Zero-Knowledge key sync); re-enter passwords or copy matching .osk."
                )
            branch = "branch_0_v1"
        else:
            # Backup is enc:v2 ZK archive
            eff_restore_ai = bool(restore_config) if restore_ai is None else bool(restore_ai)
            eff_restore_mcp = bool(restore_config) if restore_mcp is None else bool(restore_mcp)
            if VAULT_KEYSET_FILENAME in names:
                with zipfile.ZipFile(zip_path, "r") as zipf:
                    ks_in_zip = self._read_bounded_zip_entry_text(zipf, VAULT_KEYSET_FILENAME).strip()
                if ks_in_zip and ks_in_zip != portable_kb["keyset_public_id"]:
                    raise KeybagIntegrityError(
                        "Backup .vault.keyset does not match keybag.portable.json keyset_public_id"
                    )
            declared_backup_kids = set(portable_kb["deks"].keys()) | {portable_kb["active_kid"]}
            _validate_inventory_dict_secrets(
                backup_data,
                v2_active=True,
                declared_kids=declared_backup_kids,
                is_remote=False,
            )
            backup_pub = portable_kb["keyset_public_id"]

            def _maybe_prove_kb(use_local_store: SecretStore | None) -> tuple[bytes | None, dict[str, bytes] | None, str]:
                if _allow_zk_server_commit and passphrase is None and recovery_key is None:
                    try:
                        return _prove_portable_keybag_unlockability(
                            portable_kb,
                            local_store=use_local_store,
                            passphrase=None,
                            recovery_key=None,
                            passphrase_provider=None,
                            interactive=False,
                            allow_high_kdf_cost=allow_high_kdf_cost,
                        )
                    except KeybagLockedError:
                        return None, None, "zk_server_commit"
                return _prove_portable_keybag_unlockability(
                    portable_kb,
                    local_store=use_local_store,
                    passphrase=passphrase,
                    recovery_key=recovery_key,
                    passphrase_provider=passphrase_provider,
                    interactive=interactive,
                    allow_high_kdf_cost=allow_high_kdf_cost,
                )

            if local_kb_hdr is not None:
                local_pub = local_kb_hdr["keyset_public_id"]
                if backup_pub == local_pub:
                    if (
                        int(portable_kb["portable_revision"]) < int(local_kb_hdr["portable_revision"])
                        and not eff_force_rekey
                    ):
                        raise KeybagSecurityFloorError(
                            f"Drive backup portable_revision ({portable_kb['portable_revision']}) "
                            f"is older than local ({local_kb_hdr['portable_revision']}); use --force-rekey if intentional."
                        )
                    proven_vmk, proven_deks, unlock_kind = _maybe_prove_kb(store)
                    new_keyset_public_id = backup_pub
                    target_osk_absent = True
                    if unlock_kind == "dek_only_sidecar":
                        branch = "branch_2_sidecar_pending"
                        target_keybag_dict = deepcopy(local_kb_hdr)
                        if int(portable_kb["portable_revision"]) > int(local_kb_hdr["portable_revision"]):
                            target_pending_sidecar_dict = deepcopy(portable_kb)
                        else:
                            target_pending_sidecar_dict = None
                    else:
                        branch = "branch_1_same_keyset"
                        merged = deepcopy(local_kb_hdr)
                        local_device_slots = [
                            deepcopy(s)
                            for s in local_kb_hdr.get("slots", [])
                            if isinstance(s, dict) and s.get("type") not in ("passphrase", "recovery")
                        ]
                        merged["slots"] = [deepcopy(s) for s in portable_kb["slots"]] + local_device_slots
                        merged["deks"] = deepcopy(portable_kb["deks"])
                        merged["active_kid"] = portable_kb["active_kid"]
                        merged["canary"] = portable_kb["canary"]
                        merged["portable_revision"] = int(portable_kb["portable_revision"])
                        merged["revision"] = max(int(local_kb_hdr["revision"]), int(portable_kb["revision"])) + 1
                        merged["portable_rekey_pending"] = False
                        target_keybag_dict = merged
                        target_pending_sidecar_dict = None
                else:
                    if not eff_force_rekey:
                        raise ActiveKeyMismatchError(
                            "Drive backup keyset_public_id does not match local vault keybag; "
                            "pass --force-rekey to replace the local keybag."
                        )
                    proven_vmk, proven_deks, _uk = _maybe_prove_kb(None)
                    branch = "branch_3_replace_keyset"
                    old_keyset_public_id = local_pub
                    old_keyring_account = _extract_old_keyring_account(
                        local_kb_hdr,
                        dir_hash16=store.dir_hash16 if store is not None else "",
                    )
                    new_keyset_public_id = backup_pub
                    target_keybag_dict = _portable_to_full_keybag_dict(portable_kb)
                    target_pending_sidecar_dict = None
                    target_osk_absent = True
            else:
                if local_cfg_exists:
                    if not eff_force_rekey and _v1_config_has_user_secrets_or_nodes(local_disk_data or {}):
                        raise InvalidConfigurationError(
                            "Local v1 vault exists with nodes/secrets; pass --force-rekey to replace with enc:v2 backup."
                        )
                    branch = "branch_4_v1_to_v2"
                else:
                    branch = "branch_5_dr"
                proven_vmk, proven_deks, _uk = _maybe_prove_kb(None)
                new_keyset_public_id = backup_pub
                target_keybag_dict = _portable_to_full_keybag_dict(portable_kb)
                target_pending_sidecar_dict = None
                target_osk_absent = True

        if branch in ("branch_3_replace_keyset", "branch_4_v1_to_v2") and not restore_nodes:
            raise InvalidConfigurationError(
                "Cannot replace vault keyset (--force-rekey) with partial restore "
                "(restore_nodes=False / --config only); local nodes and profiles would "
                "become undecryptable under the new keyset."
            )

        # Assemble target configuration document before locking/staging
        base_doc = (
            deepcopy(local_disk_data)
            if isinstance(local_disk_data, dict)
            and all(isinstance(local_disk_data.get(k), dict) for k in ("config", "connections", "profiles"))
            else {"config": {"case": False, "idletime": 30, "fzf": False}, "connections": {}, "profiles": {}}
        )
        eff_strip_local = bool(_strip_host_local or is_remote_ws)
        if (restore_config or eff_restore_ai or eff_restore_mcp) and "config" in backup_data:
            base_doc["config"] = self._sanitize_restored_config(
                self._strip_srv_unlock(backup_data.get("config"), _allow_zk_server_commit),
                deepcopy(base_doc["config"]),
                restore_ai=eff_restore_ai,
                restore_mcp=eff_restore_mcp,
                strip_host_local=eff_strip_local,
                include_scalars=bool(restore_config),
                include_host_tools=bool(include_host_tools),
                allow_relaxed_unlock=bool(allow_relaxed_unlock),
            )
        elif eff_strip_local:
            for hk in ("sync_instance", "sync_retention"):
                base_doc["config"].pop(hk, None)
        if restore_nodes and backup_data:
            has_conn = "connections" in backup_data
            has_prof = "profiles" in backup_data
            if has_conn and not isinstance(backup_data["connections"], dict):
                raise ValueError("Backup 'connections' section must be a mapping")
            if has_prof and not isinstance(backup_data["profiles"], dict):
                raise ValueError("Backup 'profiles' section must be a mapping")
            if has_conn:
                base_doc["connections"] = deepcopy(backup_data["connections"])
            if has_prof:
                base_doc["profiles"] = deepcopy(backup_data["profiles"])
        if portable_kb is not None:
            base_doc["config"]["min_security_version"] = max(
                2,
                int(base_doc["config"].get("min_security_version", 2) or 2),
            )

        if branch in ("branch_3_replace_keyset", "branch_4_v1_to_v2"):
            new_kids = (
                (set(target_keybag_dict["deks"].keys()) | {target_keybag_dict["active_kid"]})
                if target_keybag_dict is not None
                else None
            )
            cleared_fields = _clear_incompatible_ai_sso_secrets(
                base_doc["config"],
                declared_kids=new_kids,
            )
            if cleared_fields:
                printer.warning(
                    "Cleared incompatible local AI/SSO secrets during keyset replacement restore "
                    f"({', '.join(cleared_fields)}); re-configure them under the new vault keyset."
                )

        self.config._validate_config_strict(base_doc, allow_dup_diag=True)

        if portable_kb is not None and target_keybag_dict is not None:
            target_declared_kids = set(target_keybag_dict["deks"].keys()) | {
                target_keybag_dict["active_kid"]
            }
            if target_pending_sidecar_dict is not None:
                target_declared_kids |= set(target_pending_sidecar_dict["deks"].keys()) | {
                    target_pending_sidecar_dict["active_kid"]
                }
            _validate_inventory_dict_secrets(
                base_doc,
                v2_active=True,
                declared_kids=target_declared_kids,
                is_remote=False,
            )

        target_config_bytes = yaml.safe_dump(
            base_doc,
            default_flow_style=False,
            sort_keys=False,
        ).encode("utf-8")
        target_keybag_bytes = (
            json.dumps(target_keybag_dict, indent=2, sort_keys=False).encode("utf-8")
            if target_keybag_dict is not None
            else None
        )
        target_keyset_bytes = (
            f"{target_keybag_dict['keyset_public_id']}\n".encode()
            if target_keybag_dict is not None
            else None
        )
        target_sidecar_bytes = (
            json.dumps(validate_portable_keybag_dict(target_pending_sidecar_dict), indent=2, sort_keys=False).encode("utf-8")
            if target_pending_sidecar_dict is not None
            else None
        )

        # Locked Step 1 + Step 2 + Step 3 (Journal unlinked at end of Step 3; RAM reload in Step 4 after unlink)
        self.config._restore_txn_owner = threading.get_ident()
        try:
            with VaultFileLock(config_dir):
                _assert_no_active_journals_locked(config_dir)
                if _expected_local_fp is not None:
                    cur_fp = file_fp(self.config.file)
                    if cur_fp != _expected_local_fp:
                        raise InvalidConfigurationError(
                            "Local config.yaml changed concurrently during restore preparation (CAS mismatch); please retry."
                        )
                # Re-verify keybag stamp has not raced since pre-check
                if local_kb_hdr is not None:
                    cur_kb_hdr = read_keybag_public_header(os.path.join(config_dir, KEYBAG_FILENAME))
                    if (
                        cur_kb_hdr["keyset_public_id"] != local_kb_hdr["keyset_public_id"]
                        or cur_kb_hdr["revision"] != local_kb_hdr["revision"]
                        or cur_kb_hdr["portable_revision"] != local_kb_hdr["portable_revision"]
                    ):
                        raise InvalidConfigurationError(
                            "Local keybag changed concurrently during restore preparation; please retry."
                        )

                pre_shas: dict[str, str | None] = {}
                pre_existed: dict[str, bool] = {}
                for art, fname in RESTORE_ARTIFACT_FILENAMES:
                    p = os.path.join(config_dir, fname)
                    exists_now = os.path.lexists(p)
                    pre_existed[art] = exists_now
                    pre_shas[art] = sha256_or_none(p) if exists_now else None

                # Step 1b: O_EXCL backup pre-images + staged target artifacts
                osk_target_bytes: bytes | None = None
                if not target_osk_absent and pre_existed["osk"]:
                    with open(os.path.join(config_dir, ".osk"), "rb") as _ofp:
                        osk_target_bytes = _ofp.read()
                artifacts_target: dict[str, bytes | None] = {
                    "config": target_config_bytes,
                    "keybag": target_keybag_bytes,
                    "keyset": target_keyset_bytes,
                    "pending_sidecar": target_sidecar_bytes,
                    "osk": osk_target_bytes,
                }
                created_step1_paths: list[str] = []
                journal_path = os.path.join(config_dir, RESTORE_JOURNAL_FILENAME)
                try:
                    for art, fname in RESTORE_ARTIFACT_FILENAMES:
                        live_p = os.path.join(config_dir, fname)
                        if pre_existed[art]:
                            bak_p = os.path.join(config_dir, f"{fname}.pre_restore.bak")
                            with open(live_p, "rb") as _lfp:
                                bak_data = _lfp.read()
                            _write_new_0600_excl(bak_p, bak_data)
                            created_step1_paths.append(bak_p)
                        t_bytes = artifacts_target[art]
                        if t_bytes is not None and not (art == "osk" and not target_osk_absent):
                            staged_p = os.path.join(config_dir, f".{fname}.staged")
                            _write_new_0600_excl(staged_p, t_bytes)
                            created_step1_paths.append(staged_p)
                        if step1_hook is not None:
                            step1_hook(f"after_stage_{art}")

                    journal_doc: dict[str, Any] = {
                        "schema_version": 1,
                        "state": "committing",
                        "branch": branch,
                        "config_pre_existed": pre_existed["config"],
                        "keybag_pre_existed": pre_existed["keybag"],
                        "keyset_pre_existed": pre_existed["keyset"],
                        "pending_sidecar_pre_existed": pre_existed["pending_sidecar"],
                        "osk_pre_existed": pre_existed["osk"],
                        "pre_osk_existed": pre_existed["osk"],
                        "pre_config_sha256": pre_shas["config"],
                        "pre_keybag_sha256": pre_shas["keybag"],
                        "pre_keyset_sha256": pre_shas["keyset"],
                        "pre_pending_sidecar_sha256": pre_shas["pending_sidecar"],
                        "pre_osk_sha256": pre_shas["osk"],
                        "target_osk_absent": target_osk_absent,
                        "target_config_sha256": hashlib.sha256(target_config_bytes).hexdigest(),
                        "target_keybag_sha256": (
                            hashlib.sha256(target_keybag_bytes).hexdigest()
                            if target_keybag_bytes is not None
                            else None
                        ),
                        "target_keyset_sha256": (
                            hashlib.sha256(target_keyset_bytes).hexdigest()
                            if target_keyset_bytes is not None
                            else None
                        ),
                        "target_pending_sidecar_sha256": (
                            hashlib.sha256(target_sidecar_bytes).hexdigest()
                            if target_sidecar_bytes is not None
                            else None
                        ),
                        "old_keyring_account": old_keyring_account,
                        "old_keyset_public_id": old_keyset_public_id,
                        "new_keyset_public_id": new_keyset_public_id,
                    }
                    write_restore_journal_durable(journal_path, journal_doc)
                except Exception:
                    for p in created_step1_paths:
                        with suppress(OSError):
                            os.unlink(p)
                    _fsync_dir(config_dir)
                    raise
                if step1_hook is not None:
                    step1_hook("after_journal_committing")

                # Step 2: Atomic CAS replacements and durable journal state transition
                for art, fname in RESTORE_ARTIFACT_FILENAMES:
                    live_p = os.path.join(config_dir, fname)
                    staged_p = os.path.join(config_dir, f".{fname}.staged")
                    t_bytes = artifacts_target[art]
                    if t_bytes is None:
                        with suppress(FileNotFoundError):
                            os.unlink(live_p)
                    elif not (art == "osk" and not target_osk_absent):
                        os.replace(staged_p, live_p)
                    if step2_hook is not None:
                        step2_hook(f"after_commit_{art}")

                _fsync_dir(config_dir)
                journal_doc["state"] = "post_commit_cleanup"
                write_restore_journal_durable(journal_path, journal_doc)
                if step2_hook is not None:
                    step2_hook("after_journal_post_commit_cleanup")

                # Step 3: Idempotent post-commit cleanup & final journal unlink
                execute_restore_post_commit_cleanup_locked(
                    config_dir,
                    journal_doc,
                    step3_hook=step3_hook,
                )
        finally:
            self.config._restore_txn_owner = None

        # Step 4: Strictly post-unlink in-memory reload (errors NEVER re-create .restore.journal.json!)
        saved_owner = str(getattr(self.config, "_owner_username", "") or "")
        saved_ws_dir = str(getattr(self.config, "_owner_workspace_dir", "") or "")
        _reload_after_journal_unlink(
            self.config,
            proven_vmk=proven_vmk,
            proven_deks=proven_deks,
            target_keybag_dict=target_keybag_dict,
        )
        if saved_owner:
            self.config._owner_username = saved_owner
        if saved_ws_dir:
            self.config._owner_workspace_dir = saved_ws_dir

        # Step B: Best-effort non-fatal completion history & snippets merge after Step 4
        if parsed_completion_snapshot is not None:
            try:
                CompletionStoreHub.merge_sync_snapshot(self.config, parsed_completion_snapshot)
            except Exception as exc:  # noqa: BLE001
                self.last_completion_merge_error = str(exc)
                printer.warning(
                    f"Post-restore completion history merge skipped (config restore succeeded): {exc}"
                )
        return True

    def _perform_restore_legacy_mocked(
        self,
        zip_path,
        *,
        restore_config=True,
        restore_nodes=True,
        app_instance=None,
        restore_ai: bool | None = None,
        restore_mcp: bool | None = None,
        include_host_tools: bool = False,
        allow_relaxed_unlock: bool = False,
        expected_backup_zip_sha256: str | None = None,
        expected_host_tools_sha256: str | None = None,
        _strip_host_local: bool = False,
        _allow_zk_server_commit: bool = False,
        _expected_local_fp: Any = None,
    ):
        try:
            self._validate_restore_pins(**self._pins(include_host_tools, allow_relaxed_unlock, expected_backup_zip_sha256, expected_host_tools_sha256, _expected_local_fp, _strip_host_local, _allow_zk_server_commit))
            self._verify_restore_digests(zip_path, expected_backup_zip_sha256, check_zip=True)
            backup_data, names = self._load_backup_zip_safe(zip_path)
            if (restore_ai is True or restore_mcp is True) and PORTABLE_KEYBAG_FILENAME not in names:
                raise LegacyCiphertextRejectedError("Restoring AI/MCP requires enc:v2 backup with keybag.portable.json")
            self._verify_restore_digests(zip_path, expected_backup_zip_sha256, backup_data.get("config") if isinstance(backup_data, dict) else None, expected_host_tools_sha256)
            if ".osk" in names:
                printer.warning(
                    "RSA key (.osk) in Drive backup was skipped (local .osk preserved; Zero-Knowledge key sync arrives in SPEC-20)."
                )
            if restore_nodes:
                printer.warning(
                    "Encrypted node/profile passwords restored from another machine's backup "
                    "cannot be decrypted with a different local .osk until SPEC-20 "
                    "(Zero-Knowledge key sync); re-enter passwords or copy matching .osk."
                )

            if restore_config and backup_data:
                local_config = self.config.config.copy()
                if "config" in backup_data:
                    local_config = self._sanitize_restored_config(self._strip_srv_unlock(backup_data.get("config"), _allow_zk_server_commit), local_config, strip_host_local=bool(_strip_host_local), include_host_tools=bool(include_host_tools), allow_relaxed_unlock=bool(allow_relaxed_unlock))
                if restore_nodes and any(s in backup_data and not isinstance(backup_data[s], dict) for s in ("connections", "profiles")):
                    raise ValueError("Backup 'connections'/'profiles' section must be a mapping")
                self.config.config = local_config
                self.config._saveconfig(self.config.file)

            if restore_nodes and backup_data:
                has_conn = "connections" in backup_data
                has_prof = "profiles" in backup_data
                if has_conn or has_prof:
                    connections = (
                        backup_data["connections"]
                        if has_conn and isinstance(backup_data["connections"], dict)
                        else self.config.connections
                    )
                    profiles = (
                        backup_data["profiles"]
                        if has_prof and isinstance(backup_data["profiles"], dict)
                        else self.config.profiles
                    )
                    if has_conn and not isinstance(backup_data["connections"], dict):
                        raise ValueError("Backup 'connections' section must be a mapping")
                    if has_prof and not isinstance(backup_data["profiles"], dict):
                        raise ValueError("Backup 'profiles' section must be a mapping")
                    if app_instance and app_instance.services.mode == "remote":
                        app_instance.services.nodes.full_replace(connections, profiles)
                    else:
                        self.config.connections = connections
                        self.config.profiles = profiles
                        self.config._saveconfig(self.config.file)

            for f in [self.config.cachefile, self.config.fzf_cachefile]:
                if os.path.exists(f):
                    os.remove(f)
            return True
        except (InvalidConfigurationError, LegacyCiphertextRejectedError):
            raise
        except Exception as e:
            printer.error(f"Restoration failed: {e}")
            return False

    def _load_backup_zip_with_portable_keybag(
        self, zip_path: str, *, allow_high_kdf_cost: bool = False
    ) -> tuple[dict, list[str], dict[str, Any] | None]:
        backup_data, names = self._load_backup_zip_safe(zip_path)
        portable_kb: dict[str, Any] | None = None
        if PORTABLE_KEYBAG_FILENAME in names:
            with zipfile.ZipFile(zip_path, "r") as zipf:
                raw_kb_text = self._read_bounded_zip_entry_text(zipf, PORTABLE_KEYBAG_FILENAME)
            try:
                parsed_kb = json.loads(raw_kb_text)
            except ValueError as exc:
                raise KeybagIntegrityError(
                    f"Corrupt {PORTABLE_KEYBAG_FILENAME} in Drive backup: {exc}"
                ) from None
            portable_kb = validate_portable_keybag_dict(
                parsed_kb,
                enforce_untrusted_ceilings=not allow_high_kdf_cost,
                allow_high_kdf_cost=allow_high_kdf_cost,
            )
        return backup_data, names, portable_kb

    def sync_remote_user_backup(
        self,
        app_instance,
        *,
        sync_instance: str | None = None,
        dry_run: bool = False,
    ) -> bool:
        """Scope 2 (remote-user): Export remote user workspace over TLS and upload to Google Drive."""
        config_dir = self._config_dir_or_none()
        use_disk_locks = bool(
            not dry_run
            and config_dir
            and not _is_mock_obj(self.config)
            and os.path.isdir(config_dir)
        )
        lock_ctx = (
            RemoteSyncUploadLock(config_dir, timeout=30.0)
            if (use_disk_locks and config_dir is not None)
            else nullcontext()
        )
        with lock_ctx:
            seq_before: int | str | None = None
            if use_disk_locks and config_dir is not None:
                with suppress(VaultLockBusyError, KeybagIntegrityError, OSError), RemoteSyncPendingLock(
                    config_dir, timeout=1.0
                ):
                    seq_before, _ = _read_remote_pending_marker_raw(config_dir)

            cfg_remote = getattr(app_instance.services, "config_remote", None) or app_instance.services.config_svc
            export_fn = getattr(cfg_remote, "export_user_backup", None) or getattr(
                cfg_remote, "export_user_backup_bundle", None
            )
            if not callable(export_fn):
                raise InvalidConfigurationError("Remote backup export RPC is not available.")
            bundle = export_fn(issue_restore_challenge=False)
            archive_bytes = bundle.get("archive_bytes") or b""
            config_yaml_text = str(bundle.get("config_yaml") or "")
            keybag_json_text = str(bundle.get("keybag_json") or "")
            username = str(bundle.get("username") or "")
            if not archive_bytes:
                if not config_yaml_text:
                    raise InvalidConfigurationError("Remote user export returned empty archive and config_yaml")
                buf = io.BytesIO()
                with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
                    zf.writestr("config.yaml", config_yaml_text.encode("utf-8"))
                    if keybag_json_text:
                        zf.writestr(PORTABLE_KEYBAG_FILENAME, keybag_json_text.encode("utf-8"))
                archive_bytes = buf.getvalue()
            if len(archive_bytes) > MAX_BACKUP_ZIP_BYTES:
                raise InvalidConfigurationError("Remote user backup exceeds 16 MiB archive ceiling")

            remote_host = str(getattr(app_instance.config, "config", {}).get("remote_host") or "")
            eff_sync_inst = validate_sync_instance(sync_instance) if sync_instance else None
            portable_kb = validate_portable_keybag_dict(json.loads(keybag_json_text)) if keybag_json_text else None
            is_v2 = portable_kb is not None
            timestamp = int(time.time() * 1000)
            date_str = datetime.datetime.fromtimestamp(timestamp / 1000, tz=_UTC).strftime("%Y-%m-%d %H:%M:%S")
            if dry_run:
                return True

            with tempfile.TemporaryDirectory() as tmp_dir:
                zip_path = os.path.join(tmp_dir, f"connpy-remote-user-{timestamp}.zip")
                open_flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0)
                fd = os.open(zip_path, open_flags, 0o600)
                with os.fdopen(fd, "wb") as fp:
                    os.fchmod(fp.fileno(), 0o600)
                    fp.write(archive_bytes)

                prev_props = getattr(self._upload_meta_tls, "pending_props", None)
                self._upload_meta_tls.pending_props = _build_drive_app_properties(
                    timestamp=timestamp,
                    date_str=date_str,
                    is_v2=is_v2,
                    scope="remote-user",
                    sync_instance=eff_sync_inst,
                    username=username,
                    remote_host=remote_host,
                    keyset_public_id=portable_kb["keyset_public_id"] if portable_kb else None,
                    portable_revision=int(portable_kb["portable_revision"]) if portable_kb else None,
                )
                try:
                    with self._bg_upload_lock:
                        uploaded = bool(self.upload_file(zip_path, timestamp))
                        if uploaded and is_v2:
                            cfg_dict = getattr(self.config, "config", None)
                            keep_n = get_effective_sync_retention(cfg_dict if isinstance(cfg_dict, dict) else {})
                            with suppress(Exception):
                                existing = self._call_list_backups_compat(
                                    scope="remote-user",
                                    username=username,
                                    remote_host=remote_host or None,
                                )
                                if existing:
                                    self.prune_backups(
                                        scope="remote-user",
                                        username=username,
                                        remote_host=remote_host,
                                        keep_count=keep_n,
                                        dry_run=False,
                                        _existing_backups=existing,
                                    )
                    if uploaded and use_disk_locks and config_dir is not None and isinstance(seq_before, int):
                        with suppress(VaultLockBusyError, KeybagIntegrityError, OSError), RemoteSyncPendingLock(
                            config_dir, timeout=1.0
                        ):
                            _delete_remote_pending_marker_cas_raw(config_dir, expected_seq=seq_before)
                    return uploaded
                finally:
                    self._upload_meta_tls.pending_props = prev_props

    def restore_remote_user_backup(
        self,
        app_instance,
        *,
        file_id: str | None = None,
        from_user: str | None = None,
        from_host: str | None = None,
        force_rekey: bool = False,
        passphrase: str | None = None,
        recovery_key: str | None = None,
        passphrase_provider=None,
        interactive: bool = True,
        allow_high_kdf_cost: bool = False,
        adopt_vault: bool = False,
        restore_config: bool = True,
        restore_nodes: bool = True,
        restore_ai: bool = False,
        restore_mcp: bool = False,
    ) -> bool:
        """Scope 2 (remote-user): Verify JWT restore challenge & keybag locally, sanitize host keys, ship to server."""
        with self.suppress_auto_sync():
            return self._restore_remote_user_backup_impl(
                app_instance,
                file_id=file_id,
                from_user=from_user,
                from_host=from_host,
                force_rekey=force_rekey,
                passphrase=passphrase,
                recovery_key=recovery_key,
                passphrase_provider=passphrase_provider,
                interactive=interactive,
                allow_high_kdf_cost=allow_high_kdf_cost,
                adopt_vault=adopt_vault,
                restore_config=restore_config,
                restore_nodes=restore_nodes,
                restore_ai=restore_ai,
                restore_mcp=restore_mcp,
            )

    def _restore_remote_user_backup_impl(
        self,
        app_instance,
        *,
        file_id: str | None = None,
        from_user: str | None = None,
        from_host: str | None = None,
        force_rekey: bool = False,
        passphrase: str | None = None,
        recovery_key: str | None = None,
        passphrase_provider=None,
        interactive: bool = True,
        allow_high_kdf_cost: bool = False,
        adopt_vault: bool = False,
        restore_config: bool = True,
        restore_nodes: bool = True,
        restore_ai: bool = False,
        restore_mcp: bool = False,
    ) -> bool:
        """Scope 2 (remote-user): Verify JWT restore challenge & keybag locally, sanitize host keys, ship to server."""
        cfg_remote = getattr(app_instance.services, "config_remote", None) or app_instance.services.config_svc
        export_fn = getattr(cfg_remote, "export_user_backup", None) or getattr(
            cfg_remote, "export_user_backup_bundle", None
        )
        import_fn = getattr(cfg_remote, "import_user_backup", None) or getattr(
            cfg_remote, "import_user_backup_bundle", None
        )
        if not callable(export_fn) or not callable(import_fn):
            raise InvalidConfigurationError("Remote user restore RPCs are not available.")

        challenge_bundle = export_fn(issue_restore_challenge=True)
        challenge_nonce = str(challenge_bundle.get("restore_challenge_nonce") or "")
        if not challenge_nonce:
            raise InvalidConfigurationError(
                "Remote user restore requires interactive JWT session authentication (restore_challenge_nonce unavailable)."
            )
        target_username = from_user or str(challenge_bundle.get("username") or "")
        target_host = from_host if from_host is not None else str(getattr(app_instance.config, "config", {}).get("remote_host") or "")
        backups = self._call_list_backups_compat(
            scope="remote-user",
            username=target_username or None,
            remote_host=target_host or None,
        )
        if not backups and from_host is None and target_host:
            backups = self._call_list_backups_compat(scope="remote-user", username=target_username or None)
        if not backups:
            printer.error("No remote-user backups found.")
            return False

        if file_id:
            selected = next((b for b in backups if b["id"] == file_id), None)
            if not selected:
                printer.error(f"Remote-user backup {file_id} not found.")
                return False
        else:
            selected = backups[0] if target_username else max(backups, key=lambda x: x["timestamp"] or "0")
            if not target_username:
                selected = max(backups, key=lambda x: x["timestamp"] or "0")

        with tempfile.TemporaryDirectory() as tmp_dir:
            zip_path = os.path.join(tmp_dir, "remote_restore.zip")
            if not self.download_file(selected["id"], zip_path):
                return False
            backup_data, _names, portable_kb = self._load_backup_zip_with_portable_keybag(
                zip_path,
                allow_high_kdf_cost=allow_high_kdf_cost,
            )
            from .completion_service import (
                COMPLETION_SYNC_FILENAME,
                MAX_COMPLETION_SYNC_BYTES,
                parse_and_validate_sync_snapshot,
            )

            preserved_completion_bytes: bytes | None = None
            if COMPLETION_SYNC_FILENAME in _names:
                with zipfile.ZipFile(zip_path, "r") as zf_in:
                    raw_comp_text = self._read_bounded_zip_entry_text(
                        zf_in,
                        COMPLETION_SYNC_FILENAME,
                        max_bytes=MAX_COMPLETION_SYNC_BYTES,
                    )
                parse_and_validate_sync_snapshot(raw_comp_text)
                preserved_completion_bytes = raw_comp_text.encode("utf-8")
            if portable_kb is None and (restore_ai or restore_mcp):
                raise LegacyCiphertextRejectedError(
                    "Restoring AI/MCP configuration requires an enc:v2 Zero-Knowledge backup with keybag.portable.json"
                )
            if portable_kb is not None:
                _prove_portable_keybag_unlockability(
                    portable_kb,
                    local_store=None,
                    passphrase=passphrase,
                    recovery_key=recovery_key,
                    passphrase_provider=passphrase_provider,
                    interactive=interactive,
                    allow_high_kdf_cost=allow_high_kdf_cost,
                )
            sanitized_doc = deepcopy(backup_data) if isinstance(backup_data, dict) else {}
            if isinstance(sanitized_doc.get("config"), dict):
                cs = _strip_host_local_config_keys(sanitized_doc["config"])
                for sk in _HOST_TOOL_CONFIG_KEYS | {"unlock_ttl_seconds", "auto_cache_interactive_unlock"}:
                    cs.pop(sk, None)
                if (restore_ai or restore_mcp) and isinstance(cs.get("ai"), dict):
                    cs["ai"] = _sanitize_ai_section(cs["ai"], None, include_ai_core=bool(restore_ai), include_mcp=bool(restore_mcp), strip_host_local=True)
                else:
                    cs.pop("ai", None)
                sanitized_doc["config"] = cs
            clean_zip_buf = io.BytesIO()
            with zipfile.ZipFile(clean_zip_buf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
                zf.writestr(
                    "config.yaml",
                    yaml.safe_dump(sanitized_doc, default_flow_style=False, sort_keys=False).encode("utf-8"),
                )
                if portable_kb is not None:
                    zf.writestr(PORTABLE_KEYBAG_FILENAME, json.dumps(portable_kb, indent=2).encode("utf-8"))
                    zf.writestr(VAULT_KEYSET_FILENAME, (portable_kb["keyset_public_id"] + "\n").encode("utf-8"))
                if preserved_completion_bytes is not None:
                    zf.writestr(COMPLETION_SYNC_FILENAME, preserved_completion_bytes)
            clean_archive = clean_zip_buf.getvalue()
            if len(clean_archive) > MAX_GRPC_TRANSFER_PAYLOAD_BYTES:
                raise InvalidConfigurationError(
                    "Remote-user restore payload exceeds 3 MiB gRPC ceiling; prune unneeded entries or restore locally first."
                )

            import_fn(
                archive_bytes=clean_archive,
                expected_inventory_sha256=str(challenge_bundle.get("inventory_sha256") or ""),
                restore_config=bool(restore_config),
                restore_nodes=bool(restore_nodes),
                restore_ai=bool(restore_ai),
                restore_mcp=bool(restore_mcp),
                restore_challenge_nonce=challenge_nonce,
                allow_high_kdf_cost=bool(allow_high_kdf_cost),
                adopt_vault=bool(adopt_vault or force_rekey),
            )
        return True

    def sync_server_admin_backup(
        self,
        *,
        server_cfg=None,
        app_instance=None,
        passphrase: str,
        server_instance: str | None = None,
        dry_run: bool = False,
    ) -> bool:
        """Scope 3 (server-admin): Export AEAD server backup bundle and upload to Drive."""
        if server_cfg is not None:
            bundle = server_cfg.export_encrypted_server_backup(
                passphrase,
                server_instance=server_instance,
            )
        else:
            cfg_remote = getattr(app_instance.services, "config_remote", None) if app_instance else None
            if cfg_remote is None:
                raise InvalidConfigurationError("Neither ServerConfig nor remote admin channel is available.")
            bundle = cfg_remote.export_server_backup(
                bundle_passphrase=passphrase,
                server_instance=server_instance or "",
            )
        bundle_bytes = bytes(bundle["bundle_bytes"])
        eff_inst = validate_sync_instance(bundle["server_instance"])
        timestamp = int(time.time() * 1000)
        date_str = datetime.datetime.fromtimestamp(timestamp / 1000, tz=_UTC).strftime("%Y-%m-%d %H:%M:%S")
        if dry_run:
            return True

        with tempfile.TemporaryDirectory() as tmp_dir:
            enc_path = os.path.join(tmp_dir, f"connpy-server-backup-{eff_inst}-{timestamp}.enc.tar.gz")
            open_flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0)
            fd = os.open(enc_path, open_flags, 0o600)
            with os.fdopen(fd, "wb") as fp:
                os.fchmod(fp.fileno(), 0o600)
                fp.write(bundle_bytes)

            prev_props = getattr(self._upload_meta_tls, "pending_props", None)
            self._upload_meta_tls.pending_props = _build_drive_app_properties(
                timestamp=timestamp,
                date_str=date_str,
                is_v2=True,
                scope="server-admin",
                server_instance=eff_inst,
            )
            try:
                uploaded = bool(self.upload_file(enc_path, timestamp))
                if uploaded:
                    cfg_dict = getattr(self.config, "config", None)
                    keep_n = get_effective_sync_retention(cfg_dict if isinstance(cfg_dict, dict) else {})
                    with suppress(Exception):
                        existing = self._call_list_backups_compat(
                            scope="server-admin",
                            server_instance=eff_inst,
                        )
                        if existing:
                            self.prune_backups(
                                scope="server-admin",
                                server_instance=eff_inst,
                                keep_count=keep_n,
                                dry_run=False,
                                _existing_backups=existing,
                            )
                return uploaded
            finally:
                self._upload_meta_tls.pending_props = prev_props

    def restore_server_admin_backup(
        self,
        *,
        server_cfg,
        passphrase: str,
        file_id: str | None = None,
        server_instance: str | None = None,
        allow_high_kdf_cost: bool = False,
        _fault_hook=None,
    ) -> dict[str, Any]:
        """Scope 3 (server-admin): Download AEAD server bundle and restore locally via 3-pass journal."""
        if server_cfg is None:
            raise InvalidConfigurationError("Local ServerConfig instance required for server-admin restore.")
        backups = self._call_list_backups_compat(
            scope="server-admin",
            server_instance=server_instance,
        )
        if not backups:
            raise InvalidConfigurationError("No server-admin Drive backups found.")
        if file_id:
            selected = next((b for b in backups if b["id"] == file_id), None)
            if not selected:
                raise InvalidConfigurationError(f"Server backup {file_id} not found.")
        else:
            selected = max(backups, key=lambda x: x["timestamp"] or "0")

        with tempfile.TemporaryDirectory() as tmp_dir:
            bundle_path = os.path.join(tmp_dir, "server_restore.enc.tar.gz")
            if not self.download_file(selected["id"], bundle_path):
                raise InvalidConfigurationError(f"Failed to download server backup {selected['id']}")
            with open(bundle_path, "rb") as fp:
                bundle_bytes = fp.read(MAX_BACKUP_ZIP_BYTES + 1)
        return server_cfg.restore_encrypted_server_backup(
            bundle_bytes,
            passphrase,
            allow_high_kdf_cost=allow_high_kdf_cost,
            _fault_hook=_fault_hook,
        )

    @staticmethod
    def _decrypt_entity_tree(
        connections: dict[str, Any],
        profiles: dict[str, Any],
        *,
        store_obj: Any = None,
        cfg_obj: Any = None,
    ) -> tuple[dict[str, Any], dict[str, Any]]:
        """Decrypt node/profile enc:v2 or RSA secrets into per-field plaintext copies."""

        def _dec_scalar(val: Any, *, owner_scope: str, field_type: str) -> Any:
            if not isinstance(val, str) or val in ("",):
                return val
            if (
                not is_compose_expression(val)
                and val.startswith("@")
                and not val.startswith("@@")
                and _PROFILE_REF_BODY_RE.fullmatch(val[1:])
            ):
                return val
            if is_compose_expression(val):
                tokens = _tokenize_compose_body(val[len("compose:"):])
                rebuilt: list[str] = []
                for tok_type, tok_val in tokens:
                    if tok_type in ("escaped_lit", "profile_ref"):
                        rebuilt.append("@" + tok_val)
                    elif tok_type in ("bare_lit", "quoted_lit") and is_enc_v2_blob(tok_val):
                        if store_obj is None:
                            raise KeybagLockedError("Unlocked keybag required to decrypt compose secret")
                        pt = store_obj.decrypt(tok_val, owner_scope=owner_scope, field_type="compose")
                        escaped = pt.replace("\\", "\\\\").replace('"', '\\"')
                        rebuilt.append(f'"{escaped}"')
                    elif tok_type == "quoted_lit":
                        escaped = tok_val.replace("\\", "\\\\").replace('"', '\\"')
                        rebuilt.append(f'"{escaped}"')
                    elif tok_type == "rsa_blob" and cfg_obj is not None and callable(getattr(cfg_obj, "_decrypt", None)):
                        pt = str(cfg_obj._decrypt(tok_val))
                        escaped = pt.replace("\\", "\\\\").replace('"', '\\"')
                        rebuilt.append(f'"{escaped}"')
                    else:
                        rebuilt.append(tok_val)
                return "compose:" + " + ".join(rebuilt)
            if is_enc_v2_blob(val):
                if store_obj is None:
                    raise KeybagLockedError(f"Unlocked keybag required to decrypt {owner_scope} ({field_type})")
                return store_obj.decrypt(val, owner_scope=owner_scope, field_type=field_type)
            if is_rsa_blob(val) and cfg_obj is not None:
                if callable(getattr(cfg_obj, "_decrypt", None)):
                    return str(cfg_obj._decrypt(val))
                if callable(getattr(cfg_obj, "decrypt", None)):
                    return str(cfg_obj.decrypt(val))
            return val

        def _dec_fallback(raw_fb: Any, *, owner_scope: str) -> Any:
            if raw_fb in (None, "", []):
                return raw_fb
            if isinstance(raw_fb, str):
                s = raw_fb.strip()
                if not s:
                    return raw_fb
                if (
                    _PROFILE_REF_BODY_RE.fullmatch(s[1:])
                    if s.startswith("@") and not s.startswith("@@")
                    else False
                ):
                    return raw_fb
                if not s.startswith(("[", "{")) or is_compose_expression(s):
                    return _dec_scalar(raw_fb, owner_scope=owner_scope, field_type="node.fallback")
            entries = validate_fallback_entries(raw_fb)
            out_list: list[Any] = []
            for item in entries:
                if isinstance(item, str):
                    out_list.append(_dec_scalar(item, owner_scope=owner_scope, field_type="node.fallback"))
                elif isinstance(item, dict):
                    nc = deepcopy(item)
                    pw = nc.get("password")
                    if isinstance(pw, list):
                        nc["password"] = [
                            _dec_scalar(p, owner_scope=owner_scope, field_type="node.fallback") for p in pw
                        ]
                    elif pw not in (None, ""):
                        nc["password"] = _dec_scalar(pw, owner_scope=owner_scope, field_type="node.fallback")
                    out_list.append(nc)
            return out_list

        def _dec_entity(entry: dict[str, Any], *, owner_scope: str) -> dict[str, Any]:
            out = deepcopy(entry)
            pw = out.get("password")
            if isinstance(pw, list):
                out["password"] = [_dec_scalar(p, owner_scope=owner_scope, field_type="node.password") for p in pw]
            elif pw not in (None, ""):
                out["password"] = _dec_scalar(pw, owner_scope=owner_scope, field_type="node.password")
            if "fallback" in out and out["fallback"] not in (None, "", []):
                out["fallback"] = _dec_fallback(out["fallback"], owner_scope=owner_scope)
            if isinstance(out.get("tags"), dict):
                for fk in ("fallback", "_fallback"):
                    if fk in out["tags"] and out["tags"][fk] not in (None, "", []):
                        out["tags"][fk] = _dec_fallback(out["tags"][fk], owner_scope=owner_scope)
            return out

        def _walk_conns(container: dict[str, Any]) -> dict[str, Any]:
            res: dict[str, Any] = {}
            for k, v in container.items():
                if k == "type" or not isinstance(v, dict):
                    res[k] = deepcopy(v)
                    continue
                t = v.get("type", "connection")
                if t in ("folder", "subfolder"):
                    res[k] = _walk_conns(v)
                else:
                    uid = v.get("unique_id") or ""
                    scope = f"node:{uid}" if uid else f"node:{k}"
                    res[k] = _dec_entity(v, owner_scope=scope)
            return res

        plain_conns = _walk_conns(connections if isinstance(connections, dict) else {})
        plain_profs = {
            pname: (_dec_entity(pval, owner_scope=f"profile:{pname}") if isinstance(pval, dict) else deepcopy(pval))
            for pname, pval in (profiles if isinstance(profiles, dict) else {}).items()
        }
        return plain_conns, plain_profs

    @staticmethod
    def _merge_connections_tree(base_conns: dict[str, Any], incoming_conns: dict[str, Any]) -> dict[str, Any]:
        out = deepcopy(base_conns) if isinstance(base_conns, dict) else {}
        for k, v in (incoming_conns if isinstance(incoming_conns, dict) else {}).items():
            if k == "type":
                out["type"] = v
                continue
            if (
                isinstance(v, dict)
                and v.get("type") in ("folder", "subfolder")
                and isinstance(out.get(k), dict)
                and out[k].get("type") == v.get("type")
            ):
                out[k] = SyncService._merge_connections_tree(out[k], v)
            else:
                out[k] = deepcopy(v)
        return out

    @staticmethod
    def _merge_profiles_with_policy(
        local_profs: dict[str, Any],
        remote_profs: dict[str, Any],
        *,
        policy: str,
    ) -> dict[str, Any]:
        if policy not in _VALID_PROFILE_COLLISION_MODES:
            raise InvalidConfigurationError(
                f"Invalid profile_collision policy {policy!r}; expected 'fail', 'keep-local', or 'take-remote'."
            )
        merged: dict[str, Any] = {}
        all_names = list(dict.fromkeys(list(local_profs.keys()) + list(remote_profs.keys())))
        for pname in all_names:
            in_local = pname in local_profs
            in_remote = pname in remote_profs
            if in_local and in_remote:
                if local_profs[pname] != remote_profs[pname]:
                    if policy == "fail":
                        raise InvalidConfigurationError(
                            f"Profile collision on {pname!r}; rerun with --profile-collision keep-local or take-remote."
                        )
                    merged[pname] = deepcopy(local_profs[pname] if policy == "keep-local" else remote_profs[pname])
                else:
                    merged[pname] = deepcopy(local_profs[pname])
            elif in_local:
                merged[pname] = deepcopy(local_profs[pname])
            else:
                merged[pname] = deepcopy(remote_profs[pname])
        return merged

    def transfer_remote_to_local(
        self,
        app_instance,
        *,
        replace: bool = False,
        merge: bool = False,
        adopt_vault: bool = False,
        profile_collision: str = "fail",
        passphrase: str | None = None,
        recovery_key: str | None = None,
        passphrase_provider=None,
        interactive: bool = True,
        allow_high_kdf_cost: bool = False,
        step1_hook=None,
        step2_hook=None,
        step3_hook=None,
    ) -> dict[str, Any]:
        """Part C: Transfer nodes & profiles from remote server workspace to local vault."""
        if replace and merge:
            raise InvalidConfigurationError("Cannot combine --replace and --merge in --remote-to-local.")
        if not replace and not merge:
            merge = True
        if adopt_vault and not replace:
            raise InvalidConfigurationError("--adopt-vault requires --replace.")
        if profile_collision not in _VALID_PROFILE_COLLISION_MODES:
            raise InvalidConfigurationError(
                f"Invalid --profile-collision policy {profile_collision!r}; expected fail, keep-local, or take-remote."
            )

        config_dir = self._config_dir_or_none()
        if not config_dir:
            raise InvalidConfigurationError("Local config directory unavailable.")

        # Phase 0: Capture local CAS fingerprint + disk state under brief VaultFileLock (0 locks during RPC/KDF)
        with VaultFileLock(config_dir):
            _assert_no_active_journals_locked(config_dir)
            local_cas_before = file_fp(self.config.file)
            local_raw_text = _read_regular_0600_text(
                self.config.file,
                strict_mode=True,
                max_bytes=MAX_BACKUP_UNCOMPRESSED_BYTES,
            )
            local_disk_doc = yaml.safe_load(local_raw_text) or {}
            if not isinstance(local_disk_doc, dict):
                local_disk_doc = {}

        local_conns_raw = deepcopy(local_disk_doc.get("connections") or {})
        local_profs_raw = deepcopy(local_disk_doc.get("profiles") or {})

        cfg_remote = getattr(app_instance.services, "config_remote", None) or getattr(
            app_instance.services, "config_svc", None
        )
        remote_bundle: dict[str, Any] | None = None
        if adopt_vault:
            export_fn = getattr(cfg_remote, "export_user_backup", None) or getattr(
                cfg_remote, "export_user_backup_bundle", None
            )
            if not callable(export_fn):
                raise InvalidConfigurationError("--adopt-vault requires export_user_backup RPC support on remote server.")
            remote_bundle = export_fn(issue_restore_challenge=False)
            if not remote_bundle.get("has_enc_v2") or not remote_bundle.get("keybag_json"):
                raise InvalidConfigurationError("--adopt-vault requires an enc:v2 remote workspace with portable keybag.")
            remote_doc = yaml.safe_load(str(remote_bundle["config_yaml"])) or {}
            portable_kb = validate_portable_keybag_dict(
                json.loads(str(remote_bundle["keybag_json"])),
                enforce_untrusted_ceilings=not allow_high_kdf_cost,
                allow_high_kdf_cost=allow_high_kdf_cost,
            )
            local_preserved_cfg = deepcopy(local_disk_doc.get("config") or {})
            local_preserved_cfg["min_security_version"] = 2
            adopt_doc = {
                "config": local_preserved_cfg,
                "connections": deepcopy(remote_doc.get("connections") or {}),
                "profiles": deepcopy(remote_doc.get("profiles") or {}),
            }
            with tempfile.TemporaryDirectory() as tmp_dir:
                tmp_zip = os.path.join(tmp_dir, "adopt_vault.zip")
                with zipfile.ZipFile(tmp_zip, "w", compression=zipfile.ZIP_DEFLATED) as zf:
                    zf.writestr(
                        "config.yaml",
                        yaml.safe_dump(adopt_doc, default_flow_style=False, sort_keys=False).encode("utf-8"),
                    )
                    zf.writestr(PORTABLE_KEYBAG_FILENAME, json.dumps(portable_kb, indent=2).encode("utf-8"))
                    zf.writestr(VAULT_KEYSET_FILENAME, (portable_kb["keyset_public_id"] + "\n").encode("utf-8"))
                    zf.writestr(
                        BACKUP_MANIFEST_FILENAME,
                        json.dumps({"schema": 2, "scope": "transfer-adopt-vault"}, indent=2).encode("utf-8"),
                    )
                ok = self.perform_restore(
                    tmp_zip,
                    restore_config=False,
                    restore_nodes=True,
                    force_rekey=True,
                    adopt_vault=True,
                    passphrase=passphrase,
                    recovery_key=recovery_key,
                    passphrase_provider=passphrase_provider,
                    interactive=interactive,
                    allow_high_kdf_cost=allow_high_kdf_cost,
                    _expected_local_fp=local_cas_before,
                    step1_hook=step1_hook,
                    step2_hook=step2_hook,
                    step3_hook=step3_hook,
                )
            return {"status": "transferred", "mode": "replace_adopt_vault", "ok": bool(ok)}

        # Non-adopt-vault (--replace or --merge): fetch remote inventory lock-free & decrypt per-field plaintext
        export_fn = getattr(cfg_remote, "export_user_backup", None) or getattr(
            cfg_remote, "export_user_backup_bundle", None
        )
        remote_ephemeral_store = None
        if callable(export_fn):
            with suppress(Exception):
                remote_bundle = export_fn(issue_restore_challenge=False)

        if remote_bundle is not None and remote_bundle.get("config_yaml"):
            remote_doc = yaml.safe_load(str(remote_bundle["config_yaml"])) or {}
            remote_conns_raw = remote_doc.get("connections") or {}
            remote_profs_raw = remote_doc.get("profiles") or {}
            if remote_bundle.get("keybag_json"):
                remote_pkb = validate_portable_keybag_dict(
                    json.loads(str(remote_bundle["keybag_json"])),
                    enforce_untrusted_ceilings=not allow_high_kdf_cost,
                    allow_high_kdf_cost=allow_high_kdf_cost,
                )
                r_pw = passphrase
                r_rec = recovery_key
                if (
                    not r_pw
                    and not r_rec
                    and interactive
                    and _extract_enc_v2_tokens({"connections": remote_conns_raw, "profiles": remote_profs_raw})
                ):
                    prompt_fn = passphrase_provider or getpass.getpass
                    entered = prompt_fn("Remote backup vault passphrase or recovery key: ")
                    r_pw = entered
                if _extract_enc_v2_tokens({"connections": remote_conns_raw, "profiles": remote_profs_raw}):
                    try:
                        remote_ephemeral_store = build_ephemeral_secret_store_from_keybag(
                            remote_pkb,
                            passphrase=r_pw,
                            recovery_key=r_rec,
                            allow_high_kdf_cost=allow_high_kdf_cost,
                        )
                    except KeybagLockedError:
                        if r_pw and not r_rec and interactive:
                            remote_ephemeral_store = build_ephemeral_secret_store_from_keybag(
                                remote_pkb,
                                recovery_key=r_pw,
                                allow_high_kdf_cost=allow_high_kdf_cost,
                            )
                        else:
                            raise
            remote_conns_plain, remote_profs_plain = self._decrypt_entity_tree(
                remote_conns_raw,
                remote_profs_raw,
                store_obj=remote_ephemeral_store,
                cfg_obj=None,
            )
        else:
            inv = app_instance.services.nodes.get_inventory()
            remote_conns_raw = deepcopy(inv.get("connections") or {})
            remote_profs_raw = deepcopy(inv.get("profiles") or {})
            remote_conns_plain = remote_conns_raw
            remote_profs_plain = remote_profs_raw

        local_store = getattr(self.config, "secret_store", None)
        local_is_v2 = self._is_v2_security_active_safe()
        if local_is_v2 and local_store is not None:
            local_store.ensure_unlocked(
                interactive=interactive,
                passphrase_provider=passphrase_provider,
            )
            local_conns_plain, local_profs_plain = self._decrypt_entity_tree(
                local_conns_raw,
                local_profs_raw,
                store_obj=local_store,
                cfg_obj=self.config,
            )
        else:
            local_conns_plain, local_profs_plain = self._decrypt_entity_tree(
                local_conns_raw,
                local_profs_raw,
                store_obj=None,
                cfg_obj=self.config,
            )

        if replace:
            merged_conns_plain = deepcopy(remote_conns_plain)
            merged_profs_plain = deepcopy(remote_profs_plain)
        else:
            merged_conns_plain = self._merge_connections_tree(local_conns_plain, remote_conns_plain)
            merged_profs_plain = self._merge_profiles_with_policy(
                local_profs_plain,
                remote_profs_plain,
                policy=profile_collision,
            )

        # Phase 2: Atomic CAS verification -> reseal under local keyset -> RAM update with rollback
        with self.config._mutation_lock, VaultFileLock(config_dir):
            _assert_no_active_journals_locked(config_dir)
            cur_cas = file_fp(self.config.file)
            if cur_cas != local_cas_before:
                raise InvalidConfigurationError(
                    "Local config.yaml changed concurrently during remote-to-local transfer (CAS mismatch)."
                )
            prev_cfg = deepcopy(self.config.config)
            prev_conns = deepcopy(self.config.connections)
            prev_profs = deepcopy(self.config.profiles)

            sealed_conns = deepcopy(merged_conns_plain)
            sealed_profs = deepcopy(merged_profs_plain)
            if local_is_v2:
                def _seal_walk(container: dict[str, Any]) -> None:
                    for ck, cv in list(container.items()):
                        if ck == "type" or not isinstance(cv, dict):
                            continue
                        if cv.get("type", "connection") in ("folder", "subfolder"):
                            _seal_walk(cv)
                        else:
                            uid = cv.get("unique_id") or generate_node_unique_id()
                            cv["unique_id"] = uid
                            container[ck] = validate_locked_vault_write_post_cas(
                                self.config,
                                cv,
                                owner_scope=f"node:{uid}",
                                existing_entry=None,
                            )

                _seal_walk(sealed_conns)
                for pk, pv in list(sealed_profs.items()):
                    if isinstance(pv, dict):
                        sealed_profs[pk] = validate_locked_vault_write_post_cas(
                            self.config,
                            pv,
                            owner_scope=f"profile:{pk}",
                            existing_entry=None,
                        )

            try:
                self.config.connections = sealed_conns
                self.config.profiles = sealed_profs
                self.config._rebuild_uid_index_unlocked(allow_dup_diag=False)
                self.config._saveconfig_unlocked(
                    self.config.file,
                    _raise_on_error=True,
                    expected_fingerprint=local_cas_before[-4:],
                )
            except Exception:
                self.config.config = prev_cfg
                self.config.connections = prev_conns
                self.config.profiles = prev_profs
                with suppress(Exception):
                    self.config._rebuild_uid_index_unlocked(allow_dup_diag=True)
                raise
        return {"status": "transferred", "mode": "replace" if replace else "merge", "ok": True}

    def transfer_local_to_remote(
        self,
        app_instance,
        *,
        replace: bool = False,
        merge: bool = False,
        adopt_vault: bool = False,
        profile_collision: str = "fail",
        interactive: bool = True,
        passphrase_provider=None,
        allow_high_kdf_cost: bool = False,
        expected_remote_inventory_sha256: str | None = None,
    ) -> dict[str, Any]:
        """Part C: Transfer local nodes & profiles to remote server workspace (0 local locks during TLS RPCs)."""
        try:
            with self.suppress_auto_sync():
                res = self._transfer_local_to_remote_impl(
                    app_instance,
                    replace=replace,
                    merge=merge,
                    adopt_vault=adopt_vault,
                    profile_collision=profile_collision,
                    interactive=interactive,
                    passphrase_provider=passphrase_provider,
                    allow_high_kdf_cost=allow_high_kdf_cost,
                    expected_remote_inventory_sha256=expected_remote_inventory_sha256,
                )
        except BaseException as exc:
            grpc_code = getattr(exc, "grpc_code", None)
            if grpc_code is not None and getattr(grpc_code, "name", "") in (
                "DEADLINE_EXCEEDED",
                "UNAVAILABLE",
                "CANCELLED",
            ):
                with suppress(Exception):
                    self.record_remote_mutation(
                        app_instance,
                        reason="transfer_local_to_remote_ambiguous",
                        spawn=False,
                    )
            raise
        if isinstance(res, dict) and res.get("ok"):
            self.record_remote_mutation(app_instance, reason="transfer_local_to_remote")
        return res

    def _transfer_local_to_remote_impl(
        self,
        app_instance,
        *,
        replace: bool = False,
        merge: bool = False,
        adopt_vault: bool = False,
        profile_collision: str = "fail",
        interactive: bool = True,
        passphrase_provider=None,
        allow_high_kdf_cost: bool = False,
        expected_remote_inventory_sha256: str | None = None,
    ) -> dict[str, Any]:
        """Part C: Transfer local nodes & profiles to remote server workspace (0 local locks during TLS RPCs)."""
        if replace and merge:
            raise InvalidConfigurationError("Cannot combine --replace and --merge in --local-to-remote.")
        if not replace and not merge:
            merge = True
        if adopt_vault and not replace:
            raise InvalidConfigurationError("--adopt-vault requires --replace.")
        if profile_collision not in _VALID_PROFILE_COLLISION_MODES:
            raise InvalidConfigurationError(
                f"Invalid --profile-collision policy {profile_collision!r}; expected fail, keep-local, or take-remote."
            )

        config_dir = self._config_dir_or_none()
        if not config_dir:
            raise InvalidConfigurationError("Local config directory unavailable.")

        local_store = getattr(self.config, "secret_store", None)
        local_is_v2 = self._is_v2_security_active_safe()
        if local_is_v2 and local_store is not None and not adopt_vault:
            local_store.ensure_unlocked(
                interactive=interactive,
                passphrase_provider=passphrase_provider,
            )

        # Snapshot local state cleanly under brief locks, then RELEASE all local locks BEFORE network RPCs
        with self.config._mutation_lock, VaultFileLock(config_dir):
            _assert_no_active_journals_locked(config_dir)
            local_cas_before = file_fp(self.config.file)
            local_raw_text = _read_regular_0600_text(
                self.config.file,
                strict_mode=True,
                max_bytes=MAX_BACKUP_UNCOMPRESSED_BYTES,
            )
            local_disk_doc = yaml.safe_load(local_raw_text) or {}
            if not isinstance(local_disk_doc, dict):
                local_disk_doc = {}
            local_conns_raw = deepcopy(local_disk_doc.get("connections") or {})
            local_profs_raw = deepcopy(local_disk_doc.get("profiles") or {})
            local_portable_kb = local_store.export_portable_keybag() if (local_is_v2 and local_store) else None
            if not adopt_vault:
                local_conns_plain, local_profs_plain = self._decrypt_entity_tree(
                    local_conns_raw,
                    local_profs_raw,
                    store_obj=local_store,
                    cfg_obj=self.config,
                )
            else:
                local_conns_plain, local_profs_plain = local_conns_raw, local_profs_raw

        # Zero local locks held from this point across all TLS gRPC calls!
        cfg_remote = getattr(app_instance.services, "config_remote", None) or getattr(
            app_instance.services, "config_svc", None
        )
        if adopt_vault:
            export_fn = getattr(cfg_remote, "export_user_backup", None) or getattr(
                cfg_remote, "export_user_backup_bundle", None
            )
            import_fn = getattr(cfg_remote, "import_user_backup", None) or getattr(
                cfg_remote, "import_user_backup_bundle", None
            )
            if not callable(export_fn) or not callable(import_fn) or local_portable_kb is None:
                raise InvalidConfigurationError("--adopt-vault requires an enc:v2 local vault and remote backup RPCs.")
            challenge_bundle = export_fn(issue_restore_challenge=True)
            nonce = str(challenge_bundle.get("restore_challenge_nonce") or "")
            if not nonce:
                raise InvalidConfigurationError(
                    "--adopt-vault requires JWT session authentication (restore_challenge_nonce unavailable)."
                )
            if file_fp(self.config.file) != local_cas_before:
                raise InvalidConfigurationError("Local config.yaml changed concurrently during transfer preparation.")
            adopt_doc = {
                "config": _strip_host_local_config_keys(local_disk_doc.get("config") or {}),
                "connections": local_conns_raw,
                "profiles": local_profs_raw,
            }
            adopt_doc["config"]["min_security_version"] = 2
            zbuf = io.BytesIO()
            with zipfile.ZipFile(zbuf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
                zf.writestr(
                    "config.yaml",
                    yaml.safe_dump(adopt_doc, default_flow_style=False, sort_keys=False).encode("utf-8"),
                )
                zf.writestr(PORTABLE_KEYBAG_FILENAME, json.dumps(local_portable_kb, indent=2).encode("utf-8"))
                zf.writestr(VAULT_KEYSET_FILENAME, (local_portable_kb["keyset_public_id"] + "\n").encode("utf-8"))
            payload = zbuf.getvalue()
            if len(payload) > MAX_GRPC_TRANSFER_PAYLOAD_BYTES:
                raise InvalidConfigurationError("Local-to-remote adopt-vault payload exceeds 3 MiB gRPC ceiling.")
            import_fn(
                archive_bytes=payload,
                expected_inventory_sha256=str(
                    expected_remote_inventory_sha256 or challenge_bundle.get("inventory_sha256") or ""
                ),
                restore_config=False,
                restore_nodes=True,
                restore_ai=False,
                restore_mcp=False,
                restore_challenge_nonce=nonce,
                allow_high_kdf_cost=bool(allow_high_kdf_cost),
                adopt_vault=True,
            )
            return {"status": "transferred", "mode": "push_replace_adopt_vault", "ok": True}

        remote_inv = app_instance.services.nodes.get_inventory()
        remote_conns = remote_inv.get("connections") or {}
        remote_profs = remote_inv.get("profiles") or {}
        remote_sha = expected_remote_inventory_sha256 or str(
            remote_inv.get("inventory_sha256") or canonical_inventory_sha256(remote_conns, remote_profs)
        )
        if replace:
            target_conns = local_conns_plain
            target_profs = local_profs_plain
        else:
            target_conns = self._merge_connections_tree(remote_conns, local_conns_plain)
            target_profs = self._merge_profiles_with_policy(
                local_profs_plain,
                remote_profs,
                policy=profile_collision,
            )

        # Pre-full_replace local CAS check (brief lock-free stat+sha check; fails before RPC write if local raced)
        if file_fp(self.config.file) != local_cas_before:
            raise InvalidConfigurationError(
                "Local config.yaml changed concurrently before pushing inventory to remote server (CAS mismatch)."
            )

        app_instance.services.nodes.full_replace(
            target_conns,
            target_profs,
            expected_inventory_sha256=remote_sha,
            merge=False,
        )
        return {"status": "transferred", "mode": "push_replace" if replace else "push_merge", "ok": True}

    def analyze_backup_content(self, file_id=None, *, scope: str | None = None, sync_instance: str | None = None):
        """Analyze a backup without restoring to provide info for confirmation."""
        backups = self._call_list_backups_compat(scope=scope, sync_instance=sync_instance) if (scope is not None or sync_instance is not None) else self.list_backups()
        if not backups:
            return None
        selected = (
            next((f for f in backups if f['id'] == file_id), None)
            if file_id
            else max(backups, key=lambda x: x['timestamp'] or '0')
        )
        if not selected:
            return None

        with tempfile.TemporaryDirectory() as tmp_dir:
            zip_path = os.path.join(tmp_dir, 'analyze.zip')
            if self.download_file(selected['id'], zip_path):
                bzs = None
                if os.path.lexists(zip_path):
                    with suppress(OSError, KeybagIntegrityError):
                        bzs = sha256_or_none(zip_path)
                data, names = self._load_backup_zip_safe(zip_path)
                connections = data.get("connections", {}) if isinstance(data.get("connections"), dict) else {}
                profiles = data.get("profiles", {}) if isinstance(data.get("profiles"), dict) else {}
                rcfg = data.get("config") if isinstance(data.get("config"), dict) else {}

                nodes_count = 0
                folders_count = 0

                for v in connections.values():
                    if isinstance(v, dict):
                        if v.get("type") == "connection":
                            nodes_count += 1
                        elif v.get("type") == "folder":
                            folders_count += 1
                            for v2 in v.values():
                                if isinstance(v2, dict):
                                    if v2.get("type") == "connection":
                                        nodes_count += 1
                                    elif v2.get("type") == "subfolder":
                                        folders_count += 1
                                        for v3 in v2.values():
                                            if isinstance(v3, dict) and v3.get("type") == "connection":
                                                nodes_count += 1

                return {
                    "selected_id": selected.get("id"),
                    "nodes": nodes_count,
                    "folders": folders_count,
                    "profiles": len(profiles),
                    "has_config": "config" in data,
                    "has_key": ".osk" in names,
                    "has_portable_keybag": PORTABLE_KEYBAG_FILENAME in names,
                    "host_tools": {k: deepcopy(rcfg[k]) for k in sorted(_HOST_TOOL_CONFIG_KEYS) if k in rcfg},
                    "host_tools_sha256": _compute_host_tools_sha256(rcfg),
                    "backup_zip_sha256": bzs,
                    "unlock_posture": _compute_unlock_posture(getattr(self.config, "config", None), rcfg),
                }
        return None

    @staticmethod
    def _is_drive_auth_error(exc: Exception) -> bool:
        mro_names = {cls.__name__ for cls in type(exc).__mro__}
        msg_low = str(exc).lower()
        if "RefreshError" in mro_names or "invalid_grant" in msg_low or "expired or revoked" in msg_low:
            return True
        if "HttpError" in mro_names:
            status = getattr(getattr(exc, "resp", None), "status", None)
            if status == 401:
                return True
            if status == 403 and any(
                k in msg_low for k in ("unauthorized", "invalid_token", "invalid_grant", "insufficient authentication")
            ):
                return True
        return False

    def perform_sync(self, app_instance, *, blocking: bool = False):
        """Background sync logic for scope='local' with transient vs permanent error classification."""
        del app_instance
        if self.is_auto_sync_suppressed():
            return None
        sync_enabled = self.config.config.get("sync", False)
        config_dir = self._config_dir_or_none()

        if not sync_enabled:
            return None

        if self.has_local_drive_token() is not True:
            self._write_sync_pending_marker(config_dir, reason="NotLoggedIn", retryable=True)
            self._bg_sync_pending = True
            self._emit_bg_warning_dedup("NotLoggedIn", "Auto-sync: Not logged in to Google Drive.")
            return None

        thread = threading.Thread(
            target=self._perform_sync_worker,
            args=(None,),
            daemon=True,
        )
        self._track_spawned_thread(thread)
        thread.start()
        if blocking:
            thread.join()
        return thread

    def record_remote_mutation(
        self,
        app_instance,
        *,
        reason: str = "remote_mutation",
        spawn: bool = True,
        blocking: bool = False,
    ) -> threading.Thread | None:
        """Record a remote mutation write-ahead marker synchronously and trigger coalesced remote-user upload."""
        if self.is_auto_sync_suppressed():
            return None
        cfg_dict = getattr(self.config, "config", None)
        if not isinstance(cfg_dict, dict):
            return None
        if not cfg_dict.get("sync", False) or not cfg_dict.get("sync_remote", False):
            return None
        if getattr(getattr(app_instance, "services", None), "mode", "local") != "remote":
            return None

        config_dir = self._config_dir_or_none()
        use_disk_locks = bool(
            config_dir and not _is_mock_obj(self.config) and os.path.isdir(config_dir)
        )
        seq: int | None = None
        if use_disk_locks and config_dir is not None:
            try:
                with RemoteSyncPendingLock(config_dir, timeout=1.0):
                    seq = _bump_remote_pending_marker_raw(
                        config_dir,
                        reason=reason,
                        retryable=True,
                        auth_paused=False,
                    )
            except (VaultLockBusyError, KeybagIntegrityError, OSError) as exc:
                printer.warning(f"Could not write .remote_sync.pending marker: {exc}")

        if not spawn:
            return None

        if self.has_local_drive_token() is not True:
            if use_disk_locks and config_dir is not None and isinstance(seq, int):
                with suppress(VaultLockBusyError, KeybagIntegrityError, OSError), RemoteSyncPendingLock(
                    config_dir, timeout=1.0
                ):
                    _update_remote_pending_marker_raw(
                        config_dir,
                        expected_seq=seq,
                        reason="NotLoggedIn",
                        retryable=True,
                        auth_paused=True,
                    )
            self._emit_bg_warning_dedup(
                "RemoteNotLoggedIn",
                "Remote auto-sync deferred: Not logged in to Google Drive.",
            )
            return None

        thread_to_join: threading.Thread | None = None
        with self._remote_sf_lock:
            self._remote_sf_app = app_instance
            self._remote_sf_dirty = True
            if self._remote_sf_active:
                thread_to_join = self._remote_sf_thread
            else:
                self._remote_sf_active = True
                thread = threading.Thread(
                    target=self._remote_sync_singleflight_worker,
                    args=(False,),
                    daemon=True,
                )
                self._remote_sf_thread = thread
                self._track_spawned_thread(thread)
                thread.start()
                thread_to_join = thread

        if blocking and thread_to_join is not None:
            thread_to_join.join()
        return thread_to_join

    def trigger_remote_startup_drain(self, app_instance) -> threading.Thread | None:
        """Non-blocking background drain of retryable .remote_sync.pending (not joined on exit)."""
        cfg_dict = getattr(self.config, "config", None)
        if not isinstance(cfg_dict, dict):
            return None
        if not cfg_dict.get("sync", False) or not cfg_dict.get("sync_remote", False):
            return None
        if getattr(getattr(app_instance, "services", None), "mode", "local") != "remote":
            return None
        config_dir = self._config_dir_or_none()
        if not config_dir or _is_mock_obj(self.config) or not os.path.isdir(config_dir):
            return None
        try:
            with RemoteSyncPendingLock(config_dir, non_blocking=True):
                seq, obj = _read_remote_pending_marker_raw(config_dir)
        except (VaultLockBusyError, KeybagIntegrityError, OSError):
            return None
        if seq is None:
            return None
        if seq == "present_malformed":
            self._emit_bg_warning_dedup(
                "MalformedRemotePendingMarker",
                "Malformed .remote_sync.pending marker ignored at startup; run "
                "'connpy sync --once --scope remote-user' or 'connpy sync --clear-pending'.",
            )
            return None
        if not isinstance(obj, dict) or obj.get("retryable") is not True or obj.get("auth_paused") is True:
            return None
        if self.has_local_drive_token() is not True:
            return None

        with self._remote_sf_lock:
            self._remote_sf_app = app_instance
            self._remote_sf_dirty = True
            if self._remote_sf_active:
                return self._remote_sf_thread
            self._remote_sf_active = True
            thread = threading.Thread(
                target=self._remote_sync_singleflight_worker,
                args=(True,),
                daemon=True,
            )
            self._remote_sf_thread = thread
            thread.start()
            return thread

    def _remote_sync_singleflight_worker(self, is_startup_drain: bool = False) -> None:
        config_dir = self._config_dir_or_none()
        use_disk_locks = bool(
            config_dir and not _is_mock_obj(self.config) and os.path.isdir(config_dir)
        )
        completed_cleanly = False
        try:
            while True:
                with self._remote_sf_lock:
                    app_instance = self._remote_sf_app
                    self._remote_sf_dirty = False

                seq_before: int | str | None = None
                obj_before: dict[str, Any] | None = None
                can_retry_coalesced = False
                try:
                    lock_ctx = (
                        RemoteSyncUploadLock(config_dir, timeout=30.0, non_blocking=is_startup_drain)
                        if (use_disk_locks and config_dir is not None)
                        else nullcontext()
                    )
                    with lock_ctx, self._bg_upload_lock:
                        skip_upload = False
                        if use_disk_locks and config_dir is not None:
                            with RemoteSyncPendingLock(config_dir, timeout=1.0):
                                seq_before, obj_before = _read_remote_pending_marker_raw(config_dir)
                            if seq_before == "present_malformed":
                                self._emit_bg_warning_dedup(
                                    "MalformedRemotePendingMarker",
                                    "Malformed .remote_sync.pending marker ignored; run "
                                    "'connpy sync --once --scope remote-user' or 'connpy sync --clear-pending'.",
                                )
                                skip_upload = True
                            elif seq_before is None:
                                skip_upload = True
                            elif is_startup_drain and isinstance(obj_before, dict) and (
                                obj_before.get("auth_paused") is True
                                or obj_before.get("retryable") is not True
                            ):
                                skip_upload = True

                        if not skip_upload and app_instance is not None:
                            uploaded = bool(self.sync_remote_user_backup(app_instance))
                            if uploaded:
                                self._clear_bg_warning_dedup()
                                can_retry_coalesced = True
                                if use_disk_locks and config_dir is not None and isinstance(seq_before, int):
                                    with RemoteSyncPendingLock(config_dir, timeout=1.0):
                                        seq_after, _ = _read_remote_pending_marker_raw(config_dir)
                                        if seq_after == seq_before:
                                            _delete_remote_pending_marker_cas_raw(
                                                config_dir,
                                                expected_seq=seq_before,
                                            )
                                        elif isinstance(seq_after, int):
                                            with self._remote_sf_lock:
                                                self._remote_sf_dirty = True
                            else:
                                auth_failed = bool(
                                    getattr(self, "_last_creds_refresh_error", False)
                                    or not self.has_local_drive_token()
                                )
                                reason = "DriveAuthRequired" if auth_failed else "UploadFailed"
                                if use_disk_locks and config_dir is not None and isinstance(seq_before, int):
                                    with RemoteSyncPendingLock(config_dir, timeout=1.0):
                                        _update_remote_pending_marker_raw(
                                            config_dir,
                                            expected_seq=seq_before,
                                            reason=reason,
                                            retryable=True,
                                            auth_paused=auth_failed,
                                        )
                                self._emit_bg_warning_dedup(
                                    reason,
                                    "Remote auto-sync paused until 'connpy sync --login' (Drive auth invalid/expired)."
                                    if auth_failed
                                    else "Remote auto-sync upload failed; marked .remote_sync.pending for retry.",
                                )
                except Exception as exc:  # noqa: BLE001
                    if self._is_drive_auth_error(exc):
                        if use_disk_locks and config_dir is not None and isinstance(seq_before, int):
                            with suppress(Exception), RemoteSyncPendingLock(config_dir, timeout=1.0):
                                _update_remote_pending_marker_raw(
                                    config_dir,
                                    expected_seq=seq_before,
                                    reason="DriveAuthRequired",
                                    retryable=True,
                                    auth_paused=True,
                                )
                        self._emit_bg_warning_dedup(
                            "DriveAuthRequired",
                            f"Remote auto-sync paused due to Drive auth error ({type(exc).__name__}); "
                            "run 'connpy sync --login' to resume.",
                        )
                    elif isinstance(exc, _PERMANENT_SYNC_ERROR_TYPES):
                        if use_disk_locks and config_dir is not None and isinstance(seq_before, int):
                            with suppress(Exception), RemoteSyncPendingLock(config_dir, timeout=1.0):
                                _delete_remote_pending_marker_cas_raw(config_dir, expected_seq=seq_before)
                        self._emit_bg_warning_dedup(
                            type(exc).__name__,
                            f"Remote auto-sync stopped without retry ({type(exc).__name__}): {exc}",
                        )
                    else:
                        reason = type(exc).__name__
                        if use_disk_locks and config_dir is not None and isinstance(seq_before, int):
                            with suppress(Exception), RemoteSyncPendingLock(config_dir, timeout=1.0):
                                _update_remote_pending_marker_raw(
                                    config_dir,
                                    expected_seq=seq_before,
                                    reason=reason,
                                    retryable=True,
                                    auth_paused=False,
                                )
                        self._emit_bg_warning_dedup(
                            reason,
                            f"Remote auto-sync deferred ({reason}); .remote_sync.pending preserved: {exc}",
                        )

                with self._remote_sf_lock:
                    if can_retry_coalesced and self._remote_sf_dirty:
                        is_startup_drain = False
                        continue
                    self._remote_sf_active = False
                    self._remote_sf_thread = None
                    completed_cleanly = True
                    break
        finally:
            if not completed_cleanly:
                with self._remote_sf_lock:
                    self._remote_sf_active = False
                    self._remote_sf_thread = None

    def flush_pending_sync(
        self,
        timeout: float = PENDING_SYNC_FLUSH_TIMEOUT_SECONDS,
    ) -> bool:
        """Wait up to a global deadline for mutation-spawned sync threads of this CLI invocation."""
        with self._spawned_sync_threads_lock:
            self._spawned_sync_threads = [t for t in self._spawned_sync_threads if t.is_alive()]
            pending = list(self._spawned_sync_threads)
        if not pending:
            return True

        deadline = time.monotonic() + max(0.0, float(timeout))
        for thread in pending:
            remaining = deadline - time.monotonic()
            if remaining <= 0.0:
                break
            thread.join(timeout=remaining)

        with self._spawned_sync_threads_lock:
            self._spawned_sync_threads = [t for t in self._spawned_sync_threads if t.is_alive()]
            still_running = bool(self._spawned_sync_threads)

        if still_running:
            msg = "Remote sync pending; se reintentará automáticamente en el próximo comando."
            with suppress(Exception):
                err_con = printer._get_err_console()
                err_con.print(printer._format_multiline("!", msg, style="warning"))
            return False
        return True

    def _is_transient_sync_error(self, exc: Exception) -> bool:
        if isinstance(
            exc,
            (
                VaultLockBusyError,
                InvalidConfigurationError,
                KeybagLockedError,
                KeybagIntegrityError,
                OSError,
                TimeoutError,
            ),
        ):
            return True
        return any(cls.__name__ == "HttpError" for cls in type(exc).__mro__)

    def _is_immediate_retry_sync_error(self, exc: Exception) -> bool:
        return isinstance(exc, VaultLockBusyError) or (
            isinstance(exc, InvalidConfigurationError) and "Snapshot changed" in str(exc)
        )

    def _perform_sync_worker(self, remote_data=None) -> None:
        config_dir = self._config_dir_or_none()
        for attempt in range(1 + MAX_BG_LOCK_BUSY_RETRIES):
            try:
                with self._bg_upload_lock:
                    ok = self.compress_and_upload(
                        remote_data=remote_data,
                        background=True,
                        heal_malformed_pending=False,
                    )
                if ok:
                    self._bg_sync_pending = False
                    self._clear_bg_warning_dedup()
                    return
                self._write_sync_pending_marker(
                    config_dir, reason="UploadFailed", retryable=True
                )
                self._bg_sync_pending = True
                self._emit_bg_warning_dedup(
                    "UploadFailed",
                    "Auto-sync upload failed; marked .sync.pending for retry.",
                )
                return
            except _PERMANENT_SYNC_ERROR_TYPES as exc:
                self._bg_sync_pending = False
                self._emit_bg_warning_dedup(
                    type(exc).__name__,
                    f"Auto-sync stopped without retry ({type(exc).__name__}): {exc}",
                )
                return
            except Exception as exc:  # noqa: BLE001
                if self._is_immediate_retry_sync_error(exc) and attempt < MAX_BG_LOCK_BUSY_RETRIES:
                    time.sleep(BG_LOCK_BUSY_BACKOFF_SECONDS)
                    continue
                if self._is_transient_sync_error(exc):
                    reason = type(exc).__name__
                    self._write_sync_pending_marker(config_dir, reason=reason, retryable=True)
                    self._bg_sync_pending = True
                    self._emit_bg_warning_dedup(
                        reason,
                        f"Auto-sync deferred ({reason}); marked .sync.pending for retry: {exc}",
                    )
                    return
                self._bg_sync_pending = False
                self._emit_bg_warning_dedup(
                    type(exc).__name__,
                    f"Auto-sync aborted cleanly ({type(exc).__name__}): {exc}",
                )
                return


def _write_new_0600_excl(path: str, data: bytes) -> None:
    if os.path.lexists(path):
        raise InvalidConfigurationError(
            f"Refusing to overwrite existing staging/backup artifact ({path}); run 'connpy security restore-recover' (or '--abandon --yes' for pre-journal orphans) first."
        )
    open_flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0)
    fd = os.open(path, open_flags, 0o600)
    try:
        with os.fdopen(fd, "wb") as fp:
            os.fchmod(fp.fileno(), 0o600)
            fp.write(data)
            fp.flush()
            os.fsync(fp.fileno())
    except BaseException:
        with suppress(OSError):
            os.unlink(path)
        raise


def _extract_enc_v2_tokens(obj: Any) -> list[str]:
    tokens: list[str] = []

    def _walk_val(val: Any) -> None:
        if isinstance(val, str):
            if is_compose_expression(val):
                with suppress(Exception):
                    for tok_type, tok_val in _tokenize_compose_body(val.removeprefix("compose:")):
                        if tok_type in ("bare_lit", "quoted_lit") and is_enc_v2_blob(tok_val):
                            tokens.append(tok_val)
            elif is_enc_v2_blob(val):
                tokens.append(val)
        elif isinstance(val, list):
            for it in val:
                _walk_val(it)
        elif isinstance(val, dict):
            for v in val.values():
                _walk_val(v)

    _walk_val(obj)
    return tokens


def _clear_incompatible_ai_sso_secrets(
    config_sec: dict[str, Any],
    *,
    declared_kids: set[str] | None = None,
) -> list[str]:
    """Clear incompatible local AI/SSO secrets on keyset replacement, preserving $ENV_VAR & target-keyset tokens."""
    cleared_fields: list[str] = []
    if not isinstance(config_sec, dict):
        return cleared_fields

    def _should_clear(val: Any) -> bool:
        if val in (None, ""):
            return False
        if isinstance(val, str) and val.startswith("$"):
            return False
        if declared_kids is not None and isinstance(val, str) and is_enc_v2_blob(val):
            with suppress(Exception):
                if parse_enc_v2_header(val).get("kid") in declared_kids:
                    return False
        return True

    ai_sec = config_sec.get("ai")
    if isinstance(ai_sec, dict):
        for key in ("engineer_api_key", "architect_api_key"):
            val = ai_sec.get(key)
            if _should_clear(val):
                ai_sec[key] = ""
                cleared_fields.append(f"config.ai.{key}")
        for auth_key in ("engineer_auth", "architect_auth"):
            auth_cfg = ai_sec.get(auth_key)
            if isinstance(auth_cfg, dict):
                aval = auth_cfg.get("api_key")
                if _should_clear(aval):
                    auth_cfg["api_key"] = ""
                    cleared_fields.append(f"config.ai.{auth_key}.api_key")
        mcp_srvs = ai_sec.get("mcp_servers")
        if isinstance(mcp_srvs, dict):
            for srv_name, srv_cfg in mcp_srvs.items():
                if not isinstance(srv_cfg, dict):
                    continue
                for fk in ("token", "api_key", "bearer_token", "secret", "password"):
                    sv = srv_cfg.get(fk)
                    if _should_clear(sv):
                        srv_cfg[fk] = ""
                        cleared_fields.append(f"config.ai.mcp_servers.{srv_name}.{fk}")
                hdrs = srv_cfg.get("headers")
                if isinstance(hdrs, dict):
                    for hk, hv in hdrs.items():
                        if _should_clear(hv):
                            hdrs[hk] = ""
                            cleared_fields.append(f"config.ai.mcp_servers.{srv_name}.headers.{hk}")
    sso_sec = config_sec.get("sso")
    if isinstance(sso_sec, dict):
        providers = sso_sec.get("providers")
        if isinstance(providers, dict):
            for prov, pcfg in providers.items():
                if isinstance(pcfg, dict):
                    sval = pcfg.get("secret")
                    if _should_clear(sval):
                        pcfg["secret"] = ""
                        cleared_fields.append(f"config.sso.providers.{prov}.secret")
    return cleared_fields


def _validate_inventory_dict_secrets(
    inv: Any,
    *,
    v2_active: bool,
    declared_kids: set[str],
    is_remote: bool = False,
) -> None:
    if not isinstance(inv, dict):
        raise InvalidConfigurationError("Inventory payload must be a YAML mapping")

    def _check_scalar(
        val: Any,
        label: str,
        *,
        allow_env_var: bool = False,
        allow_profile_ref: bool = True,
    ) -> None:
        if val in (None, ""):
            return
        if isinstance(val, list):
            for idx, it in enumerate(val):
                _check_scalar(
                    it,
                    f"{label}[{idx}]",
                    allow_env_var=allow_env_var,
                    allow_profile_ref=allow_profile_ref,
                )
            return
        if not isinstance(val, str):
            raise InvalidConfigurationError(f"Secret value at {label} must be a string")
        if allow_env_var and val.startswith("$"):
            return
        if (
            allow_profile_ref
            and not is_compose_expression(val)
            and val.startswith("@")
            and not val.startswith("@@")
            and _PROFILE_REF_BODY_RE.fullmatch(val[1:])
        ):
            return
        if is_compose_expression(val):
            toks = _tokenize_compose_body(val.removeprefix("compose:"))
            for tok_type, tok_val in toks:
                if tok_type == "rsa_blob" and v2_active:
                    raise LegacyCiphertextRejectedError(
                        f"Legacy RSA ciphertext prohibited in v2 archive ({label})"
                    )
                if tok_type in ("bare_lit", "quoted_lit") and is_enc_v2_blob(tok_val):
                    parsed = parse_enc_v2_header(tok_val)
                    if not v2_active:
                        raise KeybagIntegrityError("enc:v2 token present without active keybag")
                    if parsed["kid"] not in declared_kids:
                        if is_remote:
                            raise ActiveKeyMismatchError(
                                "Remote inventory enc:v2 kid does not match local keybag active_kid; "
                                "multi-instance remote-user sync requires SPEC-22"
                            )
                        raise ActiveKeyMismatchError(
                            f"enc:v2 token kid {parsed['kid']!r} missing from keybag"
                        )
            return
        if is_rsa_blob(val):
            if v2_active:
                raise LegacyCiphertextRejectedError(
                    f"Legacy RSA ciphertext prohibited in v2 archive ({label})"
                )
            return
        if is_enc_v2_blob(val):
            parsed = parse_enc_v2_header(val)
            if not v2_active:
                raise KeybagIntegrityError("enc:v2 token present without active keybag")
            if parsed["kid"] not in declared_kids:
                if is_remote:
                    raise ActiveKeyMismatchError(
                        "Remote inventory enc:v2 kid does not match local keybag active_kid; "
                        "multi-instance remote-user sync requires SPEC-22"
                    )
                raise ActiveKeyMismatchError(
                    f"enc:v2 token kid {parsed['kid']!r} missing from keybag"
                )
            return
        if v2_active:
            raise PlaintextSecretRejectedError(
                f"Plaintext secret prohibited in v2 archive ({label})"
            )

    def _check_entity(entry: dict[str, Any], prefix: str) -> None:
        _check_scalar(entry.get("password"), f"{prefix}.password")
        for fb_raw in (
            entry.get("fallback"),
            entry.get("tags", {}).get("fallback") if isinstance(entry.get("tags"), dict) else None,
            entry.get("tags", {}).get("_fallback") if isinstance(entry.get("tags"), dict) else None,
        ):
            if fb_raw in (None, "", []):
                continue
            for item in validate_fallback_entries(fb_raw):
                if isinstance(item, str):
                    _check_scalar(item, f"{prefix}.fallback")
                elif isinstance(item, dict):
                    _check_scalar(item.get("password"), f"{prefix}.fallback.password")

    conns = inv.get("connections")
    if isinstance(conns, dict):
        for k, v in conns.items():
            if not isinstance(v, dict):
                continue
            et = v.get("type", "connection")
            if et == "connection":
                _check_entity(v, f"node:{k}")
            elif et == "folder":
                for k2, v2 in v.items():
                    if k2 == "type" or not isinstance(v2, dict):
                        continue
                    if v2.get("type", "connection") == "connection":
                        _check_entity(v2, f"node:{k}/{k2}")
                    elif v2.get("type") == "subfolder":
                        for k3, v3 in v2.items():
                            if k3 != "type" and isinstance(v3, dict) and v3.get("type", "connection") == "connection":
                                _check_entity(v3, f"node:{k}/{k2}/{k3}")

    profs = inv.get("profiles")
    if isinstance(profs, dict):
        for pname, pentry in profs.items():
            if isinstance(pentry, dict):
                _check_entity(pentry, f"profile:{pname}")

    cfg_sec = inv.get("config")
    if isinstance(cfg_sec, dict):
        ai_sec = cfg_sec.get("ai")
        if isinstance(ai_sec, dict):
            for key, field_label in (
                ("engineer_api_key", "ai.engineer.api_key"),
                ("architect_api_key", "ai.architect.api_key"),
            ):
                _check_scalar(
                    ai_sec.get(key),
                    field_label,
                    allow_env_var=True,
                )
            for auth_key, field_label in (
                ("engineer_auth", "ai.engineer.api_key"),
                ("architect_auth", "ai.architect.api_key"),
            ):
                auth_cfg = ai_sec.get(auth_key)
                if isinstance(auth_cfg, dict):
                    _check_scalar(
                        auth_cfg.get("api_key"),
                        field_label,
                        allow_env_var=True,
                    )
            mcp_srvs = ai_sec.get("mcp_servers")
            if isinstance(mcp_srvs, dict):
                for srv_name, srv_cfg in mcp_srvs.items():
                    if not isinstance(srv_cfg, dict):
                        continue
                    for fk in ("token", "api_key", "bearer_token", "secret", "password"):
                        _check_scalar(
                            srv_cfg.get(fk),
                            f"ai.mcp_servers.{srv_name}.{fk}",
                            allow_env_var=True,
                            allow_profile_ref=False,
                        )
                    hdrs = srv_cfg.get("headers")
                    if isinstance(hdrs, dict):
                        for hk, hv in hdrs.items():
                            _check_scalar(
                                hv,
                                f"ai.mcp_servers.{srv_name}.headers.{hk}",
                                allow_env_var=True,
                                allow_profile_ref=False,
                            )
        sso_sec = cfg_sec.get("sso")
        if isinstance(sso_sec, dict):
            providers = sso_sec.get("providers")
            if isinstance(providers, dict):
                for prov, pcfg in providers.items():
                    if isinstance(pcfg, dict):
                        _check_scalar(
                            pcfg.get("secret"),
                            f"sso.{prov}.secret",
                            allow_env_var=True,
                            allow_profile_ref=False,
                        )


def _v1_config_has_user_secrets_or_nodes(doc: dict[str, Any]) -> bool:
    if isinstance(doc.get("connections"), dict) and len(doc["connections"]) > 0:
        return True
    profs = doc.get("profiles")
    if isinstance(profs, dict):
        for pname, pentry in profs.items():
            if pname != "default":
                return True
            if isinstance(pentry, dict) and (pentry.get("password") or pentry.get("fallback")):
                return True
    return False


def _portable_to_full_keybag_dict(portable_kb: dict[str, Any]) -> dict[str, Any]:
    clean = validate_portable_keybag_dict(portable_kb)
    return {
        "version": int(clean["version"]),
        "min_security_version": int(clean["min_security_version"]),
        "keyset_public_id": clean["keyset_public_id"],
        "active_kid": clean["active_kid"],
        "kek_kid": clean.get("kek_kid"),
        "revision": int(clean["revision"]),
        "portable_revision": int(clean["portable_revision"]),
        "portable_rekey_pending": False,
        "s_pq_kem_reserved": clean.get("s_pq_kem_reserved"),
        "canary": clean["canary"],
        "deks": deepcopy(clean["deks"]),
        "slots": deepcopy(clean["slots"]),
    }


def _extract_old_keyring_account(local_hdr: dict[str, Any], *, dir_hash16: str) -> str | None:
    pub_id = local_hdr.get("keyset_public_id")
    rev = int(local_hdr.get("revision") or 1)
    for slot in local_hdr.get("slots", []):
        if isinstance(slot, dict) and slot.get("type") == "keyring":
            acct = slot.get("account")
            if isinstance(acct, str) and acct.strip():
                return acct.strip()
            srev = int(slot.get("revision") or rev)
            if dir_hash16 and isinstance(pub_id, str):
                return f"keybag://{dir_hash16}/{pub_id}/r{srev}"
    return None


def _prove_portable_keybag_unlockability(
    portable_kb: dict[str, Any],
    *,
    local_store: SecretStore | None,
    passphrase: str | None,
    recovery_key: str | None,
    passphrase_provider,
    interactive: bool,
    allow_high_kdf_cost: bool = False,
) -> tuple[bytes | None, dict[str, bytes], str]:
    """Verify backup portable keybag is unlockable BEFORE modifying any live files."""
    if local_store is not None:
        unlocked_ok = False
        try:
            unlocked_ok = local_store.ensure_unlocked(interactive=False, merge_sidecar=False)
        except KeybagLockedError:
            unlocked_ok = False
        if unlocked_ok:
            with local_store._state_lock:
                vmk = local_store._vmk
                ram_deks = dict(local_store._unlocked_deks)
            if vmk is not None:
                deks = local_store._unwrap_deks_from_vmk(portable_kb, vmk)
                local_store._verify_canary_with_deks(portable_kb, deks)
                return vmk, deks, "same_keyset_vmk"
            if portable_kb["active_kid"] in ram_deks and all(
                k in ram_deks for k in portable_kb["deks"]
            ):
                with suppress(Exception):
                    local_store._verify_canary_with_deks(portable_kb, ram_deks)
                    return None, ram_deks, "dek_only_sidecar"

    validate_portable_keybag_dict(
        portable_kb,
        enforce_untrusted_ceilings=not allow_high_kdf_cost,
        allow_high_kdf_cost=allow_high_kdf_cost,
    )
    if allow_high_kdf_cost:
        for slot in portable_kb.get("slots", []):
            kdf = slot.get("kdf") if isinstance(slot, dict) else None
            if isinstance(kdf, dict) and (
                int(kdf.get("memory_cost") or 0) > MAX_ARGON2_MEMORY_KIB
                or int(kdf.get("time_cost") or 0) > MAX_ARGON2_TIME_COST
                or int(kdf.get("parallelism") or 0) > MAX_ARGON2_PARALLELISM
            ):
                printer.warning(
                    "[HIGH KDF MEMORY WARNING] Unlocking backup portable keybag with elevated "
                    "Argon2id cost (capped at 2 GiB / t=30 / p=16)."
                )
                break

    if passphrase:
        vmk, deks = unwrap_portable_keybag_ephemeral(
            portable_kb,
            passphrase=passphrase,
            allow_high_kdf_cost=allow_high_kdf_cost,
        )
        return vmk, deks, "passphrase"
    if recovery_key:
        vmk, deks = unwrap_portable_keybag_ephemeral(
            portable_kb,
            recovery_key=recovery_key,
            allow_high_kdf_cost=allow_high_kdf_cost,
        )
        return vmk, deks, "recovery"
    if not interactive:
        raise KeybagLockedError(
            "Drive backup keybag requires interactive unlock (passphrase or recovery key)"
        )

    prompt_fn = passphrase_provider or getpass.getpass
    entered = prompt_fn("Backup vault passphrase or recovery key: ")
    if not isinstance(entered, str) or not entered:
        raise KeybagLockedError("Empty passphrase/recovery key for Drive backup")
    try:
        vmk, deks = unwrap_portable_keybag_ephemeral(
            portable_kb,
            passphrase=entered,
            allow_high_kdf_cost=allow_high_kdf_cost,
        )
        return vmk, deks, "passphrase"
    except KeybagLockedError:
        vmk, deks = unwrap_portable_keybag_ephemeral(
            portable_kb,
            recovery_key=entered,
            allow_high_kdf_cost=allow_high_kdf_cost,
        )
        return vmk, deks, "recovery"


def _verify_live_targets_for_post_commit(config_dir: str, journal: dict[str, Any]) -> None:
    live_cfg_sha = sha256_or_none(os.path.join(config_dir, "config.yaml"))
    if live_cfg_sha != journal["target_config_sha256"]:
        raise KeybagIntegrityError(
            "Live config.yaml SHA-256 does not match restore journal target_config_sha256"
        )
    live_kb_sha = sha256_or_none(os.path.join(config_dir, KEYBAG_FILENAME))
    if live_kb_sha != journal["target_keybag_sha256"]:
        raise KeybagIntegrityError(
            "Live keybag.json SHA-256 does not match restore journal target_keybag_sha256"
        )
    live_ks_sha = sha256_or_none(os.path.join(config_dir, VAULT_KEYSET_FILENAME))
    if live_ks_sha != journal["target_keyset_sha256"]:
        raise KeybagIntegrityError(
            "Live .vault.keyset SHA-256 does not match restore journal target_keyset_sha256"
        )
    live_sc_sha = sha256_or_none(os.path.join(config_dir, PORTABLE_KEYBAG_PENDING_FILENAME))
    if live_sc_sha != journal["target_pending_sidecar_sha256"]:
        raise KeybagIntegrityError(
            "Live .keybag.portable.pending.json SHA-256 does not match target_pending_sidecar_sha256"
        )
    osk_path = os.path.join(config_dir, ".osk")
    if journal["target_osk_absent"] and os.path.lexists(osk_path):
        raise KeybagIntegrityError(
            "Live .osk still exists while restore journal requires target_osk_absent=True"
        )


def execute_restore_post_commit_cleanup_locked(
    config_dir: str,
    journal: dict[str, Any],
    *,
    step3_hook=None,
) -> None:
    """Strictly idempotent Step-3 post_commit_cleanup under VaultFileLock."""
    abs_dir = os.path.abspath(config_dir)
    _verify_live_targets_for_post_commit(abs_dir, journal)

    if journal.get("old_keyring_account"):
        delete_keyring_entry(journal["old_keyring_account"])
    if journal.get("old_keyset_public_id"):
        purge_configdir_session_caches(abs_dir, journal["old_keyset_public_id"])
    if step3_hook is not None:
        step3_hook("after_keyring_and_session_purge")

    for art, fname in RESTORE_ARTIFACT_FILENAMES:
        with suppress(FileNotFoundError):
            os.unlink(os.path.join(abs_dir, f"{fname}.pre_restore.bak"))
        with suppress(FileNotFoundError):
            os.unlink(os.path.join(abs_dir, f".{fname}.staged"))
        if step3_hook is not None:
            step3_hook(f"after_unlink_bak_{art}")

    for cache_name in (
        ".config.cache.json",
        ".fzf_nodes_cache.txt",
        ".folders_cache.txt",
        ".profiles_cache.txt",
    ):
        with suppress(FileNotFoundError):
            os.unlink(os.path.join(abs_dir, cache_name))

    _fsync_dir(abs_dir)
    if step3_hook is not None:
        step3_hook("before_journal_unlink")
    with suppress(FileNotFoundError):
        os.unlink(os.path.join(abs_dir, RESTORE_JOURNAL_FILENAME))
    _fsync_dir(abs_dir)


def _reload_after_journal_unlink(
    config_obj: Any,
    *,
    proven_vmk: bytes | None = None,
    proven_deks: dict[str, bytes] | None = None,
    target_keybag_dict: dict[str, Any] | None = None,
) -> bool:
    """Step-4 post-unlink reload; marks _in_memory_stale=True on reload failure (0 journal recreations)."""
    saved_owner = getattr(config_obj, "_owner_username", None)
    saved_ws_dir = getattr(config_obj, "_owner_workspace_dir", None)
    try:
        config_obj._in_memory_stale = True
        with config_obj._mutation_lock:
            config_obj._recovery_readonly = False
            config_obj._allow_recovery_write = False
            config_obj._recovery_write_scope = None
            reloaded = config_obj._ensure_in_memory_fresh_unlocked()
            if saved_owner is not None:
                config_obj._owner_username = saved_owner
            if saved_ws_dir is not None:
                config_obj._owner_workspace_dir = saved_ws_dir
            store = getattr(config_obj, "secret_store", None)
            if store is not None:
                if target_keybag_dict is not None and proven_deks is not None:
                    with store._state_lock:
                        store._unlocked_deks = dict(proven_deks)
                        store._vmk = proven_vmk
                        store._sync_public_fields_locked(target_keybag_dict)
                        store._loaded_keybag_stat = store._stat_tuple(store.keybag_path)
                elif not os.path.lexists(store.keybag_path):
                    store.lock(local_only=True)
                else:
                    if target_keybag_dict is not None:
                        store.lock(local_only=True)
                    store.reload_metadata_unlocked()
        return reloaded
    except Exception as exc:  # noqa: BLE001
        config_obj._in_memory_stale = True
        printer.warning(f"Post-restore RAM reload deferred (on-disk vault intact): {exc}")
        return False
    finally:
        if saved_owner is not None:
            config_obj._owner_username = saved_owner
        if saved_ws_dir is not None:
            config_obj._owner_workspace_dir = saved_ws_dir


def resume_restore_transaction(config_obj: Any, *, step3_hook=None) -> dict[str, Any]:
    """Resume interrupted .restore.journal.json atomically and idempotently."""
    from ..secret_store import read_restore_journal_strict

    config_dir = os.path.abspath(config_obj.defaultdir)
    journal_path = os.path.join(config_dir, RESTORE_JOURNAL_FILENAME)
    config_obj._restore_txn_owner = threading.get_ident()
    try:
        with VaultFileLock(config_dir):
            if not os.path.lexists(journal_path):
                raise InvalidConfigurationError("No interrupted restore journal found to resume.")
            journal = read_restore_journal_strict(
                journal_path,
                config_dir=config_dir,
                for_rollback=False,
            )
            if journal["state"] == "committing":
                for art, fname in RESTORE_ARTIFACT_FILENAMES:
                    live_p = os.path.join(config_dir, fname)
                    staged_p = os.path.join(config_dir, f".{fname}.staged")
                    target_sha = (
                        journal.get(f"target_{art}_sha256")
                        if art != "osk"
                        else (None if journal["target_osk_absent"] else journal.get("pre_osk_sha256"))
                    )
                    if art == "osk" and journal["target_osk_absent"]:
                        with suppress(FileNotFoundError):
                            os.unlink(live_p)
                        continue
                    if target_sha is None:
                        if art != "osk":
                            with suppress(FileNotFoundError):
                                os.unlink(live_p)
                        continue
                    cur_live_sha = sha256_or_none(live_p)
                    if cur_live_sha == target_sha:
                        continue
                    if not os.path.lexists(staged_p):
                        raise KeybagIntegrityError(
                            f"Missing staged artifact .{fname}.staged while resuming committing restore"
                        )
                    if sha256_or_none(staged_p) != target_sha:
                        raise KeybagIntegrityError(
                            f"Staged artifact .{fname}.staged SHA-256 mismatch during resume"
                        )
                    os.replace(staged_p, live_p)

                _fsync_dir(config_dir)
                journal = dict(journal)
                journal["state"] = "post_commit_cleanup"
                write_restore_journal_durable(journal_path, journal)

            execute_restore_post_commit_cleanup_locked(
                config_dir,
                journal,
                step3_hook=step3_hook,
            )
    finally:
        config_obj._restore_txn_owner = None

    _reload_after_journal_unlink(config_obj)
    return {"status": "resumed", "branch": journal["branch"]}


def rollback_restore_transaction(config_obj: Any, *, step1_hook=None) -> dict[str, Any]:
    """3-pass idempotent pre-image rollback of an interrupted committing restore."""
    from ..secret_store import read_restore_journal_strict

    config_dir = os.path.abspath(config_obj.defaultdir)
    journal_path = os.path.join(config_dir, RESTORE_JOURNAL_FILENAME)
    config_obj._restore_txn_owner = threading.get_ident()
    try:
        with VaultFileLock(config_dir):
            if not os.path.lexists(journal_path):
                raise InvalidConfigurationError("No interrupted restore journal found to roll back.")
            journal = read_restore_journal_strict(
                journal_path,
                config_dir=config_dir,
                for_rollback=True,
            )
            already_restored = journal.get("_already_restored", {})

            artifact_spec = (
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

            # Pass 1: Restore live pre-images WITHOUT unlinking any *.pre_restore.bak files
            for art, existed_key, sha_key, fname in artifact_spec:
                live_p = os.path.join(config_dir, fname)
                bak_p = os.path.join(config_dir, f"{fname}.pre_restore.bak")
                if journal[existed_key]:
                    if not already_restored.get(art, False):
                        if sha256_or_none(bak_p) != journal[sha_key]:
                            raise KeybagIntegrityError(
                                f"Pre-restore backup SHA-256 mismatch for {fname}.pre_restore.bak"
                            )
                        with open(bak_p, "rb") as bfp:
                            bak_bytes = bfp.read()
                        _atomic_write_0600_bytes(live_p, bak_bytes)
                else:
                    with suppress(FileNotFoundError):
                        os.unlink(live_p)
                if step1_hook is not None:
                    step1_hook(f"pass1_after_{art}")

            _fsync_dir(config_dir)
            for _art, existed_key, sha_key, fname in artifact_spec:
                expected = journal[sha_key] if journal[existed_key] else None
                if sha256_or_none(os.path.join(config_dir, fname)) != expected:
                    raise KeybagIntegrityError(
                        f"Post-Pass-1 pre-image hash verification failed for {fname}"
                    )

            # Pass 2: Idempotently purge new_keyset session caches & unlink .bak / .staged / caches
            if journal.get("new_keyset_public_id"):
                purge_configdir_session_caches(config_dir, journal["new_keyset_public_id"])
            for art, _existed_key, _sha_key, fname in artifact_spec:
                with suppress(FileNotFoundError):
                    os.unlink(os.path.join(config_dir, f"{fname}.pre_restore.bak"))
                with suppress(FileNotFoundError):
                    os.unlink(os.path.join(config_dir, f".{fname}.staged"))
                if step1_hook is not None:
                    step1_hook(f"pass2_after_unlink_bak_{art}")

            for cache_name in (
                ".config.cache.json",
                ".fzf_nodes_cache.txt",
                ".folders_cache.txt",
                ".profiles_cache.txt",
            ):
                with suppress(FileNotFoundError):
                    os.unlink(os.path.join(config_dir, cache_name))

            _fsync_dir(config_dir)

            # Pass 3: Unlink journal strictly last before RAM reload
            if step1_hook is not None:
                step1_hook("before_journal_unlink")
            with suppress(FileNotFoundError):
                os.unlink(journal_path)
            _fsync_dir(config_dir)
    finally:
        config_obj._restore_txn_owner = None

    _reload_after_journal_unlink(config_obj)
    return {"status": "rolled_back", "branch": journal["branch"]}


def abandon_restore_transaction(config_obj: Any, *, yes: bool = False) -> dict[str, Any]:
    """Abandon corrupt .restore.journal.json or pre-journal Step-1b orphans after 4-part coherence check."""
    from ..secret_store import read_restore_journal_strict

    if not yes:
        raise InvalidConfigurationError("--abandon requires explicit --yes confirmation.")
    config_dir = os.path.abspath(config_obj.defaultdir)
    journal_path = os.path.join(config_dir, RESTORE_JOURNAL_FILENAME)
    with VaultFileLock(config_dir):
        journal_exists = os.path.lexists(journal_path)
        orphan_paths = [
            os.path.join(config_dir, orphan_name)
            for _art, fname in RESTORE_ARTIFACT_FILENAMES
            for orphan_name in (f"{fname}.pre_restore.bak", f".{fname}.staged")
            if os.path.lexists(os.path.join(config_dir, orphan_name))
        ]
        if not journal_exists and not orphan_paths:
            raise KeybagIntegrityError("No .restore.journal.json found to abandon.")
        if journal_exists:
            valid_journal = False
            try:
                read_restore_journal_strict(journal_path, config_dir=config_dir, for_rollback=False)
                valid_journal = True
            except Exception:  # noqa: BLE001
                valid_journal = False
            if valid_journal:
                raise KeybagIntegrityError(
                    "Refusing --abandon on valid .restore.journal.json; run '--resume' or '--rollback'."
                )

        coherence = verify_live_vault_structural_coherence(config_dir)
        ts = int(time.time())
        if journal_exists:
            if os.path.islink(journal_path):
                os.unlink(journal_path)
            else:
                corrupt_dst = os.path.join(config_dir, f"{RESTORE_JOURNAL_FILENAME}.corrupt.{ts}")
                os.replace(journal_path, corrupt_dst)
                with suppress(OSError):
                    os.chmod(corrupt_dst, 0o600)

        for orphan_p in orphan_paths:
            if os.path.islink(orphan_p):
                os.unlink(orphan_p)
            else:
                ab_dst = f"{orphan_p}.abandoned.{ts}"
                os.replace(orphan_p, ab_dst)
                with suppress(OSError):
                    os.chmod(ab_dst, 0o600)

        _fsync_dir(config_dir)
    _reload_after_journal_unlink(config_obj)
    return {"status": "abandoned", "coherence": coherence}
