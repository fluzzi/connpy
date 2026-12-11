import datetime
import errno
import getpass
import hashlib
import importlib
import io
import json
import os
import secrets
import stat
import sys
import tempfile
import threading
import time
import warnings
import zipfile
from contextlib import suppress
from copy import deepcopy
from typing import Any

import yaml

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
from ..secret_store import (
    DEFAULT_ARGON2_MEMORY_COST,
    DEFAULT_ARGON2_PARALLELISM,
    DEFAULT_ARGON2_TIME_COST,
    KEYBAG_FILENAME,
    PENDING_SYNC_FLUSH_TIMEOUT_SECONDS,
    PORTABLE_KEYBAG_PENDING_FILENAME,
    RESTORE_ARTIFACT_FILENAMES,
    RESTORE_JOURNAL_FILENAME,
    VAULT_KEYSET_FILENAME,
    SecretStore,
    SyncPendingLock,
    VaultFileLock,
    _assert_no_active_journals_locked,
    _atomic_write_0600_bytes,
    _b64u_decode,
    _fsync_dir,
    _normalize_recovery_key,
    _read_pending_token_raw,
    _read_regular_0600_text,
    _unlink_pending_raw,
    _write_pending_token_raw,
    delete_keyring_entry,
    derive_argon2id_key,
    file_fp,
    is_enc_v2_blob,
    parse_enc_v2_header,
    purge_configdir_session_caches,
    read_keybag_public_header,
    sha256_or_none,
    validate_portable_keybag_dict,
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

MAX_BACKUP_ZIP_BYTES = 16 * 1024 * 1024
MAX_BACKUP_UNCOMPRESSED_BYTES = 32 * 1024 * 1024
MAX_BACKUP_ZIP_ENTRIES = 16
_ZIP_READ_CHUNK_BYTES = 65536
PORTABLE_KEYBAG_FILENAME = "keybag.portable.json"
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
    }
)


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
        self._bg_sync_pending = False
        self._bg_sync_inflight = False
        self._last_bg_sync_skip_key: str | None = None
        self._active_http_timeout_tls = threading.local()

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
        try:
            creds = self._load_safe_gtoken_credentials(Credentials, self.scopes)
        except (ValueError, TypeError, OSError) as exc:
            printer.error(f"Refusing Google Drive token file: {exc}")
            return None
        if creds is None:
            return None

        if not creds or not creds.valid:
            if creds and creds.expired and creds.refresh_token:
                try:
                    creds.refresh(Request())
                    with suppress(Exception):
                        refreshed_json = creds.to_json()
                        if isinstance(refreshed_json, str):
                            self._write_gtoken_atomic(refreshed_json)
                except RefreshError:
                    return None
            else:
                return None
        return creds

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
            try:
                creds.refresh(Request())
                with suppress(Exception):
                    refreshed_json = creds.to_json()
                    if isinstance(refreshed_json, str):
                        self._write_gtoken_atomic(refreshed_json)
            except RefreshError:
                pass
        return True if creds.valid else "Invalid"

    def list_backups(self):
        """List files in Google Drive appDataFolder."""
        _, _, build, _, _, _, _, HttpError = _get_google_libs()
        creds = self.get_credentials()
        if not creds:
            printer.error("Not logged in to Google Drive.")
            return []

        try:
            service = build("drive", "v3", credentials=creds)
            response = service.files().list(
                spaces="appDataFolder",
                fields="files(id, name, appProperties)",
                pageSize=10,
            ).execute()

            files_info = []
            for file in response.get("files", []):
                files_info.append({
                    "name": file.get("name"),
                    "id": file.get("id"),
                    "date": file.get("appProperties", {}).get("date"),
                    "timestamp": file.get("appProperties", {}).get("timestamp")
                })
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

    def clear_pending_sync_marker(self) -> bool:
        """Explicitly remove .sync.pending (including corrupt or symlinked markers) under leaf lock."""
        config_dir = self._config_dir_or_none()
        if not config_dir or _is_mock_obj(self.config):
            return False
        pending_path = os.path.join(config_dir, ".sync.pending")
        removed = False
        try:
            with SyncPendingLock(config_dir, timeout=1.0):
                if os.path.islink(pending_path):
                    os.unlink(pending_path)
                    _fsync_dir(config_dir)
                    removed = True
                else:
                    removed = _unlink_pending_raw(config_dir)
        except KeybagIntegrityError:
            if os.path.islink(pending_path):
                with suppress(OSError):
                    os.unlink(pending_path)
                    _fsync_dir(config_dir)
                    removed = True
            else:
                raise
        self._bg_sync_pending = False
        self._clear_bg_warning_dedup()
        return removed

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
    ):
        """Compress config/portable keybag (NEVER .osk) cleanly in Phase A, upload lock-free, and clear pending in Phase B."""
        eff_heal = (not background) if heal_malformed_pending is None else bool(heal_malformed_pending)
        is_mock = _is_mock_obj(self.config)
        config_dir = self._config_dir_or_none()
        observed_pending_token: str | None = None
        timestamp = int(time.time() * 1000)

        with tempfile.TemporaryDirectory() as tmp_dir:
            zip_path = os.path.join(tmp_dir, f"connpy-backup-{timestamp}.zip")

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
                # Phase A: Hold _mutation_lock -> VaultFileLock (then leaf SyncPendingLock) to snapshot coherently.
                with self.config._mutation_lock, VaultFileLock(config_dir, non_blocking=background):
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

                    portable_kb: dict[str, Any] | None = None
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
                        snap_bytes = yaml.safe_dump(remote_data, default_flow_style=False, sort_keys=False).encode("utf-8")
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
                        snap_fp_after = file_fp(self.config.file)
                        if snap_fp_after != snap_fp_before:
                            raise InvalidConfigurationError(
                                "Snapshot changed concurrently during Phase A archive assembly"
                            )
                        snap_bytes = raw_cfg_text.encode("utf-8")

                with zipfile.ZipFile(zip_path, "w", zipfile.ZIP_DEFLATED) as zipf:
                    zipf.writestr("config.yaml", snap_bytes)
                    if portable_kb is not None:
                        zipf.writestr(
                            PORTABLE_KEYBAG_FILENAME,
                            json.dumps(portable_kb, indent=2, sort_keys=False),
                        )

                if not is_v2:
                    printer.warning(
                        "RSA key (.osk) excluded from Drive backup (local .osk preserved; Zero-Knowledge key sync arrives in SPEC-20)."
                    )

            prev_timeout = getattr(self._active_http_timeout_tls, "seconds", None)
            if _http_timeout is not None:
                self._active_http_timeout_tls.seconds = float(_http_timeout)
            try:
                backups = self.list_backups()
                if len(backups) >= 100:
                    oldest = min(backups, key=lambda x: x["timestamp"] or "0")
                    self.delete_backup(oldest["id"])
                uploaded = bool(self.upload_file(zip_path, timestamp))
            finally:
                if _http_timeout is not None:
                    self._active_http_timeout_tls.seconds = prev_timeout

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

        file_metadata = {
            "name": os.path.basename(file_path),
            "parents": ["appDataFolder"],
            "appProperties": {
                "timestamp": str(timestamp),
                "date": date_str,
            },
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
        """Delete a backup from Drive."""
        _, _, build, _, _, _, _, _ = _get_google_libs()
        creds = self.get_credentials()
        if not creds: return False
        try:
            service = build("drive", "v3", credentials=creds)
            service.files().delete(fileId=file_id).execute()
            return True
        except Exception as e:
            printer.error(f"Delete failed: {e}")
            return False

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
    ):
        """Download and restore a Drive backup atomically."""
        config_dir = self._config_dir_or_none()
        if config_dir and not _is_mock_obj(self.config):
            with VaultFileLock(config_dir):
                _assert_no_active_journals_locked(config_dir)

        backups = self.list_backups()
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
    def _read_bounded_zip_entry_text(cls, zipf: zipfile.ZipFile, entry_name: str) -> str:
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
                if total_bytes > MAX_BACKUP_UNCOMPRESSED_BYTES:
                    raise ValueError(
                        f"Backup archive entry {entry_name!r} exceeded maximum uncompressed size ({MAX_BACKUP_UNCOMPRESSED_BYTES} bytes)"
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

    def _sanitize_restored_config(self, raw_cfg: object, local_config: dict) -> dict:
        if not isinstance(raw_cfg, dict):
            return local_config

        current_mode = local_config.get("service_mode", "local")
        current_remote = local_config.get("remote_host")

        for k, v in raw_cfg.items():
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

        local_config["service_mode"] = current_mode
        if current_remote:
            local_config["remote_host"] = current_remote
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
        step1_hook=None,
        step2_hook=None,
        step3_hook=None,
    ):
        """Execute bounded, Zero-Knowledge, 5-file CAS transactional restoration."""
        is_mock = _is_mock_obj(self.config)
        config_dir = self._config_dir_or_none()
        if is_mock or not config_dir:
            return self._perform_restore_legacy_mocked(
                zip_path,
                restore_config=restore_config,
                restore_nodes=restore_nodes,
                app_instance=app_instance,
            )

        if force_rekey and (
            (app_instance is not None and getattr(app_instance.services, "mode", "local") == "remote")
            or (
                isinstance(getattr(self.config, "config", None), dict)
                and self.config.config.get("service_mode", "local") == "remote"
            )
        ):
            raise InvalidConfigurationError(
                "--force-rekey is not supported in remote mode before SPEC-22; "
                "switch to local mode or restore locally first."
            )

        with VaultFileLock(config_dir):
            _assert_no_active_journals_locked(config_dir)

        try:
            backup_data, names, portable_kb = self._load_backup_zip_with_portable_keybag(zip_path)
        except (ValueError, zipfile.BadZipFile, OSError, yaml.YAMLError) as exc:
            printer.error(f"Restoration failed: {exc}")
            return False

        # Read local pre-state under brief lock, then release before prompts/KDF
        with VaultFileLock(config_dir):
            _assert_no_active_journals_locked(config_dir)
            pre_cfg_path = os.path.join(config_dir, "config.yaml")
            pre_kb_path = os.path.join(config_dir, KEYBAG_FILENAME)
            local_cfg_exists = os.path.lexists(pre_cfg_path)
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
            declared_backup_kids = set(portable_kb["deks"].keys()) | {portable_kb["active_kid"]}
            _validate_inventory_dict_secrets(
                backup_data,
                v2_active=True,
                declared_kids=declared_backup_kids,
                is_remote=False,
            )
            backup_pub = portable_kb["keyset_public_id"]

            if local_kb_hdr is not None:
                local_pub = local_kb_hdr["keyset_public_id"]
                if backup_pub == local_pub:
                    if (
                        int(portable_kb["portable_revision"]) < int(local_kb_hdr["portable_revision"])
                        and not force_rekey
                    ):
                        raise KeybagSecurityFloorError(
                            f"Drive backup portable_revision ({portable_kb['portable_revision']}) "
                            f"is older than local ({local_kb_hdr['portable_revision']}); use --force-rekey if intentional."
                        )
                    proven_vmk, proven_deks, unlock_kind = _prove_portable_keybag_unlockability(
                        portable_kb,
                        local_store=store,
                        passphrase=passphrase,
                        recovery_key=recovery_key,
                        passphrase_provider=passphrase_provider,
                        interactive=interactive,
                    )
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
                    if not force_rekey:
                        raise ActiveKeyMismatchError(
                            "Drive backup keyset_public_id does not match local vault keybag; "
                            "pass --force-rekey to replace the local keybag."
                        )
                    proven_vmk, proven_deks, _uk = _prove_portable_keybag_unlockability(
                        portable_kb,
                        local_store=None,
                        passphrase=passphrase,
                        recovery_key=recovery_key,
                        passphrase_provider=passphrase_provider,
                        interactive=interactive,
                    )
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
                    if not force_rekey and _v1_config_has_user_secrets_or_nodes(local_disk_data or {}):
                        raise InvalidConfigurationError(
                            "Local v1 vault exists with nodes/secrets; pass --force-rekey to replace with enc:v2 backup."
                        )
                    branch = "branch_4_v1_to_v2"
                else:
                    branch = "branch_5_dr"
                proven_vmk, proven_deks, _uk = _prove_portable_keybag_unlockability(
                    portable_kb,
                    local_store=None,
                    passphrase=passphrase,
                    recovery_key=recovery_key,
                    passphrase_provider=passphrase_provider,
                    interactive=interactive,
                )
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
        if restore_config and "config" in backup_data:
            base_doc["config"] = self._sanitize_restored_config(
                backup_data.get("config"),
                deepcopy(base_doc["config"]),
            )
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
            cleared_fields = _clear_incompatible_ai_sso_secrets(base_doc["config"])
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
        _reload_after_journal_unlink(
            self.config,
            proven_vmk=proven_vmk,
            proven_deks=proven_deks,
            target_keybag_dict=target_keybag_dict,
        )
        return True

    def _perform_restore_legacy_mocked(
        self,
        zip_path,
        *,
        restore_config=True,
        restore_nodes=True,
        app_instance=None,
    ):
        try:
            backup_data, names = self._load_backup_zip_safe(zip_path)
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
                    local_config = self._sanitize_restored_config(
                        backup_data.get("config"),
                        local_config,
                    )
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
        except Exception as e:
            printer.error(f"Restoration failed: {e}")
            return False

    def _load_backup_zip_with_portable_keybag(
        self, zip_path: str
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
            portable_kb = validate_portable_keybag_dict(parsed_kb)
        return backup_data, names, portable_kb

    def analyze_backup_content(self, file_id=None):
        """Analyze a backup without restoring to provide info for confirmation."""
        backups = self.list_backups()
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
                data, names = self._load_backup_zip_safe(zip_path)
                connections = data.get("connections", {}) if isinstance(data.get("connections"), dict) else {}
                profiles = data.get("profiles", {}) if isinstance(data.get("profiles"), dict) else {}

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
                    "nodes": nodes_count,
                    "folders": folders_count,
                    "profiles": len(profiles),
                    "has_config": "config" in data,
                    "has_key": ".osk" in names,
                }
        return None

    def perform_sync(self, app_instance, *, blocking: bool = False):
        """Background sync logic with transient vs permanent error classification."""
        sync_enabled = self.config.config.get("sync", False)
        sync_remote = self.config.config.get("sync_remote", False)
        config_dir = self._config_dir_or_none()

        if not sync_enabled:
            return None

        if self.check_login_status() is not True:
            self._write_sync_pending_marker(config_dir, reason="NotLoggedIn", retryable=True)
            self._bg_sync_pending = True
            self._emit_bg_warning_dedup("NotLoggedIn", "Auto-sync: Not logged in to Google Drive.")
            return None

        remote_data = None
        if sync_remote and app_instance and app_instance.services.mode == "remote":
            try:
                inventory = app_instance.services.nodes.get_inventory()
                local_settings = app_instance.services.config_svc.get_settings()
                local_settings.pop("configfolder", None)
                remote_data = {
                    "config": local_settings,
                    "connections": inventory.get("connections", {}),
                    "profiles": inventory.get("profiles", {}),
                }
            except _PERMANENT_SYNC_ERROR_TYPES as exc:
                self._bg_sync_pending = False
                self._emit_bg_warning_dedup(
                    type(exc).__name__,
                    f"Auto-sync skipped (permanent key/compatibility error): {exc}",
                )
                return None
            except Exception as e:
                printer.warning(f"Could not fetch remote inventory for sync: {e}")

        thread = threading.Thread(
            target=self._perform_sync_worker,
            args=(remote_data,),
            daemon=True,
        )
        thread.start()
        if blocking:
            thread.join()
        return thread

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


def _clear_incompatible_ai_sso_secrets(config_sec: dict[str, Any]) -> list[str]:
    """Clear incompatible local AI/SSO secrets on keyset replacement, preserving empty/$ENV_VAR."""
    cleared_fields: list[str] = []
    if not isinstance(config_sec, dict):
        return cleared_fields
    ai_sec = config_sec.get("ai")
    if isinstance(ai_sec, dict):
        for key in ("engineer_api_key", "architect_api_key"):
            val = ai_sec.get(key)
            if val not in (None, "") and not (isinstance(val, str) and val.startswith("$")):
                ai_sec[key] = ""
                cleared_fields.append(f"config.ai.{key}")
        for auth_key in ("engineer_auth", "architect_auth"):
            auth_cfg = ai_sec.get(auth_key)
            if isinstance(auth_cfg, dict):
                aval = auth_cfg.get("api_key")
                if aval not in (None, "") and not (isinstance(aval, str) and aval.startswith("$")):
                    auth_cfg["api_key"] = ""
                    cleared_fields.append(f"config.ai.{auth_key}.api_key")
    sso_sec = config_sec.get("sso")
    if isinstance(sso_sec, dict):
        providers = sso_sec.get("providers")
        if isinstance(providers, dict):
            for prov, pcfg in providers.items():
                if isinstance(pcfg, dict):
                    sval = pcfg.get("secret")
                    if sval not in (None, "") and not (isinstance(sval, str) and sval.startswith("$")):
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

    tmp_store = SecretStore(local_store.config_dir if local_store is not None else ".")
    pw_slots = [s for s in portable_kb["slots"] if s.get("type") == "passphrase"]
    rec_slots = [s for s in portable_kb["slots"] if s.get("type") == "recovery"]

    def _try_pw(secret_str: str) -> tuple[bytes, dict[str, bytes]]:
        last_err: Exception | None = None
        for slot in pw_slots:
            try:
                kdf = slot.get("kdf") or {}
                salt = _b64u_decode(str(slot["salt"]))
                kek32 = derive_argon2id_key(
                    secret_str,
                    salt,
                    time_cost=int(kdf.get("time_cost", DEFAULT_ARGON2_TIME_COST)),
                    memory_cost=int(kdf.get("memory_cost", DEFAULT_ARGON2_MEMORY_COST)),
                    parallelism=int(kdf.get("parallelism", DEFAULT_ARGON2_PARALLELISM)),
                )
                return tmp_store._try_unlock_from_slot_kek(portable_kb, slot, kek32)
            except SecretStoreDependencyError:
                raise
            except Exception as exc:  # noqa: BLE001
                last_err = exc
        raise last_err or KeybagLockedError("Passphrase unlock failed for portable keybag")

    def _try_rec(rec_str: str) -> tuple[bytes, dict[str, bytes]]:
        norm = _normalize_recovery_key(rec_str)
        if not norm:
            raise KeybagLockedError("Recovery key cannot be empty")
        last_err: Exception | None = None
        for slot in rec_slots:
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
                return tmp_store._try_unlock_from_slot_kek(portable_kb, slot, kek32)
            except SecretStoreDependencyError:
                raise
            except Exception as exc:  # noqa: BLE001
                last_err = exc
        raise last_err or KeybagLockedError("Recovery key unlock failed for portable keybag")

    if passphrase:
        vmk, deks = _try_pw(passphrase)
        return vmk, deks, "passphrase"
    if recovery_key:
        vmk, deks = _try_rec(recovery_key)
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
        vmk, deks = _try_pw(entered)
        return vmk, deks, "passphrase"
    except KeybagLockedError:
        vmk, deks = _try_rec(entered)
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
    try:
        config_obj._in_memory_stale = True
        with config_obj._mutation_lock:
            config_obj._recovery_readonly = False
            config_obj._allow_recovery_write = False
            config_obj._recovery_write_scope = None
            reloaded = config_obj._ensure_in_memory_fresh_unlocked()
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
                    store.reload_metadata_unlocked()
        return reloaded
    except Exception as exc:  # noqa: BLE001
        config_obj._in_memory_stale = True
        printer.warning(f"Post-restore RAM reload deferred (on-disk vault intact): {exc}")
        return False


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
