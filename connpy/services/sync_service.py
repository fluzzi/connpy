import errno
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
from datetime import datetime

import yaml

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
from ..auth_token_store import TokenStoreSecurityError
from ..auth_utils import validate_config_auth_settings
from .base import BaseService

MAX_BACKUP_ZIP_BYTES = 16 * 1024 * 1024
MAX_BACKUP_UNCOMPRESSED_BYTES = 32 * 1024 * 1024
MAX_BACKUP_ZIP_ENTRIES = 16
_ZIP_READ_CHUNK_BYTES = 65536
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

    def compress_and_upload(self, remote_data=None):
        """Compress config (excluding .osk) and upload to Drive."""
        timestamp = int(time.time() * 1000)
        with tempfile.TemporaryDirectory() as tmp_dir:
            zip_path = os.path.join(tmp_dir, f"connpy-backup-{timestamp}.zip")

            with zipfile.ZipFile(zip_path, 'w', zipfile.ZIP_DEFLATED) as zipf:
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

            # Manage retention (max 100 backups)
            backups = self.list_backups()
            if len(backups) >= 100:
                oldest = min(backups, key=lambda x: x['timestamp'] or '0')
                self.delete_backup(oldest['id'])

            # Upload
            return self.upload_file(zip_path, timestamp)

    def upload_file(self, file_path, timestamp):
        """Internal method to upload to Drive."""
        _, _, build, _, _, MediaFileUpload, _, _ = _get_google_libs()
        creds = self.get_credentials()
        if not creds: return False
        
        service = build('drive', 'v3', credentials=creds)
        date_str = datetime.fromtimestamp(timestamp/1000).strftime('%Y-%m-%d %H:%M:%S')
        
        file_metadata = {
            'name': os.path.basename(file_path),
            'parents': ["appDataFolder"],
            'appProperties': {
                'timestamp': str(timestamp),
                'date': date_str
            }
        }
        media = MediaFileUpload(file_path)
        try:
            service.files().create(body=file_metadata, media_body=media, fields='id').execute()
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

    def restore_backup(self, file_id=None, restore_config=True, restore_nodes=True, app_instance=None):
        """Download and analyze a backup for restoration."""
        backups = self.list_backups()
        if not backups:
            printer.error("No backups found.")
            return None

        if file_id:
            selected = next((f for f in backups if f['id'] == file_id), None)
            if not selected:
                printer.error(f"Backup {file_id} not found.")
                return None
        else:
            selected = max(backups, key=lambda x: x['timestamp'] or '0')

        with tempfile.TemporaryDirectory() as tmp_dir:
            zip_path = os.path.join(tmp_dir, 'restore.zip')
            if self.download_file(selected['id'], zip_path):
                return self.perform_restore(zip_path, restore_config, restore_nodes, app_instance)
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

    def perform_restore(self, zip_path, restore_config=True, restore_nodes=True, app_instance=None):
        """Execute bounded, allowlist-filtered restoration of settings or nodes (never restoring .osk)."""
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

            # Restore Config (allowlisted safe scalar/theme/context settings only)
            if restore_config and backup_data:
                local_config = self.config.config.copy()
                if "config" in backup_data:
                    local_config = self._sanitize_restored_config(
                        backup_data.get("config"),
                        local_config,
                    )
                self.config.config = local_config
                self.config._saveconfig(self.config.file)

            # Restore Nodes and Profiles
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

            # Clear caches
            for f in [self.config.cachefile, self.config.fzf_cachefile]:
                if os.path.exists(f):
                    os.remove(f)

            return True
        except Exception as e:
            printer.error(f"Restoration failed: {e}")
            return False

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

    def perform_sync(self, app_instance):
        """Background sync logic."""
        # Always check current config state
        sync_enabled = self.config.config.get("sync", False)
        sync_remote = self.config.config.get("sync_remote", False)
        
        if not sync_enabled: return


        if self.check_login_status() != True: 
            printer.warning("Auto-sync: Not logged in to Google Drive.")
            return

        remote_data = None
        if sync_remote and app_instance.services.mode == "remote":
            try:
                inventory = app_instance.services.nodes.get_inventory()
                # Merge with local settings
                local_settings = app_instance.services.config_svc.get_settings()
                local_settings.pop("configfolder", None)

                # Maintain proper config structure: {config: {}, connections: {}, profiles: {}}
                remote_data = {
                    "config": local_settings,
                    "connections": inventory.get("connections", {}),
                    "profiles": inventory.get("profiles", {})
                }
            except Exception as e:
                printer.warning(f"Could not fetch remote inventory for sync: {e}")

        # Run in thread to not block CLI
        threading.Thread(
            target=self.compress_and_upload, 
            args=(remote_data,)
        ).start()
