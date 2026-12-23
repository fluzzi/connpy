#!/usr/bin/env python3
import datetime
import errno
import fcntl
import hashlib
import json
import os
import re
import secrets
import shutil
import stat
import sys
import tempfile
import threading
from contextlib import suppress
from copy import deepcopy
from pathlib import Path
from typing import Any

import yaml

_ORIG_YAML_SAFE_LOAD = yaml.safe_load
_YAML_SAFE_LOADER = getattr(yaml, "CSafeLoader", yaml.SafeLoader)


def _fast_yaml_safe_load(stream):
    """Use libyaml CSafeLoader when available while honoring monkeypatches on yaml.safe_load."""
    if yaml.safe_load is not _ORIG_YAML_SAFE_LOAD:
        return yaml.safe_load(stream)
    return yaml.load(stream, Loader=_YAML_SAFE_LOADER)

from . import printer
from .auth_token_store import read_safe_folder_pointer, write_safe_folder_pointer
from .auth_utils import (
    MAX_PROFILE_DEPTH,
    SanitizedAuthError,
    _tokenize_compose_body,
    compile_active_context_patterns_with_status,
    extract_profile_refs_from_value,
    is_compose_expression,
    is_default_all_context_cfg,
    match_active_context_patterns,
    resolve_fallback_entries,
    validate_auth_budget_tags,
    validate_compose_syntax,
    validate_config_auth_settings,
    validate_fallback_entries,
)
from .hooks import ClassHook, MethodHook
from .secret_store import (
    KEYBAG_FILENAME,
    MIGRATE_JOURNAL_FILENAME,
    PORTABLE_KEYBAG_PENDING_FILENAME,
    RESTORE_JOURNAL_FILENAME,
    SERVER_CONFIG_FILENAME,
    SERVER_KEYBAG_FILENAME,
    SERVER_LOCK_FILENAME,
    SERVER_MIGRATE_JOURNAL_FILENAME,
    SERVER_MIGRATED_FILENAME,
    SERVER_RESTART_REQUIRED_FILENAME,
    SERVER_RESTORE_JOURNAL_FILENAME,
    SERVER_SERVE_LOCK_FILENAME,
    SERVER_VAULT_KEYSET_FILENAME,
    SERVER_VAULT_LOCK_FILENAME,
    SYNC_PENDING_FILENAME,
    SYNC_PENDING_LOCK_FILENAME,
    VAULT_KEYSET_FILENAME,
    VAULT_LOCK_FILENAME,
    ScopedSecretStr,
    SecretStore,
    _assert_no_active_journals_locked,
    _is_readonly_mount,
    is_enc_v2_blob,
    is_remote_sync_pending_lock_held,
    is_sync_pending_lock_held,
    parse_unlock_ttl,
    read_keybag_public_header,
    wrap_scoped_secret,
)

_UTC = datetime.timezone.utc  # noqa: UP017
_SERVER_DAEMON_TLS_KEYS: frozenset[str] = frozenset(
    {"cert", "key", "client_ca_cert", "require_client_cert"}
)
_WARNED_PERSONAL_SERVER_KEYS: set[str] = set()
_WARNED_PERSONAL_SERVER_KEYS_LOCK = threading.Lock()
from .exceptions import (
    AADOwnerMismatchError,
    ConnpyError,
    InvalidConfigurationError,
    KeybagIntegrityError,
)

_UTC = datetime.timezone.utc  # noqa: UP017
_MAX_CONFIG_BYTES = 16 * 1024 * 1024
_SHA256_HEX_RE = re.compile(r"^[0-9a-f]{64}$", re.ASCII)
_RSA_KEY_CACHE_LOCK = threading.Lock()
_VALIDATED_RSA_KEY_CACHE: dict[bytes, tuple[int, int, int, int, int, int]] = {}
_VALIDATED_RSA_KEY_CACHE_MAX = 256
_mutation_lock_depth_tls = threading.local()

SYNC_INSTANCE_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$", re.ASCII)
RESERVED_SYNC_INSTANCES: frozenset[str] = frozenset({
    "default",
    "local",
    "remote",
    "server",
    "server-admin",
    "remote-user",
    "all",
    "none",
    "null",
    "unnamed",
})
GENERIC_HOSTNAMES: frozenset[str] = frozenset({
    "",
    "localhost",
    "localhost.localdomain",
    "localhost4",
    "localhost6",
    "ubuntu",
    "debian",
    "alpine",
    "fedora",
    "arch",
    "centos",
    "rhel",
    "docker",
    "container",
    "pod",
    "connpy",
    "unknown",
})
DEFAULT_SYNC_RETENTION_COUNT = 20
MIN_SYNC_RETENTION_COUNT = 1
MAX_SYNC_RETENTION_COUNT = 500


def validate_sync_instance(value: Any) -> str:
    """Strictly validate named sync_instance / server_instance identifier."""
    if not isinstance(value, str):
        raise TypeError("sync_instance must be a string")
    cleaned = value.strip()
    if not cleaned or cleaned != value:
        raise ValueError("sync_instance must not be empty or contain surrounding whitespace")
    if ".." in cleaned or not SYNC_INSTANCE_RE.fullmatch(cleaned):
        raise ValueError(
            "sync_instance must match ^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$ without '..'"
        )
    if cleaned.lower() in RESERVED_SYNC_INSTANCES:
        raise ValueError(f"sync_instance {cleaned!r} is reserved")
    return cleaned.lower()


def validate_sync_retention(value: Any) -> int:
    """Strictly validate sync_retention integer count within [MIN_SYNC_RETENTION_COUNT, MAX_SYNC_RETENTION_COUNT]."""
    if isinstance(value, bool) or not isinstance(value, int):
        raise TypeError("sync_retention must be an integer")
    if value < MIN_SYNC_RETENTION_COUNT or value > MAX_SYNC_RETENTION_COUNT:
        raise ValueError(
            f"sync_retention must be between {MIN_SYNC_RETENTION_COUNT} and {MAX_SYNC_RETENTION_COUNT}"
        )
    return value


def is_generic_sync_hostname(hostname: str) -> bool:
    """Return True if hostname is unset/generic (should NOT be auto-pinned in Phase U1)."""
    if not isinstance(hostname, str):
        return True
    h = hostname.strip().lower().rstrip(".")
    if not h or h in GENERIC_HOSTNAMES:
        return True
    short = h.split(".", 1)[0]
    return short in GENERIC_HOSTNAMES or short in RESERVED_SYNC_INSTANCES or h in RESERVED_SYNC_INSTANCES


def normalize_hostname_for_sync_instance(hostname: str) -> str | None:
    """Derive a valid sync_instance name from a non-generic hostname, or None if generic/unusable."""
    if is_generic_sync_hostname(hostname):
        return None
    raw = hostname.strip().lower().rstrip(".")
    sanitized = re.sub(r"[^a-z0-9._-]+", "-", raw).strip("._-")
    sanitized = re.sub(r"\.\.+", ".", sanitized)[:64].rstrip("._-")
    if not sanitized or sanitized in RESERVED_SYNC_INSTANCES:
        return None
    try:
        return validate_sync_instance(sanitized)
    except ValueError:
        return None


def resolve_sync_instance_with_source(cfg_or_dict: Any) -> tuple[str | None, str]:
    """Return (effective_instance, source) without performing disk writes."""
    if isinstance(cfg_or_dict, dict):
        cfg_sec = cfg_or_dict.get("config", cfg_or_dict) if isinstance(cfg_or_dict.get("config"), dict) else cfg_or_dict
    else:
        cfg_sec = getattr(cfg_or_dict, "config", None)
    if isinstance(cfg_sec, dict):
        pinned = cfg_sec.get("sync_instance")
        if isinstance(pinned, str) and pinned.strip():
            return validate_sync_instance(pinned), "config"
    import socket

    candidate = normalize_hostname_for_sync_instance(socket.gethostname())
    if candidate:
        return candidate, "hostname"
    return None, "generic_hostname"


def get_effective_sync_instance(cfg_or_dict: Any) -> str | None:
    inst, _src = resolve_sync_instance_with_source(cfg_or_dict)
    return inst


def get_effective_sync_retention(cfg_or_dict: Any) -> int:
    if isinstance(cfg_or_dict, dict):
        cfg_sec = cfg_or_dict.get("config", cfg_or_dict) if isinstance(cfg_or_dict.get("config"), dict) else cfg_or_dict
    else:
        cfg_sec = getattr(cfg_or_dict, "config", None)
    if isinstance(cfg_sec, dict) and cfg_sec.get("sync_retention") is not None:
        return validate_sync_retention(cfg_sec["sync_retention"])
    return DEFAULT_SYNC_RETENTION_COUNT


def _safe_read_regular_file_bytes(
    path: str,
    *,
    max_bytes: int = _MAX_CONFIG_BYTES,
    allow_symlink: bool = False,
) -> bytes:
    """Read regular file bytes with O_NONBLOCK, UID/type verification, optional O_NOFOLLOW, and size cap."""
    flags = os.O_RDONLY | getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_CLOEXEC", 0)
    if not allow_symlink:
        flags |= getattr(os, "O_NOFOLLOW", 0)
    fd = os.open(path, flags)
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise OSError(f"Refusing non-regular file: {path}")
        if st.st_uid not in (os.getuid(), 0):
            raise OSError(f"Refusing untrusted file uid {st.st_uid}: {path}")
        if st.st_size > max_bytes:
            raise InvalidConfigurationError(
                f"Configuration file exceeds {max_bytes} byte limit: {path}"
            )
        chunks: list[bytes] = []
        total = 0
        while True:
            chunk = os.read(fd, 65536)
            if not chunk:
                break
            total += len(chunk)
            if total > max_bytes:
                raise InvalidConfigurationError(
                    f"Configuration file exceeds {max_bytes} byte limit: {path}"
                )
            chunks.append(chunk)
        return b"".join(chunks)
    finally:
        with suppress(OSError):
            os.close(fd)


def _import_rsa_key_cached(pem_bytes: bytes):
    """Validate and parse RSA PEM bytes once per SHA-256 digest in-process."""
    from Crypto.PublicKey import RSA

    digest = hashlib.sha256(pem_bytes).digest()
    with _RSA_KEY_CACHE_LOCK:
        cached = _VALIDATED_RSA_KEY_CACHE.get(digest)
    if cached is not None:
        return RSA.construct(cached, consistency_check=False)

    key = RSA.import_key(pem_bytes)
    if key.has_private() and all(hasattr(key, a) for a in ("n", "e", "d", "p", "q", "u")):
        params = (int(key.n), int(key.e), int(key.d), int(key.p), int(key.q), int(key.u))
        with _RSA_KEY_CACHE_LOCK:
            if len(_VALIDATED_RSA_KEY_CACHE) >= _VALIDATED_RSA_KEY_CACHE_MAX:
                oldest = next(iter(_VALIDATED_RSA_KEY_CACHE))
                _VALIDATED_RSA_KEY_CACHE.pop(oldest, None)
            _VALIDATED_RSA_KEY_CACHE[digest] = params
    return key


class ConcurrentModificationError(OSError):
    """Raised when on-disk config.yaml fails compare-and-swap verification."""


class _GuardedRLock:
    """Reentrant lock enforcing runtime leaf-lock invariant against SyncPendingLock."""

    def __init__(self) -> None:
        self._lock = threading.RLock()

    def acquire(self, blocking: bool = True, timeout: float = -1) -> bool:
        if is_sync_pending_lock_held() or is_remote_sync_pending_lock_held():
            raise RuntimeError(
                "Leaf SyncPendingLock held: acquiring VaultFileLock or _mutation_lock is forbidden"
            )
        if timeout == -1:
            return self._lock.acquire(blocking=blocking)
        return self._lock.acquire(blocking=blocking, timeout=timeout)

    def release(self) -> None:
        self._lock.release()

    def __enter__(self) -> "_GuardedRLock":  # noqa: PYI034
        self.acquire()
        return self

    def __exit__(self, *args: object) -> None:
        self.release()


class _TrackedRLock(_GuardedRLock):
    """Thread-depth-tracked _GuardedRLock enabling deadlock-free post-lock wake-up checks without private RLock hooks."""

    def acquire(self, blocking: bool = True, timeout: float = -1) -> bool:
        acquired = super().acquire(blocking=blocking, timeout=timeout)
        if acquired:
            _mutation_lock_depth_tls.depth = int(getattr(_mutation_lock_depth_tls, "depth", 0)) + 1
        return acquired

    def release(self) -> None:
        super().release()
        cur = int(getattr(_mutation_lock_depth_tls, "depth", 0))
        _mutation_lock_depth_tls.depth = max(0, cur - 1)

    def is_held_by_current_thread(self) -> bool:
        return int(getattr(_mutation_lock_depth_tls, "depth", 0)) > 0


def mutation_lock_held_by_current_thread(cfg_obj: Any = None) -> bool:
    """Return True if current thread holds a _TrackedRLock (False cleanly for raw RLock / mocks)."""
    if cfg_obj is None:
        return int(getattr(_mutation_lock_depth_tls, "depth", 0)) > 0
    lock = getattr(cfg_obj, "_mutation_lock", None)
    checker = getattr(lock, "is_held_by_current_thread", None)
    if not callable(checker):
        return False
    return bool(checker())


def _build_cache_envelope(data_dict: dict, *, config_sha256: str) -> dict:
    return {
        "schema_version": 2,
        "config_sha256": str(config_sha256),
        "config": data_dict.get("config", {}),
        "connections": data_dict.get("connections", {}),
        "profiles": data_dict.get("profiles", {}),
    }


def _unwrap_cache_envelope(cache_obj: object, *, expected_sha256: str | None = None) -> dict | None:
    if not isinstance(cache_obj, dict):
        return None
    if cache_obj.get("schema_version") == 2:
        cached_sha = cache_obj.get("config_sha256")
        if expected_sha256 is not None and cached_sha != expected_sha256:
            return None
        if (
            not isinstance(cache_obj.get("config"), dict)
            or not isinstance(cache_obj.get("connections"), dict)
            or not isinstance(cache_obj.get("profiles"), dict)
        ):
            return None
        return {
            "config": cache_obj["config"],
            "connections": cache_obj["connections"],
            "profiles": cache_obj["profiles"],
        }
    if expected_sha256 is not None:
        return None
    if (
        isinstance(cache_obj.get("config"), dict)
        and isinstance(cache_obj.get("connections"), dict)
        and isinstance(cache_obj.get("profiles"), dict)
    ):
        return {
            "config": cache_obj["config"],
            "connections": cache_obj["connections"],
            "profiles": cache_obj["profiles"],
        }
    return None


class NoAliasDumper(yaml.SafeDumper):
    def ignore_aliases(self, data):
        return True


NoAliasDumper.add_representer(ScopedSecretStr, NoAliasDumper.represent_str)

@ClassHook
class configfile:
    ''' This class generates a configfile object. Containts a dictionary storing, config, nodes and profiles, normaly used by connection manager.

    ### Attributes:  

        - file         (str): Path/file to config file.

        - key          (str): Path/file to RSA key file.

        - config      (dict): Dictionary containing information of connection
                              manager configuration.

        - connections (dict): Dictionary containing all the nodes added to
                              connection manager.

        - profiles    (dict): Dictionary containing all the profiles added to
                              connection manager.

        - privatekey   (obj): Object containing the private key to encrypt 
                              passwords.

        - publickey    (obj): Object containing the public key to decrypt 
                              passwords.
        '''

    def __init__(self, conf = None, key = None, shared_config = None, *, recovery_mode = False, read_only: bool = False):
        read_only = bool(read_only)
        if read_only:
            recovery_mode = True
        self._mutation_lock = _TrackedRLock()
        self._cache_dirty = False
        self._enforce_context = True
        self._readonly_mount = False
        self._shared_config = shared_config
        self._connections_dict = {}
        ''' 
            
        ### Optional Parameters:  

            - conf (str): Path/file to config file. If left empty default
                          path is ~/.config/conn/config.yaml

            - key  (str): Path/file to RSA key file. If left empty default
                          path is ~/.config/conn/.osk

        '''
        home = os.path.expanduser("~")
        defaultdir = home + '/.config/conn'
        
        if conf is None:
            # Standard path: use ~/.config/conn and respect .folder redirection
            self.anchor_path = defaultdir
            self.defaultdir = defaultdir
            defaultdir_ro = _is_readonly_mount(defaultdir)
            if not recovery_mode and not defaultdir_ro:
                Path(defaultdir).mkdir(mode=0o700, parents=True, exist_ok=True)

            pathfile = defaultdir + '/.folder'
            if os.path.lexists(pathfile):
                configdir = read_safe_folder_pointer(defaultdir, fallback_to_default=True)
            elif not recovery_mode and not defaultdir_ro:
                try:
                    configdir = write_safe_folder_pointer(defaultdir, defaultdir)
                except ConnpyError as exc:
                    printer.warning(f"Failed to create .folder pointer safely: {exc}")
                    configdir = defaultdir
            else:
                configdir = defaultdir

            configdir_ro = _is_readonly_mount(configdir)
            self._readonly_mount = bool(configdir_ro)
            self.defaultdir = configdir
            self.file = configdir + '/config.yaml'
            self.key = key or (configdir + '/.osk')
            self.cachefile = configdir + '/.config.cache.json'
            self.fzf_cachefile = configdir + '/.fzf_nodes_cache.txt'
            self.folders_cachefile = configdir + '/.folders_cache.txt'
            self.profiles_cachefile = configdir + '/.profiles_cache.txt'

            # Initialize security state and verify crash journal BEFORE any legacy/config writes
            self._init_security_state(recovery_mode=recovery_mode, read_only=read_only)

            # Ensure redirected directories exist
            if not recovery_mode and not configdir_ro:
                Path(configdir).mkdir(mode=0o700, parents=True, exist_ok=True)
                Path(f"{configdir}/plugins").mkdir(mode=0o700, parents=True, exist_ok=True)

            # Backwards compatibility: Migrate from JSON to YAML only for default path
            legacy_json = configdir + '/config.json'
            legacy_noext = configdir + '/config'
            legacy_file = None
            if os.path.exists(legacy_json): legacy_file = legacy_json
            elif os.path.exists(legacy_noext): legacy_file = legacy_noext

            if (
                not os.path.exists(self.file)
                and legacy_file
                and not recovery_mode
                and not self._recovery_readonly
                and not configdir_ro
            ):
                try:
                    with open(legacy_file, 'r') as f:
                        old_data = json.load(f)
                    if not self._validate_config(old_data):
                        printer.warning(f"Legacy config {legacy_file} has invalid structure, skipping migration.")
                    else:
                        mig_yaml_text = yaml.dump(
                            old_data,
                            Dumper=NoAliasDumper,
                            default_flow_style=False,
                            sort_keys=False,
                        )
                        mig_yaml_sha = hashlib.sha256(mig_yaml_text.encode("utf-8")).hexdigest()
                        self._atomic_write_text_unlocked(
                            self.file,
                            lambda f, _txt=mig_yaml_text: f.write(_txt),
                        )
                        # Verify the written YAML can be read back correctly
                        verify = _fast_yaml_safe_load(
                            _safe_read_regular_file_bytes(self.file).decode("utf-8")
                        )
                        if not self._validate_config(verify):
                            os.remove(self.file)
                            printer.warning("YAML verification failed after migration, keeping legacy config.")
                        else:
                            # Note: cachefile is derived later, we use temp one for migration sync
                            temp_cache = configdir + '/.config.cache.json'
                            env_obj = _build_cache_envelope(old_data, config_sha256=mig_yaml_sha)
                            self._atomic_write_text_unlocked(
                                temp_cache,
                                lambda f, _obj=env_obj: json.dump(_obj, f),
                            )
                            backup_path = legacy_file + ".backup"
                            shutil.move(legacy_file, backup_path)
                            self._harden_single_file_0600(backup_path)
                            printer.success(f"Migrated legacy config ({len(old_data.get('connections',{}))} folders/nodes) into YAML and Cache successfully!")
                except Exception as e:  # noqa: BLE001
                    if os.path.exists(self.file):
                        with suppress(OSError):
                            os.remove(self.file)
                    printer.warning(f"Failed to migrate legacy config: {e}")
        else:
            # Custom path (common in tests): isolate everything to the conf parent directory
            self.file = os.path.abspath(conf)
            configdir = os.path.dirname(self.file)
            configdir_ro = _is_readonly_mount(configdir)
            self._readonly_mount = bool(configdir_ro)
            self.anchor_path = configdir
            self.defaultdir = configdir
            self.key = os.path.abspath(key) if key else (configdir + '/.osk')
            self.cachefile = configdir + '/.config.cache.json'
            self.fzf_cachefile = configdir + '/.fzf_nodes_cache.txt'
            self.folders_cachefile = configdir + '/.folders_cache.txt'
            self.profiles_cachefile = configdir + '/.profiles_cache.txt'
            self._init_security_state(recovery_mode=recovery_mode, read_only=read_only)

        # Upgrade migration: tighten legacy 0o775/0o755 dirs to 0o700 and 0o644 files to 0o600 first
        if (
            not getattr(self, "_recovery_mode", False)
            and not getattr(self, "_readonly_snapshot", False)
            and (
                not configdir_ro
                or (
                    self.anchor_path != self.defaultdir
                    and not _is_readonly_mount(self.anchor_path)
                )
            )
        ):
            self._harden_existing_config_files_0600()

        if self._recovery_mode:
            loaded = None
            if os.path.lexists(self.file):
                try:
                    rec_bytes = _safe_read_regular_file_bytes(self.file)
                    self._loaded_config_sha256 = hashlib.sha256(rec_bytes).hexdigest()
                    parsed_rec = _fast_yaml_safe_load(rec_bytes.decode("utf-8"))
                    if isinstance(parsed_rec, dict) and all(
                        isinstance(parsed_rec.get(k), dict)
                        for k in ("config", "connections", "profiles")
                    ):
                        loaded = parsed_rec
                    else:
                        self._recovery_readonly = True
                        self._recovery_parse_failed = True
                except (OSError, UnicodeDecodeError, yaml.YAMLError, InvalidConfigurationError):
                    loaded = None
                    self._recovery_readonly = True
                    self._recovery_parse_failed = True
            else:
                self._recovery_readonly = True
            config = loaded or {
                "config": {"case": False, "idletime": 30, "fzf": False},
                "connections": {},
                "profiles": {},
            }
        elif os.path.exists(self.file):
            config = self._loadconfig(self.file)
        elif configdir_ro:
            raise InvalidConfigurationError(
                f"Configuration file does not exist on read-only filesystem: {self.file}"
            )
        else:
            config = self._createconfig(self.file)

        self._config_dict = config["config"]
        self._connections_dict = config["connections"]
        self._profiles_dict = config["profiles"]

        if self._recovery_mode:
            with suppress(Exception):
                self._rebuild_uid_index_unlocked(allow_dup_diag=True)
        else:
            self._rebuild_uid_index_unlocked(allow_dup_diag=False)

        self._privatekey_obj = None
        self._publickey_obj = None
        has_keybag = bool(self.keybag_path and os.path.lexists(self.keybag_path))
        if self._recovery_mode:
            v2_active = False
            if os.path.lexists(self.key) and not os.path.islink(self.key):
                with suppress(Exception):
                    self._privatekey_obj = self._load_and_validate_key(self.key)
        else:
            v2_active = self._is_v2_security_active()
            if not v2_active and not has_keybag:
                if not os.path.lexists(self.key):
                    if not configdir_ro:
                        self._privatekey_obj = self._createkey(self.key)
                else:
                    self._privatekey_obj = self._load_and_validate_key(self.key)
            elif os.path.lexists(self.key):
                self._privatekey_obj = self._load_and_validate_key(self.key)

        # Self-heal text caches if they are missing (never in recovery read-only mode or ST_RDONLY)
        if not self._recovery_readonly and not configdir_ro and (
            not os.path.exists(self.fzf_cachefile)
            or not os.path.exists(self.folders_cachefile)
            or not os.path.exists(self.profiles_cachefile)
        ):
            self._generate_nodes_cache()

    def _init_security_state(self, *, recovery_mode: bool = False, read_only: bool = False):
        """Initialize shared v2 security, UID index, and crash-journal guards."""
        if "_mutation_lock" not in self.__dict__:
            self._mutation_lock = _TrackedRLock()
        self._recovery_mode = bool(recovery_mode or read_only)
        self._recovery_readonly = bool(read_only)
        self._recovery_parse_failed = False
        self._allow_recovery_write = False
        self._recovery_write_scope = None
        self._diagnostic_duplicate_uids = []
        self._loaded_config_sha256 = None
        self._restore_txn_owner: int | None = None
        self._reloading_owner_tid: int | None = None
        self._in_memory_stale = False
        self._uid_to_coord_index = None
        self._uid_index_gen = -1
        if not hasattr(self, "_connections_mutation_gen"):
            self._connections_mutation_gen = 0
        self._v2_active_cache = None
        self._tx_v2_active_depth = 0
        self._tx_v2_active_val = None

        eff_dir = getattr(self, "defaultdir", "") or ""
        if eff_dir:
            self.keybag_path = os.path.join(eff_dir, KEYBAG_FILENAME)

            def _lockfree_config_settings() -> dict:
                for _ in range(3):
                    raw_cfg = self.__dict__.get("_config_dict")
                    if not isinstance(raw_cfg, dict):
                        return {}
                    try:
                        return dict(raw_cfg)
                    except RuntimeError:
                        continue
                return {}

            self.secret_store = SecretStore(
                eff_dir,
                keybag_path=self.keybag_path,
                config_settings_getter=_lockfree_config_settings,
            )
            migrate_journal_path = os.path.join(eff_dir, MIGRATE_JOURNAL_FILENAME)
            restore_journal_path = os.path.join(eff_dir, RESTORE_JOURNAL_FILENAME)
            if os.path.lexists(migrate_journal_path) or os.path.lexists(restore_journal_path):
                if not self._recovery_mode and not getattr(self, "_readonly_snapshot", False):
                    _assert_no_active_journals_locked(eff_dir, allow_migrate_journal=False)
                self._recovery_readonly = True
        else:
            self.keybag_path = None
            self.secret_store = None

    @classmethod
    def load_validated_snapshot(
        cls,
        conf_path,
        *,
        raw_bytes=None,
        key_path=None,
        key_bytes=None,
        shared_config=None,
        anchor_path=None,
        recovery_mode=False,
    ):
        """Build an isolated read-only snapshot without invoking __init__ or write side effects."""
        abs_conf = os.path.abspath(conf_path)
        if raw_bytes is None:
            raw_bytes = _safe_read_regular_file_bytes(abs_conf, allow_symlink=not recovery_mode)
        raw_bytes_obj = raw_bytes if isinstance(raw_bytes, (bytes, bytearray)) else str(raw_bytes).encode("utf-8")
        try:
            text = raw_bytes_obj.decode("utf-8")
        except UnicodeDecodeError as exc:
            raise InvalidConfigurationError(f"Invalid UTF-8 in configuration file: {exc}") from None
        try:
            data = _fast_yaml_safe_load(text)
        except yaml.YAMLError as exc:
            raise InvalidConfigurationError(f"Failed to parse YAML configuration: {exc}") from None

        inst = cls.__new__(cls)
        inst._readonly_snapshot = True
        inst._mutation_lock = _TrackedRLock()
        inst._cache_dirty = False
        inst._enforce_context = True
        inst._shared_config = shared_config
        inst._config_dict = {}
        inst._connections_dict = {}
        inst._profiles_dict = {}
        inst.file = abs_conf
        configdir = os.path.dirname(abs_conf)
        inst._readonly_mount = bool(_is_readonly_mount(configdir))
        inst.defaultdir = configdir
        inst.anchor_path = os.path.abspath(anchor_path) if anchor_path else configdir
        inst.key = os.path.abspath(key_path) if key_path else os.path.join(configdir, ".osk")
        inst.cachefile = os.path.join(configdir, ".config.cache.json")
        inst.fzf_cachefile = os.path.join(configdir, ".fzf_nodes_cache.txt")
        inst.folders_cachefile = os.path.join(configdir, ".folders_cache.txt")
        inst.profiles_cachefile = os.path.join(configdir, ".profiles_cache.txt")
        inst._publickey_obj = None

        inst._init_security_state(recovery_mode=recovery_mode)
        if not recovery_mode and inst.defaultdir:
            _assert_no_active_journals_locked(inst.defaultdir)
        inst._validate_config_strict(data, allow_dup_diag=bool(recovery_mode))

        if key_bytes is not None:
            if not key_bytes:
                raise InvalidConfigurationError("Failed to load RSA key file")
            try:
                raw_key_bytes = bytes(key_bytes) if isinstance(key_bytes, (bytes, bytearray)) else str(key_bytes).encode("utf-8")
                inst._privatekey_obj = _import_rsa_key_cached(raw_key_bytes)
            except (ValueError, TypeError, IndexError):
                raise InvalidConfigurationError("Failed to load RSA key file") from None
        else:
            inst._privatekey_obj = None

        inst.config = deepcopy(data["config"])
        inst.connections = deepcopy(data["connections"])
        inst.profiles = deepcopy(data["profiles"])
        inst._loaded_config_sha256 = hashlib.sha256(bytes(raw_bytes_obj)).hexdigest()
        inst._rebuild_uid_index_unlocked(allow_dup_diag=bool(recovery_mode))
        if not recovery_mode:
            inst._is_v2_security_active()
        return inst

    def get_effective_sync_instance(self) -> str | None:
        return get_effective_sync_instance(self)

    def get_effective_sync_retention(self) -> int:
        return get_effective_sync_retention(self)

    @property
    def config(self):
        lock = self.__dict__.get("_mutation_lock")
        if lock is not None:
            with lock:
                return self.__dict__.get("_config_dict", {})
        return self.__dict__.get("_config_dict", {})

    @config.setter
    def config(self, value):
        lock = self.__dict__.get("_mutation_lock")

        def _apply():
            existing = self.__dict__.get("_config_dict")
            if isinstance(existing, dict) and isinstance(value, dict) and value is not existing:
                existing.clear()
                existing.update(value)
            else:
                self._config_dict = value
            self._v2_active_cache = None

        if lock is not None:
            with lock:
                _apply()
        else:
            _apply()

    @property
    def connections(self):
        lock = self.__dict__.get("_mutation_lock")
        if lock is not None:
            with lock:
                return self.__dict__.get("_connections_dict", {})
        return self.__dict__.get("_connections_dict", {})

    @connections.setter
    def connections(self, value):
        lock = self.__dict__.get("_mutation_lock")

        def _apply():
            existing = self.__dict__.get("_connections_dict")
            if isinstance(existing, dict) and isinstance(value, dict) and value is not existing:
                existing.clear()
                existing.update(value)
            else:
                self._connections_dict = value
            self._connections_mutation_gen = int(self.__dict__.get("_connections_mutation_gen", 0)) + 1
            self._uid_to_coord_index = None
            self._uid_index_gen = -1
            self._v2_active_cache = None

        if lock is not None:
            with lock:
                _apply()
        else:
            _apply()

    @property
    def profiles(self):
        lock = self.__dict__.get("_mutation_lock")
        if lock is not None:
            with lock:
                return self.__dict__.get("_profiles_dict", {})
        return self.__dict__.get("_profiles_dict", {})

    @profiles.setter
    def profiles(self, value):
        lock = self.__dict__.get("_mutation_lock")

        def _apply():
            existing = self.__dict__.get("_profiles_dict")
            if isinstance(existing, dict) and isinstance(value, dict) and value is not existing:
                existing.clear()
                existing.update(value)
            else:
                self._profiles_dict = value
            self._v2_active_cache = None

        if lock is not None:
            with lock:
                _apply()
        else:
            _apply()

    def _invalidate_connections_index_unlocked(self):
        """Mark _uid_to_coord_index and v2 status cache stale after out-of-band/in-place mutation."""
        self._connections_mutation_gen = int(self.__dict__.get("_connections_mutation_gen", 0)) + 1
        self._uid_to_coord_index = None
        self._uid_index_gen = -1
        self._v2_active_cache = None

    def _has_any_enc_v2_tokens(self) -> bool:
        """Scan config/connections/profiles for any enc:v2 envelope token (including inline compose)."""
        stack: list[object] = []
        cfg_dict = getattr(self, "config", None)
        if isinstance(cfg_dict, dict):
            if "ai" in cfg_dict:
                stack.append(cfg_dict["ai"])
            if "sso" in cfg_dict:
                stack.append(cfg_dict["sso"])
        conns = self.connections
        if conns:
            stack.append(conns)
        profs = getattr(self, "profiles", None)
        if profs:
            stack.append(profs)

        while stack:
            cur = stack.pop()
            if isinstance(cur, str):
                if "enc:v2:" not in cur:
                    continue
                if is_enc_v2_blob(cur):
                    return True
                if is_compose_expression(cur):
                    body = cur[len("compose:"):]
                    if body.strip():
                        with suppress(Exception):
                            for tok_type, tok_val in _tokenize_compose_body(body):
                                if tok_type in ("bare_lit", "quoted_lit") and is_enc_v2_blob(tok_val):
                                    return True
            elif isinstance(cur, dict):
                stack.extend(cur.values())
            elif isinstance(cur, (list, tuple)):
                stack.extend(cur)
        return False

    def _compute_is_v2_security_active_uncached(self) -> bool:
        """Fail-closed evaluation of enc:v2 vault activation (safe on bare object.__new__ clones)."""
        raw_cfg = getattr(self, "config", None)
        if not isinstance(raw_cfg, dict):
            raw_cfg = {}
        raw_min = raw_cfg.get("min_security_version", 1)
        if isinstance(raw_min, bool) or not isinstance(raw_min, int) or raw_min < 1:
            raise KeybagIntegrityError(f"Invalid min_security_version: {raw_min!r}")

        eff_dir = getattr(self, "defaultdir", "") or ""
        if not eff_dir and getattr(self, "file", None):
            eff_dir = os.path.dirname(os.path.abspath(self.file))
        eff_keybag_path = getattr(self, "keybag_path", None) or (
            os.path.join(eff_dir, KEYBAG_FILENAME) if eff_dir else ""
        )
        kb_exists = bool(eff_keybag_path and os.path.lexists(eff_keybag_path))
        store = getattr(self, "secret_store", None)

        if raw_min >= 2 or kb_exists:
            if store is None or not kb_exists:
                raise KeybagIntegrityError(
                    "Uninitialized/bare configfile clone or missing keybag.json on enc:v2 inventory"
                )
            read_keybag_public_header(eff_keybag_path)
            return True
        if self._has_any_enc_v2_tokens():
            raise KeybagIntegrityError(
                "Uninitialized/bare configfile clone or missing keybag.json on enc:v2 inventory"
            )
        return False

    def _is_v2_security_active(self) -> bool:
        """Cached v2 activation check obeying active transactional cache and bare-clone safety."""
        if getattr(self, "_tx_v2_active_depth", 0) > 0:
            cached_tx = getattr(self, "_tx_v2_active_val", None)
            if cached_tx is not None:
                return bool(cached_tx)

        raw_cfg = getattr(self, "config", None)
        if not isinstance(raw_cfg, dict):
            raw_cfg = {}
        raw_min = raw_cfg.get("min_security_version", 1)
        if isinstance(raw_min, bool) or not isinstance(raw_min, int) or raw_min < 1:
            raise KeybagIntegrityError(f"Invalid min_security_version: {raw_min!r}")

        eff_dir = getattr(self, "defaultdir", "") or ""
        if not eff_dir and getattr(self, "file", None):
            eff_dir = os.path.dirname(os.path.abspath(self.file))
        eff_keybag_path = getattr(self, "keybag_path", None) or (
            os.path.join(eff_dir, KEYBAG_FILENAME) if eff_dir else ""
        )
        kb_stat = None
        if eff_keybag_path:
            try:
                st = os.lstat(eff_keybag_path)
                kb_stat = (int(st.st_dev), int(st.st_ino), int(st.st_mtime_ns), int(st.st_size))
            except FileNotFoundError:
                kb_stat = None

        cache = getattr(self, "_v2_active_cache", None)
        gen = int(getattr(self, "_connections_mutation_gen", 0))
        store = getattr(self, "secret_store", None)
        ai_sso_sig = (
            repr(raw_cfg.get("ai")) if isinstance(raw_cfg.get("ai"), dict) else None,
            repr(raw_cfg.get("sso")) if isinstance(raw_cfg.get("sso"), dict) else None,
        )
        cache_key = (raw_min, kb_stat, gen, store is not None, len(getattr(self, "profiles", {}) or {}), ai_sso_sig)
        if isinstance(cache, tuple) and len(cache) == 2 and cache[0] == cache_key:
            return bool(cache[1])

        result = self._compute_is_v2_security_active_uncached()
        if "_v2_active_cache" in self.__dict__:
            self._v2_active_cache = (cache_key, result)
        return result

    def _get_coord_entry_unlocked(self, coord):
        folder, subfolder, nid = coord
        conns = self.connections
        if not isinstance(conns, dict):
            return None
        if folder == "":
            bucket = conns
        elif subfolder == "":
            bucket = conns.get(folder)
        else:
            f_dict = conns.get(folder)
            bucket = f_dict.get(subfolder) if isinstance(f_dict, dict) else None
        if not isinstance(bucket, dict):
            return None
        entry = bucket.get(nid)
        if isinstance(entry, dict) and entry.get("type") not in ("folder", "subfolder"):
            return entry
        return None

    def _rebuild_uid_index_unlocked(self, *, allow_dup_diag: bool | None = None):
        if allow_dup_diag is None:
            allow_dup_diag = bool(getattr(self, "_recovery_mode", False))
        new_idx = {}
        dups = []

        def _visit(coord, entry):
            if not isinstance(entry, dict):
                return
            uid = entry.get("unique_id")
            if isinstance(uid, str) and uid:
                prev = new_idx.get(uid)
                if prev is not None and prev != coord:
                    if allow_dup_diag:
                        dups.append((uid, prev, coord))
                    else:
                        raise InvalidConfigurationError(
                            f"Duplicate node unique_id {uid!r} at {prev} and {coord}"
                        )
                else:
                    new_idx[uid] = coord

        conns = self.connections
        if isinstance(conns, dict):
            for k1, v1 in conns.items():
                if k1 == "type" or not isinstance(v1, dict):
                    continue
                t1 = v1.get("type")
                if t1 == "folder":
                    for k2, v2 in v1.items():
                        if k2 == "type" or not isinstance(v2, dict):
                            continue
                        if v2.get("type") == "subfolder":
                            for k3, v3 in v2.items():
                                if k3 == "type" or not isinstance(v3, dict):
                                    continue
                                if v3.get("type") not in ("folder", "subfolder"):
                                    _visit((k1, k2, k3), v3)
                        else:
                            _visit((k1, "", k2), v2)
                elif t1 != "subfolder":
                    _visit(("", "", k1), v1)

        if allow_dup_diag:
            self._diagnostic_duplicate_uids = dups
            if dups:
                self._recovery_readonly = True

        self._uid_to_coord_index = new_idx
        self._uid_index_gen = int(getattr(self, "_connections_mutation_gen", 0))
        return new_idx

    def _get_coherent_uid_index_unlocked(self):
        cur_gen = int(getattr(self, "_connections_mutation_gen", 0))
        idx = getattr(self, "_uid_to_coord_index", None)
        idx_gen = int(getattr(self, "_uid_index_gen", -1))
        if idx is None or idx_gen != cur_gen:
            return self._rebuild_uid_index_unlocked(allow_dup_diag=False)
        return idx

    @property
    def privatekey(self):
        if getattr(self, '_privatekey_obj', None) is None:
            if not os.path.lexists(self.key):
                has_keybag = bool(getattr(self, "keybag_path", None) and os.path.lexists(self.keybag_path))
                if (
                    getattr(self, '_readonly_snapshot', False)
                    or getattr(self, '_recovery_mode', False)
                    or getattr(self, '_readonly_mount', False)
                    or _is_readonly_mount(self.key)
                    or has_keybag
                    or self._is_v2_security_active()
                ):
                    raise FileNotFoundError(f"RSA key file not found: {self.key}")
                self._privatekey_obj = self._createkey(self.key)
            else:
                self._privatekey_obj = self._load_and_validate_key(self.key)
        return self._privatekey_obj

    @privatekey.setter
    def privatekey(self, value):
        self._privatekey_obj = value

    @property
    def publickey(self):
        if getattr(self, '_publickey_obj', None) is None:
            self._publickey_obj = self.privatekey.publickey()
        return self._publickey_obj

    @publickey.setter
    def publickey(self, value):
        self._publickey_obj = value


    def get_effective_ai_with_provenance(self):
        """Return (effective_ai_dict, provenance_map) distinguishing 'user' vs 'shared' secrets."""
        import copy

        val = self.config.get("ai")
        shared_cfg = self._shared_config
        raw_shared = (
            shared_cfg.config.get("ai")
            if shared_cfg is not None and isinstance(getattr(shared_cfg, "config", None), dict)
            else None
        )
        shared_ai = copy.deepcopy(raw_shared) if isinstance(raw_shared, dict) and raw_shared else {}
        user_ai = copy.deepcopy(val) if isinstance(val, dict) else {}

        has_user_eng = any(
            k in user_ai for k in ("engineer_api_key", "engineer_auth")
        ) or (isinstance(user_ai.get("engineer"), dict) and "api_key" in user_ai["engineer"])
        has_user_arch = any(
            k in user_ai for k in ("architect_api_key", "architect_auth")
        ) or (isinstance(user_ai.get("architect"), dict) and "api_key" in user_ai["architect"])

        provenance = {
            "engineer": (
                "user"
                if (has_user_eng or not shared_ai)
                else (
                    "shared"
                    if any(k in shared_ai for k in ("engineer_api_key", "engineer_auth"))
                    or (isinstance(shared_ai.get("engineer"), dict) and "api_key" in shared_ai["engineer"])
                    else "user"
                )
            ),
            "architect": (
                "user"
                if (has_user_arch or not shared_ai)
                else (
                    "shared"
                    if any(k in shared_ai for k in ("architect_api_key", "architect_auth"))
                    or (isinstance(shared_ai.get("architect"), dict) and "api_key" in shared_ai["architect"])
                    else "user"
                )
            ),
            "mcp_servers": {},
            "mcp_server_fields": {},
        }

        if not shared_ai:
            eff_user_mcp = user_ai.get("mcp_servers") if isinstance(user_ai.get("mcp_servers"), dict) else {}
            for srv_name, srv_cfg in eff_user_mcp.items():
                provenance["mcp_servers"][srv_name] = "user"
                if isinstance(srv_cfg, dict):
                    for fk in ("token", "api_key", "bearer_token", "secret", "password", "url"):
                        if fk in srv_cfg:
                            provenance["mcp_server_fields"][(srv_name, fk)] = "user"
                    if isinstance(srv_cfg.get("headers"), dict):
                        for hk in srv_cfg["headers"]:
                            provenance["mcp_server_fields"][(srv_name, "headers", hk)] = "user"
            return user_ai, provenance

        base = copy.deepcopy(shared_ai)
        if has_user_eng:
            base.pop("engineer_api_key", None)
            base.pop("engineer_auth", None)
            if isinstance(base.get("engineer"), dict):
                base["engineer"].pop("api_key", None)
        if has_user_arch:
            base.pop("architect_api_key", None)
            base.pop("architect_auth", None)
            if isinstance(base.get("architect"), dict):
                base["architect"].pop("api_key", None)

        shared_mcp = shared_ai.get("mcp_servers") if isinstance(shared_ai.get("mcp_servers"), dict) else {}
        user_mcp = user_ai.get("mcp_servers") if isinstance(user_ai.get("mcp_servers"), dict) else {}
        for srv_name in set(shared_mcp) | set(user_mcp):
            s_entry = shared_mcp.get(srv_name) if isinstance(shared_mcp.get(srv_name), dict) else {}
            u_entry = user_mcp.get(srv_name) if isinstance(user_mcp.get(srv_name), dict) else {}
            s_creds = any(
                s_entry.get(k) not in (None, "")
                for k in ("token", "api_key", "bearer_token", "secret", "password")
            ) or bool(isinstance(s_entry.get("headers"), dict) and s_entry["headers"])
            u_creds = any(
                u_entry.get(k) not in (None, "")
                for k in ("token", "api_key", "bearer_token", "secret", "password")
            ) or bool(isinstance(u_entry.get("headers"), dict) and u_entry["headers"])
            provenance["mcp_servers"][srv_name] = "user" if (u_creds or srv_name not in shared_mcp) else ("shared" if s_creds else "user")
            for fk in ("token", "api_key", "bearer_token", "secret", "password", "url"):
                if fk in u_entry:
                    provenance["mcp_server_fields"][(srv_name, fk)] = "user"
                elif fk in s_entry:
                    provenance["mcp_server_fields"][(srv_name, fk)] = "shared"
            s_hdrs = s_entry.get("headers") if isinstance(s_entry.get("headers"), dict) else {}
            u_hdrs = u_entry.get("headers") if isinstance(u_entry.get("headers"), dict) else {}
            for hk in set(s_hdrs) | set(u_hdrs):
                provenance["mcp_server_fields"][(srv_name, "headers", hk)] = "user" if hk in u_hdrs else "shared"

        if val is not None and isinstance(val, dict):
            def deep_merge(d1, d2):
                for k, v in d2.items():
                    if isinstance(v, dict) and k in d1 and isinstance(d1[k], dict):
                        deep_merge(d1[k], v)
                    else:
                        d1[k] = copy.deepcopy(v)

            deep_merge(base, user_ai)
        return base, provenance

    def get_effective_setting(self, key, default=None):
        """Get config setting with shared fallback for inheritable keys."""
        val = self.config.get(key)
        if key == "ai":
            if val is not None:
                if self._shared_config:
                    import copy
                    raw_shared = self._shared_config.config.get(key)
                    base = copy.deepcopy(raw_shared) if isinstance(raw_shared, dict) and raw_shared else None
                    if isinstance(base, dict) and isinstance(val, dict):
                        # Credential isolation:
                        # If user defines engineer credentials, discard shared ones
                        if "engineer_api_key" in val or "engineer_auth" in val:
                            base.pop("engineer_api_key", None)
                            base.pop("engineer_auth", None)
                        # If user defines architect credentials, discard shared ones
                        if "architect_api_key" in val or "architect_auth" in val:
                            base.pop("architect_api_key", None)
                            base.pop("architect_auth", None)
                            
                        # Recursive update for inner dictionaries (like mcp_servers or model details)
                        def deep_merge(d1, d2):
                            for k, v in d2.items():
                                if isinstance(v, dict) and k in d1 and isinstance(d1[k], dict):
                                    deep_merge(d1[k], v)
                                else:
                                    d1[k] = copy.deepcopy(v)
                        deep_merge(base, val)
                        return base
                return val
            elif self._shared_config:
                raw_shared = self._shared_config.config.get(key)
                if isinstance(raw_shared, dict) and raw_shared:
                    return deepcopy(raw_shared)
                return default
        
        return val if val is not None else default


    def _validate_config_entry_unlocked(self, entry):
        """Strictly validate tags, fallback, and password compose syntax on a node or profile entry."""
        if not isinstance(entry, dict):
            return
        if "tags" in entry and entry["tags"] not in ("", None):
            validate_auth_budget_tags(entry["tags"])
        if "fallback" in entry and entry["fallback"] not in (None, "", []):
            validate_fallback_entries(entry["fallback"])
        pw = entry.get("password")
        if is_compose_expression(pw):
            validate_compose_syntax(pw)
        elif isinstance(pw, (list, tuple)):
            for item in pw:
                if is_compose_expression(item):
                    validate_compose_syntax(item)

    def _walk_connections_validate_unlocked(
        self,
        container,
        *,
        seen_uids=None,
        allow_dup_diag: bool = False,
        _prefix: tuple[str, ...] = (),
    ):
        """Recursively validate all connection dicts inside nested folders/subfolders."""
        if not isinstance(container, dict):
            raise TypeError("Connections container must be a dict")
        for key, val in container.items():
            if key == "type" or not isinstance(val, dict):
                continue
            entry_type = val.get("type")
            coord_path = (*_prefix, key)
            if entry_type in ("folder", "subfolder"):
                self._walk_connections_validate_unlocked(
                    val,
                    seen_uids=seen_uids,
                    allow_dup_diag=allow_dup_diag,
                    _prefix=coord_path,
                )
            else:
                self._validate_config_entry_unlocked(val)
                if seen_uids is not None:
                    uid = val.get("unique_id")
                    if isinstance(uid, str) and uid:
                        prev = seen_uids.get(uid)
                        if prev is not None and prev != coord_path:
                            if not allow_dup_diag:
                                raise ValueError(
                                    f"Duplicate node unique_id {uid!r} at {prev} and {coord_path}"
                                )
                        else:
                            seen_uids[uid] = coord_path

    def _validate_config_strict(self, data, *, allow_dup_diag: bool = False):
        """Strictly validate config structure, budgets, UIDs, and fallback rules; raises on error."""
        if not isinstance(data, dict):
            raise TypeError("Config root must be a dict")
        required = {"config", "connections", "profiles"}
        if not required.issubset(data.keys()):
            raise ValueError("Config missing required sections")
        if not isinstance(data["config"], dict):
            raise TypeError("'config' section must be a dict")
        if not isinstance(data["connections"], dict):
            raise TypeError("'connections' section must be a dict")
        if not isinstance(data["profiles"], dict):
            raise TypeError("'profiles' section must be a dict")
        cfg_sec = data["config"]
        if "allow_remote_admin_backup" in cfg_sec:
            raise ValueError(
                "'allow_remote_admin_backup' is restricted to server.yaml and rejected in personal config.yaml"
            )
        defaultdir = getattr(self, "defaultdir", None)
        if defaultdir and (
            os.path.lexists(os.path.join(defaultdir, SERVER_CONFIG_FILENAME))
            or os.path.lexists(os.path.join(defaultdir, SERVER_MIGRATED_FILENAME))
        ):
            residual = [k for k in ("require_auth", "sso") if k in cfg_sec]
            tls_sec = cfg_sec.get("tls")
            if isinstance(tls_sec, dict):
                residual.extend(
                    f"tls.{k}" for k in sorted(_SERVER_DAEMON_TLS_KEYS) if k in tls_sec
                )
            if residual:
                warn_key = getattr(self, "file", None) or defaultdir
                should_warn = False
                with _WARNED_PERSONAL_SERVER_KEYS_LOCK:
                    if warn_key not in _WARNED_PERSONAL_SERVER_KEYS:
                        _WARNED_PERSONAL_SERVER_KEYS.add(warn_key)
                        should_warn = True
                if should_warn:
                    printer.warning(
                        f"Ignoring legacy server keys {residual} in '{warn_key}' because server.yaml is active."
                    )
        if "unlock_ttl_seconds" in cfg_sec and cfg_sec["unlock_ttl_seconds"] is not None:
            parse_unlock_ttl(cfg_sec["unlock_ttl_seconds"])
        if (
            "auto_cache_interactive_unlock" in cfg_sec
            and cfg_sec["auto_cache_interactive_unlock"] is not None
            and not isinstance(cfg_sec["auto_cache_interactive_unlock"], bool)
        ):
            raise ValueError("auto_cache_interactive_unlock must be a boolean")
        if "min_security_version" in cfg_sec and cfg_sec["min_security_version"] is not None:
            msv = cfg_sec["min_security_version"]
            if isinstance(msv, bool) or not isinstance(msv, int) or msv < 1:
                raise KeybagIntegrityError(f"Invalid min_security_version: {msv!r}")
        if "sync_instance" in cfg_sec and cfg_sec["sync_instance"] is not None:
            validate_sync_instance(cfg_sec["sync_instance"])
        if "sync_retention" in cfg_sec and cfg_sec["sync_retention"] is not None:
            validate_sync_retention(cfg_sec["sync_retention"])
        from .cli.hud_mux import validate_hud_settings

        validate_hud_settings(cfg_sec)
        validate_config_auth_settings(cfg_sec)
        self._walk_connections_validate_unlocked(
            data["connections"],
            seen_uids={},
            allow_dup_diag=allow_dup_diag,
        )
        for prof_val in data["profiles"].values():
            if not isinstance(prof_val, dict):
                raise TypeError("Each profile entry must be a dict")
            self._validate_config_entry_unlocked(prof_val)

    def _validate_config(self, data):
        """Verify config data has the required structure."""
        try:
            self._validate_config_strict(
                data,
                allow_dup_diag=bool(getattr(self, "_recovery_mode", False)),
            )
        except (ValueError, TypeError, SanitizedAuthError, InvalidConfigurationError):
            return False
        return True

    def _atomic_write_text_unlocked(self, target_path, writer, *, expected_fingerprint=None, fsync_file=True):
        """Atomically write text file with symlink refusal, 0o600 mode, optional fsync, CAS, and os.replace."""
        if os.path.islink(target_path):
            raise OSError(f"Refusing to write through symlink: {target_path}")
        target_dir = os.path.dirname(os.path.abspath(target_path)) or "."
        os.makedirs(target_dir, exist_ok=True)
        fd, tmp_path = tempfile.mkstemp(
            dir=target_dir,
            prefix=f".{os.path.basename(target_path)}.",
            suffix=".tmp",
        )
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as f:
                os.fchmod(f.fileno(), 0o600)
                writer(f)
                f.flush()
                if fsync_file:
                    os.fsync(f.fileno())
            if expected_fingerprint is not None:
                open_flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
                try:
                    cur_fd = os.open(target_path, open_flags)
                except OSError as exc:
                    raise ConcurrentModificationError(
                        f"Concurrent modification check failed on {target_path}: {exc}"
                    ) from None
                cur_fd_owned = True
                try:
                    with os.fdopen(cur_fd, "rb") as cur_fp:
                        cur_fd_owned = False
                        cur_st = os.fstat(cur_fp.fileno())
                        cur_bytes = cur_fp.read()
                finally:
                    if cur_fd_owned:
                        with suppress(OSError):
                            os.close(cur_fd)
                cur_fp_tuple = (
                    int(cur_st.st_ino),
                    int(cur_st.st_mtime_ns),
                    int(cur_st.st_size),
                    hashlib.sha256(cur_bytes).hexdigest(),
                )
                if cur_fp_tuple != expected_fingerprint:
                    raise ConcurrentModificationError(
                        f"Concurrent modification detected on {target_path}"
                    )
            os.replace(tmp_path, target_path)
        except BaseException:
            with suppress(OSError):
                os.unlink(tmp_path)
            raise

    def _fsync_dir_nonfatal(self, file_path):
        target_dir = os.path.dirname(os.path.abspath(file_path)) or "."
        try:
            dir_fd = os.open(target_dir, os.O_RDONLY)
        except OSError:
            return
        try:
            os.fsync(dir_fd)
        except OSError:
            return
        finally:
            with suppress(OSError):
                os.close(dir_fd)

    def _loadconfig(self, conf):
        # Loads config file using single-read SHA-256 verification (never silently wipes v2/recovery vaults)
        if getattr(self, "defaultdir", None) and not getattr(self, "_recovery_mode", False):
            _assert_no_active_journals_locked(self.defaultdir)
        cache_exists = os.path.exists(self.cachefile)
        has_keybag = bool(getattr(self, "keybag_path", None) and os.path.lexists(self.keybag_path))
        has_journal = bool(
            getattr(self, "defaultdir", None)
            and (
                os.path.lexists(os.path.join(self.defaultdir, MIGRATE_JOURNAL_FILENAME))
                or os.path.lexists(os.path.join(self.defaultdir, RESTORE_JOURNAL_FILENAME))
            )
        )
        no_wipe = bool(
            getattr(self, "_recovery_mode", False)
            or getattr(self, "_readonly_mount", False)
            or _is_readonly_mount(conf)
            or has_keybag
            or has_journal
        )
        skip_cache_read = bool(getattr(self, "_recovery_mode", False) or has_journal)

        raw_yaml_bytes = _safe_read_regular_file_bytes(
            conf,
            allow_symlink=not getattr(self, "_recovery_mode", False),
        )
        yaml_sha = hashlib.sha256(raw_yaml_bytes).hexdigest()

        if not skip_cache_read and cache_exists and yaml_sha:
            with suppress(OSError, ValueError, TypeError, UnicodeDecodeError, InvalidConfigurationError):
                raw_cache_bytes = _safe_read_regular_file_bytes(self.cachefile)
                raw_cache_obj = json.loads(raw_cache_bytes.decode("utf-8"))
                unwrapped_fast = _unwrap_cache_envelope(raw_cache_obj, expected_sha256=yaml_sha)
                if unwrapped_fast is not None and self._validate_config(unwrapped_fast):
                    self._loaded_config_sha256 = yaml_sha
                    return unwrapped_fast

        try:
            data = _fast_yaml_safe_load(raw_yaml_bytes.decode("utf-8"))
        except (UnicodeDecodeError, yaml.YAMLError):
            if no_wipe:
                raise InvalidConfigurationError(
                    f"Refusing to overwrite protected or recovery configuration {conf}"
                ) from None
            raise
        if not self._validate_config(data):
            if no_wipe:
                raise InvalidConfigurationError(
                    f"Refusing to overwrite protected or recovery configuration {conf}"
                )
            # YAML is broken, try to recover from cache (v2 envelope or legacy v1 cache)
            if cache_exists:
                printer.warning("Config file appears corrupt, recovering from cache...")
                with suppress(OSError, ValueError, TypeError, UnicodeDecodeError, InvalidConfigurationError):
                    raw_cache_bytes = _safe_read_regular_file_bytes(self.cachefile)
                    raw_cache_obj = json.loads(raw_cache_bytes.decode("utf-8"))
                    recovered = _unwrap_cache_envelope(raw_cache_obj)
                    if recovered is not None and self._validate_config(recovered):
                        rec_text = yaml.dump(
                            recovered,
                            Dumper=NoAliasDumper,
                            default_flow_style=False,
                            sort_keys=False,
                        )
                        with suppress(OSError):
                            self._atomic_write_text_unlocked(
                                conf,
                                lambda fp, _txt=rec_text: fp.write(_txt),
                            )
                            self._loaded_config_sha256 = hashlib.sha256(
                                rec_text.encode("utf-8")
                            ).hexdigest()
                        return recovered
            # Both broken or no cache - create fresh
            printer.error("Config file is corrupt and no valid cache exists. Creating default config.")
            return self._createconfig(conf)
        self._loaded_config_sha256 = yaml_sha
        if (
            not getattr(self, "_recovery_readonly", False)
            and not getattr(self, "_readonly_snapshot", False)
            and not getattr(self, "_readonly_mount", False)
            and not _is_readonly_mount(self.cachefile)
            and _SHA256_HEX_RE.fullmatch(yaml_sha)
        ):
            cache_env = _build_cache_envelope(data, config_sha256=yaml_sha)
            with suppress(OSError, TypeError, ValueError):
                self._atomic_write_text_unlocked(
                    self.cachefile,
                    lambda fp, _env=cache_env: json.dump(_env, fp),
                    fsync_file=False,
                )
        return data

    def _createconfig(self, conf):
        has_keybag = bool(getattr(self, "keybag_path", None) and os.path.lexists(self.keybag_path))
        has_journal = bool(
            getattr(self, "defaultdir", None)
            and (
                os.path.lexists(os.path.join(self.defaultdir, MIGRATE_JOURNAL_FILENAME))
                or os.path.lexists(os.path.join(self.defaultdir, RESTORE_JOURNAL_FILENAME))
            )
        )
        if (
            getattr(self, "_recovery_readonly", False)
            or getattr(self, "_readonly_mount", False)
            or _is_readonly_mount(conf)
            or has_keybag
            or has_journal
        ):
            raise InvalidConfigurationError(
                f"Refusing to recreate config.yaml in presence of v2 keybag or migration/restore journal: {conf}"
            )
        # Create config file (always writes defaults, safe for recovery)
        defaultconfig = {'config': {'case': False, 'idletime': 30, 'fzf': False}, 'connections': {}, 'profiles': { "default": { "host":"", "protocol":"ssh", "port":"", "user":"", "password":"", "options":"", "logs":"", "tags": "", "jumphost":"", "fallback": ""}}}
        yaml_text = yaml.dump(
            defaultconfig,
            Dumper=NoAliasDumper,
            default_flow_style=False,
            sort_keys=False,
        )
        self._atomic_write_text_unlocked(
            conf,
            lambda f, _txt=yaml_text: f.write(_txt),
        )
        yaml_sha = hashlib.sha256(yaml_text.encode("utf-8")).hexdigest()
        self._loaded_config_sha256 = yaml_sha
        cache_env = _build_cache_envelope(defaultconfig, config_sha256=yaml_sha)
        with suppress(OSError, TypeError, ValueError):
            self._atomic_write_text_unlocked(
                self.cachefile,
                lambda f, _env=cache_env: json.dump(_env, f),
                fsync_file=False,
            )
        return defaultconfig

    def _should_reload_stale(self) -> bool:
        """Return True if RAM config differs from disk and current thread is not owner-exempt."""
        conf_path = getattr(self, "file", None)
        loaded_sha = getattr(self, "_loaded_config_sha256", None)
        if not conf_path or loaded_sha is None:
            return False
        tid = threading.get_ident()
        if getattr(self, "_restore_txn_owner", None) == tid:
            return False
        if getattr(self, "_reloading_owner_tid", None) == tid:
            return False
        if int(getattr(self, "_tx_v2_active_depth", 0)) > 0:
            return False
        if getattr(self, "_in_memory_stale", False):
            return True
        if not os.path.exists(conf_path):
            return False
        try:
            disk_bytes = _safe_read_regular_file_bytes(
                conf_path,
                allow_symlink=not getattr(self, "_recovery_mode", False),
            )
            disk_sha = hashlib.sha256(disk_bytes).hexdigest()
        except (OSError, InvalidConfigurationError):
            return False
        return disk_sha != loaded_sha

    def _ensure_in_memory_fresh_unlocked(self) -> bool:
        """Reload RAM state in-place from disk if stale; enforces journal gate and validate-before-mutate."""
        with self._mutation_lock:
            conf_path = getattr(self, "file", None)
            loaded_sha = getattr(self, "_loaded_config_sha256", None)
            if not conf_path or loaded_sha is None:
                return False
            tid = threading.get_ident()
            if getattr(self, "_restore_txn_owner", None) == tid or getattr(self, "_reloading_owner_tid", None) == tid:
                return False
            if getattr(self, "defaultdir", None):
                _assert_no_active_journals_locked(self.defaultdir)
            if not self._should_reload_stale():
                return False
            if not os.path.exists(conf_path):
                return False
            try:
                disk_bytes = _safe_read_regular_file_bytes(
                    conf_path,
                    allow_symlink=not getattr(self, "_recovery_mode", False),
                )
            except (OSError, InvalidConfigurationError):
                return False
            disk_sha = hashlib.sha256(disk_bytes).hexdigest()
            if disk_sha == loaded_sha and not getattr(self, "_in_memory_stale", False):
                return False

            self._reloading_owner_tid = tid
            try:
                data = _fast_yaml_safe_load(disk_bytes.decode("utf-8"))
                self._validate_config_strict(
                    data,
                    allow_dup_diag=bool(getattr(self, "_recovery_mode", False)),
                )
                new_cfg = deepcopy(data["config"])
                new_conns = deepcopy(data["connections"])
                new_profs = deepcopy(data["profiles"])

                self.config.clear()
                self.config.update(new_cfg)
                self.connections.clear()
                self.connections.update(new_conns)
                self.profiles.clear()
                self.profiles.update(new_profs)
                self._loaded_config_sha256 = disk_sha
                self._in_memory_stale = False
                self._invalidate_connections_index_unlocked()
                with suppress(Exception):
                    self._rebuild_uid_index_unlocked(
                        allow_dup_diag=bool(getattr(self, "_recovery_mode", False)),
                    )
                store = getattr(self, "secret_store", None)
                if (
                    store is not None
                    and not getattr(self, "_recovery_mode", False)
                    and os.path.lexists(getattr(store, "keybag_path", ""))
                ):
                    with suppress(Exception):
                        store.reload_metadata_unlocked()
                return True
            finally:
                self._reloading_owner_tid = None

    def _reload_from_disk_if_stale_unlocked(self) -> bool:
        """Reload RAM state from disk if config.yaml digest changed out-of-band; returns True if reloaded."""
        return self._ensure_in_memory_fresh_unlocked()

    def _saveconfig_unlocked(self, conf, *, _raise_on_error=False, expected_fingerprint=None):
        if getattr(self, "_readonly_snapshot", False) and not getattr(self, "file", None):
            raise InvalidConfigurationError("Cannot save read-only configfile snapshot")
        if getattr(self, "_recovery_readonly", False) and not getattr(self, "_allow_recovery_write", False):
            raise InvalidConfigurationError(
                "Configuration is in recovery read-only mode; complete migration recovery or repair first."
            )
        if getattr(self, "defaultdir", None):
            _assert_no_active_journals_locked(
                self.defaultdir,
                allow_migrate_journal=(getattr(self, "_recovery_write_scope", None) == "migrate"),
            )
            srv_journal = os.path.join(self.defaultdir, SERVER_MIGRATE_JOURNAL_FILENAME)
            if (
                os.path.lexists(srv_journal)
                and getattr(self, "_recovery_write_scope", None) != "server_migrate"
            ):
                raise InvalidConfigurationError(
                    f"Interrupted server config migration detected ({srv_journal}). "
                    "Run 'connpy server migrate --resume' or 'connpy server migrate --rollback'."
                )
        # Save config file atomically inside _mutation_lock without invoking hooks or printer
        newconfig = {
            "config": self.config,
            "connections": self.connections,
            "profiles": self.profiles,
        }
        try:
            yaml_text = yaml.dump(
                newconfig,
                Dumper=NoAliasDumper,
                default_flow_style=False,
                sort_keys=False,
            )
            yaml_sha = hashlib.sha256(yaml_text.encode("utf-8")).hexdigest()
            self._atomic_write_text_unlocked(
                conf,
                lambda f, _txt=yaml_text: f.write(_txt),
                expected_fingerprint=expected_fingerprint,
            )
        except (OSError, TypeError, yaml.YAMLError) as e:
            if _raise_on_error:
                raise
            return 1, f"Failed to save config: {e}"

        self._loaded_config_sha256 = yaml_sha

        # YAML is safely committed on disk (fsync(tmp) -> os.replace -> fsync_dir) BEFORE sidecar caches & post-hooks
        self._fsync_dir_nonfatal(conf)
        try:
            cache_env = _build_cache_envelope(newconfig, config_sha256=yaml_sha)
            self._atomic_write_text_unlocked(
                self.cachefile,
                lambda f, _env=cache_env: json.dump(_env, f),
                fsync_file=False,
            )
            self._cache_dirty = False
            if self._is_context_filtering_enabled_unlocked():
                self._generate_nodes_cache_unlocked(_raise_on_error=True)
        except (OSError, TypeError, ValueError):
            self._cache_dirty = True
        return 0, None

    def _run_saveconfig_post_hooks(self, conf, result):
        """Run @MethodHook post-hooks registered for _saveconfig outside _mutation_lock."""
        cls_desc = type(self).__dict__.get("_saveconfig")
        cls_post = list(cls_desc.post_hooks) if isinstance(cls_desc, MethodHook) else []
        inst_post = (
            self.__dict__.get("_method_post_hooks", {}).get("_saveconfig", [])
            if isinstance(self.__dict__.get("_method_post_hooks"), dict)
            else []
        )
        all_post = cls_post + [h for h in inst_post if h not in cls_post]
        for hook in all_post:
            try:
                result = hook(self, conf, result=result)
            except Exception as e:  # noqa: BLE001
                hook_name = getattr(hook, "__name__", str(hook))
                printer.error(f"_saveconfig Post-hook {hook_name} raised an exception: {e}")
        return result

    @MethodHook
    def _saveconfig(self, conf):
        #Save config file atomically to prevent corruption
        with self._mutation_lock:
            rc, err_msg = self._saveconfig_unlocked(conf, _raise_on_error=False)
        if err_msg:
            printer.error(err_msg)
        return rc

    def transactional_update(self, mutator, *, expected_fingerprint=None, _run_post_hooks=True):
        """Run mutator atomically inside _mutation_lock with in-place RAM rollback and reentrant tx caching."""
        if getattr(self, "_readonly_snapshot", False) and not getattr(self, "file", None):
            raise InvalidConfigurationError("Cannot run transactional_update on read-only snapshot")
        if getattr(self, "_recovery_readonly", False) and not getattr(self, "_allow_recovery_write", False):
            raise InvalidConfigurationError(
                "Configuration is in recovery read-only mode; complete migration recovery or repair first."
            )
        save_desc = type(self).__dict__.get("_saveconfig")
        mocked_save = "_saveconfig" in self.__dict__ or not isinstance(save_desc, MethodHook)
        with self._mutation_lock:
            if getattr(self, "defaultdir", None):
                _assert_no_active_journals_locked(
                    self.defaultdir,
                    allow_migrate_journal=(getattr(self, "_recovery_write_scope", None) == "migrate"),
                )
            tx_depth = int(getattr(self, "_tx_v2_active_depth", 0))
            if tx_depth == 0:
                if not mocked_save and expected_fingerprint is None:
                    self._reload_from_disk_if_stale_unlocked()
                self._tx_v2_active_val = self._is_v2_security_active()
            self._tx_v2_active_depth = tx_depth + 1

            snap_config = deepcopy(self.config)
            snap_connections = deepcopy(self.connections)
            snap_profiles = deepcopy(self.profiles)
            try:
                result = mutator(self)
                self._validate_config_strict(
                    {
                        "config": self.config,
                        "connections": self.connections,
                        "profiles": self.profiles,
                    },
                    allow_dup_diag=bool(getattr(self, "_recovery_mode", False) and getattr(self, "_allow_recovery_write", False)),
                )
                if mocked_save:
                    rc = self._saveconfig(self.file)
                    if rc != 0:
                        raise OSError("Failed to save config")
                else:
                    self._saveconfig_unlocked(
                        self.file,
                        _raise_on_error=True,
                        expected_fingerprint=expected_fingerprint,
                    )
            except BaseException:
                self.config.clear()
                self.config.update(snap_config)
                self.connections.clear()
                self.connections.update(snap_connections)
                self.profiles.clear()
                self.profiles.update(snap_profiles)
                self._invalidate_connections_index_unlocked()
                raise
            finally:
                new_depth = max(0, int(getattr(self, "_tx_v2_active_depth", 1)) - 1)
                self._tx_v2_active_depth = new_depth
                if new_depth == 0:
                    self._tx_v2_active_val = None
                    self._v2_active_cache = None
        if not mocked_save and _run_post_hooks:
            self._run_saveconfig_post_hooks(self.file, 0)
        return result

    def refresh_cache(self):
        """Rebuild JSON and fzf sidecar caches atomically; returns True on success."""
        with self._mutation_lock:
            if getattr(self, "defaultdir", None) and not getattr(self, "_recovery_mode", False):
                _assert_no_active_journals_locked(self.defaultdir)
            snapshot = {
                "config": self.config,
                "connections": self.connections,
                "profiles": self.profiles,
            }
            conf_path = getattr(self, "file", None)
            if not conf_path or not os.path.lexists(conf_path):
                self._cache_dirty = True
                return False
            try:
                disk_bytes = _safe_read_regular_file_bytes(
                    conf_path,
                    allow_symlink=not getattr(self, "_recovery_mode", False),
                )
                yaml_sha = hashlib.sha256(disk_bytes).hexdigest()
                if not _SHA256_HEX_RE.fullmatch(yaml_sha):
                    self._cache_dirty = True
                    return False
                disk_obj = _fast_yaml_safe_load(disk_bytes.decode("utf-8"))
                if disk_obj != snapshot:
                    self._cache_dirty = True
                    return False
                cache_env = _build_cache_envelope(snapshot, config_sha256=yaml_sha)
                self._atomic_write_text_unlocked(
                    self.cachefile,
                    lambda f, _env=cache_env: json.dump(_env, f),
                    fsync_file=False,
                )
                self._generate_nodes_cache_unlocked(_raise_on_error=True)
                self._cache_dirty = False
                return True
            except (OSError, TypeError, ValueError, UnicodeDecodeError, yaml.YAMLError, InvalidConfigurationError):
                self._cache_dirty = True
                return False

    def _is_context_filtering_enabled_unlocked(self) -> bool:
        if not getattr(self, "_enforce_context", True):
            return False
        return not (len(sys.argv) > 1 and sys.argv[1] == "api")

    def _filter_by_active_context_unlocked(self, items: list[str]) -> tuple[list[str], bool]:
        if not self._is_context_filtering_enabled_unlocked() or is_default_all_context_cfg(
            self.config
        ):
            return (list(items), False)
        patterns, had_err = compile_active_context_patterns_with_status(self.config)
        return ([i for i in items if match_active_context_patterns(i, patterns)], had_err)

    def _generate_nodes_cache_unlocked(self, nodes=None, folders=None, profiles=None, *, _raise_on_error=False):
        if not _raise_on_error and (
            getattr(self, "_readonly_mount", False)
            or getattr(self, "_readonly_snapshot", False)
            or _is_readonly_mount(self.fzf_cachefile)
        ):
            return
        try:
            raw_nodes = self._getallnodes_unlocked() if nodes is None else list(nodes)
            raw_folders = self._getallfolders_unlocked() if folders is None else list(folders)
            nodes, err_n = self._filter_by_active_context_unlocked(raw_nodes)
            folders, err_f = self._filter_by_active_context_unlocked(raw_folders)
            if profiles is None:
                profiles = list(self.profiles.keys())

            self._atomic_write_text_unlocked(self.fzf_cachefile, lambda f: f.write("\n".join(nodes)), fsync_file=False)
            self._atomic_write_text_unlocked(self.folders_cachefile, lambda f: f.write("\n".join(folders)), fsync_file=False)
            self._atomic_write_text_unlocked(self.profiles_cachefile, lambda f: f.write("\n".join(profiles)), fsync_file=False)
            if err_n or err_f:
                self._cache_dirty = True
        except (OSError, TypeError, ValueError):
            if _raise_on_error:
                raise
            self._cache_dirty = True

    def _generate_nodes_cache(self, nodes=None, folders=None, profiles=None):
        with self._mutation_lock:
            self._generate_nodes_cache_unlocked(
                nodes=nodes,
                folders=folders,
                profiles=profiles,
                _raise_on_error=False,
            )


    def _harden_single_dir_0700(self, path):
        if not path or _is_readonly_mount(path):
            return
        dir_flags = os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_NOFOLLOW", 0)
        try:
            fd = os.open(path, dir_flags)
        except FileNotFoundError:
            return
        except NotADirectoryError:
            printer.warning(f"Expected directory but found non-directory: {path}")
            return
        except OSError as exc:
            if getattr(exc, "errno", None) == errno.ELOOP:
                printer.warning(f"Refusing to tighten permissions on symlink directory: {path}")
            else:
                printer.warning(f"Could not inspect directory permissions on {path}: {exc}")
            return
        try:
            st = os.fstat(fd)
            if not stat.S_ISDIR(st.st_mode) or st.st_uid != os.getuid():
                return
            if (st.st_mode & 0o077) != 0:
                try:
                    os.fchmod(fd, 0o700)
                except OSError as exc:
                    printer.warning(f"Could not tighten directory permissions on {path} to 0o700: {exc}")
        finally:
            with suppress(OSError):
                os.close(fd)

    def _harden_single_file_0600(self, path):
        if not path or _is_readonly_mount(path):
            return
        open_flags = (
            os.O_RDONLY
            | getattr(os, "O_NOFOLLOW", 0)
            | getattr(os, "O_NONBLOCK", 0)
        )
        try:
            fd = os.open(path, open_flags)
        except FileNotFoundError:
            return
        except OSError as exc:
            if getattr(exc, "errno", None) == errno.ELOOP:
                printer.warning(f"Refusing to tighten permissions on symlink: {path}")
            else:
                printer.warning(f"Could not inspect permissions on {path}: {exc}")
            return
        try:
            st = os.fstat(fd)
            if not stat.S_ISREG(st.st_mode) or st.st_uid != os.getuid():
                return
            if (st.st_mode & 0o077) != 0:
                try:
                    os.fchmod(fd, 0o600)
                except OSError as exc:
                    printer.warning(f"Could not tighten permissions on {path} to 0o600: {exc}")
        finally:
            with suppress(OSError):
                os.close(fd)

    def _harden_existing_config_files_0600(self):
        anchor_dir = getattr(self, "anchor_path", None)
        config_dir = getattr(self, "defaultdir", None)
        key_abs = os.path.abspath(self.key) if getattr(self, "key", None) else None
        key_dir = os.path.dirname(key_abs) if key_abs else None

        dir_candidates = list(dict.fromkeys(p for p in (anchor_dir, config_dir) if p))
        if config_dir:
            dir_candidates.append(os.path.join(config_dir, "plugins"))
            dir_candidates.append(os.path.join(config_dir, "shared_plugins"))
            dir_candidates.append(os.path.join(config_dir, "remote_plugins"))
        for base in dict.fromkeys(p for p in (anchor_dir, config_dir) if p):
            dir_candidates.append(os.path.join(base, "users"))
        if key_dir:
            dir_candidates.append(key_dir)

        for d in dict.fromkeys(dir_candidates):
            self._harden_single_dir_0700(d)

        file_candidates = [
            getattr(self, "file", None),
            getattr(self, "cachefile", None),
            getattr(self, "fzf_cachefile", None),
            getattr(self, "folders_cachefile", None),
            getattr(self, "profiles_cachefile", None),
            getattr(self, "key", None),
        ]
        if key_abs:
            key_base_name = os.path.basename(key_abs)
            file_candidates.append(
                os.path.join(os.path.dirname(key_abs), f".{key_base_name}.lock")
            )
            file_candidates.append(
                os.path.join(
                    os.path.dirname(key_abs), f".{key_base_name.lstrip('.')}.lock"
                )
            )
        for base in dict.fromkeys(p for p in (anchor_dir, config_dir) if p):
            file_candidates.extend(
                [
                    os.path.join(base, ".folder"),
                    os.path.join(base, ".token"),
                    os.path.join(base, ".token.lock"),
                    os.path.join(base, "gtoken.json"),
                    os.path.join(base, KEYBAG_FILENAME),
                    os.path.join(base, VAULT_KEYSET_FILENAME),
                    os.path.join(base, VAULT_LOCK_FILENAME),
                    os.path.join(base, MIGRATE_JOURNAL_FILENAME),
                    os.path.join(base, RESTORE_JOURNAL_FILENAME),
                    os.path.join(base, SERVER_CONFIG_FILENAME),
                    os.path.join(base, SERVER_MIGRATED_FILENAME),
                    os.path.join(base, SERVER_LOCK_FILENAME),
                    os.path.join(base, SERVER_SERVE_LOCK_FILENAME),
                    os.path.join(base, SERVER_KEYBAG_FILENAME),
                    os.path.join(base, SERVER_VAULT_KEYSET_FILENAME),
                    os.path.join(base, SERVER_VAULT_LOCK_FILENAME),
                    os.path.join(base, SERVER_MIGRATE_JOURNAL_FILENAME),
                    os.path.join(base, SERVER_RESTORE_JOURNAL_FILENAME),
                    os.path.join(base, SERVER_RESTART_REQUIRED_FILENAME),
                    os.path.join(base, SYNC_PENDING_FILENAME),
                    os.path.join(base, SYNC_PENDING_LOCK_FILENAME),
                    os.path.join(base, PORTABLE_KEYBAG_PENDING_FILENAME),
                    os.path.join(base, "users", "registry.yaml"),
                    os.path.join(base, "users", ".registry_initialized"),
                    os.path.join(base, "users", ".registry.lock"),
                ]
            )
        for path in dict.fromkeys(p for p in file_candidates if p):
            self._harden_single_file_0600(path)

    def _load_and_validate_key(self, keyfile):
        open_flags = (
            os.O_RDONLY
            | getattr(os, "O_NOFOLLOW", 0)
            | getattr(os, "O_NONBLOCK", 0)
        )
        try:
            fd = os.open(keyfile, open_flags)
        except FileNotFoundError as exc:
            raise InvalidConfigurationError(
                f"RSA key file {keyfile} disappeared during validation; restore a valid .osk backup or restart connpy"
            ) from exc
        except OSError as exc:
            if getattr(exc, "errno", None) == errno.ELOOP:
                raise InvalidConfigurationError(
                    f"Refusing to load symlink RSA key file {keyfile}; remove symlink and restore valid .osk with chmod 600 {keyfile}"
                ) from exc
            raise InvalidConfigurationError(
                f"Cannot read RSA key file {keyfile}: {exc}"
            ) from exc

        try:
            st = os.fstat(fd)
            if not stat.S_ISREG(st.st_mode):
                raise InvalidConfigurationError(
                    f"RSA key path {keyfile} is not a regular file; remove special file and restore valid .osk"
                )
            expected_uid = os.getuid()
            if st.st_uid != expected_uid:
                raise InvalidConfigurationError(
                    f"RSA key file {keyfile} is owned by UID {st.st_uid} (expected {expected_uid}); "
                    f"run: chown {expected_uid} {keyfile} && chmod 600 {keyfile}"
                )
            if (st.st_mode & 0o077) != 0:
                raise InvalidConfigurationError(
                    f"RSA key file {keyfile} has insecure permissions ({oct(st.st_mode & 0o777)}); run: chmod 600 {keyfile}"
                )
            if st.st_size <= 0:
                raise InvalidConfigurationError(
                    f"RSA key file {keyfile} is empty (0 bytes); restore a valid .osk backup or remove the corrupt file explicitly (encrypted passwords will need re-entry)"
                )
            chunks = []
            total = 0
            while True:
                chunk = os.read(fd, 65536)
                if not chunk:
                    break
                total += len(chunk)
                if total > 1048576:
                    raise InvalidConfigurationError(
                        f"RSA key file {keyfile} exceeds maximum valid key size; restore valid .osk backup"
                    )
                chunks.append(chunk)
            pem_bytes = b"".join(chunks)
            if not pem_bytes:
                raise InvalidConfigurationError(
                    f"RSA key file {keyfile} is empty (0 bytes); restore a valid .osk backup or remove the corrupt file explicitly (encrypted passwords will need re-entry)"
                )
        finally:
            with suppress(OSError):
                os.close(fd)

        try:
            return _import_rsa_key_cached(pem_bytes)
        except (ValueError, TypeError, IndexError) as exc:
            raise InvalidConfigurationError(
                f"RSA key file {keyfile} is corrupt or invalid PEM ({exc}); restore a valid .osk backup or remove the corrupt file explicitly (encrypted passwords will need re-entry)"
            ) from exc

    @staticmethod
    def _fsync_dir_quiet(dir_path):
        dir_flags = os.O_RDONLY | getattr(os, "O_DIRECTORY", 0)
        try:
            dir_fd = os.open(dir_path, dir_flags)
        except OSError:
            return
        try:
            os.fsync(dir_fd)
        except OSError:
            pass
        finally:
            with suppress(OSError):
                os.close(dir_fd)

    def _createkey(self, keyfile):
        # Create key file atomically with 0o600 mode without overwriting any concurrent winner
        if getattr(self, "_readonly_mount", False) or _is_readonly_mount(keyfile):
            raise FileNotFoundError(
                f"RSA key file not found on read-only filesystem: {keyfile}"
            )
        if getattr(self, "defaultdir", None):
            _assert_no_active_journals_locked(self.defaultdir)
        from Crypto.PublicKey import RSA

        if os.path.lexists(keyfile):
            return self._load_and_validate_key(keyfile)

        abs_key = os.path.abspath(keyfile)
        target_dir = os.path.dirname(abs_key) or "."
        key_base = os.path.basename(abs_key)
        os.makedirs(target_dir, mode=0o700, exist_ok=True)
        key = RSA.generate(2048)
        pem_bytes = key.export_key("PEM")
        open_flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0)
        tmp_name = f".{key_base}.tmp.{os.getpid()}.{secrets.token_hex(8)}"
        tmp_path = os.path.join(target_dir, tmp_name)
        fd = os.open(tmp_path, open_flags, 0o600)
        try:
            with os.fdopen(fd, "wb") as f:
                os.fchmod(f.fileno(), 0o600)
                f.write(pem_bytes)
                f.flush()
                os.fsync(f.fileno())
            try:
                os.link(tmp_path, keyfile)
            except FileExistsError:
                return self._load_and_validate_key(keyfile)
            except OSError as exc:
                fallback_errnos = (
                    errno.ENOTSUP,
                    getattr(errno, "EOPNOTSUPP", errno.ENOTSUP),
                    errno.EXDEV,
                    errno.EPERM,
                )
                if exc.errno not in fallback_errnos:
                    raise
                lock_path = os.path.join(target_dir, f".{key_base}.lock")
                lock_flags = os.O_WRONLY | os.O_CREAT | getattr(os, "O_NOFOLLOW", 0)
                lock_fd = os.open(lock_path, lock_flags, 0o600)
                try:
                    lock_st = os.fstat(lock_fd)
                    if not stat.S_ISREG(lock_st.st_mode):
                        raise InvalidConfigurationError(
                            f"RSA key lock path {lock_path} is not a regular file"
                        )
                    with suppress(OSError):
                        os.fchmod(lock_fd, 0o600)
                    fcntl.flock(lock_fd, fcntl.LOCK_EX)
                    if os.path.lexists(keyfile):
                        return self._load_and_validate_key(keyfile)
                    os.replace(tmp_path, keyfile)
                finally:
                    with suppress(OSError):
                        fcntl.flock(lock_fd, fcntl.LOCK_UN)
                    with suppress(OSError):
                        os.close(lock_fd)
            self._fsync_dir_quiet(target_dir)
        finally:
            with suppress(OSError):
                os.unlink(tmp_path)
        return key

    def _explode_unique_unlocked(self, unique):
        #Divide unique name into folder, subfolder and id
        uniques = unique.split("@")
        if not unique.startswith("@"):
            result = {"id": uniques[0]}
        else:
            result = {}
        if len(uniques) == 2:
            result["folder"] = uniques[1]
            if result["folder"] == "":
                return False
        elif len(uniques) == 3:
            result["folder"] = uniques[2]
            result["subfolder"] = uniques[1]
            if result["folder"] == "" or result["subfolder"] == "":
                return False
        elif len(uniques) > 3:
            return False
        return result

    @MethodHook
    def _explode_unique(self, unique):
        return self._explode_unique_unlocked(unique)

    def _resolve_profile_attr_unlocked(self, prof_name, key, *, depth=0, visited=frozenset()):
        if prof_name in visited or depth >= 5:
            return None
        prof = self.profiles.get(prof_name)
        if not isinstance(prof, dict) or key not in prof:
            return None
        val = prof[key]
        prof_scope = f"profile:{prof_name}"
        if key == "password":
            if isinstance(val, str):
                if is_compose_expression(val):
                    return wrap_scoped_secret(val, owner_scope=prof_scope, field_type="compose")
                if val.startswith("@") and val[1:] in self.profiles:
                    sub = self._resolve_profile_attr_unlocked(
                        val[1:],
                        key,
                        depth=depth + 1,
                        visited=visited | {prof_name},
                    )
                    return sub if sub is not None else val
                return wrap_scoped_secret(val, owner_scope=prof_scope, field_type="node.password")
            if isinstance(val, list):
                resolved_list = []
                for item in val:
                    if (
                        isinstance(item, str)
                        and not is_compose_expression(item)
                        and item.startswith("@")
                        and item[1:] in self.profiles
                    ):
                        sub = self._resolve_profile_attr_unlocked(
                            item[1:],
                            "password",
                            depth=depth + 1,
                            visited=visited | {prof_name},
                        )
                        if isinstance(sub, list):
                            resolved_list.extend(deepcopy(sub))
                        elif sub is not None:
                            resolved_list.append(deepcopy(sub))
                        else:
                            resolved_list.append(item)
                    else:
                        copied_item = deepcopy(item)
                        ft = "compose" if is_compose_expression(copied_item) else "node.password"
                        resolved_list.append(wrap_scoped_secret(copied_item, owner_scope=prof_scope, field_type=ft))
                return resolved_list
            return deepcopy(val)

        if isinstance(val, str) and val.startswith("@") and val[1:] in self.profiles:
            sub = self._resolve_profile_attr_unlocked(
                val[1:],
                key,
                depth=depth + 1,
                visited=visited | {prof_name},
            )
            return sub if sub is not None else ""
        return deepcopy(val)

    @staticmethod
    def _wrap_fallback_provenance_unlocked(raw_fb, *, owner_scope: str):
        """Attach ScopedSecretStr provenance to direct secrets inside a fallback structure."""
        if not owner_scope or raw_fb in (None, "", []):
            return raw_fb

        def _wrap_scalar(val, default_ft="node.fallback"):
            if not isinstance(val, str) or not val:
                return val
            if is_compose_expression(val):
                return wrap_scoped_secret(val, owner_scope=owner_scope, field_type="compose")
            if val.startswith("@") and "+" not in val:
                return val
            return wrap_scoped_secret(val, owner_scope=owner_scope, field_type=default_ft)

        if isinstance(raw_fb, str):
            stripped = raw_fb.strip()
            if stripped.startswith("@") and not stripped.startswith("@@") and not is_compose_expression(stripped):
                return raw_fb
            return _wrap_scalar(raw_fb)

        if isinstance(raw_fb, dict):
            out = deepcopy(raw_fb)
            pw = out.get("password")
            if isinstance(pw, list):
                out["password"] = [_wrap_scalar(x) for x in pw]
            elif pw not in (None, ""):
                out["password"] = _wrap_scalar(pw)
            return out

        if isinstance(raw_fb, list):
            out_list = []
            for item in raw_fb:
                if isinstance(item, str):
                    out_list.append(_wrap_scalar(item))
                elif isinstance(item, dict):
                    item_copy = deepcopy(item)
                    pw = item_copy.get("password")
                    if isinstance(pw, list):
                        item_copy["password"] = [_wrap_scalar(x) for x in pw]
                    elif pw not in (None, ""):
                        item_copy["password"] = _wrap_scalar(pw)
                    out_list.append(item_copy)
                else:
                    out_list.append(deepcopy(item))
            return out_list
        return raw_fb

    def _find_inherited_profile_fallback_unlocked(self, raw_user, raw_pw):
        """Inherit fallback from a primary @profile referenced by node user/password."""
        candidates = []
        for raw_val, field in ((raw_user, "user"), (raw_pw, "password")):
            if isinstance(raw_val, (list, tuple)):
                for item in raw_val:
                    candidates.append((item, field))
            else:
                candidates.append((raw_val, field))

        for candidate_val, field in candidates:
            if (
                isinstance(candidate_val, str)
                and not is_compose_expression(candidate_val)
                and candidate_val.startswith("@")
                and "+" not in candidate_val
            ):
                prof_name = candidate_val[1:]
                visited = set()
                while prof_name and prof_name not in visited and len(visited) < MAX_PROFILE_DEPTH:
                    visited.add(prof_name)
                    prof = self.profiles.get(prof_name)
                    if not isinstance(prof, dict):
                        break
                    prof_fb = prof.get("fallback")
                    if prof_fb in (None, "", []) and isinstance(prof.get("tags"), dict):
                        prof_fb = prof["tags"].get("fallback")
                    if prof_fb not in (None, "", []):
                        return self._wrap_fallback_provenance_unlocked(
                            deepcopy(prof_fb),
                            owner_scope=f"profile:{prof_name}",
                        )
                    next_val = prof.get(field)
                    if isinstance(next_val, (list, tuple)):
                        next_ref = next(
                            (
                                item
                                for item in next_val
                                if isinstance(item, str)
                                and not is_compose_expression(item)
                                and item.startswith("@")
                                and "+" not in item
                            ),
                            None,
                        )
                        prof_name = next_ref[1:] if next_ref else ""
                    elif (
                        isinstance(next_val, str)
                        and not is_compose_expression(next_val)
                        and next_val.startswith("@")
                        and "+" not in next_val
                    ):
                        prof_name = next_val[1:]
                    else:
                        break
        return None

    def _extract_node_fields_unlocked(self, node_dict):
        """Resolve @profile references on a copied node dict, keeping legacy core.node(**cfg) contract."""
        raw_user = node_dict.get("user")
        raw_pw = node_dict.get("password")
        raw_fb = node_dict.pop("fallback", None)
        node_uid = str(node_dict.get("unique_id") or "")
        node_scope = f"node:{node_uid}" if node_uid else ""
        fb_is_inherited = False

        for key, value in list(node_dict.items()):
            if key == "unique_id":
                continue
            if key == "password":
                if isinstance(value, str):
                    if is_compose_expression(value):
                        if node_scope:
                            node_dict["password"] = wrap_scoped_secret(
                                value,
                                owner_scope=node_scope,
                                field_type="compose",
                            )
                        continue
                    if value.startswith("@") and value[1:] in self.profiles:
                        resolved = self._resolve_profile_attr_unlocked(value[1:], "password")
                        node_dict["password"] = resolved if resolved is not None else ""
                    elif node_scope and value != "":
                        node_dict["password"] = wrap_scoped_secret(
                            value,
                            owner_scope=node_scope,
                            field_type="node.password",
                        )
                elif isinstance(value, list):
                    resolved_pw = []
                    for item in value:
                        if (
                            isinstance(item, str)
                            and not is_compose_expression(item)
                            and item.startswith("@")
                            and item[1:] in self.profiles
                        ):
                            sub = self._resolve_profile_attr_unlocked(item[1:], "password")
                            if isinstance(sub, list):
                                resolved_pw.extend(deepcopy(sub))
                            elif sub is not None:
                                resolved_pw.append(deepcopy(sub))
                            else:
                                resolved_pw.append("")
                        else:
                            copied_item = deepcopy(item)
                            if node_scope and isinstance(copied_item, str) and copied_item != "":
                                ft = "compose" if is_compose_expression(copied_item) else "node.password"
                                copied_item = wrap_scoped_secret(copied_item, owner_scope=node_scope, field_type=ft)
                            resolved_pw.append(copied_item)
                    node_dict["password"] = resolved_pw
                continue

            if isinstance(value, str) and value.startswith("@"):
                ref_name = value[1:]
                if ref_name in self.profiles:
                    res = self._resolve_profile_attr_unlocked(ref_name, key)
                    node_dict[key] = res if res is not None else ""
                else:
                    node_dict[key] = ""
            elif value == "" and key == "protocol":
                default_proto = self.profiles.get("default", {}).get("protocol", "ssh")
                node_dict[key] = default_proto if default_proto else "ssh"

        tags_fb_present = (
            isinstance(node_dict.get("tags"), dict)
            and node_dict["tags"].get("fallback") not in (None, "", [])
        )
        if raw_fb in (None, "", []) and not tags_fb_present:
            raw_fb = self._find_inherited_profile_fallback_unlocked(raw_user, raw_pw)
            fb_is_inherited = raw_fb not in (None, "", [])

        resolved_fb = []
        if raw_fb not in (None, "", []):
            if not fb_is_inherited and node_scope:
                raw_fb = self._wrap_fallback_provenance_unlocked(raw_fb, owner_scope=node_scope)
            resolved_fb = resolve_fallback_entries(raw_fb, self.profiles)

        if resolved_fb:
            tags_val = node_dict.get("tags", "")
            if isinstance(tags_val, dict):
                tags_copy = deepcopy(tags_val)
                tags_copy["_fallback"] = resolved_fb
                node_dict["tags"] = tags_copy
            elif tags_val in ("", None):
                node_dict["tags"] = {"_fallback": resolved_fb}
            else:
                node_dict["tags"] = {"_raw": tags_val, "_fallback": resolved_fb}
        elif isinstance(node_dict.get("tags"), dict) and node_dict["tags"].get("fallback") not in (None, "", []):
            tags_copy = deepcopy(node_dict["tags"])
            tags_fb = tags_copy["fallback"]
            if node_scope:
                tags_fb = self._wrap_fallback_provenance_unlocked(tags_fb, owner_scope=node_scope)
            tags_copy["_fallback"] = resolve_fallback_entries(tags_fb, self.profiles)
            node_dict["tags"] = tags_copy

    def getitem_unlocked(self, unique, keys=None, extract=False):
        uniques = self._explode_unique_unlocked(unique)
        if unique.startswith("@"):
            if uniques.keys() >= {"folder", "subfolder"}:
                folder = self.connections[uniques["folder"]][uniques["subfolder"]]
            else:
                folder = self.connections[uniques["folder"]]
            newfolder = deepcopy(folder)
            newfolder.pop("type")
            for node_name in list(folder.keys()):
                if node_name == "type":
                    continue
                if "type" in newfolder[node_name]:
                    if newfolder[node_name]["type"] == "subfolder":
                        newfolder.pop(node_name)
                    else:
                        newfolder[node_name].pop("type")

            if keys is not None:
                newfolder = {k: newfolder[k] for k in keys}

            if extract:
                for node_keys in newfolder.values():
                    self._extract_node_fields_unlocked(node_keys)

            return {f"{k}{unique}": v for k, v in newfolder.items()}

        if uniques.keys() >= {"folder", "subfolder"}:
            node = self.connections[uniques["folder"]][uniques["subfolder"]][uniques["id"]]
        elif "folder" in uniques:
            node = self.connections[uniques["folder"]][uniques["id"]]
        else:
            node = self.connections[uniques["id"]]
        newnode = deepcopy(node)
        newnode.pop("type")
        if extract:
            self._extract_node_fields_unlocked(newnode)
        return newnode

    @MethodHook
    def getitem(self, unique, keys = None, extract = False):
        """Get a node or folder of nodes from configfile."""
        with self._mutation_lock:
            return self.getitem_unlocked(unique, keys=keys, extract=extract)

    @MethodHook
    def getitems(self, uniques, extract = False):
        '''
        Get a group of nodes from configfile which can be passed to node/nodes class

        ### Parameters:  

            - uniques (str/list): String name that will match hostnames 
                                  from the connection manager. It can be a 
                                  list of strings.

        ### Optional Parameters:

            - extract (bool): If True, extract information from profiles. 
                              Default False.

        ### Returns:  

            dict: Dictionary containing information of node or multiple 
                  dictionaries of multiple nodes.

        '''
        if isinstance(uniques, str):
            uniques = [uniques]
        with self._mutation_lock:
            nodes = {}
            case_sensitive = self.config.get("case", False)
            for item in uniques:
                target = item if case_sensitive else item.lower()
                if target.startswith("@"):
                    nodes.update(self.getitem_unlocked(target, extract=extract))
                else:
                    nodes[target] = self.getitem_unlocked(target, extract=extract)
            return nodes

    def _connections_add_unlocked(
        self,
        *,
        id,
        host,
        folder='',
        subfolder='',
        options='',
        logs='',
        password='',
        port='',
        protocol='',
        user='',
        tags='',
        jumphost='',
        fallback='',
        type="connection",
        unique_id='',
        ignore_coord=None,
    ):
        if "secret_store" not in self.__dict__:
            self._is_v2_security_active()
        target_coord = (folder, subfolder, id)
        existing_entry = self._get_coord_entry_unlocked(target_coord)
        existing_uid = existing_entry.get("unique_id", "") if isinstance(existing_entry, dict) else ""
        if isinstance(unique_id, str) and unique_id:
            effective_uid = unique_id
        elif isinstance(existing_uid, str) and existing_uid:
            effective_uid = existing_uid
        else:
            effective_uid = ""

        cur_idx = getattr(self, "_uid_to_coord_index", None)
        cur_gen = int(getattr(self, "_connections_mutation_gen", 0))
        cur_idx_gen = int(getattr(self, "_uid_index_gen", -1))

        if effective_uid:
            idx = self._get_coherent_uid_index_unlocked()
            owner_coord = idx.get(effective_uid)
            eff_ignore = ignore_coord if ignore_coord is not None else target_coord
            if owner_coord is not None:
                live_owner = self._get_coord_entry_unlocked(owner_coord)
                if live_owner is None or live_owner.get("unique_id") != effective_uid:
                    idx.pop(effective_uid, None)
                elif owner_coord != target_coord and owner_coord != eff_ignore:
                    raise InvalidConfigurationError(
                        f"Duplicate node unique_id {effective_uid!r} already owned by {owner_coord}"
                    )
        else:
            idx = cur_idx if (cur_idx is not None and cur_idx_gen == cur_gen) else None

        entry = {
            "host": host,
            "options": options,
            "logs": logs,
            "password": password,
            "port": port,
            "protocol": protocol,
            "user": user,
            "tags": tags,
            "jumphost": jumphost,
            "fallback": fallback,
            "type": type,
        }
        if effective_uid:
            entry["unique_id"] = effective_uid

        if folder == '':
            self.connections[id] = entry
        elif subfolder == '':
            self.connections[folder][id] = entry
        else:
            self.connections[folder][subfolder][id] = entry

        if isinstance(idx, dict):
            if existing_uid and existing_uid != effective_uid and idx.get(existing_uid) == target_coord:
                idx.pop(existing_uid, None)
            if effective_uid:
                idx[effective_uid] = target_coord
        self._connections_mutation_gen = cur_gen + 1
        if isinstance(idx, dict):
            self._uid_index_gen = self._connections_mutation_gen
        else:
            self._uid_to_coord_index = None
            self._uid_index_gen = -1
        self._v2_active_cache = None

    @MethodHook
    def _connections_add(self, *, id, host, folder='', subfolder='', options='', logs='', password='', port='', protocol='', user='', tags='', jumphost='', fallback='', type = "connection", unique_id = '', ignore_coord = None):
        # Add connection from config
        with self._mutation_lock:
            self._connections_add_unlocked(
                id=id,
                host=host,
                folder=folder,
                subfolder=subfolder,
                options=options,
                logs=logs,
                password=password,
                port=port,
                protocol=protocol,
                user=user,
                tags=tags,
                jumphost=jumphost,
                fallback=fallback,
                type=type,
                unique_id=unique_id,
                ignore_coord=ignore_coord,
            )

    def _connections_del_unlocked(self, *, id, folder='', subfolder=''):
        target_coord = (folder, subfolder, id)
        deleted_entry = self._get_coord_entry_unlocked(target_coord)
        deleted_uid = deleted_entry.get("unique_id", "") if isinstance(deleted_entry, dict) else ""

        if folder == '':
            del self.connections[id]
        elif subfolder == '':
            del self.connections[folder][id]
        else:
            del self.connections[folder][subfolder][id]

        cur_gen = int(getattr(self, "_connections_mutation_gen", 0))
        cur_idx = getattr(self, "_uid_to_coord_index", None)
        cur_idx_gen = int(getattr(self, "_uid_index_gen", -1))
        if isinstance(cur_idx, dict) and cur_idx_gen == cur_gen:
            if deleted_uid and cur_idx.get(deleted_uid) == target_coord:
                cur_idx.pop(deleted_uid, None)
            self._connections_mutation_gen = cur_gen + 1
            self._uid_index_gen = self._connections_mutation_gen
        else:
            self._connections_mutation_gen = cur_gen + 1
            self._uid_to_coord_index = None
            self._uid_index_gen = -1
        self._v2_active_cache = None

    @MethodHook
    def _connections_del(self,*, id, folder='', subfolder=''):
        #Delete connection from config
        with self._mutation_lock:
            self._connections_del_unlocked(id=id, folder=folder, subfolder=subfolder)

    def _folder_add_unlocked(self, *, folder, subfolder=''):
        if subfolder == '':
            if folder not in self.connections:
                self.connections[folder] = {"type": "folder"}
        else:
            if subfolder not in self.connections[folder]:
                self.connections[folder][subfolder] = {"type": "subfolder"}

    @MethodHook
    def _folder_add(self,*, folder, subfolder = ''):
        #Add Folder from config
        with self._mutation_lock:
            self._folder_add_unlocked(folder=folder, subfolder=subfolder)

    def _folder_del_unlocked(self, *, folder, subfolder=''):
        if subfolder == '':
            del self.connections[folder]
        else:
            del self.connections[folder][subfolder]
        self._invalidate_connections_index_unlocked()

    @MethodHook
    def _folder_del(self,*, folder, subfolder=''):
        #Delete folder from config
        with self._mutation_lock:
            self._folder_del_unlocked(folder=folder, subfolder=subfolder)

    def _profiles_add_unlocked(self, *, id, host='', options='', logs='', password='', port='', protocol='', user='', tags='', jumphost='', fallback=''):
        if "secret_store" not in self.__dict__:
            self._is_v2_security_active()
        self.profiles[id] = {
            "host": host,
            "options": options,
            "logs": logs,
            "password": password,
            "port": port,
            "protocol": protocol,
            "user": user,
            "tags": tags,
            "jumphost": jumphost,
            "fallback": fallback,
        }
        self._v2_active_cache = None

    @MethodHook
    def _profiles_add(self,*, id, host = '', options='', logs='', password='', port='', protocol='', user='', tags='', jumphost='', fallback=''):
        #Add profile from config
        with self._mutation_lock:
            self._profiles_add_unlocked(
                id=id,
                host=host,
                options=options,
                logs=logs,
                password=password,
                port=port,
                protocol=protocol,
                user=user,
                tags=tags,
                jumphost=jumphost,
                fallback=fallback,
            )

    def _profiles_del_unlocked(self, *, id):
        del self.profiles[id]
        self._v2_active_cache = None

    @MethodHook
    def _profiles_del(self,*, id ):
        #Delete profile from config
        with self._mutation_lock:
            self._profiles_del_unlocked(id=id)

    @staticmethod
    def _normalize_filter_arg(filter_arg):
        if not filter_arg:
            return []
        if isinstance(filter_arg, str):
            return [filter_arg]
        if isinstance(filter_arg, list):
            return [item for item in filter_arg if isinstance(item, str)]
        return None

    def _getallnodes_unlocked(self, filter=None):
        nodes = []
        layer1 = [k for k, v in self.connections.items() if isinstance(v, dict) and v.get("type") == "connection"]
        folders = [k for k, v in self.connections.items() if isinstance(v, dict) and v.get("type") == "folder"]
        nodes.extend(layer1)
        for f in folders:
            layer2 = [k + "@" + f for k, v in self.connections[f].items() if isinstance(v, dict) and v.get("type") == "connection"]
            nodes.extend(layer2)
            subfolders = [k for k, v in self.connections[f].items() if isinstance(v, dict) and v.get("type") == "subfolder"]
            for s in subfolders:
                layer3 = [k + "@" + s + "@" + f for k, v in self.connections[f][s].items() if isinstance(v, dict) and v.get("type") == "connection"]
                nodes.extend(layer3)
        if filter:
            flat_filter = self._normalize_filter_arg(filter)
            flags = re.IGNORECASE if not self.config.get("case", False) else 0
            nodes = [item for item in nodes if any(re.search(pattern, item, flags) for pattern in flat_filter)]
        return nodes

    @MethodHook
    def _getallnodes(self, filter = None):
        #get all nodes on configfile
        if filter and self._normalize_filter_arg(filter) is None:
            printer.error("Filter must be a string or a list of strings")
            sys.exit(1)
        with self._mutation_lock:
            return self._getallnodes_unlocked(filter=filter)

    def _getallnodesfull_unlocked(self, filter=None, extract=True):
        nodes = {}
        layer1 = {k: deepcopy(v) for k, v in self.connections.items() if isinstance(v, dict) and v.get("type") == "connection"}
        folders = [k for k, v in self.connections.items() if isinstance(v, dict) and v.get("type") == "folder"]
        nodes.update(layer1)
        for f in folders:
            layer2 = {k + "@" + f: deepcopy(v) for k, v in self.connections[f].items() if isinstance(v, dict) and v.get("type") == "connection"}
            nodes.update(layer2)
            subfolders = [k for k, v in self.connections[f].items() if isinstance(v, dict) and v.get("type") == "subfolder"]
            for s in subfolders:
                layer3 = {k + "@" + s + "@" + f: deepcopy(v) for k, v in self.connections[f][s].items() if isinstance(v, dict) and v.get("type") == "connection"}
                nodes.update(layer3)
        if filter:
            flat_filter = self._normalize_filter_arg(filter)
            flat_filter = ["^(?!.*@).+$" if item == "@" else item for item in flat_filter]
            nodes = {k: v for k, v in nodes.items() if any(re.search(pattern, k) for pattern in flat_filter)}
        if extract:
            for node_dict in nodes.values():
                self._extract_node_fields_unlocked(node_dict)
        return nodes

    @MethodHook
    def _getallnodesfull(self, filter = None, extract = True):
        #get all nodes on configfile with all their attributes.
        if filter and self._normalize_filter_arg(filter) is None:
            printer.error("Filter must be a string or a list of strings")
            sys.exit(1)
        with self._mutation_lock:
            return self._getallnodesfull_unlocked(filter=filter, extract=extract)

    def _getallfolders_unlocked(self):
        folders = ["@" + k for k, v in self.connections.items() if isinstance(v, dict) and v.get("type") == "folder"]
        subfolders = []
        for f in folders:
            s = ["@" + k + f for k, v in self.connections[f[1:]].items() if isinstance(v, dict) and v.get("type") == "subfolder"]
            subfolders.extend(s)
        folders.extend(subfolders)
        return folders

    @MethodHook
    def _getallfolders(self):
        #get all folders on configfile
        with self._mutation_lock:
            return self._getallfolders_unlocked()

    def _profileused_unlocked(self, profile):
        target_profiles = {profile}
        changed = True
        while changed:
            changed = False
            for pname, pval in self.profiles.items():
                if (
                    pname not in target_profiles
                    and isinstance(pval, dict)
                    and (extract_profile_refs_from_value(pval) & target_profiles)
                ):
                    target_profiles.add(pname)
                    changed = True

        nodes = []
        layer1 = [
            k
            for k, v in self.connections.items()
            if isinstance(v, dict)
            and v.get("type") == "connection"
            and bool(extract_profile_refs_from_value(v) & target_profiles)
        ]
        folders = [k for k, v in self.connections.items() if isinstance(v, dict) and v.get("type") == "folder"]
        nodes.extend(layer1)
        for f in folders:
            layer2 = [
                k + "@" + f
                for k, v in self.connections[f].items()
                if isinstance(v, dict)
                and v.get("type") == "connection"
                and bool(extract_profile_refs_from_value(v) & target_profiles)
            ]
            nodes.extend(layer2)
            subfolders = [k for k, v in self.connections[f].items() if isinstance(v, dict) and v.get("type") == "subfolder"]
            for s in subfolders:
                layer3 = [
                    k + "@" + s + "@" + f
                    for k, v in self.connections[f][s].items()
                    if isinstance(v, dict)
                    and v.get("type") == "connection"
                    and bool(extract_profile_refs_from_value(v) & target_profiles)
                ]
                nodes.extend(layer3)
        return nodes

    @MethodHook
    def _profileused(self, profile):
        #Return all the nodes that uses this profile.
        with self._mutation_lock:
            return self._profileused_unlocked(profile)

    @MethodHook
    def encrypt(self, password, keyfile=None, *, owner_scope="", field_type=""):
        '''
        Encrypts password using enc:v2 AES-256-GCM (when v2 active) or RSA keyfile (legacy v1)
        '''
        if owner_scope or field_type or self._is_v2_security_active():
            if not owner_scope or not field_type:
                raise AADOwnerMismatchError(
                    "owner_scope and field_type are required to encrypt secrets on an enc:v2 vault"
                )
            store = getattr(self, "secret_store", None)
            if store is None:
                raise KeybagIntegrityError("SecretStore is not initialized")
            return store.encrypt(password, owner_scope=owner_scope, field_type=field_type)

        from Crypto.Cipher import PKCS1_OAEP
        if keyfile is None and getattr(self, "_readonly_snapshot", False):
            publickey = self.publickey
        else:
            if keyfile is None:
                keyfile = self.key
            with open(keyfile) as f:
                from Crypto.PublicKey import RSA
                key = RSA.import_key(f.read())
                f.close()
            publickey = key.publickey()
        encryptor = PKCS1_OAEP.new(publickey)
        password = encryptor.encrypt(password.encode("utf-8"))
        return str(password)

