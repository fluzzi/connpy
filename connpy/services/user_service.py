"""User registry, JWT issuance/verification, and constant-time PAT management."""

from __future__ import annotations

import datetime
import errno
import fcntl
import hashlib
import hmac
import json
import os
import secrets
import shutil
import stat
import threading
import time
from contextlib import suppress
from copy import deepcopy
from typing import Any

import bcrypt
import jwt
import yaml

from connpy import printer
from connpy.configfile import configfile
from connpy.secret_store import (
    RESERVED_USERS_DIR_NAMES_FOLDED,
    _fold_username_nfc,
    _fsync_dir,
    check_server_restore_fence_locked,
    validate_registry_username_safe,
    validate_registry_username_security,
    validate_sso_provider_name,
)
from connpy.services.exceptions import ConnpyError

_UTC = datetime.timezone.utc  # noqa: UP017

MIN_JWT_SECRET_BYTES = 32
LAST_USED_FLUSH_INTERVAL_SECONDS = 300.0
LAST_USED_ERROR_BACKOFF_SECONDS = 60.0
VALID_USER_ROLES: frozenset[str] = frozenset({"user", "admin"})
DEFAULT_USER_ROLE: str = "user"
VALID_JWT_AMR: frozenset[str] = frozenset({"pwd", "sso"})
_DUMMY_BCRYPT_HASH: bytes = bcrypt.hashpw(b"connpy-dummy-timing-guard", bcrypt.gensalt())


class RegistryCorruptionError(ConnpyError):
    """Raised fail-closed when the user registry is missing after init or corrupt."""


class InvalidJwtSecretError(ConnpyError):
    """Raised fail-closed when CONNPY_JWT_SECRET is empty or shorter than 32 UTF-8 bytes."""


class UserService:
    """Thread-safe multi-user registry and token service (designed for replicas: 1 RWO PVC)."""

    def __init__(self, config_dir: str, *, recovery_mode: bool = False) -> None:
        self.config_dir = os.path.abspath(config_dir)
        self.users_dir = os.path.join(self.config_dir, "users")
        self.registry_file = os.path.join(self.users_dir, "registry.yaml")
        self.initialized_marker_file = os.path.join(self.users_dir, ".registry_initialized")
        self.lock_file = os.path.join(self.users_dir, ".registry.lock")
        self._recovery_mode: bool = bool(recovery_mode)

        os.makedirs(self.users_dir, mode=0o700, exist_ok=True)
        with suppress(OSError):
            os.chmod(self.users_dir, 0o700)

        self._lock = threading.RLock()
        self._file_lock_depth: int = 0
        self._registry_ever_seen: bool = (
            os.path.lexists(self.registry_file) or os.path.lexists(self.initialized_marker_file)
        )
        self._cached_registry: dict[str, Any] | None = None
        self._cached_stat: tuple[int, int, int, int] | None = None
        self._token_index: dict[str, tuple[str, str]] = {}
        self._quarantined_legacy_users: set[str] = set()
        self._dirty_last_used: dict[tuple[str, str], str] = {}
        self._last_flush_monotonic: float = time.monotonic()
        self._next_flush_retry_monotonic: float = 0.0

    def _check_restore_fence_locked(self) -> None:
        check_server_restore_fence_locked(self.config_dir, recovery_mode=self._recovery_mode)

    @staticmethod
    def _compute_quarantined_users(registry: dict[str, Any] | None) -> set[str]:
        """Compute quarantined legacy/reserved/ambiguous usernames cleanly from registry doc."""
        if not isinstance(registry, dict):
            return set()
        users = registry.get("users")
        if not isinstance(users, dict):
            return set()
        folded_buckets: dict[str, list[str]] = {}
        quarantined: set[str] = set()
        for uname in users:
            if not isinstance(uname, str):
                continue
            try:
                validate_registry_username_safe(uname, allow_legacy_reserved=False)
            except ValueError:
                quarantined.add(uname)
            try:
                validate_registry_username_security(uname)
                uf = _fold_username_nfc(uname)
                folded_buckets.setdefault(uf, []).append(uname)
            except ValueError:
                quarantined.add(uname)
        for names in folded_buckets.values():
            if len(names) > 1:
                quarantined.update(names)
        return quarantined

    def _sweep_orphan_rename_markers_locked(self, parsed: dict[str, Any]) -> None:
        """Sweep orphan post-commit .rename_from.tmp markers under UserService's registry lock."""
        if not isinstance(parsed, dict):
            return
        users = parsed.get("users")
        if not isinstance(users, dict):
            return

        def _collect_candidates() -> list[tuple[str, str, str]]:
            found: list[tuple[str, str, str]] = []
            for uname, udata in users.items():
                if not isinstance(uname, str) or not isinstance(udata, dict):
                    continue
                if udata.get("config_path"):
                    continue
                try:
                    validate_registry_username_safe(uname, allow_legacy_reserved=False)
                except ValueError:
                    continue
                udir = os.path.join(self.users_dir, uname)
                if not os.path.lexists(udir) or os.path.islink(udir) or not os.path.isdir(udir):
                    continue
                marker = os.path.join(udir, ".rename_from.tmp")
                if not os.path.lexists(marker) or os.path.islink(marker):
                    continue
                found.append((uname, udir, marker))
            return found

        candidates = _collect_candidates()
        if not candidates:
            return

        def _do_sweep(active_users: dict[str, Any]) -> None:
            for uname, udir, marker in candidates:
                if not os.path.lexists(marker) or os.path.islink(marker):
                    continue
                try:
                    st = os.lstat(marker)
                    if not stat.S_ISREG(st.st_mode) or st.st_size > 4096:
                        continue
                    fd = os.open(marker, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0))
                    with os.fdopen(fd, "r", encoding="utf-8") as fp:
                        doc = json.loads(fp.read())
                    if (
                        isinstance(doc, dict)
                        and doc.get("to") == uname
                        and isinstance(doc.get("from"), str)
                        and doc["from"] not in active_users
                        and uname in active_users
                    ):
                        with suppress(FileNotFoundError):
                            os.unlink(marker)
                        _fsync_dir(udir)
                except (OSError, UnicodeDecodeError, ValueError):
                    continue

        if self._file_lock_depth > 0:
            _do_sweep(users)
            return

        with (
            suppress(BlockingIOError, RegistryCorruptionError, OSError),
            self._registry_file_lock_locked(nonblocking=True),
        ):
            disk_reg, _ = self._read_registry_from_disk_locked()
            disk_users = disk_reg.get("users")
            if isinstance(disk_users, dict):
                _do_sweep(disk_users)

    def get_quarantined_users(self) -> set[str]:
        with self._lock:
            self._ensure_loaded_locked()
            return set(self._quarantined_legacy_users)

    def is_quarantined(self, username: str) -> bool:
        with self._lock:
            self._ensure_loaded_locked()
            return username in self._quarantined_legacy_users

    @staticmethod
    def _stat_fp(st: os.stat_result) -> tuple[int, int, int, int]:
        return int(st.st_dev), int(st.st_ino), int(st.st_size), int(st.st_mtime_ns)

    def _registry_file_lock_locked(self, *, nonblocking: bool = False):
        svc = self
        lock_file = self.lock_file
        users_dir = self.users_dir

        class _RegistryLockCtx:
            def __init__(self) -> None:
                self._fd: int | None = None
                self._flocked: bool = False
                self._reentrant: bool = False

            def __enter__(self) -> _RegistryLockCtx:  # noqa: PYI034
                if svc._file_lock_depth > 0:
                    self._reentrant = True
                    svc._file_lock_depth += 1
                    return self
                os.makedirs(users_dir, mode=0o700, exist_ok=True)
                open_flags = os.O_WRONLY | os.O_CREAT | getattr(os, "O_NOFOLLOW", 0)
                try:
                    fd = os.open(lock_file, open_flags, 0o600)
                except OSError as exc:
                    raise RegistryCorruptionError(
                        f"Failed to open registry lockfile '{lock_file}': {exc}"
                    ) from exc

                try:
                    st = os.fstat(fd)
                    if not stat.S_ISREG(st.st_mode):
                        raise RegistryCorruptionError(
                            f"Registry lockfile '{lock_file}' is not a regular file"
                        )
                    if st.st_uid != os.getuid():
                        raise RegistryCorruptionError(
                            f"Registry lockfile '{lock_file}' is owned by UID {st.st_uid}, "
                            f"expected service UID {os.getuid()}; fix with: "
                            f"sudo chown {os.getuid()} '{lock_file}' (or sudo rm -f '{lock_file}')"
                        )
                    if (st.st_mode & 0o077) != 0:
                        os.fchmod(fd, 0o600)
                    mode = fcntl.LOCK_EX | (fcntl.LOCK_NB if nonblocking else 0)
                    fcntl.flock(fd, mode)
                    self._flocked = True
                    self._fd = fd
                    svc._file_lock_depth += 1
                    return self
                except BaseException:
                    with suppress(OSError):
                        os.close(fd)
                    raise

            def __exit__(self, *_exc: object) -> None:
                if self._reentrant:
                    svc._file_lock_depth = max(0, svc._file_lock_depth - 1)
                    self._reentrant = False
                    return
                if self._fd is not None:
                    svc._file_lock_depth = max(0, svc._file_lock_depth - 1)
                    if self._flocked:
                        with suppress(OSError):
                            fcntl.flock(self._fd, fcntl.LOCK_UN)
                    with suppress(OSError):
                        os.close(self._fd)
                    self._fd = None
                    self._flocked = False

        return _RegistryLockCtx()

    def _ensure_initialized_marker_locked(self) -> None:
        if os.path.lexists(self.initialized_marker_file):
            return
        open_flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0)
        tmp_path = (
            f"{self.initialized_marker_file}.tmp.{os.getpid()}.{secrets.token_hex(8)}"
        )
        fd = os.open(tmp_path, open_flags, 0o600)
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as fp:
                fp.write("initialized\n")
                fp.flush()
                os.fsync(fp.fileno())
            os.replace(tmp_path, self.initialized_marker_file)
        except BaseException:
            with suppress(OSError):
                os.unlink(tmp_path)
            raise

    def _read_registry_from_disk_locked(self) -> tuple[dict[str, Any], tuple[int, int, int, int]]:
        open_flags = (
            os.O_RDONLY
            | getattr(os, "O_NOFOLLOW", 0)
            | getattr(os, "O_NONBLOCK", 0)
        )
        try:
            fd = os.open(self.registry_file, open_flags)
        except OSError as exc:
            raise RegistryCorruptionError(
                f"Failed to open user registry {self.registry_file}: {exc}"
            ) from exc

        fd_owned = True
        try:
            st = os.fstat(fd)
            if not stat.S_ISREG(st.st_mode):
                raise RegistryCorruptionError(
                    f"User registry is not a regular file: {self.registry_file}"
                )
            if st.st_uid != os.getuid():
                raise RegistryCorruptionError(
                    f"User registry '{self.registry_file}' is owned by UID {st.st_uid}, "
                    f"expected service UID {os.getuid()}; fix with: "
                    f"sudo chown {os.getuid()} '{self.registry_file}'"
                )
            read_fp = self._stat_fp(st)
            with os.fdopen(fd, "r", encoding="utf-8") as fp:
                fd_owned = False
                raw_text = fp.read()
        except RegistryCorruptionError:
            raise
        except (OSError, UnicodeDecodeError) as exc:
            raise RegistryCorruptionError(
                f"Failed to read user registry {self.registry_file}: {exc}"
            ) from exc
        finally:
            if fd_owned:
                with suppress(OSError):
                    os.close(fd)

        if not raw_text.strip():
            raise RegistryCorruptionError(f"User registry is empty: {self.registry_file}")

        try:
            parsed = yaml.safe_load(raw_text)
        except yaml.YAMLError as exc:
            raise RegistryCorruptionError(
                f"Corrupt YAML in user registry {self.registry_file}: {exc}"
            ) from exc

        if not isinstance(parsed, dict) or not isinstance(parsed.get("users"), dict):
            raise RegistryCorruptionError(
                f"Invalid structure in user registry {self.registry_file}"
            )
        jwt_secret = parsed.get("jwt_secret")
        if not isinstance(jwt_secret, str) or not jwt_secret:
            raise RegistryCorruptionError(
                f"Missing jwt_secret in user registry {self.registry_file}"
            )

        for uname, uentry in parsed["users"].items():
            try:
                validate_registry_username_security(uname)
            except ValueError as exc:
                raise RegistryCorruptionError(
                    f"Unsafe username key {uname!r} in user registry {self.registry_file}: {exc}"
                ) from exc
            if not isinstance(uentry, dict):
                raise RegistryCorruptionError(
                    f"Invalid user entry for {uname!r} in user registry {self.registry_file}"
                )
            if "role" in uentry:
                raw_role = uentry["role"]
                if not isinstance(raw_role, str) or raw_role not in VALID_USER_ROLES:
                    raise RegistryCorruptionError(
                        f"Invalid role {raw_role!r} for user {uname!r} in {self.registry_file}; "
                        f"expected one of {sorted(VALID_USER_ROLES)}"
                    )
            else:
                uentry["role"] = DEFAULT_USER_ROLE

        return parsed, read_fp

    def _save_registry_locked(
        self,
        data: dict[str, Any],
        *,
        commit_memory: bool = True,
    ) -> tuple[int, int, int, int]:
        if os.path.islink(self.registry_file):
            raise RegistryCorruptionError(
                f"Refusing to overwrite symlinked user registry: {self.registry_file}"
            )

        on_disk_gen = 0
        if os.path.lexists(self.registry_file):
            with suppress(RegistryCorruptionError):
                disk_reg, _ = self._read_registry_from_disk_locked()
                raw_disk_gen = disk_reg.get("generation", 0)
                if isinstance(raw_disk_gen, int) and not isinstance(raw_disk_gen, bool):
                    on_disk_gen = raw_disk_gen

        cached_gen = 0
        if isinstance(self._cached_registry, dict):
            raw_cached_gen = self._cached_registry.get("generation", 0)
            if isinstance(raw_cached_gen, int) and not isinstance(raw_cached_gen, bool):
                cached_gen = raw_cached_gen

        raw_cand_gen = data.get("generation", 0)
        cand_gen = (
            raw_cand_gen
            if isinstance(raw_cand_gen, int) and not isinstance(raw_cand_gen, bool)
            else 0
        )
        data["generation"] = max(on_disk_gen, cached_gen, cand_gen) + 1

        tmp_file = f"{self.registry_file}.tmp.{os.getpid()}.{secrets.token_hex(8)}"
        open_flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0)
        fd = os.open(tmp_file, open_flags, 0o600)
        try:
            try:
                os.fchmod(fd, 0o600)
            except OSError:
                os.close(fd)
                raise
            with os.fdopen(fd, "w", encoding="utf-8") as f:
                yaml.dump(data, f, default_flow_style=False, sort_keys=False)
                f.flush()
                os.fsync(f.fileno())
                written_fp = self._stat_fp(os.fstat(f.fileno()))
            os.replace(tmp_file, self.registry_file)
            try:
                dir_fd = os.open(self.users_dir, os.O_RDONLY | getattr(os, "O_DIRECTORY", 0))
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
                os.unlink(tmp_file)
            raise

        if bool(data.get("users")):
            self._ensure_initialized_marker_locked()

        if commit_memory:
            self._registry_ever_seen = True
            self._cached_registry = deepcopy(data)
            self._cached_stat = written_fp
            self._token_index = self._build_token_index(self._cached_registry)
            self._quarantined_legacy_users = self._compute_quarantined_users(self._cached_registry)
        return written_fp

    def _ensure_loaded_locked(
        self,
        *,
        force_disk: bool = False,
        sweep_orphans: bool = True,
    ) -> dict[str, Any]:
        reg_exists = os.path.lexists(self.registry_file)
        marker_exists = os.path.lexists(self.initialized_marker_file)
        if reg_exists or marker_exists:
            self._registry_ever_seen = True

        if not reg_exists:
            if self._registry_ever_seen or marker_exists or self._cached_registry is not None:
                raise RegistryCorruptionError(
                    f"User registry missing after initialization: {self.registry_file}"
                )
            with self._registry_file_lock_locked():
                if os.path.lexists(self.registry_file):
                    self._registry_ever_seen = True
                    parsed, read_fp = self._read_registry_from_disk_locked()
                    self._cached_registry = parsed
                    self._cached_stat = read_fp
                    self._token_index = self._build_token_index(parsed)
                    self._quarantined_legacy_users = self._compute_quarantined_users(parsed)
                    self._sweep_orphan_rename_markers_locked(self._cached_registry)
                    return self._cached_registry
                if os.path.lexists(self.initialized_marker_file):
                    self._registry_ever_seen = True
                    raise RegistryCorruptionError(
                        f"User registry missing after initialization: {self.registry_file}"
                    )
                fresh = {"generation": 0, "jwt_secret": secrets.token_hex(32), "users": {}}
                self._save_registry_locked(fresh)
                assert self._cached_registry is not None
                return self._cached_registry

        try:
            st = os.lstat(self.registry_file)
        except OSError as exc:
            raise RegistryCorruptionError(
                f"Cannot stat user registry {self.registry_file}: {exc}"
            ) from exc

        if st.st_uid != os.getuid():
            raise RegistryCorruptionError(
                f"User registry '{self.registry_file}' is owned by UID {st.st_uid}, "
                f"expected service UID {os.getuid()}; fix with: "
                f"sudo chown {os.getuid()} '{self.registry_file}'"
            )
        if stat.S_ISLNK(st.st_mode) or not stat.S_ISREG(st.st_mode):
            raise RegistryCorruptionError(
                f"Unsafe user registry file at {self.registry_file}"
            )

        cur_fp = self._stat_fp(st)
        if not force_disk and self._cached_registry is not None and cur_fp == self._cached_stat:
            if not self._token_index:
                self._token_index = self._build_token_index(self._cached_registry)
            return self._cached_registry

        parsed, read_fp = self._read_registry_from_disk_locked()
        for (uname, tid), ts_iso in list(self._dirty_last_used.items()):
            user_entry = parsed.get("users", {}).get(uname)
            token_meta = (
                user_entry.get("api_tokens", {}).get(tid)
                if isinstance(user_entry, dict)
                else None
            )
            if isinstance(token_meta, dict):
                token_meta["last_used_at"] = ts_iso
            else:
                self._dirty_last_used.pop((uname, tid), None)

        if bool(parsed.get("users")) and not marker_exists:
            self._ensure_initialized_marker_locked()

        self._cached_registry = parsed
        self._cached_stat = read_fp
        self._token_index = self._build_token_index(self._cached_registry)
        self._quarantined_legacy_users = self._compute_quarantined_users(self._cached_registry)
        if sweep_orphans:
            self._sweep_orphan_rename_markers_locked(self._cached_registry)
        return self._cached_registry

    def _mutate_registry_locked(
        self,
        mutator_fn,
        *,
        after_replace_fn=None,
        on_error_fn=None,
    ):
        with self._lock, self._registry_file_lock_locked():
            self._check_restore_fence_locked()
            base_reg = self._ensure_loaded_locked(force_disk=True)
            candidate = deepcopy(base_reg)
            try:
                result = mutator_fn(candidate)
                written_fp = self._save_registry_locked(candidate, commit_memory=False)
            except BaseException:
                if on_error_fn is not None:
                    with suppress(Exception):
                        on_error_fn()
                raise
            if after_replace_fn is not None:
                after_replace_fn(candidate)
            self._registry_ever_seen = True
            self._cached_registry = deepcopy(candidate)
            self._cached_stat = written_fp
            self._token_index = self._build_token_index(self._cached_registry)
            self._quarantined_legacy_users = self._compute_quarantined_users(self._cached_registry)
            return result

    def _load_registry(self) -> dict[str, Any]:
        """Load registry safely with lstat cache validation."""
        with self._lock:
            return deepcopy(self._ensure_loaded_locked())

    def _save_registry(self, data: dict[str, Any]) -> None:
        """Safely save registry structure atomically with 0o600 permissions."""
        with self._lock, self._registry_file_lock_locked():
            self._save_registry_locked(deepcopy(data))

    def _build_token_index(self, registry: dict[str, Any]) -> dict[str, tuple[str, str]]:
        """Build a reverse index of token_hash -> (username, token_id) for O(1) PAT lookup."""
        index: dict[str, tuple[str, str]] = {}
        for username, user_data in registry.get("users", {}).items():
            if not isinstance(user_data, dict):
                continue
            for token_id, token_meta in user_data.get("api_tokens", {}).items():
                if not isinstance(token_meta, dict):
                    continue
                token_hash = token_meta.get("token_hash")
                if token_hash:
                    index[token_hash] = (username, token_id)
        return index

    @staticmethod
    def _resolve_jwt_secret_locked(registry: dict[str, Any]) -> str:
        if "CONNPY_JWT_SECRET" in os.environ:
            env_secret = os.environ.get("CONNPY_JWT_SECRET") or ""
            if len(env_secret.encode("utf-8")) < MIN_JWT_SECRET_BYTES:
                raise InvalidJwtSecretError(
                    f"CONNPY_JWT_SECRET must be at least {MIN_JWT_SECRET_BYTES} UTF-8 bytes"
                )
            return env_secret

        reg_secret = registry.get("jwt_secret")
        if (
            not isinstance(reg_secret, str)
            or len(reg_secret.encode("utf-8")) < MIN_JWT_SECRET_BYTES
        ):
            raise RegistryCorruptionError(
                f"Registry jwt_secret must be at least {MIN_JWT_SECRET_BYTES} UTF-8 bytes"
            )
        return reg_secret

    def create_user(
        self,
        username: str,
        password: str,
        config_path: str | None = None,
        *,
        role: str = DEFAULT_USER_ROLE,
        created_via: str = "local",
    ) -> dict[str, Any]:
        """Create a new user with bcrypt-hashed credentials, created_via, and explicit RBAC role."""
        self._check_restore_fence_locked()
        validate_registry_username_safe(username, allow_legacy_reserved=False)
        if not password or not isinstance(password, str):
            raise ValueError("Password cannot be empty")
        if not isinstance(role, str) or role not in VALID_USER_ROLES:
            raise ValueError(
                f"Invalid role {role!r}; must be one of {sorted(VALID_USER_ROLES)}"
            )

        password_hash = bcrypt.hashpw(
            password.encode("utf-8"), bcrypt.gensalt()
        ).decode("utf-8")

        created_user_dir: str | None = None

        def _mutator(registry: dict[str, Any]) -> dict[str, Any]:
            nonlocal created_user_dir
            if username in registry["users"] or (
                _fold_username_nfc(username)
                in {_fold_username_nfc(u) for u in registry["users"] if isinstance(u, str)}
            ):
                raise ValueError(f"User '{username}' already exists")

            if config_path is None:
                user_dir = os.path.join(self.users_dir, username)
                if os.path.lexists(user_dir):
                    u_st = os.lstat(user_dir)
                    if (
                        stat.S_ISLNK(u_st.st_mode)
                        or not stat.S_ISDIR(u_st.st_mode)
                        or os.listdir(user_dir)
                    ):
                        raise ValueError(
                            f"Workspace directory '{user_dir}' for user '{username}' already exists "
                            f"and is not empty (or is not a directory); inspect and remove '{user_dir}' "
                            "manually before retrying"
                        )
                    with suppress(OSError):
                        os.chmod(user_dir, 0o700)
                else:
                    os.makedirs(user_dir, mode=0o700, exist_ok=True)
                    with suppress(OSError):
                        os.chmod(user_dir, 0o700)
                    created_user_dir = user_dir
                os.makedirs(os.path.join(user_dir, "plugins"), mode=0o700, exist_ok=True)
                os.makedirs(os.path.join(user_dir, "ai_sessions"), mode=0o700, exist_ok=True)
                conf_file = os.path.join(user_dir, "config.yaml")
                configfile(conf=conf_file)
                stored_config_path = None
            else:
                abs_config_path = os.path.abspath(config_path)
                os.makedirs(abs_config_path, mode=0o700, exist_ok=True)
                os.makedirs(os.path.join(abs_config_path, "plugins"), mode=0o700, exist_ok=True)
                os.makedirs(os.path.join(abs_config_path, "ai_sessions"), mode=0o700, exist_ok=True)
                conf_file = os.path.join(abs_config_path, "config.yaml")
                if not os.path.exists(conf_file):
                    configfile(conf=conf_file)
                stored_config_path = abs_config_path

            user_entry = {
                "password_hash": password_hash,
                "config_path": stored_config_path,
                "role": role,
                "created": datetime.datetime.now(_UTC).isoformat(),
                "created_via": str(created_via or "local"),
            }
            registry["users"][username] = user_entry
            return {
                "username": username,
                "config_path": stored_config_path,
                "role": role,
                "created": user_entry["created"],
                "created_via": user_entry["created_via"],
            }

        def _cleanup_on_error() -> None:
            if created_user_dir:
                shutil.rmtree(created_user_dir, ignore_errors=True)

        return self._mutate_registry_locked(_mutator, on_error_fn=_cleanup_on_error)

    def delete_user(self, username: str) -> None:
        """Remove user from registry and clean up server-managed directory via atomic tombstone."""
        self._check_restore_fence_locked()
        tombstone_path: str | None = None
        deleted_cfg_path: str | None = None

        def _mutator(registry: dict[str, Any]) -> None:
            nonlocal deleted_cfg_path
            if username not in registry["users"]:
                raise ValueError(f"User '{username}' not found")
            user_data = registry["users"][username]
            deleted_cfg_path = user_data.get("config_path")
            del registry["users"][username]

        def _after_replace(_registry: dict[str, Any]) -> None:
            nonlocal tombstone_path
            for key in [k for k in self._dirty_last_used if k[0] == username]:
                self._dirty_last_used.pop(key, None)
            if deleted_cfg_path is None:
                user_dir = os.path.join(self.users_dir, username)
                if os.path.lexists(user_dir):
                    candidate_tomb = os.path.join(
                        self.users_dir, f".deleted-{username}-{secrets.token_hex(8)}"
                    )
                    try:
                        os.rename(user_dir, candidate_tomb)
                        tombstone_path = candidate_tomb
                    except FileNotFoundError:
                        tombstone_path = None

        self._mutate_registry_locked(_mutator, after_replace_fn=_after_replace)

        if tombstone_path is not None:
            try:
                shutil.rmtree(tombstone_path)
            except OSError as exc:
                printer.warning(f"Failed to remove deleted workspace '{tombstone_path}': {exc}")

    def has_users(self) -> bool:
        """Return whether the registry currently contains any users."""
        with self._lock:
            registry = self._ensure_loaded_locked()
            return bool(registry.get("users"))

    def list_users(self) -> list[dict[str, Any]]:
        """List all registered users with metadata and RBAC role."""
        with self._lock:
            registry = self._ensure_loaded_locked()
            return [
                {
                    "username": name,
                    "config_path": data.get("config_path"),
                    "role": str(data.get("role") or DEFAULT_USER_ROLE),
                    "created": data.get("created"),
                    "created_via": data.get("created_via"),
                    "sso_binding": deepcopy(data.get("sso_binding")) if isinstance(data.get("sso_binding"), dict) else None,
                    "quarantined": name in self._quarantined_legacy_users,
                }
                for name, data in registry.get("users", {}).items()
                if isinstance(data, dict)
            ]

    def get_user(self, username: str) -> dict[str, Any]:
        """Retrieve raw metadata and RBAC role for a specific user."""
        with self._lock:
            registry = self._ensure_loaded_locked()
            if username not in registry["users"]:
                raise ValueError(f"User '{username}' not found")

            data = registry["users"][username]
            return {
                "username": username,
                "config_path": data.get("config_path"),
                "role": str(data.get("role") or DEFAULT_USER_ROLE),
                "created": data.get("created"),
                "created_via": data.get("created_via"),
                "sso_binding": deepcopy(data.get("sso_binding")) if isinstance(data.get("sso_binding"), dict) else None,
                "quarantined": username in self._quarantined_legacy_users,
                "password_hash": data.get("password_hash"),
            }

    def get_sso_status_summary(self) -> dict[str, Any]:
        """Return non-secret summary of quarantined legacy accounts and SSO binding status."""
        with self._lock:
            registry = self._ensure_loaded_locked()
            quarantined = sorted(self._quarantined_legacy_users)
            unlinked: list[str] = []
            bound: list[dict[str, Any]] = []
            for uname, udata in sorted(registry.get("users", {}).items()):
                if not isinstance(udata, dict) or uname in self._quarantined_legacy_users:
                    continue
                binding = udata.get("sso_binding")
                if isinstance(binding, dict) and binding.get("provider"):
                    bound.append(
                        {
                            "username": uname,
                            "provider": binding.get("provider"),
                            "sub": binding.get("sub"),
                            "iss": binding.get("iss"),
                            "role": str(udata.get("role") or DEFAULT_USER_ROLE),
                        }
                    )
                else:
                    unlinked.append(uname)
            return {
                "quarantined_legacy_users": quarantined,
                "unlinked_sso_users": unlinked,
                "quarantined_users": list(quarantined),
                "unlinked_users": list(unlinked),
                "bound_users": bound,
            }

    def bind_sso(
        self,
        username: str,
        *,
        provider: str,
        sub: str,
        iss: str | None = None,
    ) -> dict[str, Any]:
        """Bind an existing non-quarantined user explicitly to an SSO (provider, sub, iss) identity."""
        self._check_restore_fence_locked()
        validate_registry_username_safe(username, allow_legacy_reserved=False)
        prov_clean = validate_sso_provider_name(provider)
        if not isinstance(sub, str) or not sub.strip():
            raise ValueError("SSO sub claim cannot be empty")
        sub_clean = sub.strip()
        iss_clean: str | None = None
        if iss is not None:
            if not isinstance(iss, str) or not iss.strip():
                raise ValueError("SSO issuer cannot be empty when specified")
            iss_clean = iss.strip()

        def _mutator(candidate: dict[str, Any]) -> dict[str, Any]:
            if username not in candidate["users"]:
                raise ValueError(f"User '{username}' not found")
            if username in self._compute_quarantined_users(candidate):
                raise ValueError(
                    f"User '{username}' is quarantined; run 'connpy server rename-legacy-user' before bind-sso"
                )
            binding: dict[str, str] = {"provider": prov_clean, "sub": sub_clean}
            if iss_clean is not None:
                binding["iss"] = iss_clean
            candidate["users"][username]["sso_binding"] = binding
            return {
                "username": username,
                "sso_binding": deepcopy(binding),
            }

        return self._mutate_registry_locked(_mutator)

    def resolve_or_provision_sso_user(
        self,
        *,
        normalized_username: str,
        provider: str,
        payload: dict[str, Any],
        p_config: dict[str, Any],
        allow_legacy_tofu_binding: bool = True,
    ) -> dict[str, Any]:
        """Resolve an SSO login with strict TOFU hardening or JIT-provision a new SSO user."""
        self._check_restore_fence_locked()
        validate_registry_username_safe(normalized_username, allow_legacy_reserved=False)
        prov_clean = validate_sso_provider_name(provider)
        if not isinstance(payload, dict):
            raise TypeError("SSO payload must be a dict")
        p_cfg = p_config if isinstance(p_config, dict) else {}

        def _verify_bound_entry(uentry: dict[str, Any]) -> None:
            binding = uentry.get("sso_binding")
            if not isinstance(binding, dict):
                raise PermissionError("Missing sso_binding")
            if binding.get("provider") != prov_clean:
                raise PermissionError(
                    f"User '{normalized_username}' is bound to SSO provider '{binding.get('provider')}', not '{prov_clean}'"
                )
            bound_sub = binding.get("sub")
            tok_sub = payload.get("sub")
            if bound_sub:
                claim_key = str(p_cfg.get("username_claim") or "sub")
                eff_tok_sub = tok_sub if isinstance(tok_sub, str) and tok_sub else payload.get(claim_key)
                if not isinstance(eff_tok_sub, str) or eff_tok_sub != bound_sub:
                    raise PermissionError(
                        f"SSO sub mismatch for user '{normalized_username}'"
                    )
            bound_iss = binding.get("iss")
            if bound_iss:
                tok_iss = payload.get("iss")
                if not isinstance(tok_iss, str) or tok_iss != bound_iss:
                    raise PermissionError(
                        f"SSO issuer mismatch for user '{normalized_username}'"
                    )

        def _check_tofu_eligible(uentry: dict[str, Any]) -> dict[str, str]:
            if not allow_legacy_tofu_binding:
                raise PermissionError(
                    f"Legacy TOFU SSO binding is disabled for '{normalized_username}'; run 'connpy server bind-sso'"
                )
            if uentry.get("created_via") == "local":
                raise PermissionError(
                    f"Account '{normalized_username}' was created locally (created_via='local') and cannot auto-bind via SSO TOFU; run 'connpy server bind-sso'"
                )
            if str(uentry.get("role") or DEFAULT_USER_ROLE) == "admin":
                raise PermissionError(
                    f"Admin account '{normalized_username}' cannot auto-bind via SSO TOFU; run 'connpy server bind-sso'"
                )
            if payload.get("email_verified") is not True:
                raise PermissionError(
                    "SSO TOFU binding requires boolean claim email_verified=true "
                    "(IdPs omitting it or emitting string 'true' must bind explicitly via 'connpy server bind-sso')"
                )
            cfg_iss = p_cfg.get("issuer")
            tok_iss = payload.get("iss")
            if not isinstance(cfg_iss, str) or not cfg_iss.strip() or not isinstance(tok_iss, str) or tok_iss != cfg_iss:
                raise PermissionError(
                    "SSO TOFU binding requires configured provider issuer matching token iss claim"
                )
            tok_sub = payload.get("sub")
            if not isinstance(tok_sub, str) or not tok_sub.strip():
                raise PermissionError("SSO TOFU binding requires non-empty token sub claim")
            allowed_domains = p_cfg.get("allowed_domains", [])
            if allowed_domains:
                email = payload.get("email")
                if not isinstance(email, str) or "@" not in email:
                    raise PermissionError("SSO TOFU binding with allowed_domains requires verified email claim")
                dom = email.split("@")[-1].strip().lower()
                if dom not in [str(d).strip().lower() for d in allowed_domains if d]:
                    raise PermissionError(f"SSO user domain '{dom}' not allowed")
            return {"provider": prov_clean, "sub": tok_sub.strip(), "iss": tok_iss}

        with self._lock:
            reg = self._ensure_loaded_locked()
            users = reg.get("users", {})
            existing = users.get(normalized_username)
            if existing is not None:
                if normalized_username in self._quarantined_legacy_users:
                    raise ValueError(
                        f"User '{normalized_username}' is quarantined; run 'connpy server rename-legacy-user'"
                    )
                if isinstance(existing.get("sso_binding"), dict) and existing["sso_binding"]:
                    _verify_bound_entry(existing)
                    return {"username": normalized_username, "action": "existing_bound"}
            else:
                folded_target = _fold_username_nfc(normalized_username)
                if any(_fold_username_nfc(u) == folded_target for u in users if isinstance(u, str)):
                    raise ValueError(
                        f"Username '{normalized_username}' collides case/NFC-insensitively with an existing user"
                    )

        random_hash = bcrypt.hashpw(
            secrets.token_hex(32).encode("utf-8"), bcrypt.gensalt()
        ).decode("utf-8")
        created_user_dir: str | None = None

        def _mutator(candidate: dict[str, Any]) -> dict[str, Any]:
            nonlocal created_user_dir
            cur = candidate["users"].get(normalized_username)
            if cur is not None:
                if normalized_username in self._compute_quarantined_users(candidate):
                    raise ValueError(
                        f"User '{normalized_username}' is quarantined; run 'connpy server rename-legacy-user'"
                    )
                if isinstance(cur.get("sso_binding"), dict) and cur["sso_binding"]:
                    _verify_bound_entry(cur)
                    return {"username": normalized_username, "action": "existing_bound"}
                new_binding = _check_tofu_eligible(cur)
                cur["sso_binding"] = new_binding
                return {"username": normalized_username, "action": "tofu_bound"}

            folded_target = _fold_username_nfc(normalized_username)
            if any(_fold_username_nfc(u) == folded_target for u in candidate["users"] if isinstance(u, str)):
                raise ValueError(
                    f"Username '{normalized_username}' collides case/NFC-insensitively with an existing user"
                )

            user_dir = os.path.join(self.users_dir, normalized_username)
            if os.path.lexists(user_dir):
                u_st = os.lstat(user_dir)
                if stat.S_ISLNK(u_st.st_mode) or not stat.S_ISDIR(u_st.st_mode) or os.listdir(user_dir):
                    raise ValueError(
                        f"Workspace directory '{user_dir}' for user '{normalized_username}' already exists "
                        "and is not empty (or is not a directory); inspect and remove "
                        f"'{user_dir}' manually before retrying"
                    )
                with suppress(OSError):
                    os.chmod(user_dir, 0o700)
            else:
                os.makedirs(user_dir, mode=0o700, exist_ok=True)
                with suppress(OSError):
                    os.chmod(user_dir, 0o700)
                created_user_dir = user_dir
            os.makedirs(os.path.join(user_dir, "plugins"), mode=0o700, exist_ok=True)
            os.makedirs(os.path.join(user_dir, "ai_sessions"), mode=0o700, exist_ok=True)
            conf_file = os.path.join(user_dir, "config.yaml")
            configfile(conf=conf_file)

            claim_key = str(p_cfg.get("username_claim") or "sub")
            sub_val = str(payload.get("sub") or payload.get(claim_key) or normalized_username)
            binding_doc: dict[str, str] = {"provider": prov_clean, "sub": sub_val}
            if isinstance(payload.get("iss"), str) and payload["iss"].strip():
                binding_doc["iss"] = payload["iss"].strip()
            candidate["users"][normalized_username] = {
                "password_hash": random_hash,
                "config_path": None,
                "role": DEFAULT_USER_ROLE,
                "created": datetime.datetime.now(_UTC).isoformat(),
                "created_via": "sso",
                "sso_binding": binding_doc,
            }
            return {"username": normalized_username, "action": "provisioned"}

        def _cleanup_on_error() -> None:
            if created_user_dir:
                shutil.rmtree(created_user_dir, ignore_errors=True)

        return self._mutate_registry_locked(_mutator, on_error_fn=_cleanup_on_error)

    def rename_legacy_user(self, old_name: str, new_name: str) -> dict[str, Any]:
        """Migrate a quarantined legacy/reserved username safely with durable roll-forward and Branch B crash resume."""
        self._check_restore_fence_locked()
        validate_registry_username_security(old_name)
        validate_registry_username_safe(new_name, allow_legacy_reserved=False)
        if old_name == new_name:
            raise ValueError("New username must differ from legacy username")

        old_dir = os.path.join(self.users_dir, old_name)
        new_dir = os.path.join(self.users_dir, new_name)

        def _read_rename_marker(dirpath: str) -> dict[str, Any] | None:
            if os.path.islink(dirpath) or not os.path.isdir(dirpath):
                return None
            marker = os.path.join(dirpath, ".rename_from.tmp")
            if not os.path.lexists(marker) or os.path.islink(marker):
                return None
            st = os.lstat(marker)
            if not stat.S_ISREG(st.st_mode) or st.st_size > 4096:
                return None
            fd = os.open(marker, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0))
            with os.fdopen(fd, "r", encoding="utf-8") as fp:
                doc = json.loads(fp.read())
            return doc if isinstance(doc, dict) else None

        def _write_rename_marker(dirpath: str) -> None:
            marker = os.path.join(dirpath, ".rename_from.tmp")
            if os.path.islink(marker):
                raise RegistryCorruptionError(f"Refusing symlinked rename marker: {marker}")
            flags = os.O_WRONLY | os.O_CREAT | os.O_TRUNC | getattr(os, "O_NOFOLLOW", 0)
            fd = os.open(marker, flags, 0o600)
            payload = json.dumps({"from": old_name, "to": new_name}, sort_keys=True).encode("utf-8")
            with os.fdopen(fd, "wb") as fp:
                fp.write(payload)
                fp.flush()
                os.fsync(fp.fileno())
            with suppress(OSError):
                os.chmod(marker, 0o600)

        # Step 0 (Rec #1): Idempotent post-commit orphan .rename_from.tmp cleanup without extra registry write
        with self._lock, self._registry_file_lock_locked():
            self._check_restore_fence_locked()
            cur_reg = self._ensure_loaded_locked(force_disk=True, sweep_orphans=False)
            cur_users = cur_reg.get("users", {})
            if old_name not in cur_users and new_name in cur_users:
                marker_doc = _read_rename_marker(new_dir)
                if isinstance(marker_doc, dict) and marker_doc.get("from") == old_name and marker_doc.get("to") == new_name:
                    with suppress(FileNotFoundError):
                        os.unlink(os.path.join(new_dir, ".rename_from.tmp"))
                    _fsync_dir(new_dir)
                    _fsync_dir(self.users_dir)
                    return {
                        "old_username": old_name,
                        "new_username": new_name,
                        "status": "cleaned_orphan_marker",
                    }

        moved_by_us = False
        created_by_us = False
        mutator_done = False
        rolled_forward = False

        def _mutator(candidate: dict[str, Any]) -> dict[str, Any]:
            nonlocal moved_by_us, created_by_us, mutator_done
            moved_by_us = False
            created_by_us = False
            mutator_done = False
            if old_name not in candidate["users"]:
                raise ValueError(f"Legacy user '{old_name}' not found")
            quarantined = self._compute_quarantined_users(candidate)
            if old_name not in quarantined:
                raise ValueError(
                    f"Only quarantined legacy reserved usernames can be migrated with rename-legacy-user; "
                    f"'{old_name}' is an active healthy account"
                )
            new_folded = _fold_username_nfc(new_name)
            other_folded = {
                _fold_username_nfc(u)
                for u in candidate["users"]
                if isinstance(u, str) and u != old_name
            }
            if new_folded in other_folded:
                raise ValueError(f"Target username '{new_name}' already exists (NFC/case collision)")

            entry = candidate["users"][old_name]
            custom_cp = entry.get("config_path") if isinstance(entry, dict) else None
            old_folded = _fold_username_nfc(old_name)

            if not custom_cp:
                if not os.path.lexists(new_dir):
                    if (
                        old_folded not in RESERVED_USERS_DIR_NAMES_FOLDED
                        and os.path.lexists(old_dir)
                        and not os.path.islink(old_dir)
                        and os.path.isdir(old_dir)
                    ):
                        _write_rename_marker(old_dir)
                        os.replace(old_dir, new_dir)
                        _fsync_dir(self.users_dir)
                        moved_by_us = True
                    else:
                        os.makedirs(new_dir, mode=0o700, exist_ok=True)
                        with suppress(OSError):
                            os.chmod(new_dir, 0o700)
                        os.makedirs(os.path.join(new_dir, "plugins"), mode=0o700, exist_ok=True)
                        os.makedirs(os.path.join(new_dir, "ai_sessions"), mode=0o700, exist_ok=True)
                        conf_file = os.path.join(new_dir, "config.yaml")
                        if not os.path.exists(conf_file):
                            configfile(conf=conf_file)
                        _write_rename_marker(new_dir)
                        _fsync_dir(self.users_dir)
                        created_by_us = True
                else:
                    # Branch B crash-resume: strictly require real non-symlink new_dir with matching .rename_from.tmp
                    marker_doc = _read_rename_marker(new_dir)
                    if (
                        os.path.islink(new_dir)
                        or not os.path.isdir(new_dir)
                        or not isinstance(marker_doc, dict)
                        or marker_doc.get("from") != old_name
                        or marker_doc.get("to") != new_name
                    ):
                        raise ValueError(
                            f"Target workspace directory '{new_dir}' already exists without matching .rename_from.tmp"
                        )
                    if old_folded not in RESERVED_USERS_DIR_NAMES_FOLDED and os.path.lexists(old_dir):
                        raise ValueError(
                            f"Cannot resume rename into '{new_dir}' while source directory '{old_dir}' also exists"
                        )
                    if old_folded not in RESERVED_USERS_DIR_NAMES_FOLDED:
                        moved_by_us = True
                    else:
                        created_by_us = True

            candidate["users"][new_name] = candidate["users"].pop(old_name)
            mutator_done = True
            return {
                "old_username": old_name,
                "new_username": new_name,
                "status": "renamed",
            }

        def _after_replace(_candidate: dict[str, Any]) -> None:
            marker = os.path.join(new_dir, ".rename_from.tmp")
            with suppress(FileNotFoundError):
                os.unlink(marker)
            with suppress(OSError):
                if os.path.isdir(new_dir):
                    _fsync_dir(new_dir)
            with suppress(OSError):
                _fsync_dir(self.users_dir)

        def _on_error() -> None:
            nonlocal rolled_forward
            # Crit 2: Check durable on-disk registry.yaml BEFORE rolling back physical directory,
            # ONLY when _mutator finished and we entered _save_registry_locked.
            if mutator_done:
                try:
                    disk_reg, disk_fp = self._read_registry_from_disk_locked()
                except Exception:  # noqa: BLE001
                    disk_reg, disk_fp = {}, None
                disk_users = disk_reg.get("users", {}) if isinstance(disk_reg, dict) else {}
                if new_name in disk_users and old_name not in disk_users and disk_fp is not None:
                    # Commit already succeeded on disk -> roll forward and sync RAM
                    rolled_forward = True
                    with suppress(FileNotFoundError, OSError):
                        os.unlink(os.path.join(new_dir, ".rename_from.tmp"))
                    with suppress(OSError):
                        if os.path.isdir(new_dir):
                            _fsync_dir(new_dir)
                    with suppress(OSError):
                        _fsync_dir(self.users_dir)
                    self._registry_ever_seen = True
                    self._cached_registry = deepcopy(disk_reg)
                    self._cached_stat = disk_fp
                    self._token_index = self._build_token_index(self._cached_registry)
                    self._quarantined_legacy_users = self._compute_quarantined_users(self._cached_registry)
                    printer.warning(
                        f"Post-commit error observed after renaming '{old_name}' -> '{new_name}'; rolled forward cleanly."
                    )
                    return

            # Case II (Rec #2): Pre-commit failure -> revert directory inside try/except keeping marker until move succeeds
            try:
                if moved_by_us and os.path.lexists(new_dir) and not os.path.lexists(old_dir):
                    os.replace(new_dir, old_dir)
                    with suppress(FileNotFoundError, OSError):
                        os.unlink(os.path.join(old_dir, ".rename_from.tmp"))
                    _fsync_dir(self.users_dir)
                elif created_by_us and os.path.lexists(new_dir):
                    shutil.rmtree(new_dir, ignore_errors=True)
                    _fsync_dir(self.users_dir)
            except Exception as rb_exc:  # noqa: BLE001
                printer.warning(
                    f"Rollback revert failed during rename_legacy_user('{old_name}', '{new_name}'): {rb_exc}"
                )

        try:
            return self._mutate_registry_locked(
                _mutator,
                after_replace_fn=_after_replace,
                on_error_fn=_on_error,
            )
        except Exception:
            if rolled_forward:
                return {
                    "old_username": old_name,
                    "new_username": new_name,
                    "status": "rolled_forward",
                }
            raise

    def set_role(self, username: str, role: str) -> dict[str, Any]:
        """Explicitly update a registered user's RBAC role ('user' or 'admin')."""
        self._check_restore_fence_locked()
        if not isinstance(role, str) or role not in VALID_USER_ROLES:
            raise ValueError(
                f"Invalid role {role!r}; must be one of {sorted(VALID_USER_ROLES)}"
            )

        def _mutator(registry: dict[str, Any]) -> dict[str, Any]:
            if username not in registry["users"]:
                raise ValueError(f"User '{username}' not found")
            registry["users"][username]["role"] = role
            return {
                "username": username,
                "role": role,
                "config_path": registry["users"][username].get("config_path"),
            }

        return self._mutate_registry_locked(_mutator)

    def is_admin(self, username: str) -> bool:
        """Fail-closed check returning True iff username exists and holds role=='admin'."""
        if not username or not isinstance(username, str):
            return False
        with self._lock:
            registry = self._ensure_loaded_locked()
            entry = registry.get("users", {}).get(username)
            return bool(
                isinstance(entry, dict)
                and entry.get("role") == "admin"
                and entry.get("enabled", True) is not False
            )

    def count_admins(self) -> int:
        """Return count of active users with role=='admin'."""
        with self._lock:
            registry = self._ensure_loaded_locked()
            return sum(
                1
                for entry in registry.get("users", {}).values()
                if isinstance(entry, dict)
                and entry.get("role") == "admin"
                and entry.get("enabled", True) is not False
            )

    def get_mode_b_status_and_fp(
        self,
        target_dir: str,
    ) -> tuple[bool, tuple[int, int, int, int] | None]:
        """Return (has_mode_b_user_at_target_dir, registry_stat_fp) under leaf UserService._lock."""
        norm_target = os.path.realpath(os.path.abspath(target_dir))
        with self._lock:
            if not os.path.lexists(self.registry_file):
                if (
                    self._registry_ever_seen
                    or os.path.lexists(self.initialized_marker_file)
                    or self._cached_registry is not None
                ):
                    self._ensure_loaded_locked()
                return False, None
            registry = self._ensure_loaded_locked()
            has_mode_b = any(
                isinstance(entry, dict)
                and entry.get("enabled", True) is not False
                and bool(cp := entry.get("config_path"))
                and os.path.realpath(os.path.abspath(str(cp))) == norm_target
                for entry in registry.get("users", {}).values()
            )
            return has_mode_b, self._cached_stat

    def has_mode_b_user_at_path(self, target_dir: str) -> bool:
        """Return True iff at least one enabled Mode B user points to target_dir."""
        return self.get_mode_b_status_and_fp(target_dir)[0]

    def change_password(self, username: str, old_password: str, new_password: str) -> None:
        """Verify old password and update registry with new hashed password."""
        self._check_restore_fence_locked()
        if not new_password or not isinstance(new_password, str):
            raise ValueError("New password cannot be empty")

        with self._lock:
            reg = self._ensure_loaded_locked()
            if username in self._quarantined_legacy_users:
                raise ValueError(
                    f"User '{username}' is quarantined; migrate with 'connpy server rename-legacy-user'"
                )
            if username not in reg["users"]:
                raise ValueError(f"User '{username}' not found")
            old_hash = reg["users"][username].get("password_hash")

        if not isinstance(old_hash, str) or not old_hash:
            bcrypt.checkpw(old_password.encode("utf-8"), _DUMMY_BCRYPT_HASH)
            raise ValueError("Invalid credentials")
        if not bcrypt.checkpw(old_password.encode("utf-8"), old_hash.encode("utf-8")):
            raise ValueError("Invalid credentials")

        new_hash = bcrypt.hashpw(
            new_password.encode("utf-8"), bcrypt.gensalt()
        ).decode("utf-8")

        def _mutator(registry: dict[str, Any]) -> None:
            if username not in registry["users"]:
                raise ValueError(f"User '{username}' not found")
            current_hash = registry["users"][username].get("password_hash")
            if not isinstance(current_hash, str) or not hmac.compare_digest(current_hash, old_hash):
                raise ValueError("Invalid credentials")
            registry["users"][username]["password_hash"] = new_hash

        self._mutate_registry_locked(_mutator)

    def admin_change_password(self, username: str, new_password: str) -> None:
        """Administrative password override without requiring old password."""
        self._check_restore_fence_locked()
        if not new_password or not isinstance(new_password, str):
            raise ValueError("New password cannot be empty")

        new_hash = bcrypt.hashpw(
            new_password.encode("utf-8"), bcrypt.gensalt()
        ).decode("utf-8")

        def _mutator(registry: dict[str, Any]) -> None:
            if username not in registry["users"]:
                raise ValueError(f"User '{username}' not found")
            registry["users"][username]["password_hash"] = new_hash

        self._mutate_registry_locked(_mutator)

    def authenticate(self, username: str, password: str) -> bool:
        """Verify credentials using out-of-lock bcrypt and post-bcrypt revocation re-check."""
        self._check_restore_fence_locked()
        with self._lock:
            registry = self._ensure_loaded_locked()
            if username in self._quarantined_legacy_users:
                bcrypt.checkpw(password.encode("utf-8"), _DUMMY_BCRYPT_HASH)
                return False
            user_data = registry.get("users", {}).get(username)
            checked_hash = (
                user_data.get("password_hash") if isinstance(user_data, dict) else None
            )

        if not isinstance(checked_hash, str) or not checked_hash:
            bcrypt.checkpw(password.encode("utf-8"), _DUMMY_BCRYPT_HASH)
            return False

        if not bcrypt.checkpw(password.encode("utf-8"), checked_hash.encode("utf-8")):
            return False

        with self._lock:
            cur_reg = self._ensure_loaded_locked()
            cur_user = cur_reg.get("users", {}).get(username)
            current_hash = cur_user.get("password_hash") if isinstance(cur_user, dict) else None
            return isinstance(current_hash, str) and hmac.compare_digest(current_hash, checked_hash)

    def generate_jwt(self, username: str, *, amr: str = "pwd") -> str:
        """Generate a 12-hour HS256 JWT for username bound to authentication method reference amr."""
        self._check_restore_fence_locked()
        if not isinstance(amr, str) or amr not in VALID_JWT_AMR:
            raise ValueError(
                f"Unsupported JWT amr {amr!r}; must be one of {sorted(VALID_JWT_AMR)}"
            )
        with self._lock:
            registry = self._ensure_loaded_locked()
            if username in self._quarantined_legacy_users:
                raise ValueError(
                    f"User '{username}' is quarantined; migrate with 'connpy server rename-legacy-user'"
                )
            if username not in registry["users"]:
                raise ValueError(f"User '{username}' not found")

            expiration = datetime.datetime.now(_UTC) + datetime.timedelta(hours=12)
            payload = {"sub": username, "exp": expiration, "amr": amr}
            secret = self._resolve_jwt_secret_locked(registry)
            token = jwt.encode(payload, secret, algorithm="HS256")
            if isinstance(token, bytes):
                token = token.decode("utf-8")
            return token

    def verify_jwt_with_claims(self, token: str) -> tuple[str, str] | None:
        """Decode HS256 JWT and return (username, amr) or None if invalid/expired."""
        with self._lock:
            registry = self._ensure_loaded_locked()
            secret = self._resolve_jwt_secret_locked(registry)
            try:
                payload = jwt.decode(token, secret, algorithms=["HS256"])
                sub = payload.get("sub")
                if (
                    not isinstance(sub, str)
                    or sub not in registry.get("users", {})
                    or sub in self._quarantined_legacy_users
                ):
                    return None
                if "amr" not in payload or payload["amr"] is None:
                    return (sub, "unknown")
                raw_amr = payload["amr"]
                if not isinstance(raw_amr, str) or raw_amr not in VALID_JWT_AMR:
                    return None
                return (sub, raw_amr)
            except (jwt.ExpiredSignatureError, jwt.InvalidTokenError, KeyError, TypeError, ValueError):
                return None

    def verify_jwt(self, token: str) -> str | None:
        """Decode HS256 JWT and verify sub exists in registered users."""
        verified = self.verify_jwt_with_claims(token)
        return verified[0] if verified is not None else None

    def create_api_token(
        self,
        username: str,
        name: str,
        expires_in_days: int | None = None,
    ) -> dict[str, str]:
        """Create a PAT atomically on disk (0ms availability), returning raw_token once."""
        self._check_restore_fence_locked()
        if not name or not isinstance(name, str):
            raise ValueError("Token name cannot be empty")

        def _mutator(registry: dict[str, Any]) -> dict[str, str]:
            if username not in registry["users"]:
                raise ValueError(f"User '{username}' not found")
            if username in self._compute_quarantined_users(registry):
                raise ValueError(
                    f"User '{username}' is quarantined; migrate with 'connpy server rename-legacy-user'"
                )

            user_data = registry["users"][username]
            if "api_tokens" not in user_data or not isinstance(user_data["api_tokens"], dict):
                user_data["api_tokens"] = {}

            raw_secret = secrets.token_hex(32)
            raw_token = f"cnp_pat_{raw_secret}"
            token_hash = hashlib.sha256(raw_token.encode("utf-8")).hexdigest()
            token_id = f"tok_{secrets.token_hex(4)}"

            now = datetime.datetime.now(_UTC)
            expires_at = None
            if expires_in_days and expires_in_days > 0:
                expires_at = (now + datetime.timedelta(days=expires_in_days)).isoformat()

            user_data["api_tokens"][token_id] = {
                "name": name,
                "token_hash": token_hash,
                "token_prefix": raw_token[:16],
                "created_at": now.isoformat(),
                "last_used_at": None,
                "expires_at": expires_at,
            }
            return {
                "token_id": token_id,
                "raw_token": raw_token,
                "name": name,
            }

        return self._mutate_registry_locked(_mutator)

    def list_api_tokens(self, username: str) -> list[dict[str, Any]]:
        """List all active API tokens for a user without sensitive data."""
        with self._lock:
            registry = self._ensure_loaded_locked()
            if username not in registry["users"]:
                raise ValueError(f"User '{username}' not found")

            tokens = registry["users"][username].get("api_tokens", {})
            return [
                {
                    "token_id": tid,
                    "name": meta.get("name"),
                    "token_prefix": meta.get("token_prefix"),
                    "created_at": meta.get("created_at"),
                    "last_used_at": meta.get("last_used_at"),
                    "expires_at": meta.get("expires_at"),
                }
                for tid, meta in tokens.items()
                if isinstance(meta, dict)
            ]

    def revoke_api_token(self, username: str, token_id: str) -> bool:
        """Revoke a specific API token synchronously on disk (0ms window)."""
        def _mutator(registry: dict[str, Any]) -> bool:
            if username not in registry["users"]:
                raise ValueError(f"User '{username}' not found")

            tokens = registry["users"][username].get("api_tokens", {})
            if token_id not in tokens:
                return False

            del tokens[token_id]
            return True

        def _after_replace(_registry: dict[str, Any]) -> None:
            self._dirty_last_used.pop((username, token_id), None)

        return self._mutate_registry_locked(_mutator, after_replace_fn=_after_replace)

    def _maybe_flush_last_used_locked(self) -> None:
        if not self._dirty_last_used:
            return
        mono_now = time.monotonic()
        if (mono_now - self._last_flush_monotonic) < LAST_USED_FLUSH_INTERVAL_SECONDS:
            return
        if mono_now < self._next_flush_retry_monotonic:
            return

        try:
            with self._registry_file_lock_locked(nonblocking=True):
                disk_reg, disk_fp = self._read_registry_from_disk_locked()
                candidate = deepcopy(disk_reg)
                changed = False
                for (uname, tid), ts_iso in list(self._dirty_last_used.items()):
                    user_dict = candidate.get("users", {}).get(uname)
                    if not isinstance(user_dict, dict):
                        continue
                    token_meta = user_dict.get("api_tokens", {}).get(tid)
                    if not isinstance(token_meta, dict):
                        continue
                    token_meta["last_used_at"] = ts_iso
                    changed = True

                if changed:
                    self._save_registry_locked(candidate)
                else:
                    self._cached_registry = candidate
                    self._cached_stat = disk_fp
                    self._token_index = self._build_token_index(candidate)

                self._dirty_last_used.clear()
                self._last_flush_monotonic = mono_now
                self._next_flush_retry_monotonic = 0.0
        except BlockingIOError:
            self._next_flush_retry_monotonic = mono_now + LAST_USED_ERROR_BACKOFF_SECONDS
        except (OSError, RegistryCorruptionError) as exc:
            self._next_flush_retry_monotonic = mono_now + LAST_USED_ERROR_BACKOFF_SECONDS
            if getattr(exc, "errno", None) not in (errno.EAGAIN, errno.EACCES, errno.EWOULDBLOCK):
                printer.warning(
                    f"Failed to flush API token last_used_at (backing off {int(LAST_USED_ERROR_BACKOFF_SECONDS)}s): {exc}"
                )

    def verify_api_token(self, raw_token: str) -> str | None:
        """Validate PAT with constant-time digest check, RAM last_used_at update, and throttled flush."""
        if not isinstance(raw_token, str) or not raw_token:
            return None
        token_hash = hashlib.sha256(raw_token.encode("utf-8")).hexdigest()

        with self._lock:
            registry = self._ensure_loaded_locked()
            if not self._token_index:
                self._token_index = self._build_token_index(registry)

            match = self._token_index.get(token_hash)
            if not match:
                hmac.compare_digest(token_hash, "0" * 64)
                return None

            username, token_id = match
            user_data = registry.get("users", {}).get(username)
            if not isinstance(user_data, dict):
                hmac.compare_digest(token_hash, "0" * 64)
                self._token_index = self._build_token_index(registry)
                return None

            token_meta = user_data.get("api_tokens", {}).get(token_id)
            if not isinstance(token_meta, dict):
                hmac.compare_digest(token_hash, "0" * 64)
                self._token_index = self._build_token_index(registry)
                return None

            stored_hash = str(token_meta.get("token_hash") or "")
            if not hmac.compare_digest(token_hash, stored_hash):
                return None

            now_dt = datetime.datetime.now(_UTC)
            expires_at = token_meta.get("expires_at")
            if expires_at:
                exp_str = str(expires_at).strip()
                if exp_str.endswith(("Z", "z")):
                    exp_str = exp_str[:-1] + "+00:00"
                exp_dt = datetime.datetime.fromisoformat(exp_str)
                if exp_dt.tzinfo is None:
                    exp_dt = exp_dt.replace(tzinfo=_UTC)
                if now_dt > exp_dt:
                    return None

            ts_iso = now_dt.isoformat()
            token_meta["last_used_at"] = ts_iso
            self._dirty_last_used[(username, token_id)] = ts_iso
            self._maybe_flush_last_used_locked()
            return username
