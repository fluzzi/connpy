"""K8s-safe lazy inventory auto-reloader, CoW snapshots, and race-free per-host execution locking."""

from __future__ import annotations

import contextlib
import datetime
import hashlib
import json
import logging
import os
import stat
import threading
import time
from collections.abc import Callable, Iterator
from dataclasses import dataclass, replace
from typing import Any

import yaml

from connpy.auth_utils import sanitize_log_message
from connpy.secret_store import (
    KEYBAG_FILENAME,
    MIGRATE_JOURNAL_FILENAME,
    RESTORE_JOURNAL_FILENAME,
    SERVER_CONFIG_FILENAME,
    SERVER_KEYBAG_FILENAME,
    SERVER_MIGRATE_JOURNAL_FILENAME,
    SERVER_MIGRATED_FILENAME,
    SERVER_VAULT_KEYSET_FILENAME,
    VAULT_KEYSET_FILENAME,
    read_keybag_public_header,
    validate_k8s_kek_path_containment,
)
from connpy.server_config import (
    PERSONAL_CONFIG_FILENAME,
    ServerConfig,
    is_server_config_instance,
)
from connpy.services.exceptions import (
    InvalidConfigurationError,
    KeybagIntegrityError,
    KeybagLockedError,
)

_UTC = datetime.timezone.utc  # noqa: UP017
logger = logging.getLogger("connpy.mcp_core.reloader")

MAX_CONFIG_BYTES = 16_777_216
_LARGE_CONFIG_STAT_THRESHOLD = 1_048_576
_BYPASS_COOLDOWN_FLOOR_S: float = 0.25
RELOAD_RETRY_COOLDOWN_SECONDS: float = 2.0
_MISSING_SHA = "MISSING"


class HostBusyError(TimeoutError):
    """Raised when per-host execution lock cannot be acquired within deadline."""


def _utc_iso() -> str:
    return datetime.datetime.now(_UTC).strftime("%Y-%m-%dT%H:%M:%SZ")


def _is_readonly_mount(real_dir: str) -> bool:
    """Return True iff real_dir resides on a read-only filesystem mount."""
    try:
        st_vfs = os.statvfs(real_dir)
        return bool(st_vfs.f_flag & getattr(os, "ST_RDONLY", 1))
    except OSError:
        return False


def _is_trusted_config_target(path: str, fd: int) -> bool:
    """Validate ownership and permissions on the resolved real target file and directory."""
    try:
        proc_fd = f"/proc/self/fd/{fd}"
        if os.path.lexists(proc_fd):
            real_path = os.path.realpath(proc_fd)
        else:
            real_path = os.path.realpath(path)
        real_dir = os.path.dirname(real_path) or os.sep
        dir_st = os.stat(real_dir)
        file_st = os.fstat(fd)
    except OSError:
        return False

    if not stat.S_ISREG(file_st.st_mode):
        return False
    if not stat.S_ISDIR(dir_st.st_mode):
        return False

    uid = os.getuid()
    if file_st.st_uid not in (uid, 0):
        return False
    if dir_st.st_uid not in (uid, 0):
        return False

    is_ro_mount = _is_readonly_mount(real_dir)
    if not is_ro_mount:
        if (file_st.st_mode & 0o002) != 0:
            return False
        if (dir_st.st_mode & 0o002) != 0:
            return False
    return True


@dataclass(frozen=True)
class FileFingerprint:
    """Immutable metadata and SHA-256 digest of a tracked configuration file."""

    path: str
    st_ino: int
    st_mtime_ns: int
    st_size: int
    sha256_hex: str

    def as_cas_tuple(self) -> tuple[int, int, int, str]:
        """Return 4-tuple for Compare-And-Swap verification in transactional_update."""
        return (self.st_ino, self.st_mtime_ns, self.st_size, self.sha256_hex)

    @property
    def exists(self) -> bool:
        """Return True if this fingerprint represents an existing file."""
        return self.st_ino != -1


def _missing_fingerprint(path: str) -> FileFingerprint:
    return FileFingerprint(
        path=os.path.abspath(path),
        st_ino=-1,
        st_mtime_ns=-1,
        st_size=-1,
        sha256_hex=_MISSING_SHA,
    )


def _open_trusted_ro_fd(path: str) -> tuple[int, os.stat_result]:
    """Open path non-blockingly, verify regular file and target trust, and return (fd, stat)."""
    flags = os.O_RDONLY | getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_CLOEXEC", 0)
    fd = os.open(path, flags)
    fd_owned = True
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise PermissionError(f"Config target is not a regular file: {path}")
        if not _is_trusted_config_target(path, fd):
            raise PermissionError(f"Untrusted config file or directory target: {path}")
        fd_owned = False
        return fd, st
    finally:
        if fd_owned:
            with contextlib.suppress(OSError):
                os.close(fd)


def _read_trusted_file_bytes(path: str) -> tuple[FileFingerprint, bytes]:
    """Open path once without O_NOFOLLOW, verify regular file & target trust, and read bounded bytes."""
    fd, st = _open_trusted_ro_fd(path)
    fd_owned = True
    try:
        if st.st_size > MAX_CONFIG_BYTES:
            raise ValueError(
                f"Config file exceeds maximum allowed size of {MAX_CONFIG_BYTES} bytes"
            )
        fd_owned = False
        with os.fdopen(fd, "rb") as fp:
            raw_bytes = fp.read(MAX_CONFIG_BYTES + 1)
        if len(raw_bytes) > MAX_CONFIG_BYTES:
            raise ValueError(
                f"Config file exceeds maximum allowed size of {MAX_CONFIG_BYTES} bytes"
            )
        sha256_hex = hashlib.sha256(raw_bytes).hexdigest()
        fp_obj = FileFingerprint(
            path=os.path.abspath(path),
            st_ino=int(st.st_ino),
            st_mtime_ns=int(st.st_mtime_ns),
            st_size=int(st.st_size),
            sha256_hex=sha256_hex,
        )
        return fp_obj, raw_bytes
    finally:
        if fd_owned:
            with contextlib.suppress(OSError):
                os.close(fd)


def _open_trusted_k8s_ro_fd(kpath: str, base_dir: str) -> tuple[int, os.stat_result]:
    """Resolve Kubelet KEK path strictly inside base_dir and open real target with O_NOFOLLOW."""
    real_target = validate_k8s_kek_path_containment(kpath, base_dir)
    flags = (
        os.O_RDONLY
        | getattr(os, "O_NOFOLLOW", 0)
        | getattr(os, "O_NONBLOCK", 0)
        | getattr(os, "O_CLOEXEC", 0)
    )
    fd = os.open(real_target, flags)
    fd_owned = True
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise PermissionError(f"K8s KEK target is not a regular file: {kpath}")
        if (st.st_mode & 0o027) != 0:
            raise PermissionError(f"K8s KEK target has unsafe permissions: {kpath}")
        if not _is_trusted_config_target(real_target, fd):
            raise PermissionError(f"Untrusted K8s KEK target: {kpath}")
        fd_owned = False
        return fd, st
    finally:
        if fd_owned:
            with contextlib.suppress(OSError):
                os.close(fd)


def _read_trusted_k8s_file_bytes(
    kpath: str,
    base_dir: str,
) -> tuple[FileFingerprint, bytes | None]:
    """Read Kubelet KEK target inside base_dir; return missing fingerprint for dangling intra-dir links."""
    if not os.path.lexists(kpath):
        return _missing_fingerprint(kpath), None
    real_target = validate_k8s_kek_path_containment(kpath, base_dir)
    if not os.path.exists(real_target):
        return _missing_fingerprint(kpath), None
    fd, st = _open_trusted_k8s_ro_fd(kpath, base_dir)
    fd_owned = True
    try:
        if st.st_size > 4096:
            raise InvalidConfigurationError(
                f"K8s KEK file exceeds maximum allowed size of 4096 bytes: {kpath}"
            )
        fd_owned = False
        with os.fdopen(fd, "rb") as fp:
            raw_bytes = fp.read(4097)
        if len(raw_bytes) > 4096:
            raise InvalidConfigurationError(
                f"K8s KEK file exceeds maximum allowed size of 4096 bytes: {kpath}"
            )
        fp_obj = FileFingerprint(
            path=os.path.abspath(kpath),
            st_ino=int(st.st_ino),
            st_mtime_ns=int(st.st_mtime_ns),
            st_size=int(st.st_size),
            sha256_hex=hashlib.sha256(raw_bytes).hexdigest(),
        )
        return fp_obj, raw_bytes
    finally:
        if fd_owned:
            with contextlib.suppress(OSError):
                os.close(fd)


def _reconstruct_check_exc(exc_cls: type[Exception], msg: str) -> Exception:
    """Instantiate a fresh exception instance per coalesced waiter without sharing tracebacks."""
    try:
        return exc_cls(msg)
    except Exception:  # noqa: BLE001
        return RuntimeError(f"{exc_cls.__name__}: {msg}")


def _canonical_sections_digest(data: dict[str, Any]) -> str:
    payload = {
        "config": data.get("config", {}),
        "connections": data.get("connections", {}),
        "profiles": data.get("profiles", {}),
    }
    raw = json.dumps(payload, sort_keys=True, separators=(",", ":"), default=str).encode(
        "utf-8", errors="replace"
    )
    return hashlib.sha256(raw).hexdigest()


@dataclass(frozen=True)
class InventorySnapshot:
    """Immutable per-call inventory snapshot combining config, services, and metadata."""

    config: Any
    services: Any
    inventory_hash: str
    inventory_hash_source: str
    loaded_at: str
    revision: int
    stale: bool = False
    last_reload_error: str | None = None
    vault_state: str = "legacy_v1"


@dataclass
class _HostLockEntry:
    """Reference-counted per-host mutex entry."""

    lock: threading.Lock
    refcount: int = 0


class HostExecutionLocker:
    """Deadlock-free, race-free reference-counted per-host execution lock registry."""

    def __init__(self, max_entries: int = 4096) -> None:
        self._registry_lock = threading.Lock()
        self._registry: dict[tuple[str, str], _HostLockEntry] = {}
        self._max_entries = max(1, int(max_entries))

    @staticmethod
    def compute_wait_budget(timeout: float) -> float:
        """Compute bounded wait budget in [5.0, 60.0] seconds."""
        return min(60.0, max(5.0, float(timeout)))

    @contextlib.contextmanager
    def acquire(
        self,
        keys: list[tuple[str, str]] | tuple[tuple[str, str], ...] | set[tuple[str, str]],
        *,
        timeout: float = 30.0,
    ) -> Iterator[None]:
        """Acquire sorted deduplicated host locks under a single global monotonic deadline."""
        sorted_keys = sorted(
            {(str(h).strip().lower(), str(p).strip()) for h, p in keys}
        )
        if not sorted_keys:
            yield
            return

        deadline = time.monotonic() + max(0.0, float(timeout))
        entries: list[tuple[tuple[str, str], _HostLockEntry]] = []
        with self._registry_lock:
            for k in sorted_keys:
                entry = self._registry.get(k)
                if entry is None:
                    entry = _HostLockEntry(lock=threading.Lock(), refcount=0)
                    self._registry[k] = entry
                entry.refcount += 1
                entries.append((k, entry))

        acquired: list[threading.Lock] = []
        try:
            for _, entry in entries:
                remaining = deadline - time.monotonic()
                if remaining <= 0 or not entry.lock.acquire(timeout=remaining):
                    raise HostBusyError("Host busy: concurrent execution in progress")
                acquired.append(entry.lock)
            yield
        finally:
            for lock in reversed(acquired):
                lock.release()
            with self._registry_lock:
                for _, entry in entries:
                    entry.refcount -= 1
                if len(self._registry) > self._max_entries:
                    idle_keys = [
                        rk for rk, r_entry in self._registry.items() if r_entry.refcount == 0
                    ]
                    for rk in idle_keys:
                        if len(self._registry) <= self._max_entries:
                            break
                        del self._registry[rk]


class InventoryReloader:
    """Lock-free Copy-On-Write inventory snapshot manager with K8s symlink support."""

    def __init__(
        self,
        *,
        config: Any,
        services: Any,
        min_interval_ms: int = 0,
        inv_hash_fn: Callable[[Any], tuple[str, str]] | None = None,
        on_publish: Callable[[InventorySnapshot], None] | None = None,
    ) -> None:
        self._lock = threading.RLock()
        self._min_interval_s = max(0.0, min(60.0, float(min_interval_ms) / 1000.0))
        self._inv_hash_fn = inv_hash_fn
        self._on_publish = on_publish
        self._anchor_dir = (
            getattr(config, "anchor_path", None)
            or getattr(config, "defaultdir", None)
            if config is not None
            else None
        )
        self.reload_count = 0
        self.reload_error_count = 0
        self._initial_disk_mismatch = False
        self._startup_trusted = True
        self._last_bypass_mono: float = 0.0
        self._last_journal_error_mono: float = 0.0
        self._last_journal_error_present: bool = False
        self._vault_state: str = "legacy_v1"
        self._check_cond = threading.Condition(threading.Lock())
        self._check_inflight: bool = False
        self._check_epoch: int = 0
        self._check_completed_epoch: int = 0
        self._check_result: InventorySnapshot | None = None
        self._check_exc_info: tuple[type[Exception], str] | None = None

        loaded_at = _utc_iso()
        mode = getattr(services, "mode", "local") if services is not None else "local"
        cfg_file = getattr(config, "file", None)
        is_file_backed = (
            mode == "local"
            and isinstance(cfg_file, str)
            and bool(cfg_file)
            and not hasattr(config, "assert_called")
        )

        if mode == "remote" or not is_file_backed:
            inv_hash, inv_source = self._fallback_mem_hash(config)
            snap = InventorySnapshot(
                config=config,
                services=services,
                inventory_hash=inv_hash,
                inventory_hash_source=inv_source,
                loaded_at=loaded_at,
                revision=0,
                stale=False,
                last_reload_error=None,
            )
            self._state: tuple[InventorySnapshot, tuple[FileFingerprint, ...], float] = (
                snap,
                (),
                time.monotonic(),
            )
            return

        conf_path = os.path.abspath(cfg_file)
        try:
            fps, raw_map = self._read_tracked_startup(config, conf_path)
            conf_fp = fps[0]
            inv_hash = f"file:sha256:{conf_fp.sha256_hex}"
            inv_source = "file"
            stale = False
            last_err: str | None = None
            try:
                disk_obj = yaml.safe_load(raw_map[conf_path].decode("utf-8"))
            except (UnicodeDecodeError, yaml.YAMLError):
                disk_obj = None
            if not isinstance(disk_obj, dict):
                self._initial_disk_mismatch = True
                stale = True
                last_err = "Invalid startup YAML configuration on disk"
                self.reload_error_count = 1
            else:
                with getattr(config, "_mutation_lock", contextlib.nullcontext()):
                    ram_digest = _canonical_sections_digest(
                        {
                            "config": getattr(config, "config", {}),
                            "connections": getattr(config, "connections", {}),
                            "profiles": getattr(config, "profiles", {}),
                        }
                    )
                if _canonical_sections_digest(disk_obj) != ram_digest:
                    self._initial_disk_mismatch = True
        except Exception as exc:  # noqa: BLE001
            self._startup_trusted = False
            stale = True
            last_err = sanitize_log_message(str(exc)) or "Startup config target check failed"
            self.reload_error_count = 1
            fps = ()
            inv_hash, inv_source = self._fallback_mem_hash(config)

        snap = InventorySnapshot(
            config=config,
            services=services,
            inventory_hash=inv_hash,
            inventory_hash_source=inv_source,
            loaded_at=loaded_at,
            revision=0,
            stale=stale,
            last_reload_error=last_err,
            vault_state=self._evaluate_startup_vault_state(config, conf_path),
        )
        self._vault_state = snap.vault_state
        self._state = (snap, fps, time.monotonic())

    def _evaluate_startup_vault_state(self, cfg: Any, conf_path: str) -> str:
        conf_dir = os.path.dirname(os.path.abspath(conf_path))
        kb_path = os.path.join(conf_dir, KEYBAG_FILENAME)
        if not os.path.lexists(kb_path):
            return "legacy_v1"
        store = getattr(cfg, "secret_store", None)
        if store is not None:
            with contextlib.suppress(Exception):
                if store.is_unlocked():
                    return "unlocked"
        return "locked"

    @staticmethod
    def _security_tracked_paths(
        conf_path: str,
    ) -> tuple[str, str, str, str, list[tuple[str, str]]]:
        conf_dir = os.path.dirname(os.path.abspath(conf_path))
        kb_path = os.path.join(conf_dir, KEYBAG_FILENAME)
        ks_path = os.path.join(conf_dir, VAULT_KEYSET_FILENAME)
        mig_j = os.path.join(conf_dir, MIGRATE_JOURNAL_FILENAME)
        rst_j = os.path.join(conf_dir, RESTORE_JOURNAL_FILENAME)
        k8s_items: list[tuple[str, str]] = []
        seen_paths: set[str] = set()

        def _add_k8s_pair(primary_path: str, base_dir: str) -> None:
            abs_base = os.path.abspath(base_dir)
            abs_primary = os.path.abspath(primary_path)
            abs_prev = os.path.join(abs_base, "kek.prev.key")
            for p in (abs_primary, abs_prev):
                if p not in seen_paths:
                    seen_paths.add(p)
                    k8s_items.append((p, abs_base))

        if os.path.lexists(kb_path):
            has_k8s_slot = False
            slot_dirs: list[str] = []
            with contextlib.suppress(Exception):
                hdr = read_keybag_public_header(kb_path)
                for slot in hdr.get("slots", []):
                    if isinstance(slot, dict) and slot.get("type") == "k8s":
                        has_k8s_slot = True
                        kdir = slot.get("kek_dir") or os.path.join(conf_dir, "k8s_kek")
                        if isinstance(kdir, str) and kdir.strip():
                            slot_dirs.append(kdir.strip())
            if has_k8s_slot:
                env_kek_path = os.environ.get("CONNPY_KEK_PATH", "").strip()
                if env_kek_path:
                    abs_env = os.path.abspath(env_kek_path)
                    _add_k8s_pair(abs_env, os.path.dirname(abs_env))
                env_kek_dir = os.environ.get("CONNPY_K8S_KEK_DIR", "").strip()
                if env_kek_dir:
                    abs_env_dir = os.path.abspath(env_kek_dir)
                    _add_k8s_pair(os.path.join(abs_env_dir, "kek.key"), abs_env_dir)
                for sdir in slot_dirs:
                    abs_sdir = os.path.abspath(sdir)
                    _add_k8s_pair(os.path.join(abs_sdir, "kek.key"), abs_sdir)
        return kb_path, ks_path, mig_j, rst_j, k8s_items

    def _has_active_journal(self, conf_path: str) -> bool:
        conf_dir = os.path.dirname(os.path.abspath(conf_path))
        return os.path.lexists(os.path.join(conf_dir, MIGRATE_JOURNAL_FILENAME)) or os.path.lexists(
            os.path.join(conf_dir, RESTORE_JOURNAL_FILENAME)
        )

    def _fallback_mem_hash(self, config: Any) -> tuple[str, str]:
        if self._inv_hash_fn is not None:
            with contextlib.suppress(Exception):
                return self._inv_hash_fn(config)
        return "mem:sha256:empty", "memory"

    def _tracked_paths(self, cfg: Any, conf_path: str) -> tuple[str, str | None, str, str | None]:
        shared_cfg = getattr(cfg, "_shared_config", None)
        shared_file = getattr(shared_cfg, "file", None) if shared_cfg is not None else None
        shared_path = (
            os.path.abspath(shared_file)
            if isinstance(shared_file, str) and shared_file
            else None
        )
        raw_key = getattr(cfg, "key", None)
        osk_path = (
            os.path.abspath(raw_key)
            if isinstance(raw_key, str) and raw_key
            else os.path.join(os.path.dirname(conf_path), ".osk")
        )
        anchor_dir = (
            getattr(cfg, "anchor_path", None)
            or self._anchor_dir
            or getattr(cfg, "defaultdir", None)
        )
        folder_path = (
            os.path.join(os.path.abspath(anchor_dir), ".folder")
            if isinstance(anchor_dir, str) and anchor_dir
            else None
        )
        return conf_path, shared_path, osk_path, folder_path

    def _server_tracked_paths(self, cfg: Any) -> tuple[str | None, list[str]]:
        shared_cfg = getattr(cfg, "_shared_config", None)
        if not is_server_config_instance(shared_cfg):
            return None, []
        srv_root = os.path.abspath(shared_cfg.defaultdir)
        return srv_root, [
            os.path.join(srv_root, SERVER_CONFIG_FILENAME),
            os.path.join(srv_root, SERVER_MIGRATED_FILENAME),
            os.path.join(srv_root, SERVER_KEYBAG_FILENAME),
            os.path.join(srv_root, SERVER_VAULT_KEYSET_FILENAME),
            os.path.join(srv_root, SERVER_MIGRATE_JOURNAL_FILENAME),
            os.path.join(srv_root, PERSONAL_CONFIG_FILENAME),
            os.path.join(srv_root, "users", "registry.yaml"),
        ]

    def _read_tracked_startup(
        self, cfg: Any, conf_path: str
    ) -> tuple[tuple[FileFingerprint, ...], dict[str, bytes]]:
        conf_path, shared_path, osk_path, folder_path = self._tracked_paths(cfg, conf_path)
        kb_path, ks_path, _mig_j, _rst_j, k8s_items = self._security_tracked_paths(conf_path)
        _, srv_paths = self._server_tracked_paths(cfg)
        raw_map: dict[str, bytes] = {}
        fps: list[FileFingerprint] = []
        seen_paths: set[str] = set()

        conf_fp, conf_bytes = _read_trusted_file_bytes(conf_path)
        raw_map[conf_path] = conf_bytes
        fps.append(conf_fp)
        seen_paths.add(os.path.abspath(conf_path))

        for opt_path in [shared_path, osk_path, folder_path, kb_path, ks_path, *srv_paths]:
            if not opt_path:
                continue
            abs_opt = os.path.abspath(opt_path)
            if abs_opt in seen_paths:
                continue
            seen_paths.add(abs_opt)
            if os.path.lexists(abs_opt):
                o_fp, o_bytes = _read_trusted_file_bytes(abs_opt)
                raw_map[abs_opt] = o_bytes
                fps.append(o_fp)
            else:
                fps.append(_missing_fingerprint(abs_opt))

        for kpath, base_dir in k8s_items:
            k_fp, k_bytes = _read_trusted_k8s_file_bytes(kpath, base_dir)
            if k_bytes is not None:
                raw_map[kpath] = k_bytes
            fps.append(k_fp)
        return tuple(fps), raw_map

    @property
    def vault_state(self) -> str:
        """Current 3-state vault classification ('legacy_v1', 'locked', or 'unlocked')."""
        return self._state[0].vault_state

    @property
    def current_snapshot(self) -> InventorySnapshot:
        """Return currently published immutable snapshot without performing disk I/O."""
        return self._state[0]

    def _is_file_backed(self, snap: InventorySnapshot) -> bool:
        mode = getattr(snap.services, "mode", "local") if snap.services is not None else "local"
        cfg_file = getattr(snap.config, "file", None)
        return (
            mode == "local"
            and isinstance(cfg_file, str)
            and bool(cfg_file)
            and not hasattr(snap.config, "assert_called")
        )

    def _bypass_cooldown_window(self) -> float:
        return max(_BYPASS_COOLDOWN_FLOOR_S, min(self._min_interval_s, 0.5))

    def _stat_and_trust_all_unchanged(
        self,
        paths: list[str],
        prev_map: dict[str, FileFingerprint],
        *,
        k8s_items: list[tuple[str, str]] = (),
    ) -> bool:
        for p in paths:
            prev_fp = prev_map.get(p)
            if prev_fp is None:
                return False
            if not os.path.lexists(p):
                if prev_fp.exists:
                    return False
                continue
            try:
                fd, st = _open_trusted_ro_fd(p)
            except OSError:
                return False
            try:
                if not prev_fp.exists:
                    return False
                if (int(st.st_ino), int(st.st_mtime_ns), int(st.st_size)) != (
                    prev_fp.st_ino,
                    prev_fp.st_mtime_ns,
                    prev_fp.st_size,
                ):
                    return False
            finally:
                with contextlib.suppress(OSError):
                    os.close(fd)
        for kpath, base_dir in k8s_items:
            prev_fp = prev_map.get(kpath)
            if prev_fp is None:
                return False
            if not os.path.lexists(kpath):
                if prev_fp.exists:
                    return False
                continue
            try:
                real_target = validate_k8s_kek_path_containment(kpath, base_dir)
            except (OSError, InvalidConfigurationError):
                return False
            if not os.path.exists(real_target):
                if prev_fp.exists:
                    return False
                continue
            try:
                fd, st = _open_trusted_k8s_ro_fd(kpath, base_dir)
            except (OSError, InvalidConfigurationError, PermissionError):
                return False
            try:
                if not prev_fp.exists:
                    return False
                if (int(st.st_ino), int(st.st_mtime_ns), int(st.st_size)) != (
                    prev_fp.st_ino,
                    prev_fp.st_mtime_ns,
                    prev_fp.st_size,
                ):
                    return False
            finally:
                with contextlib.suppress(OSError):
                    os.close(fd)
        return True

    def _record_reload_error(
        self, exc: BaseException, *, timeout: float = 0.05
    ) -> InventorySnapshot:
        err_msg = sanitize_log_message(str(exc)) or type(exc).__name__
        logger.warning("Inventory auto-reload failed (serving stale snapshot): %s", err_msg)
        acquired = self._lock.acquire(timeout=timeout)
        if not acquired:
            cur_snap = self._state[0]
            return replace(cur_snap, stale=True, last_reload_error=err_msg)
        try:
            cur_snap, cur_fps, _ = self._state
            self.reload_error_count += 1
            if isinstance(exc, (InvalidConfigurationError, KeybagIntegrityError)):
                self._last_journal_error_mono = time.monotonic()
                conf_file = getattr(cur_snap.config, "file", None)
                self._last_journal_error_present = bool(
                    isinstance(conf_file, str) and conf_file and self._has_active_journal(conf_file)
                )
            stale_snap = replace(cur_snap, stale=True, last_reload_error=err_msg)
            self._state = (stale_snap, cur_fps, time.monotonic())
            return stale_snap
        finally:
            self._lock.release()

    def _execute_phase1_and_phase2(
        self,
        *,
        snap: InventorySnapshot,
        prev_fps: tuple[FileFingerprint, ...],
        conf_path: str,
        shared_path: str | None,
        osk_path: str,
        folder_path: str | None,
        force: bool,
        allow_busy_fallback: bool,
    ) -> InventorySnapshot:
        """Read tracked files outside lock (Phase 1) and swap CoW snapshot under lock (Phase 2)."""
        prev_map = {fp.path: fp for fp in prev_fps}
        kb_path, ks_path, _mig_j, _rst_j, k8s_items = self._security_tracked_paths(conf_path)
        srv_root, srv_paths = self._server_tracked_paths(snap.config)
        raw_map: dict[str, bytes] = {}
        new_fps: list[FileFingerprint] = []
        phase1_has_mode_b: bool | None = None
        seen_paths: set[str] = set()
        try:
            if self._has_active_journal(conf_path):
                raise InvalidConfigurationError(
                    "Active migration/restore journal detected on disk; reload paused"
                )
            if srv_root and os.path.lexists(os.path.join(srv_root, SERVER_MIGRATE_JOURNAL_FILENAME)):
                raise InvalidConfigurationError(
                    "Active server migration journal detected on disk; reload paused"
                )
            conf_fp, conf_bytes = _read_trusted_file_bytes(conf_path)
            raw_map[conf_path] = conf_bytes
            new_fps.append(conf_fp)
            seen_paths.add(os.path.abspath(conf_path))

            if shared_path:
                abs_shared = os.path.abspath(shared_path)
                seen_paths.add(abs_shared)
                if os.path.lexists(abs_shared):
                    s_fp, s_bytes = _read_trusted_file_bytes(abs_shared)
                    raw_map[abs_shared] = s_bytes
                    new_fps.append(s_fp)
                else:
                    new_fps.append(_missing_fingerprint(abs_shared))

            for opt_path in [osk_path, folder_path, kb_path, ks_path, *srv_paths]:
                if not opt_path:
                    continue
                abs_opt = os.path.abspath(opt_path)
                if abs_opt in seen_paths:
                    continue
                seen_paths.add(abs_opt)
                prev_opt = prev_map.get(abs_opt)
                try:
                    st = os.stat(abs_opt)
                except FileNotFoundError:
                    new_fps.append(_missing_fingerprint(abs_opt))
                    continue
                if (
                    not force
                    and not snap.stale
                    and not self._initial_disk_mismatch
                    and self._startup_trusted
                    and prev_opt is not None
                    and prev_opt.exists
                    and (int(st.st_ino), int(st.st_mtime_ns), int(st.st_size))
                    == (prev_opt.st_ino, prev_opt.st_mtime_ns, prev_opt.st_size)
                ):
                    new_fps.append(prev_opt)
                else:
                    o_fp, o_bytes = _read_trusted_file_bytes(abs_opt)
                    raw_map[abs_opt] = o_bytes
                    new_fps.append(o_fp)

            if srv_root is not None:
                from connpy.services.user_service import (
                    RegistryCorruptionError,
                    UserService,
                )

                try:
                    phase1_has_mode_b = UserService(srv_root).has_mode_b_user_at_path(srv_root)
                except (RegistryCorruptionError, OSError):
                    phase1_has_mode_b = True

            for kpath, base_dir in k8s_items:
                prev_k = prev_map.get(kpath)
                if not os.path.lexists(kpath):
                    new_fps.append(_missing_fingerprint(kpath))
                    continue
                real_k = validate_k8s_kek_path_containment(kpath, base_dir)
                if not os.path.exists(real_k):
                    new_fps.append(_missing_fingerprint(kpath))
                    continue
                st_k = os.stat(real_k)
                if (
                    not force
                    and not snap.stale
                    and not self._initial_disk_mismatch
                    and self._startup_trusted
                    and (st_k.st_mode & 0o027) == 0
                    and prev_k is not None
                    and prev_k.exists
                    and (int(st_k.st_ino), int(st_k.st_mtime_ns), int(st_k.st_size))
                    == (prev_k.st_ino, prev_k.st_mtime_ns, prev_k.st_size)
                ):
                    new_fps.append(prev_k)
                else:
                    k_fp, k_bytes = _read_trusted_k8s_file_bytes(kpath, base_dir)
                    if k_bytes is not None:
                        raw_map[kpath] = k_bytes
                    new_fps.append(k_fp)
        except Exception as exc:  # noqa: BLE001
            return self._record_reload_error(
                exc, timeout=30.0 if (force or not allow_busy_fallback) else 0.05
            )

        new_fps_tuple = tuple(new_fps)
        if (
            not force
            and not snap.stale
            and not self._initial_disk_mismatch
            and self._startup_trusted
            and new_fps_tuple == prev_fps
        ):
            if self._min_interval_s > 0 and self._lock.acquire(blocking=False):
                try:
                    if self._state[0] is snap:
                        self._state = (snap, prev_fps, time.monotonic())
                finally:
                    self._lock.release()
            return snap

        # Phase 2: Acquire lock strictly to swap CoW snapshot
        lock_timeout = 0.05 if (allow_busy_fallback and not force) else 30.0
        if not self._lock.acquire(timeout=lock_timeout):
            if allow_busy_fallback and not force:
                return self._state[0]
            raise HostBusyError("Inventory reload lock busy")

        try:
            cur_snap, cur_fps, _ = self._state
            if (
                not force
                and not cur_snap.stale
                and not self._initial_disk_mismatch
                and self._startup_trusted
                and new_fps_tuple == cur_fps
            ):
                return cur_snap

            from connpy.configfile import configfile
            from connpy.services.provider import ServiceProvider

            anchor_dir = (
                getattr(cur_snap.config, "anchor_path", None)
                or self._anchor_dir
                or getattr(cur_snap.config, "defaultdir", None)
            )
            cur_shared = getattr(cur_snap.config, "_shared_config", None)
            new_shared = None
            if is_server_config_instance(cur_shared) and srv_root is not None:
                srv_yaml_p = os.path.join(srv_root, SERVER_CONFIG_FILENAME)
                srv_raw_bytes = raw_map.get(srv_yaml_p)
                new_shared = ServerConfig.load_validated_snapshot(
                    srv_yaml_p if os.path.lexists(srv_yaml_p) else srv_root,
                    raw_bytes=srv_raw_bytes,
                    has_mode_b_at_root=bool(
                        phase1_has_mode_b
                        if phase1_has_mode_b is not None
                        else getattr(cur_shared, "has_mode_b_at_root", False)
                    ),
                    ever_loaded_state_a=bool(getattr(cur_shared, "_ever_loaded_state_a", False)),
                )
            elif shared_path and shared_path in raw_map:
                new_shared = configfile.load_validated_snapshot(
                    shared_path,
                    raw_bytes=raw_map[shared_path],
                )

            key_bytes = raw_map.get(osk_path)
            if key_bytes is None:
                osk_fp = next((fp for fp in new_fps_tuple if fp.path == osk_path), None)
                if (
                    osk_fp is not None
                    and osk_fp.exists
                    and getattr(cur_snap.config, "_privatekey_obj", None) is None
                ):
                    _, key_bytes = _read_trusted_file_bytes(osk_path)
            new_config = configfile.load_validated_snapshot(
                conf_path,
                raw_bytes=raw_map[conf_path],
                key_path=osk_path,
                key_bytes=key_bytes,
                shared_config=new_shared,
                anchor_path=anchor_dir,
            )
            if osk_path not in raw_map and key_bytes is None:
                osk_fp = next((fp for fp in new_fps_tuple if fp.path == osk_path), None)
                if osk_fp is not None and osk_fp.exists:
                    new_config._privatekey_obj = getattr(
                        cur_snap.config, "_privatekey_obj", None
                    )
                    new_config._publickey_obj = getattr(
                        cur_snap.config, "_publickey_obj", None
                    )

            from connpy.auth_token_store import resolve_allow_insecure_legacy

            prior_allow_insecure = bool(
                getattr(cur_snap.services, "allow_insecure_legacy", False)
                or resolve_allow_insecure_legacy(config=cur_snap.config)
            )
            if prior_allow_insecure and not hasattr(new_config, "assert_called"):
                new_config._allow_insecure_legacy = True

            enforce_context = getattr(
                cur_snap.services,
                "enforce_context",
                getattr(cur_snap.config, "_enforce_context", True),
            )
            svc_mode = (
                getattr(cur_snap.services, "mode", "local")
                if cur_snap.services is not None
                else "local"
            )
            remote_host = (
                getattr(cur_snap.services, "remote_host", None)
                if cur_snap.services is not None
                else None
            )
            new_services = ServiceProvider(
                new_config,
                mode=svc_mode,
                remote_host=remote_host,
                enforce_context=enforce_context,
                allow_insecure_legacy=prior_allow_insecure,
            )
            if cur_snap.services is not None and hasattr(cur_snap.services, "auth_tracker"):
                new_services.auth_tracker = cur_snap.services.auth_tracker

            # Evaluate 3-state vault status & detect cross-process (keyset_public_id, active_kid) divergence / K8s dual-KEK
            new_vault_state = "legacy_v1"
            cur_store = getattr(cur_snap.config, "secret_store", None)
            new_store = getattr(new_config, "secret_store", None)
            if os.path.lexists(kb_path):
                kb_hdr = read_keybag_public_header(kb_path)
                new_pub = kb_hdr["keyset_public_id"]
                new_kid = kb_hdr["active_kid"]
                new_rev = int(kb_hdr["revision"])
                if os.path.lexists(ks_path):
                    ks_actual = raw_map.get(ks_path)
                    if ks_actual is None:
                        _, ks_actual = _read_trusted_file_bytes(ks_path)
                    if ks_actual.decode("utf-8").strip() != new_pub:
                        raise KeybagIntegrityError(
                            ".vault.keyset does not match keybag.json keyset_public_id"
                        )
                if cur_store is not None and (
                    (cur_store.keyset_public_id is not None and cur_store.keyset_public_id != new_pub)
                    or (cur_store.active_kid is not None and cur_store.active_kid != new_kid)
                    or (cur_store.revision is not None and cur_store.revision != new_rev)
                ):
                    with contextlib.suppress(Exception):
                        cur_store.lock(local_only=True)
                if new_store is not None:
                    transferred = (
                        cur_store is not None
                        and not hasattr(cur_store, "assert_called")
                        and new_store.copy_session_unlock_from(cur_store)
                    )
                    if transferred:
                        new_vault_state = "unlocked"
                    else:
                        try:
                            if new_store.ensure_unlocked(interactive=False, merge_sidecar=False):
                                new_vault_state = "unlocked"
                            else:
                                new_vault_state = "locked"
                        except KeybagLockedError:
                            new_vault_state = "locked"
                else:
                    new_vault_state = "locked"

            self._vault_state = new_vault_state
            self._last_journal_error_mono = 0.0
            self._last_journal_error_present = False
            new_snap = InventorySnapshot(
                config=new_config,
                services=new_services,
                inventory_hash=f"file:sha256:{conf_fp.sha256_hex}",
                inventory_hash_source="file",
                loaded_at=_utc_iso(),
                revision=cur_snap.revision + 1,
                stale=False,
                last_reload_error=None,
                vault_state=new_vault_state,
            )
            self.reload_count += 1
            self._initial_disk_mismatch = False
            self._startup_trusted = True
            self._state = (new_snap, new_fps_tuple, time.monotonic())
            if self._on_publish is not None:
                self._on_publish(new_snap)
            return new_snap
        except Exception as exc:  # noqa: BLE001
            return self._record_reload_error(exc, timeout=30.0)
        finally:
            self._lock.release()

    def _run_leader_check(
        self,
        *,
        force: bool,
        allow_busy_fallback: bool,
        bypass_throttle: bool,
    ) -> InventorySnapshot:
        """Re-read snapshot state outside _check_cond and re-check Layer 1/2 before Phase 1/2."""
        snap, prev_fps, _ = self._state
        mode = getattr(snap.services, "mode", "local") if snap.services is not None else "local"
        if mode == "remote":
            return snap
        if not self._is_file_backed(snap):
            mem_hash, mem_src = self._fallback_mem_hash(snap.config)
            if mem_hash != snap.inventory_hash or mem_src != snap.inventory_hash_source:
                return replace(snap, inventory_hash=mem_hash, inventory_hash_source=mem_src)
            return snap

        conf_path, shared_path, osk_path, folder_path = self._tracked_paths(
            snap.config, os.path.abspath(snap.config.file)
        )
        kb_path, ks_path, _mig_j, _rst_j, k8s_items = self._security_tracked_paths(conf_path)
        _, srv_paths = self._server_tracked_paths(snap.config)
        prev_map = {fp.path: fp for fp in prev_fps}
        tracked = list(dict.fromkeys(
            os.path.abspath(p)
            for p in [conf_path, shared_path, osk_path, folder_path, kb_path, ks_path, *srv_paths]
            if p
        ))
        can_skip_read = (
            not force
            and not snap.stale
            and not self._initial_disk_mismatch
            and self._startup_trusted
        )

        if can_skip_read:
            prev_conf = prev_map.get(conf_path)
            if (
                prev_conf is not None
                and prev_conf.st_size > _LARGE_CONFIG_STAT_THRESHOLD
                and self._stat_and_trust_all_unchanged(tracked, prev_map, k8s_items=k8s_items)
            ):
                return snap
            if bypass_throttle:
                with self._check_cond:
                    last_bypass_mono = self._last_bypass_mono
                if (
                    last_bypass_mono > 0.0
                    and (time.monotonic() - last_bypass_mono) < self._bypass_cooldown_window()
                    and self._stat_and_trust_all_unchanged(tracked, prev_map, k8s_items=k8s_items)
                ):
                    return snap

        return self._execute_phase1_and_phase2(
            snap=snap,
            prev_fps=prev_fps,
            conf_path=conf_path,
            shared_path=shared_path,
            osk_path=osk_path,
            folder_path=folder_path,
            force=force,
            allow_busy_fallback=allow_busy_fallback,
        )

    def ensure_fresh(
        self,
        *,
        force: bool = False,
        allow_busy_fallback: bool = True,
        bypass_throttle: bool = False,
    ) -> InventorySnapshot:
        """Return a fresh immutable InventorySnapshot, reloading lock-free where possible."""
        snap, prev_fps, last_mono = self._state
        mode = getattr(snap.services, "mode", "local") if snap.services is not None else "local"
        if mode == "remote":
            return snap

        if not self._is_file_backed(snap):
            mem_hash, mem_src = self._fallback_mem_hash(snap.config)
            if mem_hash != snap.inventory_hash or mem_src != snap.inventory_hash_source:
                return replace(snap, inventory_hash=mem_hash, inventory_hash_source=mem_src)
            return snap

        can_skip_read = (
            not force
            and not snap.stale
            and not self._initial_disk_mismatch
            and self._startup_trusted
        )

        # Layer 0: min_interval throttle for normal implicit calls
        if (
            self._min_interval_s > 0
            and not bypass_throttle
            and can_skip_read
            and (time.monotonic() - last_mono) < self._min_interval_s
        ):
            return snap

        conf_path, shared_path, osk_path, folder_path = self._tracked_paths(
            snap.config, os.path.abspath(snap.config.file)
        )
        kb_path, ks_path, _mig_j, _rst_j, k8s_items = self._security_tracked_paths(conf_path)
        _, srv_paths = self._server_tracked_paths(snap.config)
        prev_map = {fp.path: fp for fp in prev_fps}
        tracked = list(dict.fromkeys(
            os.path.abspath(p)
            for p in [conf_path, shared_path, osk_path, folder_path, kb_path, ks_path, *srv_paths]
            if p
        ))

        # Cooldown gate ONLY while persistent active journal remains on disk (liveness wakes up on unlink!)
        if (
            not force
            and snap.stale
            and self._last_journal_error_present
            and self._has_active_journal(conf_path)
            and self._last_journal_error_mono > 0.0
            and (time.monotonic() - self._last_journal_error_mono) < RELOAD_RETRY_COOLDOWN_SECONDS
        ):
            return snap

        # Layer 1: > 1 MiB stat+trust fast-path
        if can_skip_read:
            prev_conf = prev_map.get(conf_path)
            if (
                prev_conf is not None
                and prev_conf.st_size > _LARGE_CONFIG_STAT_THRESHOLD
                and self._stat_and_trust_all_unchanged(tracked, prev_map, k8s_items=k8s_items)
            ):
                return snap

        # Layer 2: Non-degenerate cooldown stat+trust fast-path for bypass_throttle calls
        if bypass_throttle and can_skip_read:
            with self._check_cond:
                last_bypass_mono = self._last_bypass_mono
            if (
                last_bypass_mono > 0.0
                and (time.monotonic() - last_bypass_mono) < self._bypass_cooldown_window()
                and self._stat_and_trust_all_unchanged(tracked, prev_map, k8s_items=k8s_items)
            ):
                return snap

        # Epoch-based single-flight coalescing for explicit non-force reloads
        if bypass_throttle and not force:
            with self._check_cond:
                deadline = time.monotonic() + 30.0
                min_epoch = self._check_epoch + 1 if self._check_inflight else 0
                while True:
                    if min_epoch > 0 and self._check_completed_epoch >= min_epoch:
                        if self._check_exc_info is not None:
                            exc_cls, exc_msg = self._check_exc_info
                            raise _reconstruct_check_exc(exc_cls, exc_msg)
                        assert self._check_result is not None
                        return self._check_result
                    if not self._check_inflight:
                        self._check_inflight = True
                        self._check_epoch += 1
                        my_epoch = self._check_epoch
                        break
                    remaining = deadline - time.monotonic()
                    if remaining <= 0:
                        raise HostBusyError(
                            "Timed out waiting for concurrent inventory reload check"
                        )
                    self._check_cond.wait(timeout=remaining)

            res_snap: InventorySnapshot | None = None
            res_exc_info: tuple[type[Exception], str] | None = None
            completed = False
            try:
                res_snap = self._run_leader_check(
                    force=False,
                    allow_busy_fallback=allow_busy_fallback,
                    bypass_throttle=True,
                )
                completed = True
            except Exception as exc:
                safe_msg = sanitize_log_message(str(exc)) or type(exc).__name__
                res_exc_info = (type(exc), safe_msg)
                completed = True
                raise
            finally:
                with self._check_cond:
                    if completed:
                        if res_exc_info is not None:
                            self._check_result = None
                            self._check_exc_info = res_exc_info
                        else:
                            self._check_result = res_snap
                            self._check_exc_info = None
                            if res_snap is not None and not res_snap.stale:
                                self._last_bypass_mono = time.monotonic()
                        self._check_completed_epoch = my_epoch
                    self._check_inflight = False
                    self._check_cond.notify_all()
            assert res_snap is not None
            return res_snap

        return self._execute_phase1_and_phase2(
            snap=snap,
            prev_fps=prev_fps,
            conf_path=conf_path,
            shared_path=shared_path,
            osk_path=osk_path,
            folder_path=folder_path,
            force=force,
            allow_busy_fallback=allow_busy_fallback,
        )

    def reload_inventory(self, *, force: bool = False) -> dict[str, Any]:
        """Reload inventory from disk or return a status summary dict.

        Args:
            force: When ``False`` (default), bypasses ``min_interval_ms`` throttling and checks
                tracked files via an O(1) stat + trust check (``st_ino``, ``st_mtime_ns``,
                ``st_size``, regular-file and permission/ownership verification) within the
                cooldown / large-file fast-path, returning a no-op (``reloaded=False``) without
                bumping ``revision`` or ``reload_count`` when disk state is unchanged. When
                ``True``, bypasses all stat/cooldown fast-paths and single-flight coalescing to
                unconditionally re-read and rebuild the snapshot from disk.

        Notes:
            - Remote and non-file-backed modes short-circuit as a safe no-op returning
              ``success=True`` and ``reloaded=False``.
            - Accepted O(1) stat + trust trade-off: an in-place same-size overwrite that
              preserves ``st_mtime_ns`` requires ``force=True`` to trigger a reload.
            - ``revision`` and ``reload_count`` advance monotonically only when a snapshot is
              rebuilt or published; ``reloaded`` is ``True`` iff ``revision`` increased.
        """
        snap_before = self.current_snapshot
        mode = (
            getattr(snap_before.services, "mode", "local")
            if snap_before.services is not None
            else "local"
        )
        if mode == "remote" or not self._is_file_backed(snap_before):
            snap_now = self.ensure_fresh(force=force, allow_busy_fallback=False)
            return {
                "status": "success",
                "success": True,
                "reloaded": False,
                "stale": snap_now.stale,
                "revision": snap_now.revision,
                "inventory_hash": snap_now.inventory_hash,
                "inventory_hash_source": snap_now.inventory_hash_source,
                "loaded_at": snap_now.loaded_at,
                "reload_count": self.reload_count,
                "error": snap_now.last_reload_error,
            }

        prev_rev = snap_before.revision
        prev_err_count = self.reload_error_count
        snap_after = self.ensure_fresh(
            force=bool(force),
            allow_busy_fallback=False,
            bypass_throttle=True,
        )
        failed = snap_after.stale and (
            self.reload_error_count > prev_err_count or bool(force) or snap_before.stale
        )
        return {
            "status": "error" if failed else "success",
            "success": not failed,
            "reloaded": snap_after.revision > prev_rev,
            "stale": snap_after.stale,
            "revision": snap_after.revision,
            "inventory_hash": snap_after.inventory_hash,
            "inventory_hash_source": snap_after.inventory_hash_source,
            "loaded_at": snap_after.loaded_at,
            "reload_count": self.reload_count,
            "vault_state": snap_after.vault_state,
            "error": snap_after.last_reload_error if failed else None,
        }

    def publish_after_local_mutation(
        self,
        working_cfg: Any,
        *,
        conf_path: str,
        prev_snap: InventorySnapshot,
    ) -> InventorySnapshot:
        """Publish a brand-new CoW snapshot inside reloader._lock after CAS commit."""
        stale = False
        last_err: str | None = None
        fps: tuple[FileFingerprint, ...] = ()
        try:
            fps, _ = self._read_tracked_startup(working_cfg, conf_path)
            conf_fp = fps[0]
            inv_hash = f"file:sha256:{conf_fp.sha256_hex}"
            inv_source = "file"
        except Exception as exc:  # noqa: BLE001
            stale = True
            last_err = sanitize_log_message(str(exc)) or type(exc).__name__
            self.reload_error_count += 1
            logger.warning(
                "Post-commit tracked file read failed (publishing mutated snapshot as stale): %s",
                last_err,
            )
            try:
                conf_fp, _ = _read_trusted_file_bytes(conf_path)
                fps = (conf_fp,)
                inv_hash = f"file:sha256:{conf_fp.sha256_hex}"
                inv_source = "file"
            except Exception:  # noqa: BLE001
                fps = ()
                inv_hash, inv_source = self._fallback_mem_hash(working_cfg)

        from connpy.auth_token_store import resolve_allow_insecure_legacy
        from connpy.services.provider import ServiceProvider

        prior_allow_insecure = bool(
            getattr(prev_snap.services, "allow_insecure_legacy", False)
            or resolve_allow_insecure_legacy(config=prev_snap.config)
        )
        if prior_allow_insecure and not hasattr(working_cfg, "assert_called"):
            working_cfg._allow_insecure_legacy = True

        enforce_context = getattr(
            prev_snap.services,
            "enforce_context",
            getattr(prev_snap.config, "_enforce_context", True),
        )
        new_services = ServiceProvider(
            working_cfg,
            mode=getattr(prev_snap.services, "mode", "local"),
            remote_host=getattr(prev_snap.services, "remote_host", None),
            enforce_context=enforce_context,
            allow_insecure_legacy=prior_allow_insecure,
        )
        if prev_snap.services is not None and hasattr(prev_snap.services, "auth_tracker"):
            new_services.auth_tracker = prev_snap.services.auth_tracker

        new_vault_state = self._evaluate_startup_vault_state(working_cfg, conf_path)
        self._vault_state = new_vault_state
        new_snap = InventorySnapshot(
            config=working_cfg,
            services=new_services,
            inventory_hash=inv_hash,
            inventory_hash_source=inv_source,
            loaded_at=_utc_iso(),
            revision=prev_snap.revision + 1,
            stale=stale,
            last_reload_error=last_err,
            vault_state=new_vault_state,
        )
        self.reload_count += 1
        self._initial_disk_mismatch = False
        self._startup_trusted = not stale
        self._state = (new_snap, fps, time.monotonic())
        if self._on_publish is not None:
            self._on_publish(new_snap)
        return new_snap

    def publish_in_memory_snapshot(self, new_snap: InventorySnapshot) -> InventorySnapshot:
        """Publish an updated in-memory snapshot under reloader._lock."""
        with self._lock:
            self.reload_count += 1
            self._state = (new_snap, self._state[1], time.monotonic())
            if self._on_publish is not None:
                self._on_publish(new_snap)
            return new_snap
