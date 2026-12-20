import datetime
import os
import stat
import threading
from collections.abc import Callable
from contextlib import suppress
from typing import Any

from connpy.configfile import configfile
from connpy.secret_store import (
    SERVER_CONFIG_FILENAME,
    SERVER_KEYBAG_FILENAME,
    SERVER_MIGRATE_JOURNAL_FILENAME,
    SERVER_MIGRATED_FILENAME,
    SERVER_PRE_RESTORE_BAK_FILENAME,
    SERVER_RESTART_REQUIRED_FILENAME,
    SERVER_RESTORE_JOURNAL_FILENAME,
    SERVER_VAULT_KEYSET_FILENAME,
    ServerRestoreFenceError,
    check_server_restore_fence_locked,
    validate_registry_username_safe,
    validate_registry_username_security,
)
from connpy.server_config import (
    PERSONAL_CONFIG_FILENAME,
    SHARED_PLUGINS_DIRNAME,
    ServerConfig,
    ServerConfigError,
    _stat_fp_or_none,
)
from connpy.services.exceptions import InvalidConfigurationError, KeybagIntegrityError
from connpy.services.provider import ServiceProvider
from connpy.services.user_service import (
    DEFAULT_USER_ROLE,
    RegistryCorruptionError,
    UserService,
)

_UTC = datetime.timezone.utc  # noqa: UP017


def _vault_dir_stamp(conf_file: str) -> tuple[int, bool, int]:
    """Composite stamp (config_mtime_ns, keybag_exists, keybag_mtime_ns) for hot-reload."""
    conf_mtime_ns = 0
    kb_exists = False
    kb_mtime_ns = 0
    if conf_file and os.path.exists(conf_file):
        with suppress(OSError):
            conf_mtime_ns = int(os.stat(conf_file).st_mtime_ns)
    if conf_file:
        kb_path = os.path.join(os.path.dirname(os.path.abspath(conf_file)), "keybag.json")
        if os.path.lexists(kb_path):
            kb_exists = True
            with suppress(OSError):
                kb_mtime_ns = int(os.lstat(kb_path).st_mtime_ns)
    return (conf_mtime_ns, kb_exists, kb_mtime_ns)


class UserRegistry:
    """Holds per-user ServiceProviders in memory with live bidirectional ServerConfig refresh."""

    def __init__(self, server_config_dir):
        self.server_config_dir = os.path.abspath(server_config_dir)
        self.user_service = UserService(self.server_config_dir)
        self._providers = {}   # username -> ServiceProvider
        self._mtimes = {}      # username -> last loaded _vault_dir_stamp
        self._lock = threading.Lock()
        self._evict_callbacks: list[Callable[[str | None], None]] = []
        self._degraded_fail_closed: bool = False
        self._restore_fence_latched: bool = False
        self._last_degraded_error: str | None = None

        has_mode_b, reg_fp = self.user_service.get_mode_b_status_and_fp(self.server_config_dir)
        try:
            check_server_restore_fence_locked(self.server_config_dir)
        except ServerRestoreFenceError as fence_exc:
            self._restore_fence_latched = True
            self._degraded_fail_closed = True
            self._last_degraded_error = str(fence_exc)
        self.server_config = ServerConfig(
            self.server_config_dir,
            has_mode_b_at_root=has_mode_b,
            raise_on_error=not self._restore_fence_latched,
        )
        self._shared_config = self.server_config
        self._ever_loaded_state_a: bool = bool(self.server_config._ever_loaded_state_a)
        self._last_registry_fp: tuple[int, int, int, int] | None = reg_fp
        self._last_server_fp: tuple[Any, ...] = self._stat_server_artifacts()

    @staticmethod
    def _artifact_fp_or_none(path: str) -> tuple[int, int, int, int, int, int, int] | None:
        try:
            st = os.lstat(path)
        except OSError:
            return None
        return (
            int(st.st_dev),
            int(st.st_ino),
            int(st.st_size),
            int(st.st_mtime_ns),
            int(st.st_ctime_ns),
            int(stat.S_IMODE(st.st_mode)),
            int(st.st_uid),
        )

    def _stat_server_artifacts(self) -> tuple[Any, ...]:
        root = self.server_config_dir
        return (
            self._artifact_fp_or_none(os.path.join(root, SERVER_CONFIG_FILENAME)),
            os.path.lexists(os.path.join(root, SERVER_CONFIG_FILENAME)),
            os.path.lexists(os.path.join(root, SERVER_MIGRATED_FILENAME)),
            self._artifact_fp_or_none(os.path.join(root, SERVER_KEYBAG_FILENAME)),
            self._artifact_fp_or_none(os.path.join(root, SERVER_VAULT_KEYSET_FILENAME)),
            os.path.lexists(os.path.join(root, SERVER_MIGRATE_JOURNAL_FILENAME)),
            os.path.lexists(os.path.join(root, SERVER_RESTORE_JOURNAL_FILENAME)),
            os.path.lexists(os.path.join(root, SERVER_PRE_RESTORE_BAK_FILENAME)),
            os.path.lexists(os.path.join(root, SERVER_RESTART_REQUIRED_FILENAME)),
            os.path.lexists(os.path.join(root, SHARED_PLUGINS_DIRNAME)),
            self._artifact_fp_or_none(os.path.join(root, PERSONAL_CONFIG_FILENAME)),
        )

    def register_evict_callback(self, callback: Callable[[str | None], None]) -> None:
        """Register callback invoked strictly outside self._lock on user or global eviction."""
        if not callable(callback):
            raise TypeError("Eviction callback must be callable")
        with self._lock:
            if callback not in self._evict_callbacks:
                self._evict_callbacks.append(callback)

    @staticmethod
    def _notify_evict_callbacks(
        callbacks: list[Callable[[str | None], None]],
        username: str | None,
    ) -> None:
        for cb in callbacks:
            with suppress(Exception):
                cb(username)

    def _evict_all_providers_locked(self) -> list[Any]:
        evicted = list(self._providers.values())
        self._providers.clear()
        self._mtimes.clear()
        return evicted

    @staticmethod
    def _close_providers(providers: list[Any]) -> None:
        for provider in providers:
            if provider is not None and hasattr(provider, "close"):
                with suppress(Exception):
                    provider.close()

    def _ensure_shared_fresh(self) -> None:
        """Bidirectionally refresh ServerConfig on registry.yaml or server artifact changes (0ms wake-up)."""
        live_reg_fp = _stat_fp_or_none(self.user_service.registry_file)
        live_srv_fp = self._stat_server_artifacts()
        with self._lock:
            if self._restore_fence_latched:
                self._degraded_fail_closed = True
                return
            if (
                not self._degraded_fail_closed
                and self.server_config.state != "C"
                and live_reg_fp == self._last_registry_fp
                and live_srv_fp == self._last_server_fp
            ):
                return

        evicted_providers: list[Any] = []
        callbacks_to_notify: list[Callable[[str | None], None]] = []
        for attempt in range(3):
            reg_corrupt = False
            reg_err_msg: str | None = None
            pre_reg_fp: tuple[int, int, int, int] | None = None
            try:
                has_mode_b, pre_reg_fp = self.user_service.get_mode_b_status_and_fp(
                    self.server_config_dir
                )
            except (RegistryCorruptionError, OSError) as exc:
                has_mode_b = True
                reg_corrupt = True
                reg_err_msg = str(exc)

            with self._lock:
                self.server_config._ever_loaded_state_a = bool(
                    self.server_config._ever_loaded_state_a or self._ever_loaded_state_a
                )
                cur_reg_fp = _stat_fp_or_none(self.user_service.registry_file)
                if not reg_corrupt and cur_reg_fp != pre_reg_fp:
                    if attempt < 2:
                        continue
                    has_mode_b = True
                    reg_corrupt = True
                    reg_err_msg = "Concurrent modification of user registry during refresh check"

                prev_mode_b = self.server_config.has_mode_b_at_root
                prev_reg_fp = self._last_registry_fp
                try:
                    check_server_restore_fence_locked(self.server_config_dir)
                    srv_changed = self.server_config.refresh_if_needed(
                        has_mode_b_at_root=has_mode_b
                    )
                except (ServerRestoreFenceError, ServerConfigError, KeybagIntegrityError, OSError) as exc:
                    if isinstance(exc, ServerRestoreFenceError):
                        self._restore_fence_latched = True
                    self.server_config.has_mode_b_at_root = bool(has_mode_b)
                    with suppress(Exception):
                        self.server_config.secret_store.lock(local_only=True)
                    self._degraded_fail_closed = True
                    self._last_degraded_error = str(exc)
                    self._last_registry_fp = None if reg_corrupt else cur_reg_fp
                    self._last_server_fp = self._stat_server_artifacts()
                    evicted_providers = self._evict_all_providers_locked()
                    callbacks_to_notify = list(self._evict_callbacks)
                    break

                if self.server_config._ever_loaded_state_a:
                    self._ever_loaded_state_a = True
                self._degraded_fail_closed = bool(reg_corrupt)
                self._last_degraded_error = reg_err_msg if reg_corrupt else None
                self._last_registry_fp = None if reg_corrupt else cur_reg_fp
                self._last_server_fp = self._stat_server_artifacts()
                self._shared_config = self.server_config
                if (
                    srv_changed
                    or (has_mode_b != prev_mode_b)
                    or (not reg_corrupt and cur_reg_fp != prev_reg_fp)
                ):
                    evicted_providers = self._evict_all_providers_locked()
                    callbacks_to_notify = list(self._evict_callbacks)
                break

        self._close_providers(evicted_providers)
        if callbacks_to_notify:
            self._notify_evict_callbacks(callbacks_to_notify, None)

    def get_provider(self, username) -> ServiceProvider:
        """Get, lazy-load, or hot-reload a user's full ServiceProvider."""
        self._ensure_shared_fresh()
        with self._lock:
            if self._restore_fence_latched:
                raise ServerRestoreFenceError(
                    self._last_degraded_error
                    or "Server restore fence latched; restart 'connpy serve'"
                )
        validate_registry_username_security(username)
        if self.user_service.is_quarantined(username):
            raise InvalidConfigurationError(
                f"User '{username}' is quarantined; migrate with 'connpy server rename-legacy-user'"
            )
        validate_registry_username_safe(username, allow_legacy_reserved=False)
        # Resolve user outside self._lock so UserService._lock stays in Branch 1 of DAG
        user_data = self.user_service.get_user(username)
        config_path = user_data.get("config_path")
        if config_path:
            conf_dir = os.path.abspath(config_path)
            conf_file = os.path.join(conf_dir, "config.yaml")
        else:
            conf_dir = os.path.join(self.server_config_dir, "users", username)
            os.makedirs(conf_dir, mode=0o700, exist_ok=True)
            with suppress(OSError):
                os.chmod(conf_dir, 0o700)
            for sub in ("plugins", "ai_sessions"):
                sub_p = os.path.join(conf_dir, sub)
                os.makedirs(sub_p, mode=0o700, exist_ok=True)
                with suppress(OSError):
                    os.chmod(sub_p, 0o700)
            conf_file = os.path.join(conf_dir, "config.yaml")

        evicted_old_provider: Any = None
        callbacks_to_notify: list[Callable[[str | None], None]] = []
        with self._lock:
            current_stamp = _vault_dir_stamp(conf_file)
            if username not in self._providers or self._mtimes.get(username) != current_stamp:
                old_provider = self._providers.get(username)
                shared_arg = None if self._degraded_fail_closed else self.server_config
                try:
                    config = configfile(conf=conf_file, shared_config=shared_arg)
                    config._owner_username = username
                    config._owner_workspace_dir = os.path.normpath(os.path.abspath(conf_dir))
                    new_provider = ServiceProvider(
                        config,
                        mode="local",
                        enforce_context=False,
                        is_remote_user_workspace=True,
                    )
                    if old_provider:
                        self._providers.pop(username, None)
                        evicted_old_provider = old_provider
                        callbacks_to_notify = list(self._evict_callbacks)
                    self._providers[username] = new_provider
                    self._mtimes[username] = current_stamp
                except Exception as e:
                    from connpy import printer
                    printer.warning(
                        f"Failed to hot-reload config for user '{username}' (file may be corrupt/incomplete): {e}"
                    )
                    if old_provider:
                        self._mtimes[username] = current_stamp
                    else:
                        raise
            provider = self._providers[username]
        if evicted_old_provider is not None:
            self._close_providers([evicted_old_provider])
        if callbacks_to_notify:
            self._notify_evict_callbacks(callbacks_to_notify, username)
        return provider

    def has_users(self) -> bool:
        """Check if any users are registered (enables auth enforcement)."""
        return bool(self.user_service.has_users())

    def get_server_config(self) -> ServerConfig:
        """Thread-safe access to refreshed ServerConfig (raises ServerConfigError on degraded State C)."""
        self._ensure_shared_fresh()
        with self._lock:
            if self._degraded_fail_closed:
                raise ServerConfigError(
                    self._last_degraded_error or "Server configuration is in fail-closed degraded State C"
                )
            return self.server_config

    def get_shared_config(self) -> ServerConfig:
        """Alias returning refreshed ServerConfig (fails closed if degraded)."""
        return self.get_server_config()

    def is_degraded_fail_closed(self) -> bool:
        """Return True iff ServerConfig or user registry is in fail-closed degraded State C."""
        self._ensure_shared_fresh()
        with self._lock:
            return self._degraded_fail_closed

    def is_auth_required_fail_closed(self) -> bool:
        """Return fail-closed require_auth state after evaluating live ServerConfig & State C."""
        self._ensure_shared_fresh()
        with self._lock:
            if self._degraded_fail_closed:
                return True
            return bool(self.server_config.config.get("require_auth", False))

    def get_user_role(self, username: str) -> str:
        """Return configured user role from registry.yaml fail-closed."""
        try:
            user_data = self.user_service.get_user(username)
            role = user_data.get("role")
            if isinstance(role, str) and role:
                return role
        except ValueError:
            return DEFAULT_USER_ROLE
        return DEFAULT_USER_ROLE

    def evict(self, username):
        """Remove and cleanly shut down cached provider (after delete or password change)."""
        with self._lock:
            provider = self._providers.pop(username, None)
            self._mtimes.pop(username, None)
            callbacks = list(self._evict_callbacks)
        if provider is not None:
            self._close_providers([provider])
        if callbacks:
            self._notify_evict_callbacks(callbacks, username)
