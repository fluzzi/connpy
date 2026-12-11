import os
import threading
from contextlib import suppress

from connpy.configfile import configfile
from connpy.services.provider import ServiceProvider
from connpy.services.user_service import UserService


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
    """Holds per-user ServiceProviders in memory, thread-safe with hot-reloading."""
    def __init__(self, server_config_dir):
        self.server_config_dir = os.path.abspath(server_config_dir)
        self.user_service = UserService(self.server_config_dir)
        self._providers = {}   # username → ServiceProvider
        self._mtimes = {}      # username → last loaded _vault_dir_stamp
        self._lock = threading.Lock()
        
        # Load shared/global config
        self._shared_conf_file = os.path.join(self.server_config_dir, "config.yaml")
        if os.path.exists(self._shared_conf_file):
            self._shared_config = configfile(conf=self._shared_conf_file)
            self._shared_mtime = _vault_dir_stamp(self._shared_conf_file)
        else:
            self._shared_config = None
            self._shared_mtime = (0, False, 0)

    def _refresh_shared(self):
        """Hot-reload shared config or keybag if either changed on disk."""
        if not os.path.exists(self._shared_conf_file):
            return
        current_stamp = _vault_dir_stamp(self._shared_conf_file)
        if current_stamp != self._shared_mtime:
            try:
                self._shared_config = configfile(conf=self._shared_conf_file)
                self._shared_mtime = current_stamp
                # Clear all user providers so they pick up the new shared config
                self._providers.clear()
                self._mtimes.clear()
            except Exception as e:
                from connpy import printer
                printer.warning(f"Failed to reload shared config: {e}")
    
    def get_provider(self, username) -> ServiceProvider:
        """Get, lazy-load, or hot-reload a user's full ServiceProvider."""
        with self._lock:
            # Refresh shared/global config if it has changed
            self._refresh_shared()
            
            # 1. Resolve physical path of the user's config.yaml file
            user_data = self.user_service.get_user(username)
            config_path = user_data.get("config_path")
            if config_path:
                conf_file = os.path.join(config_path, "config.yaml")
            else:
                conf_file = os.path.join(self.server_config_dir, "users", username, "config.yaml")
            
            # 2. Retrieve composite vault stamp (config.yaml + keybag.json)
            current_stamp = _vault_dir_stamp(conf_file)
            
            # 3. Validate if initial load or hot-reload is required
            if username not in self._providers or self._mtimes.get(username) != current_stamp:
                old_provider = self._providers.get(username)
                
                try:
                    # Attempt a fresh configuration load
                    config = configfile(conf=conf_file, shared_config=self._shared_config)
                    new_provider = ServiceProvider(config, mode="local", enforce_context=False)
                    
                    # Successfully loaded, clean up the old provider
                    if old_provider:
                        self._providers.pop(username, None)
                        if hasattr(old_provider, "close"):
                            with suppress(Exception):
                                old_provider.close()
                                
                    self._providers[username] = new_provider
                    self._mtimes[username] = current_stamp
                    
                except Exception as e:
                    # Log warning but fallback to the old stable provider in memory if available
                    from connpy import printer
                    printer.warning(f"Failed to hot-reload config for user '{username}' (file may be corrupt/incomplete): {e}")
                    if old_provider:
                        # Keep serving with the old cached instance to ensure service continuity
                        self._mtimes[username] = current_stamp
                    else:
                        # No fallback exists, propagate the exception
                        raise e
                    
            return self._providers[username]
    
    def has_users(self) -> bool:
        """Check if any users are registered (enables auth enforcement)."""
        return bool(self.user_service.list_users())

    def get_shared_config(self):
        """Thread-safe access to the hot-reloaded shared configuration."""
        with self._lock:
            self._refresh_shared()
            return self._shared_config
    
    def get_user_role(self, username: str) -> str:
        """Return configured user role from registry.yaml without modifying UserService."""
        with self.user_service._lock:
            reg = self.user_service._ensure_loaded_locked()
            entry = reg.get("users", {}).get(username)
            if isinstance(entry, dict):
                role = entry.get("role")
                if isinstance(role, str) and role:
                    return role
        return "user"

    def evict(self, username):
        """Remove and cleanly shut down cached provider (after delete or password change)."""
        with self._lock:
            provider = self._providers.pop(username, None)
            self._mtimes.pop(username, None)
            if provider and hasattr(provider, "close"):
                with suppress(Exception):
                    provider.close()
