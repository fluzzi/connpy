import datetime
import errno
import hashlib
import os
import re
import stat

from .. import printer
from ..auth_token_store import _is_mock_obj
from ..secret_store import _atomic_write_0600_bytes, _fsync_dir
from ..server_config import (
    ServerConfig,
    ServerConfigError,
    ServerFileLock,
    _ensure_secure_0700_dir,
    is_server_config_instance,
)
from .base import BaseService
from .exceptions import InvalidConfigurationError

_UTC = datetime.timezone.utc  # noqa: UP017
_SHARED_PLUGIN_NAME_RE = re.compile(r"^[a-z]{1,15}$")


class PluginService(BaseService):
    """Business logic for enabling, disabling, and listing plugins."""

    @staticmethod
    def _validate_shared_plugin_name(name: str) -> str:
        if not isinstance(name, str) or not _SHARED_PLUGIN_NAME_RE.fullmatch(name):
            raise InvalidConfigurationError(
                f"Invalid plugin name {name!r}: must match ^[a-z]{{1,15}}$"
            )
        return name

    @staticmethod
    def _verify_dir_safe(dir_path: str, *, strict_0700: bool) -> bool:
        try:
            st = os.lstat(dir_path)
        except FileNotFoundError:
            return False
        except OSError:
            return False
        if stat.S_ISLNK(st.st_mode) or not stat.S_ISDIR(st.st_mode):
            return False
        if st.st_uid != os.getuid():
            return False
        if strict_0700 and (st.st_mode & 0o077) != 0:
            return False
        try:
            fd = os.open(dir_path, os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_NOFOLLOW", 0))
            os.close(fd)
        except OSError:
            return False
        return True

    @staticmethod
    def _read_regular_plugin_bytes(path: str, *, require_owner_uid: bool = True, strict_mode: bool = False) -> bytes:
        open_flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
        try:
            fd = os.open(path, open_flags)
        except OSError as exc:
            if exc.errno == errno.ELOOP:
                raise InvalidConfigurationError(f"Refusing symlink plugin file: {path}") from exc
            raise InvalidConfigurationError(f"Failed to read plugin file '{path}': {exc}") from exc
        try:
            st = os.fstat(fd)
            if not stat.S_ISREG(st.st_mode):
                raise InvalidConfigurationError(f"Expected regular plugin file: {path}")
            if require_owner_uid and st.st_uid != os.getuid():
                raise InvalidConfigurationError(f"Plugin file '{path}' not owned by current user (UID {os.getuid()})")
            if strict_mode and (st.st_mode & 0o077) != 0:
                raise InvalidConfigurationError(f"Plugin file '{path}' has insecure permissions")
            with os.fdopen(fd, "rb") as fp:
                fd = -1
                return fp.read()
        finally:
            if fd >= 0:
                try:
                    os.close(fd)
                except OSError:
                    pass

    def _resolve_shared_plugins_dir(self) -> tuple[str | None, bool]:
        """Return (shared_plugins_dir, strict_0700) without inspecting user registry directly."""
        shared = getattr(self.config, "_shared_config", None)
        if shared is None or _is_mock_obj(shared):
            return None, False
        if is_server_config_instance(shared):
            if shared.state == "A":
                return shared.shared_plugins_dir, True
            if shared.state == "B":
                if shared.has_mode_b_at_root:
                    return None, False
                return os.path.join(shared.defaultdir, "plugins"), False
            return None, False
        raw_dir = getattr(shared, "defaultdir", None)
        if isinstance(raw_dir, (str, os.PathLike)) and not _is_mock_obj(raw_dir):
            return os.path.join(os.fspath(raw_dir), "plugins"), False
        return None, False

    def _get_plugin_path(self, name, include_disabled=True):
        """Resolves the physical path of a plugin by name. Priority: user, shared/global, core."""
        # 1. User directory
        user_dir = os.path.join(self.config.defaultdir, "plugins")
        if os.path.exists(user_dir):
            p_file = os.path.join(user_dir, f"{name}.py")
            if os.path.exists(p_file):
                return p_file, "user", True
            if include_disabled:
                bkp_file = os.path.join(user_dir, f"{name}.py.bkp")
                if os.path.exists(bkp_file):
                    return bkp_file, "user", False

        # 2. Shared/Global directory
        shared_dir, strict_0700 = self._resolve_shared_plugins_dir()
        if shared_dir and self._verify_dir_safe(shared_dir, strict_0700=strict_0700):
            p_file = os.path.join(shared_dir, f"{name}.py")
            if os.path.lexists(p_file):
                try:
                    self._read_regular_plugin_bytes(p_file, require_owner_uid=True, strict_mode=False)
                    return p_file, "shared", True
                except InvalidConfigurationError:
                    pass
            if include_disabled:
                bkp_file = os.path.join(shared_dir, f"{name}.py.bkp")
                if os.path.lexists(bkp_file):
                    try:
                        self._read_regular_plugin_bytes(bkp_file, require_owner_uid=True, strict_mode=False)
                        return bkp_file, "shared", False
                    except InvalidConfigurationError:
                        pass

        # 3. Core plugins
        core_dir = os.path.join(os.path.dirname(os.path.realpath(__file__)), "..", "core_plugins")
        p_file = os.path.join(core_dir, f"{name}.py")
        if os.path.exists(p_file):
            return p_file, "core", True

        return None, None, False

    def list_plugins(self):
        """List all core, shared, and user-defined plugins with their status and hash."""
        all_plugin_info = {}

        def get_hash(path, *, verify_safe: bool = False, strict_mode: bool = False):
            try:
                if verify_safe:
                    raw = self._read_regular_plugin_bytes(path, require_owner_uid=True, strict_mode=strict_mode)
                    return hashlib.md5(raw).hexdigest()
                with open(path, "rb") as f:
                    return hashlib.md5(f.read()).hexdigest()
            except Exception:
                return None if verify_safe else ""

        # 1. Scan core plugins (lowest priority)
        core_dir = os.path.join(os.path.dirname(os.path.realpath(__file__)), "..", "core_plugins")
        if os.path.exists(core_dir):
            for f in os.listdir(core_dir):
                if f.endswith(".py"):
                    name = f[:-3]
                    path = os.path.join(core_dir, f)
                    all_plugin_info[name] = {"enabled": True, "hash": get_hash(path), "origin": "core"}

        # 2. Scan shared plugins (medium priority)
        shared_dir, strict_0700 = self._resolve_shared_plugins_dir()
        if shared_dir and self._verify_dir_safe(shared_dir, strict_0700=strict_0700):
            for f in os.listdir(shared_dir):
                if f.endswith(".py") and _SHARED_PLUGIN_NAME_RE.fullmatch(f[:-3]):
                    name = f[:-3]
                    path = os.path.join(shared_dir, f)
                    h = get_hash(path, verify_safe=True, strict_mode=False)
                    if h is not None:
                        all_plugin_info[name] = {"enabled": True, "hash": h, "origin": "shared"}
                elif f.endswith(".py.bkp") and _SHARED_PLUGIN_NAME_RE.fullmatch(f[:-7]):
                    name = f[:-7]
                    bkp_path = os.path.join(shared_dir, f)
                    if get_hash(bkp_path, verify_safe=True, strict_mode=False) is not None:
                        all_plugin_info[name] = {"enabled": False, "origin": "shared"}

        # 3. Scan user plugins (highest priority)
        user_dir = os.path.join(self.config.defaultdir, "plugins")
        if os.path.exists(user_dir):
            for f in os.listdir(user_dir):
                if f.endswith(".py"):
                    name = f[:-3]
                    path = os.path.join(user_dir, f)
                    all_plugin_info[name] = {"enabled": True, "hash": get_hash(path), "origin": "user"}
                elif f.endswith(".py.bkp"):
                    name = f[:-7]
                    all_plugin_info[name] = {"enabled": False, "origin": "user"}

        return all_plugin_info


    def add_plugin(self, name, source_file, update=False):
        """Add or update a plugin from a local file."""
        from connpy.plugins import Plugins

        if not name.isalpha() or not name.islower() or len(name) > 15:
            raise InvalidConfigurationError("Plugin name should be lowercase letters up to 15 characters.")

        p_manager = Plugins()
        # Check for bad script
        error = p_manager.verify_script(source_file)
        if error:
            raise InvalidConfigurationError(f"Invalid plugin script: {error}")

        self._save_plugin_file(name, source_file, update, is_path=True)

    def add_plugin_from_bytes(self, name, content, update=False):
        """Add or update a plugin from bytes (gRPC)."""
        import tempfile
        import os
        
        if not name.isalpha() or not name.islower() or len(name) > 15:
            raise InvalidConfigurationError("Plugin name should be lowercase letters up to 15 characters.")

        # Write to temp file to verify script
        with tempfile.NamedTemporaryFile(suffix=".py", delete=False) as tmp:
            tmp.write(content)
            tmp_path = tmp.name

        try:
            from connpy.plugins import Plugins
            p_manager = Plugins()
            error = p_manager.verify_script(tmp_path)
            if error:
                raise InvalidConfigurationError(f"Invalid plugin script: {error}")
            
            self._save_plugin_file(name, tmp_path, update, is_path=True)
        finally:
            if os.path.exists(tmp_path):
                os.remove(tmp_path)

    def _save_plugin_file(self, name, source, update=False, is_path=True):
        import os
        import shutil
        
        plugin_dir = os.path.join(self.config.defaultdir, "plugins")
        os.makedirs(plugin_dir, exist_ok=True)
        
        target_file = os.path.join(plugin_dir, f"{name}.py")
        backup_file = f"{target_file}.bkp"

        if not update and (os.path.exists(target_file) or os.path.exists(backup_file)):
            raise InvalidConfigurationError(f"Plugin '{name}' already exists.")

        try:
            if is_path:
                shutil.copy2(source, target_file)
            else:
                with open(target_file, "wb") as f:
                    f.write(source)
        except OSError as e:
            raise InvalidConfigurationError(f"Failed to save plugin file: {e}")

    def delete_plugin(self, name):
        """Remove a plugin file permanently."""
        import os
        plugin_file = os.path.join(self.config.defaultdir, "plugins", f"{name}.py")
        disabled_file = f"{plugin_file}.bkp"

        deleted = False
        for f in [plugin_file, disabled_file]:
            if os.path.exists(f):
                try:
                    os.remove(f)
                    deleted = True
                except OSError as e:
                    raise InvalidConfigurationError(f"Failed to delete plugin file '{f}': {e}")
        
        if not deleted:
            # If not deleted from user directory, check if it's in shared or core
            path, origin, enabled = self._get_plugin_path(name, include_disabled=True)
            if origin in ["shared", "core"]:
                raise InvalidConfigurationError("Global and core plugins are read-only and cannot be deleted by users.")
            raise InvalidConfigurationError(f"Plugin '{name}' not found.")

    def enable_plugin(self, name):
        """Activate a plugin by renaming its backup file."""
        import os
        plugin_file = os.path.join(self.config.defaultdir, "plugins", f"{name}.py")
        disabled_file = f"{plugin_file}.bkp"
        
        if os.path.exists(disabled_file):
            # Check if it is a shadow bkp file (0 bytes shadowing shared/core)
            is_shadow = False
            if os.path.getsize(disabled_file) == 0:
                # Resolve without the local bkp file to verify if shared/core has it
                path, origin, enabled = self._get_plugin_path(name, include_disabled=False)
                if origin in ["shared", "core"]:
                    is_shadow = True
            
            if is_shadow:
                # Remove shadow file to restore inheritance
                try:
                    os.remove(disabled_file)
                    return True
                except OSError as e:
                    raise InvalidConfigurationError(f"Failed to remove shadow file '{disabled_file}': {e}")
            else:
                try:
                    os.rename(disabled_file, plugin_file)
                    return True
                except OSError as e:
                    raise InvalidConfigurationError(f"Failed to enable plugin '{name}': {e}")
        
        if os.path.exists(plugin_file):
            return False # Already enabled
            
        # If it doesn't exist locally, check if it's already an active shared/core plugin
        path, origin, enabled = self._get_plugin_path(name, include_disabled=False)
        if origin in ["shared", "core"]:
            return False # Already active/enabled through inheritance
            
        raise InvalidConfigurationError(f"Plugin '{name}' not found.")

    def disable_plugin(self, name):
        """Deactivate a plugin by renaming it to a backup file."""
        import os
        plugin_file = os.path.join(self.config.defaultdir, "plugins", f"{name}.py")
        disabled_file = f"{plugin_file}.bkp"
        
        if os.path.exists(plugin_file):
            # Regular user-level plugin exists. Rename to bkp
            try:
                os.rename(plugin_file, disabled_file)
                return True
            except OSError as e:
                raise InvalidConfigurationError(f"Failed to disable plugin '{name}': {e}")
                
        if os.path.exists(disabled_file):
            return False # Already disabled
            
        # Check if it exists in shared or core
        path, origin, enabled = self._get_plugin_path(name, include_disabled=False)
        if origin in ["shared", "core"]:
            # Shadow disable it by creating an empty .py.bkp in user plugins dir
            plugin_dir = os.path.dirname(plugin_file)
            os.makedirs(plugin_dir, exist_ok=True)
            try:
                with open(disabled_file, "w") as f:
                    f.write("")
                return True
            except OSError as e:
                raise InvalidConfigurationError(f"Failed to create shadow disable file: {e}")
                
        raise InvalidConfigurationError(f"Plugin '{name}' not found or is already disabled.")

    def get_plugin_source(self, name):
        path, origin, enabled = self._get_plugin_path(name, include_disabled=False)
        if not path:
            raise InvalidConfigurationError(f"Plugin '{name}' not found")
        if origin == "shared":
            shared_dir, strict_0700 = self._resolve_shared_plugins_dir()
            if not shared_dir or not self._verify_dir_safe(shared_dir, strict_0700=strict_0700):
                raise InvalidConfigurationError("Shared plugins directory failed security checks")
            return self._read_regular_plugin_bytes(path, require_owner_uid=True, strict_mode=False).decode("utf-8")
        with open(path, "r") as f:
            return f.read()

    # ------------------------------------------------------------------
    # Hardened Local-Only Shared Plugin Management (<server_root>/shared_plugins/)
    # ------------------------------------------------------------------

    def _shared_server_root(self) -> str:
        shared = getattr(self.config, "_shared_config", None)
        if shared is not None and not _is_mock_obj(shared):
            sdir = getattr(shared, "defaultdir", None)
            if isinstance(sdir, (str, os.PathLike)) and not _is_mock_obj(sdir):
                return os.path.abspath(os.fspath(sdir))
        return os.path.abspath(self.config.defaultdir)

    def _require_shared_dir_for_write(self, srv_cfg: ServerConfig) -> str:
        """Bootstrap virgin root first, then ensure 0o700 non-symlink UID-owned shared_plugins/."""
        srv_cfg.ensure_bootstrapped_locked()
        _ensure_secure_0700_dir(srv_cfg.shared_plugins_dir)
        return srv_cfg.shared_plugins_dir

    def list_shared_plugins(self) -> dict[str, dict[str, object]]:
        """List validated shared plugins from <server_root>/shared_plugins/."""
        srv_cfg = ServerConfig(self._shared_server_root(), raise_on_error=True)
        sdir = srv_cfg.shared_plugins_dir
        if not os.path.lexists(sdir):
            return {}
        if not self._verify_dir_safe(sdir, strict_0700=True):
            raise ServerConfigError(
                f"Shared plugins directory '{sdir}' failed non-symlink / UID / 0o700 verification"
            )
        out: dict[str, dict[str, object]] = {}
        for fname in sorted(os.listdir(sdir)):
            if fname.endswith(".py") and _SHARED_PLUGIN_NAME_RE.fullmatch(fname[:-3]):
                fpath = os.path.join(sdir, fname)
                try:
                    raw = self._read_regular_plugin_bytes(fpath, require_owner_uid=True, strict_mode=False)
                except (InvalidConfigurationError, OSError) as exc:
                    printer.warning(f"Skipping untrusted shared plugin '{fname}': {exc}")
                    continue
                out[fname[:-3]] = {
                    "enabled": True,
                    "hash": hashlib.md5(raw).hexdigest(),
                    "origin": "shared",
                }
            elif fname.endswith(".py.bkp") and _SHARED_PLUGIN_NAME_RE.fullmatch(fname[:-7]):
                fpath = os.path.join(sdir, fname)
                try:
                    self._read_regular_plugin_bytes(fpath, require_owner_uid=True, strict_mode=False)
                except (InvalidConfigurationError, OSError) as exc:
                    printer.warning(f"Skipping untrusted shared plugin '{fname}': {exc}")
                    continue
                out[fname[:-7]] = {"enabled": False, "origin": "shared"}
        return out

    def add_shared_plugin(self, name: str, source_file: str, *, update: bool = False) -> str:
        """Install or update a shared plugin in <server_root>/shared_plugins/ after virgin bootstrap."""
        self._validate_shared_plugin_name(name)
        if not isinstance(source_file, str) or not source_file.strip():
            raise InvalidConfigurationError("Source file path cannot be empty")
        if os.path.islink(source_file):
            raise InvalidConfigurationError(f"Refusing symlink plugin source file: {source_file}")
        raw_bytes = self._read_regular_plugin_bytes(source_file, require_owner_uid=True, strict_mode=False)
        if not raw_bytes:
            raise InvalidConfigurationError(f"Plugin source file '{source_file}' is empty")

        srv_cfg = ServerConfig(self._shared_server_root(), raise_on_error=True)
        with srv_cfg._lock, ServerFileLock(srv_cfg.defaultdir):
            sdir = self._require_shared_dir_for_write(srv_cfg)
            target = os.path.join(sdir, f"{name}.py")
            disabled = f"{target}.bkp"
            if os.path.lexists(target) or os.path.lexists(disabled):
                if not update:
                    raise InvalidConfigurationError(
                        f"Shared plugin '{name}' already exists; pass update=True to overwrite"
                    )
                for cand in (target, disabled):
                    if os.path.islink(cand):
                        raise ServerConfigError(f"Refusing symlink shared plugin file: {cand}")
                if os.path.lexists(disabled) and not os.path.lexists(target):
                    os.unlink(disabled)
            _atomic_write_0600_bytes(target, raw_bytes)
            _fsync_dir(sdir)
            return target

    def delete_shared_plugin(self, name: str) -> None:
        """Delete a shared plugin from <server_root>/shared_plugins/."""
        self._validate_shared_plugin_name(name)
        srv_cfg = ServerConfig(self._shared_server_root(), raise_on_error=True)
        with srv_cfg._lock, ServerFileLock(srv_cfg.defaultdir):
            srv_cfg.ensure_bootstrapped_locked()
            sdir = srv_cfg.shared_plugins_dir
            if not os.path.lexists(sdir):
                raise InvalidConfigurationError(f"Shared plugin '{name}' not found")
            if not self._verify_dir_safe(sdir, strict_0700=True):
                raise ServerConfigError(
                    f"Shared plugins directory '{sdir}' failed non-symlink / UID / 0o700 verification"
                )
            removed = False
            for fname in (f"{name}.py", f"{name}.py.bkp"):
                fpath = os.path.join(sdir, fname)
                if os.path.lexists(fpath):
                    st = os.lstat(fpath)
                    if stat.S_ISLNK(st.st_mode) or not stat.S_ISREG(st.st_mode):
                        raise ServerConfigError(f"Refusing non-regular shared plugin file: {fpath}")
                    if st.st_uid != os.getuid():
                        raise ServerConfigError(f"Shared plugin '{fpath}' not owned by UID {os.getuid()}")
                    os.unlink(fpath)
                    removed = True
            if not removed:
                raise InvalidConfigurationError(f"Shared plugin '{name}' not found")
            _fsync_dir(sdir)

    def enable_shared_plugin(self, name: str) -> bool:
        """Enable a disabled shared plugin in <server_root>/shared_plugins/."""
        self._validate_shared_plugin_name(name)
        srv_cfg = ServerConfig(self._shared_server_root(), raise_on_error=True)
        with srv_cfg._lock, ServerFileLock(srv_cfg.defaultdir):
            srv_cfg.ensure_bootstrapped_locked()
            sdir = srv_cfg.shared_plugins_dir
            if not self._verify_dir_safe(sdir, strict_0700=True):
                raise InvalidConfigurationError(f"Shared plugin '{name}' not found")
            active = os.path.join(sdir, f"{name}.py")
            disabled = f"{active}.bkp"
            if os.path.lexists(disabled):
                self._read_regular_plugin_bytes(disabled, require_owner_uid=True, strict_mode=False)
                os.replace(disabled, active)
                os.chmod(active, 0o600)
                _fsync_dir(sdir)
                return True
            if os.path.lexists(active):
                return False
            raise InvalidConfigurationError(f"Shared plugin '{name}' not found")

    def disable_shared_plugin(self, name: str) -> bool:
        """Disable an active shared plugin in <server_root>/shared_plugins/."""
        self._validate_shared_plugin_name(name)
        srv_cfg = ServerConfig(self._shared_server_root(), raise_on_error=True)
        with srv_cfg._lock, ServerFileLock(srv_cfg.defaultdir):
            srv_cfg.ensure_bootstrapped_locked()
            sdir = srv_cfg.shared_plugins_dir
            if not self._verify_dir_safe(sdir, strict_0700=True):
                raise InvalidConfigurationError(f"Shared plugin '{name}' not found")
            active = os.path.join(sdir, f"{name}.py")
            disabled = f"{active}.bkp"
            if os.path.lexists(active):
                self._read_regular_plugin_bytes(active, require_owner_uid=True, strict_mode=False)
                os.replace(active, disabled)
                os.chmod(disabled, 0o600)
                _fsync_dir(sdir)
                return True
            if os.path.lexists(disabled):
                return False
            raise InvalidConfigurationError(f"Shared plugin '{name}' not found or already disabled")

    def invoke_plugin(self, name, args_dict):
        import sys, io
        from argparse import Namespace
        from ..services.exceptions import InvalidConfigurationError
        from connpy.plugins import Plugins
        class MockApp:
            is_mock = True
            def __init__(self, config):
                from ..core import node, nodes
                from ..connapp import DeferredAIProxy
                from ..services.provider import ServiceProvider
                
                self.config = config
                self.node = node
                self.nodes = nodes
                self.ai = DeferredAIProxy()
                
                self.services = ServiceProvider(config, mode="local")
                
                # Get settings for CLI behavior
                settings = self.services.config_svc.get_settings()
                self.case = settings.get("case", False)
                self.fzf = settings.get("fzf", False)
                
                try:
                    self.nodes_list = self.services.nodes.list_nodes()
                    self.folders = self.services.nodes.list_folders()
                    self.profiles = self.services.profiles.list_profiles()
                except Exception:
                    self.nodes_list = []
                    self.folders = []
                    self.profiles = []
        
        args = Namespace(**args_dict)
        
        p_manager = Plugins()
        import os
        
        path, origin, enabled = self._get_plugin_path(name, include_disabled=False)
        if not path:
            raise InvalidConfigurationError(f"Plugin '{name}' not found")
            
        module = p_manager._import_from_path(path)
        parser = module.Parser().parser if hasattr(module, "Parser") else None
        
        if "__func_name__" in args_dict and hasattr(module, args_dict["__func_name__"]):
            args.func = getattr(module, args_dict["__func_name__"])
        
        app = MockApp(self.config)
        
        from .. import printer
        from rich.console import Console
        
        from rich.console import Console
        import queue
        import threading
        
        q = queue.Queue()
        
        class QueueIO(io.StringIO):
            def write(self, s):
                q.put(s)
                return len(s)
            def flush(self):
                pass
                
        buf = QueueIO()
        old_console = printer._get_console()
        old_err_console = printer._get_err_console()
        
        def run_plugin():
            printer.set_thread_console(Console(file=buf, theme=printer.connpy_theme, force_terminal=True))
            printer.set_thread_err_console(Console(file=buf, theme=printer.connpy_theme, force_terminal=True))
            printer.set_thread_stream(buf)
            try:
                if hasattr(module, "Entrypoint"):
                    module.Entrypoint(args, parser, app)
            except BaseException as e:
                if not isinstance(e, SystemExit):
                    import traceback
                    printer.err_console.print(traceback.format_exc())
            finally:
                printer.set_thread_console(old_console)
                printer.set_thread_err_console(old_err_console)
                printer.set_thread_stream(None)
                q.put(None)
                
        t = threading.Thread(target=run_plugin, daemon=True)
        t.start()
        
        while True:
            item = q.get()
            if item is None:
                break
            yield item
