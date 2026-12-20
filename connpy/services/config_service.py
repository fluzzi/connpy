import datetime
import io
import json
import math
import os
import zipfile
from copy import deepcopy
from typing import Any

import yaml

from ..auth_token_store import _is_mock_obj
from ..configfile import (
    NoAliasDumper,
    get_effective_sync_instance,
    validate_sync_instance,
    validate_sync_retention,
)
from ..secret_store import (
    KEYBAG_FILENAME,
    VAULT_KEYSET_FILENAME,
    export_portable_keybag_dict,
    parse_unlock_ttl,
    read_keybag_public_header,
    read_regular_0600_text,
)
from ..server_config import ALLOWED_CLIENT_TLS_KEYS, SERVER_ONLY_SETTING_KEYS
from .base import BaseService
from .exceptions import ConnpyError, InvalidConfigurationError
from .node_service import canonical_inventory_sha256

_UTC = datetime.timezone.utc  # noqa: UP017


class ConfigService(BaseService):
    """Business logic for general application settings and state configuration."""

    def __init__(self, config, *, is_remote_user_workspace: bool = False):
        super().__init__(config)
        self._is_remote_user_workspace = bool(is_remote_user_workspace)

    def _is_v2_cfg(self) -> bool:
        cfg = getattr(self, "config", None)
        if cfg is None or _is_mock_obj(cfg):
            return False
        fn = getattr(cfg, "_is_v2_security_active", None)
        if callable(fn) and not _is_mock_obj(fn):
            res = fn()
            if isinstance(res, bool):
                return res
        return False

    def is_v2_security_active(self) -> bool:
        """Return True if local vault or bound remote ConfigStub has enc:v2 enabled."""
        bound_self = getattr(getattr(self, "encrypt_password", None), "__self__", None)
        if (
            bound_self is not None
            and bound_self is not self
            and not _is_mock_obj(bound_self)
            and callable(getattr(bound_self, "is_v2_security_active", None))
        ):
            return bool(bound_self.is_v2_security_active())
        return self._is_v2_cfg()

    def get_settings(self) -> dict[str, Any]:
        """Get personal configuration settings block, stripping residual server-only keys."""
        raw_cfg = getattr(self.config, "config", None)
        settings = deepcopy(raw_cfg) if isinstance(raw_cfg, dict) else {}
        for srv_key in SERVER_ONLY_SETTING_KEYS:
            settings.pop(srv_key, None)
        if isinstance(settings.get("tls"), dict):
            settings["tls"] = {
                k: v for k, v in settings["tls"].items() if k in ALLOWED_CLIENT_TLS_KEYS
            }
        settings["configfolder"] = self.config.defaultdir
        if self._is_v2_cfg():
            cur_msv = settings.get("min_security_version", 1)
            eff_msv = cur_msv if isinstance(cur_msv, int) and not isinstance(cur_msv, bool) else 1
            settings["min_security_version"] = max(2, eff_msv)
        return settings

    def get_default_dir(self) -> str:
        """Get the default configuration directory."""
        return self.config.defaultdir

    def set_config_folder(self, folder_path: str):
        """Set the default location for config file by writing atomically to .folder (0o600)."""
        from ..auth_token_store import write_safe_folder_pointer

        try:
            write_safe_folder_pointer(self.config.anchor_path, folder_path)
        except ConnpyError:
            raise
        except Exception as e:
            raise ConnpyError(f"Failed to save config folder: {e}") from e

    def update_setting(self, key, value):
        """Update a personal setting in config.yaml, rejecting server-daemon & host-local remote-workspace keys."""
        if self._is_remote_user_workspace and key in {"sync_instance", "sync_retention"}:
            raise InvalidConfigurationError(
                f"Setting '{key}' is strictly host-local and cannot be configured on a remote-user server workspace"
            )
        if key == "sync_instance" and value is not None:
            try:
                value = validate_sync_instance(value)
            except (TypeError, ValueError) as exc:
                raise InvalidConfigurationError(str(exc)) from None
        elif key == "sync_retention" and value is not None:
            try:
                value = validate_sync_retention(value)
            except (TypeError, ValueError) as exc:
                raise InvalidConfigurationError(str(exc)) from None
        if key in SERVER_ONLY_SETTING_KEYS or key == "configfolder":
            raise InvalidConfigurationError(
                f"Setting '{key}' is managed locally in server.yaml (run 'connpy server') "
                "and cannot be modified via ConfigService.update_setting"
            )
        if isinstance(key, str) and key.startswith("tls."):
            raise InvalidConfigurationError(
                f"Dotted setting '{key}' is rejected; server TLS settings belong in server.yaml "
                "and client TLS settings must use dict 'tls' with allowed client keys only"
            )
        if key == "tls":
            if not isinstance(value, dict):
                raise InvalidConfigurationError(
                    "Personal 'tls' setting must be a dict containing only client keys "
                    f"{sorted(ALLOWED_CLIENT_TLS_KEYS)}"
                )
            disallowed = set(value.keys()) - ALLOWED_CLIENT_TLS_KEYS
            if disallowed:
                raise InvalidConfigurationError(
                    f"Server TLS keys {sorted(disallowed)} are not permitted in personal config.yaml; "
                    f"allowed client TLS keys are {sorted(ALLOWED_CLIENT_TLS_KEYS)}"
                )
        if key == "unlock_ttl_seconds" and value is not None:
            if isinstance(value, float) and not isinstance(value, bool) and math.isfinite(value) and value.is_integer():
                value = int(value)
            value = parse_unlock_ttl(value)
        elif key == "auto_cache_interactive_unlock" and value is not None and not isinstance(value, bool):
            raise InvalidConfigurationError("auto_cache_interactive_unlock must be a boolean")
        elif key in ("hud_enabled", "shell_hud_enabled", "hud_hotkeys") and value is not None:
            from ..cli.hud_mux import validate_hud_settings

            validate_hud_settings({key: value})
        cfg = self.config
        if (
            cfg is not None
            and not _is_mock_obj(cfg)
            and callable(getattr(cfg, "transactional_update", None))
        ):
            cfg.transactional_update(lambda c: c.config.__setitem__(key, value))
            return
        self.config.config[key] = value
        self.config._saveconfig(self.config.file)

    def encrypt_password(self, password, *, owner_scope: str = "", field_type: str = ""):
        """Encrypt a password using enc:v2 AAD scoping (when active) or legacy RSA."""
        if owner_scope or field_type or self._is_v2_cfg():
            return self.config.encrypt(password, owner_scope=owner_scope, field_type=field_type)
        return self.config.encrypt(password)

    def encrypt_password_envelope(
        self,
        password: str,
        *,
        owner_scope: str = "",
        field_type: str = "",
    ) -> dict[str, Any]:
        """Encrypt password and return value, v2_active flag, and active kek_kid metadata."""
        v2_active = self._is_v2_cfg()
        encrypted = self.encrypt_password(
            password,
            owner_scope=owner_scope,
            field_type=field_type,
        )
        kek_kid = ""
        if v2_active:
            store = getattr(self.config, "secret_store", None)
            if store is not None:
                kek_kid = str(store.read_keybag_public_header().get("kek_kid") or "")
        return {
            "value": encrypted,
            "v2_active": bool(v2_active),
            "kek_kid": kek_kid,
        }
        
    def apply_theme_from_file(self, theme_input):
        """Apply 'dark', 'light' theme or load a YAML theme file and save it to the configuration."""
        import yaml
        from ..printer import STYLES, LIGHT_THEME
        
        if theme_input == "dark":
            valid_styles = {}
            self.update_setting("theme", valid_styles)
            return valid_styles
        elif theme_input == "light":
            valid_styles = LIGHT_THEME.copy()
            self.update_setting("theme", valid_styles)
            return valid_styles
            
        if not os.path.exists(theme_input):
            raise InvalidConfigurationError(f"Theme file '{theme_input}' not found.")
            
        try:
            with open(theme_input, 'r') as f:
                user_styles = yaml.safe_load(f)
        except Exception as e:
            raise InvalidConfigurationError(f"Failed to parse theme file: {e}")
            
        if not isinstance(user_styles, dict):
            raise InvalidConfigurationError("Theme file must be a YAML dictionary.")
            
        # Support both direct styles and nested under 'theme' key
        if "theme" in user_styles and isinstance(user_styles["theme"], dict):
            user_styles = user_styles["theme"]
            
        # Filter for valid styles only (prevent junk in config)
        valid_styles = {k: v for k, v in user_styles.items() if k in STYLES}
        
        if not valid_styles:
            raise InvalidConfigurationError("No valid style keys found in theme file.")
            
        # Persist and return merged styles
        self.update_setting("theme", valid_styles)
        return valid_styles

    def export_user_backup_bundle(
        self,
        *,
        username: str = "",
        include_ai_sessions: bool = False,
        include_plugins: bool = False,
        restore_challenge_nonce: str = "",
    ) -> dict[str, Any]:
        """Export zero-knowledge encrypted user workspace state (stripping .osk and local device slots)."""
        cfg = self.config
        defaultdir = getattr(cfg, "defaultdir", "") or ""
        if not defaultdir or not os.path.isdir(defaultdir):
            raise InvalidConfigurationError("User configuration directory is unavailable for backup export")

        with cfg._mutation_lock:
            doc = {
                "config": deepcopy(cfg.config),
                "connections": deepcopy(cfg.connections),
                "profiles": deepcopy(cfg.profiles),
            }
            if isinstance(doc.get("config"), dict) and self._is_remote_user_workspace:
                doc["config"].pop("sync_instance", None)
                doc["config"].pop("sync_retention", None)
            inv_sha = canonical_inventory_sha256(doc["connections"], doc["profiles"])
            v2_active = self._is_v2_cfg()

        config_yaml_text = yaml.dump(
            doc,
            Dumper=NoAliasDumper,
            default_flow_style=False,
            sort_keys=False,
        )
        keybag_json = ""
        keyset_json = ""
        if v2_active:
            kb_path = os.path.join(defaultdir, KEYBAG_FILENAME)
            ks_path = os.path.join(defaultdir, VAULT_KEYSET_FILENAME)
            hdr = read_keybag_public_header(kb_path)
            portable_kb = export_portable_keybag_dict(hdr)
            keybag_json = json.dumps(portable_kb, indent=2, sort_keys=False)
            keyset_json = read_regular_0600_text(ks_path, strict_mode=True, max_bytes=1024).strip()

        eff_inst = get_effective_sync_instance(cfg) or ""
        manifest = {
            "schema_version": 2 if v2_active else 1,
            "scope": "remote-user" if self._is_remote_user_workspace else "local",
            "username": username,
            "sync_instance": eff_inst,
            "inventory_sha256": inv_sha,
            "has_enc_v2": v2_active,
            "include_ai_sessions": bool(include_ai_sessions),
            "include_plugins": bool(include_plugins),
        }
        manifest_json = json.dumps(manifest, sort_keys=True)

        from .completion_service import COMPLETION_SYNC_FILENAME, CompletionStoreHub

        if username and not _is_mock_obj(cfg):
            cfg._owner_username = username
            cfg._owner_workspace_dir = os.path.normpath(os.path.abspath(defaultdir))
        elif not _is_mock_obj(cfg) and not getattr(cfg, "_owner_workspace_dir", ""):
            cfg._owner_workspace_dir = os.path.normpath(os.path.abspath(defaultdir))

        completion_snap_bytes: bytes | None = None
        if not _is_mock_obj(cfg):
            completion_snap_bytes = CompletionStoreHub.export_sync_snapshot_bytes(cfg)

        zip_buf = io.BytesIO()
        with zipfile.ZipFile(zip_buf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
            zf.writestr("config.yaml", config_yaml_text.encode("utf-8"))
            if v2_active:
                zf.writestr("keybag.portable.json", keybag_json.encode("utf-8"))
                zf.writestr(VAULT_KEYSET_FILENAME, (keyset_json + "\n").encode("utf-8"))
                zf.writestr("backup_manifest.json", manifest_json.encode("utf-8"))
            if completion_snap_bytes:
                zf.writestr(COMPLETION_SYNC_FILENAME, completion_snap_bytes)

        return {
            "archive_bytes": zip_buf.getvalue(),
            "config_yaml": config_yaml_text,
            "keybag_json": keybag_json,
            "vault_keyset_json": keyset_json,
            "manifest_json": manifest_json,
            "inventory_sha256": inv_sha,
            "security_mode": "enc:v2" if v2_active else "legacy",
            "username": username,
            "effective_sync_instance": eff_inst,
            "has_enc_v2": bool(v2_active),
            "restore_challenge_nonce": restore_challenge_nonce,
        }

    def import_user_backup_bundle(
        self,
        *,
        archive_bytes: bytes = b"",
        config_yaml: str = "",
        keybag_json: str = "",
        vault_keyset_json: str = "",
        expected_inventory_sha256: str = "",
        restore_config: bool = True,
        restore_nodes: bool = True,
        restore_ai: bool = False,
        restore_mcp: bool = False,
        allow_high_kdf_cost: bool = False,
        adopt_vault: bool = False,
        passphrase: str | None = None,
        recovery_key: str | None = None,
        username: str = "",
    ) -> dict[str, Any]:
        """Validate & apply a user backup bundle uniformly via SyncService, stripping host-local keys."""
        import tempfile
        from contextlib import suppress

        from .sync_service import SyncService

        cfg = self.config
        if not archive_bytes:
            if not config_yaml:
                raise InvalidConfigurationError("User backup bundle missing archive_bytes and config_yaml")
            zbuf = io.BytesIO()
            with zipfile.ZipFile(zbuf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
                zf.writestr("config.yaml", config_yaml.encode("utf-8"))
                if keybag_json:
                    zf.writestr("keybag.portable.json", keybag_json.encode("utf-8"))
                if vault_keyset_json:
                    zf.writestr(VAULT_KEYSET_FILENAME, (vault_keyset_json.strip() + "\n").encode("utf-8"))
            archive_bytes = zbuf.getvalue()

        if expected_inventory_sha256:
            with cfg._mutation_lock:
                cur_sha = canonical_inventory_sha256(cfg.connections, cfg.profiles)
            if cur_sha != expected_inventory_sha256:
                raise InvalidConfigurationError(
                    "Workspace inventory changed concurrently (CAS inventory_sha256 mismatch)"
                )

        if not _is_mock_obj(cfg):
            saved_owner = username or str(getattr(cfg, "_owner_username", "") or "")
            raw_ws = getattr(cfg, "_owner_workspace_dir", "") or getattr(cfg, "defaultdir", "")
            saved_ws = os.path.normpath(os.path.abspath(raw_ws)) if isinstance(raw_ws, str) and raw_ws.strip() else ""
            if saved_owner:
                cfg._owner_username = saved_owner
            if saved_ws:
                cfg._owner_workspace_dir = saved_ws
        else:
            saved_owner = ""
            saved_ws = ""

        sync_svc = SyncService(cfg)
        with tempfile.NamedTemporaryFile(suffix=".zip", delete=False) as tf:
            tf.write(archive_bytes)
            tmp_zip = tf.name
        try:
            ok = sync_svc.perform_restore(
                tmp_zip,
                restore_config=bool(restore_config),
                restore_nodes=bool(restore_nodes),
                restore_ai=bool(restore_ai),
                restore_mcp=bool(restore_mcp),
                allow_high_kdf_cost=bool(allow_high_kdf_cost),
                adopt_vault=bool(adopt_vault),
                passphrase=passphrase,
                recovery_key=recovery_key,
                interactive=False,
                _strip_host_local=bool(self._is_remote_user_workspace),
                _skip_sync_pending_lock=True,
                _allow_zk_server_commit=bool(self._is_remote_user_workspace),
            )
        finally:
            if not _is_mock_obj(cfg):
                if saved_owner:
                    cfg._owner_username = saved_owner
                if saved_ws:
                    cfg._owner_workspace_dir = saved_ws
            with suppress(OSError):
                os.unlink(tmp_zip)
        if not ok:
            raise InvalidConfigurationError("Failed to restore user backup bundle")
        if self._is_remote_user_workspace:
            with cfg._mutation_lock:
                changed = False
                for hk in ("sync_instance", "sync_retention"):
                    if hk in cfg.config:
                        cfg.config.pop(hk, None)
                        changed = True
                if changed:
                    cfg._saveconfig_unlocked(cfg.file, _raise_on_error=True)
        return {
            "status": "imported",
            "inventory_sha256": canonical_inventory_sha256(cfg.connections, cfg.profiles),
            "completion_merge_error": sync_svc.last_completion_merge_error,
        }

