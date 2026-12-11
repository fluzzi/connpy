import datetime
import math
import os
from copy import deepcopy
from typing import Any

from ..auth_token_store import _is_mock_obj
from ..secret_store import parse_unlock_ttl
from ..server_config import ALLOWED_CLIENT_TLS_KEYS, SERVER_ONLY_SETTING_KEYS
from .base import BaseService
from .exceptions import ConnpyError, InvalidConfigurationError

_UTC = datetime.timezone.utc  # noqa: UP017


class ConfigService(BaseService):
    """Business logic for general application settings and state configuration."""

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
        """Update a personal setting in config.yaml, rejecting server-daemon keys."""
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

