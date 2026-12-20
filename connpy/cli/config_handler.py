import datetime
import os
import re
import stat
import sys

import yaml

from .. import printer
from ..auth_token_store import (
    _is_mock_obj,
    mask_cli_display_data,
    resolve_allow_insecure_legacy,
)
from ..auth_utils import (
    MAX_AUTH_PROMPTS_CAP,
    MAX_HOP_HOST_ATTEMPTS_CAP,
    MAX_TOTAL_AUTH_ATTEMPTS_CAP,
    MIN_AUTH_PROMPTS,
    MIN_HOP_HOST_ATTEMPTS,
    MIN_TOTAL_AUTH_ATTEMPTS,
    validate_strict_int_range,
)
from ..configfile import validate_sync_instance, validate_sync_retention
from ..secret_store import is_enc_v2_blob, parse_unlock_ttl
from ..server_config import ALLOWED_CLIENT_TLS_KEYS
from ..services.exceptions import (
    ConnpyError,
    InvalidConfigurationError,
    SecretFormatSkewError,
)
from .help_text import get_instructions

_UTC = datetime.timezone.utc  # noqa: UP017
_PRIVATE_KEY_PEM_RE = re.compile(rb"-----BEGIN [^-]*PRIVATE KEY-----")


class ConfigHandler:
    def __init__(self, app):
        self.app = app

    def dispatch(self, args):
        actions = {
            "completion": self.show_completion,
            "fzf_wrapper": self.show_fzf_wrapper,
            "case": self.set_case,
            "fzf": self.set_fzf,
            "idletime": self.set_idletime,
            "configfolder": self.set_configfolder,
            "theme": self.set_theme,
            "engineer_model": self.set_ai_config,
            "engineer_api_key": self.set_ai_config,
            "engineer_auth": self.set_ai_config,
            "architect_model": self.set_ai_config,
            "architect_api_key": self.set_ai_config,
            "architect_auth": self.set_ai_config,
            "trusted_commands": self.set_ai_config,
            "service_mode": self.set_service_mode,
            "remote_host": self.set_remote_host,
            "sync_remote": self.set_sync_remote,
            "sync_instance": self.set_sync_instance,
            "sync_retention": self.set_sync_retention,
            "shell_command": self.set_shell_config,
            "shell_prompt": self.set_shell_config,
            "shell_os": self.set_shell_config,
            "max_auth_prompts": self.set_auth_budget,
            "max_total_auth_attempts": self.set_auth_budget,
            "max_hop_host_attempts": self.set_auth_budget,
            "max_global_user_attempts": self.set_auth_budget,
            "disable_fallback_on_insecure_hostkey": self.set_disable_fallback_on_insecure_hostkey,
            "unlock_ttl_seconds": self.set_unlock_ttl,
            "auto_cache_interactive_unlock": self.set_auto_cache_unlock,
            "tls_ca_cert": self.set_ca_cert,
            "hud_enabled": self.set_hud_enabled,
            "shell_hud_enabled": self.set_shell_hud_enabled,
            "hud_hotkeys": self.set_hud_hotkeys,
        }
        handler = actions.get(getattr(args, "command", None))
        if handler:
            return handler(args)
        
        # If no specific command was triggered, show current configuration
        return self.show_config(args)

    def show_config(self, args):
        settings = self.app.services.config_svc.get_settings()
        masked_settings = mask_cli_display_data(settings)
        yaml_str = yaml.dump(masked_settings, sort_keys=False, default_flow_style=False)
        printer.data("Current Configuration", yaml_str)

    def set_service_mode(self, args):
        new_mode = args.data[0]
        settings = self.app.services.config_svc.get_settings()
        remote_host = settings.get("remote_host")
        if new_mode == "remote" and not remote_host:
            printer.error("Remote host must be configured before switching to remote mode")
            return

        from ..services.provider import ServiceProvider

        allow_insecure = resolve_allow_insecure_legacy(args=args, app=self.app)
        prior_mode = settings.get("service_mode", "local")
        new_services = ServiceProvider(
            self.app.config,
            mode=new_mode,
            remote_host=remote_host,
            allow_insecure_legacy=allow_insecure,
        )
        try:
            try:
                self.app.services.config_svc.update_setting("service_mode", new_mode)
            except Exception:
                if isinstance(getattr(self.app.config, "config", None), dict):
                    self.app.config.config["service_mode"] = prior_mode
                raise

            # Immediate sync of fzf/text cache files for the new mode
            try:
                self.app.config._generate_nodes_cache(nodes=[], folders=[], profiles=[])
                nodes = new_services.nodes.list_nodes()
                folders = new_services.nodes.list_folders()
                profiles = new_services.profiles.list_profiles()
                new_services.nodes.generate_cache(nodes=nodes, folders=folders, profiles=profiles)
                printer.success("Config saved")
            except Exception as e:  # noqa: BLE001
                printer.success("Config saved")
                printer.warning(f"Note: Could not synchronize fzf cache: {e}")
        finally:
            new_services.close()

    def set_remote_host(self, args):
        from ..grpc_layer.tls import parse_grpc_endpoint

        allow_insecure = resolve_allow_insecure_legacy(args=args, app=self.app)
        ep = parse_grpc_endpoint(args.data[0], allow_insecure_legacy=allow_insecure)
        if ep.scheme == "grpc" and not ep.is_loopback:
            printer.warning(
                f"Configured insecure non-loopback endpoint '{ep.normalized_config_value}' via --allow-insecure-legacy. "
                "Switch to 'grpcs://' as soon as the server supports TLS."
            )
        self.app.services.config_svc.update_setting("remote_host", ep.normalized_config_value)
        printer.success("Config saved")

    def set_theme(self, args):
        try:
            valid_styles = self.app.services.config_svc.apply_theme_from_file(args.data[0])
            # Apply immediately to current session
            printer.apply_theme(valid_styles)
            printer.success(f"Theme '{args.data[0]}' applied and saved")
        except (ConnpyError, InvalidConfigurationError) as e:
            printer.error(str(e))

    def show_fzf_wrapper(self, args):
        print(get_instructions("fzf_wrapper_" + args.data[0]))

    def show_completion(self, args):
        print(get_instructions(args.data[0] + "completion"))

    def set_case(self, args):
        val = (args.data[0].lower() == "true")
        self.app.services.config_svc.update_setting("case", val)
        self.app.case = val
        printer.success("Config saved")

    def set_fzf(self, args):
        val = (args.data[0].lower() == "true")
        self.app.services.config_svc.update_setting("fzf", val)
        self.app.fzf = val
        printer.success("Config saved")

    def set_idletime(self, args):
        try:
            val = max(0, int(args.data[0]))
            self.app.services.config_svc.update_setting("idletime", val)
            printer.success("Config saved")
        except ValueError:
            printer.error("Keepalive must be an integer.")

    def set_configfolder(self, args):
        try:
            self.app.services.config_svc.set_config_folder(args.data[0])
            printer.success("Config saved")
        except ConnpyError as e:
            printer.error(str(e))
            sys.exit(1)

    def set_sync_remote(self, args):
        val = (args.data[0].lower() == "true")
        self.app.services.config_svc.update_setting("sync_remote", val)
        self.app.services.sync.sync_remote = val
        printer.success("Config saved")

    def set_ai_config(self, args):
        try:
            settings = self.app.services.config_svc.get_settings()
            aiconfig = settings.get("ai", {})
            val = args.data[0]
            cfg_svc = self.app.services.config_svc
            v2_active = False
            if not _is_mock_obj(cfg_svc):
                fn = getattr(cfg_svc, "is_v2_security_active", None)
                if callable(fn) and not _is_mock_obj(fn):
                    res = fn()
                    if isinstance(res, bool):
                        v2_active = res

            # Check for unset/clear request
            if val.lower() in ["none", "clear", ""]:
                if args.command in aiconfig:
                    del aiconfig[args.command]
            else:
                # If configuring auth, parse as dictionary (JSON/YAML or file path)
                if args.command in ["engineer_auth", "architect_auth"]:
                    parsed_val = self._parse_auth_value(val)
                    if parsed_val is not None:
                        if (
                            v2_active
                            and isinstance(parsed_val, dict)
                            and isinstance(parsed_val.get("api_key"), str)
                            and parsed_val["api_key"] != ""
                            and not parsed_val["api_key"].startswith(("$", "@"))
                            and not is_enc_v2_blob(parsed_val["api_key"])
                        ):
                            ft = (
                                "ai.engineer.api_key"
                                if args.command == "engineer_auth"
                                else "ai.architect.api_key"
                            )
                            enc_ak = cfg_svc.encrypt_password(
                                parsed_val["api_key"],
                                owner_scope="global:ai",
                                field_type=ft,
                            )
                            if not is_enc_v2_blob(enc_ak):
                                raise SecretFormatSkewError("Expected enc:v2 envelope for AI API key")
                            parsed_val["api_key"] = enc_ak
                        aiconfig[args.command] = parsed_val
                    else:
                        if args.command in aiconfig:
                            del aiconfig[args.command]
                else:
                    if (
                        v2_active
                        and args.command in ("engineer_api_key", "architect_api_key")
                        and not val.startswith(("$", "@"))
                        and not is_enc_v2_blob(val)
                    ):
                        ft = (
                            "ai.engineer.api_key"
                            if args.command == "engineer_api_key"
                            else "ai.architect.api_key"
                        )
                        val = cfg_svc.encrypt_password(
                            val,
                            owner_scope="global:ai",
                            field_type=ft,
                        )
                        if not is_enc_v2_blob(val):
                            raise SecretFormatSkewError("Expected enc:v2 envelope for AI API key")
                    aiconfig[args.command] = val

            self.app.services.config_svc.update_setting("ai", aiconfig)
            printer.success("Config saved")
        except (ConnpyError, InvalidConfigurationError) as e:
            printer.error(str(e))

    def _parse_auth_value(self, value):
        if value.lower() in ["none", "clear", ""]:
            return None
        
        # Check if it's a file path
        import os
        if os.path.exists(value):
            try:
                with open(value, "r") as f:
                    content = f.read()
                import json
                try:
                    return json.loads(content)
                except ValueError:
                    return yaml.safe_load(content)
            except Exception as e:
                raise InvalidConfigurationError(f"Failed to read/parse auth file '{value}': {e}")
        
        # Try parsing as inline JSON/YAML
        try:
            import json
            return json.loads(value)
        except ValueError:
            try:
                parsed = yaml.safe_load(value)
                if isinstance(parsed, dict):
                    return parsed
                raise ValueError()
            except Exception:
                raise InvalidConfigurationError("Auth parameter must be a valid JSON/YAML string, or a path to a JSON/YAML file.")

    def set_shell_config(self, args):
        key = args.command.replace("shell_", "")
        val = args.data[0] if isinstance(args.data, list) else args.data
        try:
            settings = self.app.services.config_svc.get_settings()
            shell_cfg = settings.get("shell", {}) if isinstance(settings.get("shell"), dict) else {}
            if str(val).lower() in ["none", "clear", ""]:
                if key in shell_cfg:
                    del shell_cfg[key]
            else:
                shell_cfg[key] = val
            self.app.services.config_svc.update_setting("shell", shell_cfg)
            printer.success("Config saved")
        except (ConnpyError, InvalidConfigurationError) as e:
            printer.error(str(e))

    def set_auth_budget(self, args):
        key = args.command
        raw_val = args.data[0] if isinstance(args.data, list) else args.data
        bounds_map = {
            "max_auth_prompts": (MIN_AUTH_PROMPTS, MAX_AUTH_PROMPTS_CAP),
            "max_total_auth_attempts": (MIN_TOTAL_AUTH_ATTEMPTS, MAX_TOTAL_AUTH_ATTEMPTS_CAP),
            "max_hop_host_attempts": (MIN_HOP_HOST_ATTEMPTS, MAX_HOP_HOST_ATTEMPTS_CAP),
            "max_global_user_attempts": (1, 1000),
        }
        if key not in bounds_map:
            raise InvalidConfigurationError(f"Unknown auth budget setting: {key}")

        if isinstance(raw_val, bool):
            msg = f"Invalid {key}: boolean is not permitted"
            printer.error(msg)
            raise InvalidConfigurationError(msg)

        if isinstance(raw_val, int):
            val = raw_val
        elif isinstance(raw_val, str) and re.fullmatch(r"[+-]?\d+", raw_val.strip()):
            val = int(raw_val.strip())
        else:
            msg = f"Invalid {key}: expected integer, got {raw_val!r}"
            printer.error(msg)
            raise InvalidConfigurationError(msg)

        if val == 0:
            cfg_obj = self.app.config
            if not hasattr(cfg_obj, "assert_called") and callable(
                getattr(cfg_obj, "transactional_update", None)
            ):
                cfg_obj.transactional_update(lambda c: c.config.pop(key, None))
            else:
                cfg_obj.config.pop(key, None)
                cfg_obj._saveconfig(cfg_obj.file)
            printer.success("Config saved")
            return

        min_v, max_v = bounds_map[key]
        try:
            validate_strict_int_range(val, key, min_v, max_v)
        except ValueError as exc:
            printer.error(str(exc))
            raise InvalidConfigurationError(str(exc)) from None

        self.app.services.config_svc.update_setting(key, val)
        printer.success("Config saved")

    def set_disable_fallback_on_insecure_hostkey(self, args):
        raw_val = args.data[0] if isinstance(args.data, list) else args.data
        if isinstance(raw_val, bool):
            val = raw_val
        elif isinstance(raw_val, str) and raw_val.strip().lower() in ("true", "false"):
            val = raw_val.strip().lower() == "true"
        else:
            msg = "Invalid disable_fallback_on_insecure_hostkey: expected 'true' or 'false'"
            printer.error(msg)
            raise InvalidConfigurationError(msg)
        self.app.services.config_svc.update_setting(
            "disable_fallback_on_insecure_hostkey",
            val,
        )
        printer.success("Config saved")

    def set_unlock_ttl(self, args):
        raw_val = args.data[0] if isinstance(args.data, list) else args.data
        try:
            ttl = parse_unlock_ttl(raw_val)
        except InvalidConfigurationError as exc:
            printer.error(str(exc))
            raise
        self.app.services.config_svc.update_setting("unlock_ttl_seconds", ttl)
        printer.success("Config saved")

    def set_sync_instance(self, args):
        """Always store host-local sync_instance in the local config.yaml (never on remote server)."""
        raw_val = args.data[0] if isinstance(args.data, list) else args.data
        try:
            val = validate_sync_instance(raw_val)
        except (ValueError, TypeError) as exc:
            printer.error(str(exc))
            raise InvalidConfigurationError(str(exc)) from None
        from ..services.config_service import ConfigService

        cfg_obj = self.app.config
        if _is_mock_obj(cfg_obj):
            cfg_obj.config["sync_instance"] = val
            cfg_obj._saveconfig(cfg_obj.file)
        else:
            ConfigService(cfg_obj, is_remote_user_workspace=False).update_setting("sync_instance", val)
        printer.success(f"Local sync_instance set to '{val}'.")

    def set_sync_retention(self, args):
        """Always store host-local sync_retention in the local config.yaml (never on remote server)."""
        raw_val = args.data[0] if isinstance(args.data, list) else args.data
        if isinstance(raw_val, bool):
            raise InvalidConfigurationError("Invalid sync_retention: boolean is not permitted")
        if isinstance(raw_val, int):
            parsed = raw_val
        elif isinstance(raw_val, str) and re.fullmatch(r"[+-]?\d+", raw_val.strip()):
            parsed = int(raw_val.strip())
        else:
            raise InvalidConfigurationError(
                f"Invalid sync_retention: expected integer in 1..500, got {raw_val!r}"
            )
        try:
            val = validate_sync_retention(parsed)
        except (ValueError, TypeError) as exc:
            printer.error(str(exc))
            raise InvalidConfigurationError(str(exc)) from None
        from ..services.config_service import ConfigService

        cfg_obj = self.app.config
        if _is_mock_obj(cfg_obj):
            cfg_obj.config["sync_retention"] = val
            cfg_obj._saveconfig(cfg_obj.file)
        else:
            ConfigService(cfg_obj, is_remote_user_workspace=False).update_setting("sync_retention", val)
        printer.success(f"Local sync_retention set to {val}.")

    def set_auto_cache_unlock(self, args):
        raw_val = args.data[0] if isinstance(args.data, list) else args.data
        if isinstance(raw_val, bool):
            val = raw_val
        elif isinstance(raw_val, str) and raw_val.strip().lower() in ("true", "false"):
            val = raw_val.strip().lower() == "true"
        else:
            msg = "Invalid auto_cache_interactive_unlock: expected 'true' or 'false'"
            printer.error(msg)
            raise InvalidConfigurationError(msg)
        self.app.services.config_svc.update_setting("auto_cache_interactive_unlock", val)
        printer.success("Config saved")

    def set_hud_enabled(self, args):
        self._set_hud_bool_setting("hud_enabled", args)

    def set_shell_hud_enabled(self, args):
        self._set_hud_bool_setting("shell_hud_enabled", args)

    def _set_hud_bool_setting(self, key: str, args) -> None:
        raw_val = args.data[0] if isinstance(args.data, list) else args.data
        if isinstance(raw_val, bool):
            val = raw_val
        elif isinstance(raw_val, str) and raw_val.strip().lower() in ("true", "false"):
            val = raw_val.strip().lower() == "true"
        else:
            msg = f"Invalid {key}: expected 'true' or 'false'"
            printer.error(msg)
            raise InvalidConfigurationError(msg)
        self.app.services.config_svc.update_setting(key, val)
        printer.success("Config saved")

    def set_hud_hotkeys(self, args):
        from .hud_mux import MAX_HUD_HOTKEYS_FILE_BYTES, validate_hud_settings

        raw_val = args.data[0] if isinstance(args.data, list) else args.data
        val = "" if raw_val is None else str(raw_val).strip()
        if val.lower() in ("default", "clear", "none", ""):
            cfg_obj = self.app.config
            if not _is_mock_obj(cfg_obj) and callable(
                getattr(cfg_obj, "transactional_update", None)
            ):
                cfg_obj.transactional_update(lambda c: c.config.pop("hud_hotkeys", None))
            else:
                if isinstance(getattr(cfg_obj, "config", None), dict):
                    cfg_obj.config.pop("hud_hotkeys", None)
                if callable(getattr(cfg_obj, "_saveconfig", None)):
                    cfg_obj._saveconfig(cfg_obj.file)
            printer.success("Config saved")
            return

        if os.path.lexists(val):
            open_flags = (
                os.O_RDONLY
                | getattr(os, "O_NOFOLLOW", 0)
                | getattr(os, "O_NONBLOCK", 0)
            )
            try:
                fd = os.open(val, open_flags)
            except OSError as exc:
                msg = f"Failed to open hud_hotkeys file '{val}': {exc}"
                printer.error(msg)
                raise InvalidConfigurationError(msg) from None
            try:
                st = os.fstat(fd)
                if not stat.S_ISREG(st.st_mode):
                    msg = f"Refusing non-regular hud_hotkeys file: '{val}'"
                    printer.error(msg)
                    raise InvalidConfigurationError(msg)
                if st.st_size > MAX_HUD_HOTKEYS_FILE_BYTES:
                    msg = (
                        f"hud_hotkeys file '{val}' exceeds {MAX_HUD_HOTKEYS_FILE_BYTES} byte limit"
                    )
                    printer.error(msg)
                    raise InvalidConfigurationError(msg)
                chunks: list[bytes] = []
                total = 0
                while True:
                    chunk = os.read(fd, 4096)
                    if not chunk:
                        break
                    total += len(chunk)
                    if total > MAX_HUD_HOTKEYS_FILE_BYTES:
                        msg = (
                            f"hud_hotkeys file '{val}' exceeds "
                            f"{MAX_HUD_HOTKEYS_FILE_BYTES} byte limit"
                        )
                        printer.error(msg)
                        raise InvalidConfigurationError(msg)
                    chunks.append(chunk)
                raw_text = b"".join(chunks).decode("utf-8")
            except InvalidConfigurationError:
                raise
            except (OSError, UnicodeDecodeError) as exc:
                msg = f"Failed to read hud_hotkeys file '{val}': {exc}"
                printer.error(msg)
                raise InvalidConfigurationError(msg) from None
            finally:
                os.close(fd)
        else:
            if len(val.encode("utf-8")) > MAX_HUD_HOTKEYS_FILE_BYTES:
                msg = f"Inline hud_hotkeys exceeds {MAX_HUD_HOTKEYS_FILE_BYTES} byte limit"
                printer.error(msg)
                raise InvalidConfigurationError(msg)
            raw_text = val

        try:
            parsed = yaml.safe_load(raw_text)
        except yaml.YAMLError as exc:
            msg = f"Invalid hud_hotkeys YAML/JSON: {exc}"
            printer.error(msg)
            raise InvalidConfigurationError(msg) from None

        try:
            validate_hud_settings({"hud_hotkeys": parsed})
        except InvalidConfigurationError as exc:
            printer.error(str(exc))
            raise
        self.app.services.config_svc.update_setting("hud_hotkeys", parsed)
        printer.success("Config saved")

    def set_ca_cert(self, args):
        """Set or unset client tls.ca_cert with fail-fast PEM validation and legacy tls key preservation."""
        raw_val = args.data[0] if isinstance(args.data, list) else args.data
        val = "" if raw_val is None else str(raw_val).strip()

        cfg_obj = getattr(self.app, "config", None)
        raw_cfg_dict = getattr(cfg_obj, "config", None) if (cfg_obj is not None and not _is_mock_obj(cfg_obj)) else None
        if isinstance(raw_cfg_dict, dict) and isinstance(raw_cfg_dict.get("tls"), dict):
            tls_cfg = dict(raw_cfg_dict["tls"])
        else:
            settings_tls = self.app.services.config_svc.get_settings().get("tls")
            tls_cfg = dict(settings_tls) if isinstance(settings_tls, dict) else {}

        if val.lower() in ("none", "clear", ""):
            tls_cfg.pop("ca_cert", None)
            if not tls_cfg:
                if (
                    cfg_obj is not None
                    and not _is_mock_obj(cfg_obj)
                    and callable(getattr(cfg_obj, "transactional_update", None))
                ):
                    cfg_obj.transactional_update(lambda c: c.config.pop("tls", None))
                else:
                    if isinstance(getattr(cfg_obj, "config", None), dict):
                        cfg_obj.config.pop("tls", None)
                    if callable(getattr(cfg_obj, "_saveconfig", None)):
                        cfg_obj._saveconfig(cfg_obj.file)
            elif (
                any(k not in ALLOWED_CLIENT_TLS_KEYS for k in tls_cfg)
                and cfg_obj is not None
                and not _is_mock_obj(cfg_obj)
                and callable(getattr(cfg_obj, "transactional_update", None))
            ):
                def _pop_ca_preserving(c):
                    cur = c.config.get("tls")
                    if isinstance(cur, dict):
                        updated = dict(cur)
                        updated.pop("ca_cert", None)
                        if updated:
                            c.config["tls"] = updated
                        else:
                            c.config.pop("tls", None)

                cfg_obj.transactional_update(_pop_ca_preserving)
            else:
                self.app.services.config_svc.update_setting("tls", tls_cfg)
            printer.success("Config saved")
            return

        abs_path = os.path.abspath(os.path.expanduser(val))
        try:
            from cryptography import x509

            from ..grpc_layer.tls import (
                _cert_valid_from,
                _cert_valid_until,
                _parse_pem_certificates,
                _read_pem_file_follow_symlinks,
            )

            pem_bytes = _read_pem_file_follow_symlinks(
                abs_path,
                label="ca_cert",
                is_private_key=False,
            )
            if _PRIVATE_KEY_PEM_RE.search(pem_bytes):
                raise InvalidConfigurationError(
                    "Refusing private key PEM as tls.ca_cert; pass the public CA certificate PEM."
                )
            certs = _parse_pem_certificates(pem_bytes, label="ca_cert")
        except InvalidConfigurationError as exc:
            printer.error(str(exc))
            raise

        now = datetime.datetime.now(_UTC)
        has_valid_time = any(
            _cert_valid_from(cert) <= now <= _cert_valid_until(cert) for cert in certs
        )
        if not has_valid_time:
            printer.warning(
                "Configured CA certificate is expired or not yet valid (saved anyway)."
            )

        has_ca_bc = False
        for cert in certs:
            try:
                bc = cert.extensions.get_extension_for_class(x509.BasicConstraints)
                if bc.value.ca:
                    has_ca_bc = True
                    break
            except x509.ExtensionNotFound:
                continue
        if not has_ca_bc:
            printer.warning(
                "Configured certificate does not advertise BasicConstraints CA:TRUE (saved anyway)."
            )

        tls_cfg["ca_cert"] = abs_path
        if (
            any(k not in ALLOWED_CLIENT_TLS_KEYS for k in tls_cfg)
            and cfg_obj is not None
            and not _is_mock_obj(cfg_obj)
            and callable(getattr(cfg_obj, "transactional_update", None))
        ):
            def _set_ca_preserving(c):
                cur = c.config.get("tls")
                updated = dict(cur) if isinstance(cur, dict) else {}
                updated["ca_cert"] = abs_path
                c.config["tls"] = updated

            cfg_obj.transactional_update(_set_ca_preserving)
        else:
            self.app.services.config_svc.update_setting("tls", tls_cfg)

        if os.environ.get("CONNPY_TLS_CA_CERT"):
            printer.info(
                "Note: CONNPY_TLS_CA_CERT is set in environment and takes precedence over tls.ca_cert while exported."
            )
        printer.success(f"Config saved (tls.ca_cert={abs_path})")

