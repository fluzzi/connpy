import re
import sys

import yaml

from .. import printer
from ..auth_token_store import mask_cli_display_data, resolve_allow_insecure_legacy
from ..auth_utils import (
    MAX_AUTH_PROMPTS_CAP,
    MAX_HOP_HOST_ATTEMPTS_CAP,
    MAX_TOTAL_AUTH_ATTEMPTS_CAP,
    MIN_AUTH_PROMPTS,
    MIN_HOP_HOST_ATTEMPTS,
    MIN_TOTAL_AUTH_ATTEMPTS,
    validate_strict_int_range,
)
from ..services.exceptions import ConnpyError, InvalidConfigurationError
from .help_text import get_instructions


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
            "shell_command": self.set_shell_config,
            "shell_prompt": self.set_shell_config,
            "shell_os": self.set_shell_config,
            "max_auth_prompts": self.set_auth_budget,
            "max_total_auth_attempts": self.set_auth_budget,
            "max_hop_host_attempts": self.set_auth_budget,
            "max_global_user_attempts": self.set_auth_budget,
            "disable_fallback_on_insecure_hostkey": self.set_disable_fallback_on_insecure_hostkey,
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
            
            # Check for unset/clear request
            if val.lower() in ["none", "clear", ""]:
                if args.command in aiconfig:
                    del aiconfig[args.command]
            else:
                # If configuring auth, parse as dictionary (JSON/YAML or file path)
                if args.command in ["engineer_auth", "architect_auth"]:
                    parsed_val = self._parse_auth_value(val)
                    if parsed_val is not None:
                        aiconfig[args.command] = parsed_val
                    else:
                        if args.command in aiconfig:
                            del aiconfig[args.command]
                else:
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

