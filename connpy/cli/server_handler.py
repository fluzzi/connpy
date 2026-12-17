"""Local-only CLI handler for `connpy server` infrastructure & shared configuration."""

from __future__ import annotations

import datetime
import json
import os
import sys
from contextlib import suppress
from copy import deepcopy
from typing import Any

import yaml

from .. import printer
from ..auth_token_store import _is_mock_obj, mask_cli_display_data
from ..configfile import validate_sync_instance
from ..secret_store import (
    SERVER_MIGRATE_JOURNAL_FILENAME,
    SERVER_RESTART_REQUIRED_FILENAME,
    SERVER_RESTORE_JOURNAL_FILENAME,
    SERVER_SERVE_LOCK_FILENAME,
)
from ..server_config import (
    ALLOWED_SERVER_TLS_KEYS,
    ServerConfig,
    validate_mcp_server_credentials,
)
from ..services.exceptions import ConnpyError, InvalidConfigurationError
from ..services.sftp_service import (
    validate_grpc_max_workers,
    validate_sftp_config_section,
)

_UTC = datetime.timezone.utc  # noqa: UP017


def _parse_int_flag(raw: Any, *, name: str) -> int:
    if isinstance(raw, bool):
        raise InvalidConfigurationError(f"Invalid integer value {raw!r} for '{name}'")
    if type(raw) is int:
        return raw
    if isinstance(raw, str):
        s = raw.strip()
        if s and "_" not in s and s.isascii():
            with suppress(ValueError):
                return int(s, 10)
    raise InvalidConfigurationError(
        f"Invalid integer value {raw!r} for '{name}' (expected ASCII integer)"
    )


def _parse_bool_flag(raw: Any, *, name: str) -> bool:
    if isinstance(raw, bool):
        return raw
    s = str(raw).strip().lower()
    if s in ("true", "1", "yes", "on"):
        return True
    if s in ("false", "0", "no", "off"):
        return False
    raise InvalidConfigurationError(
        f"Invalid boolean value {raw!r} for '{name}' (expected true/false)"
    )


def _parse_kv_or_json_dict(raw: str, *, flag_name: str) -> dict[str, Any]:
    text = str(raw).strip()
    if not text:
        return {}
    if text.startswith("{"):
        try:
            loaded = json.loads(text)
        except ValueError as exc:
            raise InvalidConfigurationError(f"Invalid JSON for {flag_name}: {exc}") from exc
        if not isinstance(loaded, dict):
            raise InvalidConfigurationError(f"{flag_name} JSON payload must be an object")
        return loaded
    out: dict[str, Any] = {}
    for item in text.split(","):
        part = item.strip()
        if not part:
            continue
        if "=" not in part:
            raise InvalidConfigurationError(
                f"Invalid entry {part!r} for {flag_name}; expected JSON object or k=v pairs"
            )
        k, v = part.split("=", 1)
        out[k.strip()] = v.strip()
    return out


class ServerHandler:
    """CLI handler for `connpy server` commands (strictly local server-side only)."""

    def __init__(self, app: Any) -> None:
        self.app = app

    def _require_local_mode(self) -> str:
        services = getattr(self.app, "services", None)
        mode = getattr(services, "mode", "local") if services is not None else "local"
        deferred_err = getattr(self.app, "_deferred_remote_init_error", None)
        if mode == "remote" or deferred_err is not None:
            printer.error(
                "Server configuration commands are only available in local/server-side mode."
            )
            sys.exit(1)
        cfg = getattr(self.app, "config", None)
        if cfg is None or not getattr(cfg, "defaultdir", None):
            printer.error("Server root directory could not be resolved.")
            sys.exit(1)
        return str(cfg.defaultdir)

    def _load_mode_b_and_fp(self, server_root: str) -> tuple[bool, tuple[int, int, int, int] | None]:
        users_svc = getattr(getattr(self.app, "services", None), "users", None)
        if (
            users_svc is not None
            and not _is_mock_obj(users_svc)
            and callable(getattr(users_svc, "get_mode_b_status_and_fp", None))
        ):
            return users_svc.get_mode_b_status_and_fp(server_root)
        from ..services.user_service import UserService

        return UserService(server_root).get_mode_b_status_and_fp(server_root)

    def _open_server_config(self, server_root: str) -> tuple[ServerConfig, bool, tuple[int, int, int, int] | None]:
        has_mode_b, reg_fp = self._load_mode_b_and_fp(server_root)
        srv_cfg = ServerConfig(
            server_root,
            has_mode_b_at_root=has_mode_b,
            raise_on_error=True,
        )
        return srv_cfg, has_mode_b, reg_fp

    def dispatch(self, args: Any) -> Any:
        try:
            server_root = self._require_local_mode()
            sub = getattr(args, "server_action", None)

            if sub == "show":
                return self.show(
                    server_root,
                    json_output=bool(getattr(args, "json_output", False)),
                )
            if sub == "init-vault":
                return self.init_vault(
                    server_root,
                    enroll_keyring=bool(getattr(args, "enroll_keyring", False)),
                )
            if sub == "migrate":
                return self.migrate(server_root, args)
            if sub == "restore-recover":
                return self.restore_recover(server_root, args)
            if sub == "bind-sso":
                return self.bind_sso(server_root, args)
            if sub == "rename-legacy-user":
                return self.rename_legacy_user(server_root, args)

            has_updates = any(
                getattr(args, attr, None) not in (None, False, [])
                for attr in (
                    "require_auth",
                    "allow_remote_admin_backup",
                    "server_instance",
                    "grpc_max_workers",
                    "sftp_max_file_bytes",
                    "tls_cert",
                    "tls_key",
                    "tls_client_ca_cert",
                    "tls_require_client_cert",
                    "engineer_model",
                    "engineer_api_key",
                    "engineer_auth",
                    "architect_model",
                    "architect_api_key",
                    "architect_auth",
                    "trusted_commands",
                    "mcp_add",
                    "mcp_remove",
                    "clear_ai",
                )
            )
            if has_updates:
                return self.update_settings(server_root, args)

            # Default to show if user ran bare `connpy server`
            return self.show(
                server_root,
                json_output=bool(getattr(args, "json_output", False)),
            )
        except ConnpyError as exc:
            printer.error(str(exc))
            sys.exit(1)
        except Exception as exc:  # noqa: BLE001
            printer.error(f"Server command failed: {exc}")
            sys.exit(1)

    def show(self, server_root: str, *, json_output: bool = False) -> dict[str, Any]:
        srv_cfg, _, _ = self._open_server_config(server_root)
        masked = mask_cli_display_data(deepcopy(srv_cfg.config))
        quarantined_legacy: list[str] = []
        unlinked_sso: list[str] = []
        try:
            from ..services.user_service import UserService

            summary = UserService(server_root).get_sso_status_summary()
            quarantined_legacy = list(summary.get("quarantined_legacy_users", []))
            unlinked_sso = list(summary.get("unlinked_sso_users", []))
        except Exception as exc:  # noqa: BLE001
            printer.warning(f"Unable to read SSO user status summary: {exc}")

        sentinels = {
            "restore_journal": os.path.lexists(os.path.join(server_root, SERVER_RESTORE_JOURNAL_FILENAME)),
            "restart_required": os.path.lexists(os.path.join(server_root, SERVER_RESTART_REQUIRED_FILENAME)),
            "migrate_journal": os.path.lexists(os.path.join(server_root, SERVER_MIGRATE_JOURNAL_FILENAME)),
            "serve_lock": os.path.lexists(os.path.join(server_root, SERVER_SERVE_LOCK_FILENAME)),
        }
        sso_notes = [
            (
                "Strict TOFU requires boolean email_verified is True and exact issuer match; "
                "IdPs omitting email_verified or returning string 'true' (e.g., certain Azure AD / Cognito tenants) "
                "must bind accounts explicitly with: connpy server bind-sso <username> --provider <p> --sub <sub> [--iss <iss>]."
            ),
            (
                "Multi-tenant deployments enabling allow_legacy_tofu_binding should set per-provider allowed_domains."
            ),
        ]
        payload = {
            "state": srv_cfg.state,
            "server_yaml": srv_cfg.server_file,
            "shared_plugins_dir": srv_cfg.shared_plugins_dir,
            "effective_server_instance": srv_cfg.get_effective_server_instance(),
            "vault_v2_active": srv_cfg.is_v2_security_active(),
            "quarantined_legacy_users": quarantined_legacy,
            "unlinked_sso_users": unlinked_sso,
            "sentinels": sentinels,
            "sso_notes": sso_notes,
            "config": masked,
        }
        if json_output:
            printer.write_json_stdout(payload)
        else:
            printer.data("Server Configuration", yaml.dump(payload, sort_keys=False, default_flow_style=False))
            if quarantined_legacy:
                printer.warning(
                    "Quarantined legacy reserved users detected: "
                    + ", ".join(quarantined_legacy)
                    + ". Migrate with: connpy server rename-legacy-user <old_name> <new_name>"
                )
        return payload

    def restore_recover(self, server_root: str, args: Any) -> dict[str, Any]:
        resume = getattr(args, "resume", False) is True
        rollback = getattr(args, "rollback", False) is True
        if resume == rollback:
            raise InvalidConfigurationError(
                "Specify exactly one of '--resume' or '--rollback' for 'connpy server restore-recover'."
            )
        try:
            has_mode_b, _ = self._load_mode_b_and_fp(server_root)
        except Exception as exc:  # noqa: BLE001
            printer.warning(f"Proceeding with server recovery under degraded registry check: {exc}")
            has_mode_b = False
        srv_cfg = ServerConfig(
            server_root,
            has_mode_b_at_root=has_mode_b,
            raise_on_error=False,
            recovery_mode=True,
        )
        res = srv_cfg.recover_server_restore(resume=resume, rollback=rollback)
        printer.success(f"Server restore recovery ({res.get('status')}) completed.")
        return res

    def bind_sso(self, server_root: str, args: Any) -> dict[str, Any]:
        username = getattr(args, "username", None)
        provider = getattr(args, "provider", None)
        sub = getattr(args, "sub", None)
        iss = getattr(args, "iss", None)
        if not username or not provider or not sub:
            raise InvalidConfigurationError(
                "bind-sso requires <username>, --provider <provider>, and --sub <sub>."
            )
        from ..services.user_service import UserService

        usvc = UserService(server_root)
        entry = usvc.bind_sso(str(username), provider=str(provider), sub=str(sub), iss=iss)
        printer.success(f"Bound user '{username}' to SSO provider '{provider}' (sub='{sub}').")
        return {"username": username, "sso_binding": entry.get("sso_binding")}

    def rename_legacy_user(self, server_root: str, args: Any) -> dict[str, Any]:
        old_name = getattr(args, "old_name", None)
        new_name = getattr(args, "new_name", None)
        if not old_name or not new_name:
            raise InvalidConfigurationError(
                "rename-legacy-user requires <old_name> and <new_name>."
            )
        from ..services.user_service import UserService

        usvc = UserService(server_root)
        entry = usvc.rename_legacy_user(str(old_name), str(new_name))
        printer.success(f"Renamed quarantined legacy user '{old_name}' to '{new_name}'.")
        return {"old_name": old_name, "new_name": new_name, "user": entry}

    def init_vault(
        self,
        server_root: str,
        *,
        passphrase: str | None = None,
        enroll_keyring: bool = False,
        interactive: bool | None = None,
        passphrase_provider: Any = None,
    ) -> dict[str, Any]:
        srv_cfg, _, _ = self._open_server_config(server_root)
        eff_interactive = sys.stdin.isatty() if interactive is None else bool(interactive)
        res = srv_cfg.init_vault(
            passphrase=passphrase,
            interactive=eff_interactive,
            passphrase_provider=passphrase_provider,
            enroll_keyring=enroll_keyring,
        )
        if passphrase is None:
            printer.warning(f"SAVE SERVER RECOVERY KEY OFFLINE: {res['recovery_key']}")
        printer.success(f"Server vault initialized at '{srv_cfg.keybag_path}'.")
        return res

    def migrate(self, server_root: str, args: Any) -> dict[str, Any]:
        resume = getattr(args, "resume", False) is True
        rollback = getattr(args, "rollback", False) is True
        if resume and rollback:
            raise InvalidConfigurationError("Cannot combine --resume and --rollback.")

        has_mode_b, reg_fp = self._load_mode_b_and_fp(server_root)
        # Instantiate without triggering State C error on active journal before recovery handlers
        srv_cfg = ServerConfig(
            server_root,
            has_mode_b_at_root=has_mode_b,
            raise_on_error=False,
        )
        if rollback:
            res = srv_cfg.rollback_migration(source_configfile=self.app.config)
            if res.get("status") == "noop":
                printer.info(res["message"])
            else:
                printer.success("Server migration rolled back cleanly.")
            return res

        if resume:
            res = srv_cfg.resume_migration(
                registry_fp=reg_fp,
                source_configfile=self.app.config,
            )
            if res.get("status") == "noop":
                printer.info(res["message"])
            else:
                printer.success(f"Server migration resumed and completed at '{srv_cfg.server_file}'.")
            return res

        yes = getattr(args, "yes", False) is True
        if sys.stdin.isatty() and not yes:
            import inquirer

            ans = inquirer.prompt(
                [
                    inquirer.Confirm(
                        "confirm",
                        message=f"Migrate server configuration in '{server_root}' to server.yaml?",
                        default=True,
                    )
                ]
            )
            if not ans or not ans.get("confirm"):
                printer.info("Migration cancelled.")
                return {"status": "cancelled"}

        res = srv_cfg.migrate(
            has_mode_b_at_root=has_mode_b,
            registry_fp=reg_fp,
            include_shared_ai=getattr(args, "include_shared_ai", False) is True,
            include_shared_plugins=getattr(args, "include_shared_plugins", False) is True,
            enroll_keyring=getattr(args, "enroll_keyring", False) is True,
            interactive=sys.stdin.isatty() and not yes,
            source_configfile=self.app.config,
        )
        if res.get("already_migrated"):
            printer.info(res["message"])
        else:
            if res.get("recovery_key"):
                printer.warning(f"SAVE SERVER RECOVERY KEY OFFLINE: {res['recovery_key']}")
            printer.success(f"Server configuration migrated cleanly to '{srv_cfg.server_file}'.")
        return res

    def update_settings(self, server_root: str, args: Any) -> dict[str, Any]:
        srv_cfg, _, _ = self._open_server_config(server_root)
        raw_updates = {
            "require_auth": getattr(args, "require_auth", None),
            "allow_remote_admin_backup": getattr(args, "allow_remote_admin_backup", None),
            "server_instance": getattr(args, "server_instance", None),
            "cert": getattr(args, "tls_cert", None),
            "key": getattr(args, "tls_key", None),
            "client_ca_cert": getattr(args, "tls_client_ca_cert", None),
            "require_client_cert": getattr(args, "tls_require_client_cert", None),
        }
        raw_gmw = getattr(args, "grpc_max_workers", None)
        raw_sftp_max = getattr(args, "sftp_max_file_bytes", None)
        gmw_val: int | None = (
            validate_grpc_max_workers(
                _parse_int_flag(raw_gmw, name="grpc_max_workers"),
                error_cls=InvalidConfigurationError,
            )
            if raw_gmw is not None
            else None
        )
        sftp_max_val: int | None = (
            validate_sftp_config_section(
                {"max_file_size_bytes": _parse_int_flag(raw_sftp_max, name="sftp_max_file_bytes")},
                error_cls=InvalidConfigurationError,
            )["max_file_size_bytes"]
            if raw_sftp_max is not None
            else None
        )

        eng_model = getattr(args, "engineer_model", None)
        eng_key = getattr(args, "engineer_api_key", None)
        eng_auth = getattr(args, "engineer_auth", None)
        arch_model = getattr(args, "architect_model", None)
        arch_key = getattr(args, "architect_api_key", None)
        arch_auth = getattr(args, "architect_auth", None)
        trusted_cmds = getattr(args, "trusted_commands", None)
        mcp_add = getattr(args, "mcp_add", None)
        mcp_remove = getattr(args, "mcp_remove", None)
        clear_ai = getattr(args, "clear_ai", False) is True

        has_secrets = bool(eng_key or eng_auth or arch_key or arch_auth or mcp_add)

        def _mutator(doc: dict[str, Any], _store: Any) -> dict[str, Any]:
            if raw_updates["require_auth"] is not None:
                doc["require_auth"] = _parse_bool_flag(raw_updates["require_auth"], name="require_auth")
            if raw_updates["allow_remote_admin_backup"] is not None:
                doc["allow_remote_admin_backup"] = _parse_bool_flag(
                    raw_updates["allow_remote_admin_backup"],
                    name="allow_remote_admin_backup",
                )
            if raw_updates["server_instance"] is not None:
                doc["server_instance"] = validate_sync_instance(raw_updates["server_instance"])
            if gmw_val is not None:
                doc["grpc_max_workers"] = gmw_val
            if sftp_max_val is not None:
                sftp_sec = dict(doc["sftp"]) if isinstance(doc.get("sftp"), dict) else {}
                sftp_sec["max_file_size_bytes"] = sftp_max_val
                doc["sftp"] = sftp_sec

            tls_sec = doc.setdefault("tls", {})
            if not isinstance(tls_sec, dict):
                tls_sec = {}
                doc["tls"] = tls_sec
            for tls_k in ALLOWED_SERVER_TLS_KEYS:
                val = raw_updates.get(tls_k)
                if val is None:
                    continue
                if tls_k == "require_client_cert":
                    tls_sec[tls_k] = _parse_bool_flag(val, name="tls.require_client_cert")
                else:
                    tls_sec[tls_k] = str(val)

            if clear_ai:
                doc.pop("ai", None)
            elif any(
                x is not None
                for x in (
                    eng_model,
                    eng_key,
                    eng_auth,
                    arch_model,
                    arch_key,
                    arch_auth,
                    trusted_cmds,
                    mcp_add,
                    mcp_remove,
                )
            ):
                ai_sec = doc.setdefault("ai", {})
                if not isinstance(ai_sec, dict):
                    ai_sec = {}
                    doc["ai"] = ai_sec
                if eng_model is not None:
                    ai_sec["engineer_model"] = str(eng_model)
                if eng_key is not None:
                    ai_sec["engineer_api_key"] = str(eng_key)
                if eng_auth is not None:
                    ai_sec["engineer_auth"] = _parse_kv_or_json_dict(eng_auth, flag_name="--engineer-auth")
                if arch_model is not None:
                    ai_sec["architect_model"] = str(arch_model)
                if arch_key is not None:
                    ai_sec["architect_api_key"] = str(arch_key)
                if arch_auth is not None:
                    ai_sec["architect_auth"] = _parse_kv_or_json_dict(arch_auth, flag_name="--architect-auth")
                if trusted_cmds is not None:
                    if isinstance(trusted_cmds, (list, tuple)):
                        ai_sec["trusted_commands"] = [str(c).strip() for c in trusted_cmds if str(c).strip()]
                    else:
                        ai_sec["trusted_commands"] = [
                            c.strip() for c in str(trusted_cmds).split(",") if c.strip()
                        ]
                if mcp_remove is not None:
                    mcp_servers = ai_sec.get("mcp_servers")
                    if isinstance(mcp_servers, dict):
                        mcp_servers.pop(str(mcp_remove), None)
                if mcp_add is not None:
                    if not isinstance(mcp_add, (list, tuple)) or len(mcp_add) < 2:
                        raise InvalidConfigurationError(
                            "--mcp-add requires NAME and URL_OR_JSON"
                        )
                    srv_name = str(mcp_add[0]).strip()
                    spec_raw = " ".join(str(x) for x in mcp_add[1:]).strip()
                    if spec_raw.startswith("{"):
                        srv_entry = _parse_kv_or_json_dict(spec_raw, flag_name="--mcp-add")
                    else:
                        srv_entry = {"url": spec_raw, "enabled": True}
                    validate_mcp_server_credentials(srv_name, srv_entry, require_v2=False)
                    mcp_servers = ai_sec.setdefault("mcp_servers", {})
                    if isinstance(mcp_servers, dict):
                        mcp_servers[srv_name] = srv_entry
            return doc

        saved = srv_cfg.mutate(
            _mutator,
            unlock_vault=has_secrets,
            interactive=sys.stdin.isatty(),
        )
        printer.success(f"Server configuration saved to '{srv_cfg.server_file}'.")
        return saved
