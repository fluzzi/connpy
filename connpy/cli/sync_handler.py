import datetime
import inspect
import os

import yaml
from rich.markup import escape

from .. import printer
from ..auth_token_store import _is_mock_obj
from ..auth_utils import sanitize_log_message
from ..secret_store import SyncPendingLock, _read_pending_marker_raw
from ..services.exceptions import (
    InvalidConfigurationError,
    KeybagIntegrityError,
    VaultLockBusyError,
)

_UTC = datetime.timezone.utc  # noqa: UP017

class SyncHandler:
    def __init__(self, app):
        self.app = app

    def dispatch(self, args):
        action = getattr(args, "action", None)
        clear_pending = bool(getattr(args, "clear_pending", False))
        if clear_pending and action not in (None, "status", "clear_pending"):
            sync_parser = getattr(self.app, "sync_parser", None)
            msg = f"Cannot combine --clear-pending with --{action}"
            if sync_parser is not None and callable(getattr(sync_parser, "error", None)):
                sync_parser.error(msg)
            raise InvalidConfigurationError(msg)
        if clear_pending and action in (None, "status", "clear_pending"):
            self.clear_pending(args)
            if action != "status":
                return None

        actions = {
            "login": self.login,
            "logout": self.logout,
            "status": self.status,
            "list": self.list_backups,
            "once": self.once,
            "restore": self.restore,
            "start": self.start,
            "stop": self.stop,
            "clear_pending": self.clear_pending,
        }
        handler = actions.get(action)
        if handler:
            return handler(args)

        return self.status(args)

    def clear_pending(self, args):
        del args
        removed = self.app.services.sync.clear_pending_sync_marker()
        if removed:
            printer.success("Cleared .sync.pending marker.")
        else:
            printer.info("No .sync.pending marker present.")
        return removed

    def login(self, args):
        self.app.services.sync.login()

    def logout(self, args):
        self.app.services.sync.logout()

    def status(self, args):
        del args
        sync_svc = self.app.services.sync
        status = sync_svc.check_login_status()
        enabled = sync_svc.sync_enabled
        remote = sync_svc.sync_remote
        svc_mode = getattr(self.app.services, "mode", "local")

        printer.info(f"Login Status: {status}")
        printer.info(f"Auto-Sync: {'Enabled' if enabled else 'Disabled'}")
        printer.info(f"Sync Remote Nodes: {'Yes' if remote else 'No'}")
        if remote and svc_mode == "remote":
            printer.warning(
                "Remote Auto-Sync: Inactive until SPEC-22 (remote enc:v2 keyset differs from "
                "local keybag; intentional fail-closed protection, not a transient failure)."
            )

        cfg_obj = getattr(self.app, "config", None)
        config_dir = getattr(cfg_obj, "defaultdir", None) if cfg_obj is not None else None
        if isinstance(config_dir, str) and not _is_mock_obj(cfg_obj) and os.path.isdir(config_dir):
            try:
                with SyncPendingLock(config_dir, non_blocking=True):
                    tok, obj = _read_pending_marker_raw(config_dir)
            except (VaultLockBusyError, KeybagIntegrityError, OSError) as exc:
                printer.warning(f"Pending Sync Marker: Unavailable ({exc})")
                return
            if tok is None:
                printer.info("Pending Sync Marker: None")
            elif tok == "present_malformed":
                printer.warning(
                    "Pending Sync Marker: MALFORMED — run 'connpy sync --once' to heal "
                    "and upload or 'connpy sync --clear-pending' to discard."
                )
            else:
                reason = obj.get("reason") if isinstance(obj, dict) else None
                retryable = obj.get("retryable") if isinstance(obj, dict) else None
                safe_tok = escape(sanitize_log_message(str(tok[:8])))
                safe_reason = (
                    escape(sanitize_log_message(str(reason)))
                    if reason is not None
                    else "None"
                )
                printer.info(
                    f"Pending Sync Marker: Present (token={safe_tok}..., "
                    f"retryable={retryable}, reason={safe_reason})"
                )

    def list_backups(self, args):
        backups = self.app.services.sync.list_backups()
        if backups:
            yaml_output = yaml.dump(backups, sort_keys=False, default_flow_style=False)
            printer.custom("backups", "")
            print(yaml_output)
        else:
            printer.info("No backups found or not logged in.")

    def once(self, args):
        del args
        # Manual backup. We check if we should include remote nodes
        remote_data = None
        if self.app.services.sync.sync_remote and self.app.services.mode == "remote":
            inventory = self.app.services.nodes.get_inventory()
            # Merge with local settings
            local_settings = self.app.services.config_svc.get_settings()
            local_settings.pop("configfolder", None)

            # Maintain proper config structure: {config: {}, connections: {}, profiles: {}}
            remote_data = {
                "config": local_settings,
                "connections": inventory.get("connections", {}),
                "profiles": inventory.get("profiles", {}),
            }

        cfg_obj = getattr(self.app, "config", None)
        v2_active = False
        if (
            cfg_obj is not None
            and not _is_mock_obj(cfg_obj)
            and callable(getattr(cfg_obj, "_is_v2_security_active", None))
        ):
            try:
                v2_active = bool(cfg_obj._is_v2_security_active())
            except Exception:  # noqa: BLE001
                v2_active = False

        if not v2_active:
            printer.warning(
                "RSA Key (.osk): Excluded (local .osk preserved; Zero-Knowledge key sync arrives in SPEC-20)"
            )

        upload_fn = self.app.services.sync.compress_and_upload
        supports_heal = True
        try:
            sig = inspect.signature(upload_fn)
            supports_heal = "heal_malformed_pending" in sig.parameters or any(
                p.kind == inspect.Parameter.VAR_KEYWORD for p in sig.parameters.values()
            )
        except (TypeError, ValueError):
            supports_heal = True
        ok = (
            upload_fn(remote_data, heal_malformed_pending=True)
            if supports_heal
            else upload_fn(remote_data)
        )
        if ok:
            printer.success("Manual backup completed.")

    def restore(self, args):
        import inquirer

        file_id = getattr(args, "id", None)
        force_rekey = bool(getattr(args, "force_rekey", False))
        if force_rekey and getattr(self.app.services, "mode", "local") == "remote":
            raise InvalidConfigurationError(
                "--force-rekey is not supported in remote mode before SPEC-22; "
                "switch to local mode or restore offline."
            )

        # Segmented flags
        restore_config = getattr(args, "restore_config", False)
        restore_nodes = getattr(args, "restore_nodes", False)

        # If neither is specified, we restore ALL (backwards compatibility)
        if not restore_config and not restore_nodes:
            restore_config = True
            restore_nodes = True

        # 1. Analyze what we are about to restore
        info = self.app.services.sync.analyze_backup_content(file_id)
        if not info:
            printer.error("Could not analyze backup content.")
            return

        # 2. Show detailed info
        printer.info("Restoration Details:")
        if restore_config:
            print("    - Local Settings: Yes (safe scalar/theme/context allowlist)")
            print(
                "    - RSA Key (.osk): Excluded (local .osk preserved; Zero-Knowledge key sync arrives in SPEC-20)"
            )
            if info.get("has_key"):
                printer.warning(
                    "Backup archive contains a legacy .osk key, which will be ignored (local .osk preserved; Zero-Knowledge key sync arrives in SPEC-20)."
                )
        if restore_nodes:
            target = "REMOTE" if self.app.services.mode == "remote" else "LOCAL"
            print(f"    - Nodes: {info['nodes']}")
            print(f"    - Folders: {info['folders']}")
            print(f"    - Profiles: {info['profiles']}")
            print(f"    - Destination: {target}")
            printer.warning(
                "Encrypted node/profile passwords from another machine's backup cannot be "
                "decrypted with a different local .osk until SPEC-20 (Zero-Knowledge key sync)."
            )
        print("")

        questions = [
            inquirer.Confirm(
                "confirm",
                message="Do you want to proceed with the restoration?",
                default=False,
            )
        ]
        answers = inquirer.prompt(questions)

        if not answers or not answers["confirm"]:
            printer.info("Restore cancelled.")
            return

        # 3. Perform the actual restore
        restore_fn = self.app.services.sync.restore_backup
        r_kwargs: dict = {
            "file_id": file_id,
            "restore_config": restore_config,
            "restore_nodes": restore_nodes,
            "app_instance": self.app,
        }
        if force_rekey:
            r_kwargs["force_rekey"] = True
        if restore_fn(**r_kwargs):
            printer.success("Restore completed successfully.")

    def start(self, args):
        self.app.services.config_svc.update_setting("sync", True)
        self.app.services.sync.sync_enabled = True
        printer.success("Auto-sync enabled.")

    def stop(self, args):
        self.app.services.config_svc.update_setting("sync", False)
        self.app.services.sync.sync_enabled = False
        printer.success("Auto-sync disabled.")
