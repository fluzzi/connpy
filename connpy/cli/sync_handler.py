import datetime
import getpass
import inspect
import os

import yaml
from rich.markup import escape

from .. import printer
from ..auth_token_store import _is_mock_obj
from ..auth_utils import sanitize_log_message
from ..configfile import get_effective_sync_instance, get_effective_sync_retention
from ..secret_store import (
    SERVER_CONFIG_FILENAME,
    RemoteSyncPendingLock,
    SyncPendingLock,
    _read_pending_marker_raw,
    _read_remote_pending_marker_raw,
    file_fp,
)
from ..services.exceptions import (
    InvalidConfigurationError,
    KeybagIntegrityError,
    LegacyCiphertextRejectedError,
    VaultLockBusyError,
)

_UTC = datetime.timezone.utc  # noqa: UP017
_STD_HT_PFXS = ("/usr/", "/bin/", "/opt/", "/mnt/", "/home/")

def _fmt_preview(v) -> str:
    s = v if isinstance(v, str) else repr(v)
    return escape("".join(f"\\x{ord(c):02x}" if (ord(c) < 0x20 or ord(c) == 0x7F) else c for c in (f"{s[:4096]}...(len={len(s)})" if len(s) > 4096 else s)))

def _print_security_preview(info: dict, *, eff_ht: bool, restore_cfg: bool, yes: bool, up: dict) -> None:
    printer.info("[SECURITY PREVIEW]")
    if eff_ht:
        ht = info.get("host_tools") if isinstance(info.get("host_tools"), dict) else {}
        if not ht:
            printer.info("    - Host Tools: (none)")
        for hk, hv in sorted(ht.items()):
            rows = [(f"shell.{_fmt_preview(str(k))}", v, k == "command" and isinstance(v, str) and os.path.isabs(v)) for k, v in sorted(hv.items())] if (hk == "shell" and isinstance(hv, dict)) else [(_fmt_preview(str(hk)), hv, hk in ("wireshark_path", "command_center_path"))]
            for lbl, val, chk in rows:
                printer.info(f"    - {lbl}: {_fmt_preview(val)}")
                if chk and (not isinstance(val, str) or not val.startswith(_STD_HT_PFXS)):
                    printer.warning(f"Non-standard directory for {lbl}: {_fmt_preview(val)}")
    if restore_cfg and up:
        for lbl, pf, u in (("unlock_ttl_seconds", "ttl", "s"), ("auto_cache_interactive_unlock", "auto_cache", "")):
            if up.get(f"{pf}_delta"):
                lv, bv, rx = up.get(f"local_{lbl}"), up.get(f"backup_{lbl}"), up.get(f"{pf}_relaxes")
                (printer.warning if (rx and not yes) else printer.info)(f"    - {lbl}: local={lv}{u}, backup={bv}{u} (preserved under --yes)" if (rx and yes) else f"    - {lbl}: {lv}{u} -> {bv}{u}" + (" (relaxes)" if rx else ""))
    printer.info("    - Omit host tools via: connpy sync --restore --config --nodes --ai --mcp")

class SyncHandler:
    def __init__(self, app):
        self.app = app

    @staticmethod
    def _validate_action_flags(action: str | None, args) -> None:
        allow_high_kdf = bool(getattr(args, "allow_high_kdf_cost", False))
        dry_run = bool(getattr(args, "dry_run", False))
        restore_config = bool(getattr(args, "restore_config", False))
        restore_nodes = bool(getattr(args, "restore_nodes", False))
        restore_ai = bool(getattr(args, "restore_ai", False))
        restore_mcp = bool(getattr(args, "restore_mcp", False))
        restore_full = bool(getattr(args, "restore_full", False))
        include_host_tools = bool(getattr(args, "include_host_tools", False))
        force_rekey = bool(getattr(args, "force_rekey", False))
        adopt_vault = bool(getattr(args, "adopt_vault", False))
        replace_mode = bool(getattr(args, "replace", False))
        merge_mode = bool(getattr(args, "merge", False))
        profile_coll = getattr(args, "profile_collision", None)
        scope = getattr(args, "scope", None)

        if allow_high_kdf and action not in ("restore", "remote_to_local"):
            raise InvalidConfigurationError(
                "--allow-high-kdf-cost is only permitted with --restore or --remote-to-local."
            )
        if dry_run and action not in ("prune", "once"):
            raise InvalidConfigurationError(
                "--dry-run is only permitted with --prune or --once."
            )
        if (restore_ai or restore_mcp) and action != "restore":
            raise InvalidConfigurationError(
                "--ai / --mcp are only permitted with --restore."
            )
        if (restore_full or include_host_tools) and action != "restore":
            raise InvalidConfigurationError("--full/--include-host-tools require --restore.")
        if scope == "remote-user" and include_host_tools:
            raise InvalidConfigurationError("--include-host-tools forbidden with --scope remote-user.")
        if restore_full and (restore_nodes or restore_config or restore_ai or restore_mcp):
            raise InvalidConfigurationError("Cannot combine --full with --nodes/--config/--ai/--mcp.")
        if not restore_full and include_host_tools and (restore_nodes or restore_ai or restore_mcp) and not restore_config:
            raise InvalidConfigurationError("--include-host-tools requires --config with --nodes/--ai/--mcp.")
        if adopt_vault and action not in ("remote_to_local", "local_to_remote", "restore"):
            raise InvalidConfigurationError(
                "--adopt-vault requires --remote-to-local, --local-to-remote, or --restore --scope remote-user."
            )
        if adopt_vault and action == "restore" and scope != "remote-user":
            raise InvalidConfigurationError(
                "--adopt-vault with --restore requires --scope remote-user."
            )
        if (
            action == "restore"
            and scope == "server-admin"
            and (restore_full or include_host_tools or restore_ai or restore_mcp or restore_config or restore_nodes or force_rekey)
        ):
            raise InvalidConfigurationError(
                "--full, --include-host-tools, --ai, --mcp, --config, --nodes, and --force-rekey are not permitted with --restore --scope server-admin."
            )
        if replace_mode and merge_mode:
            raise InvalidConfigurationError("Cannot combine --replace and --merge.")
        if (replace_mode or merge_mode or profile_coll is not None) and action not in (
            "remote_to_local",
            "local_to_remote",
        ):
            raise InvalidConfigurationError(
                "--replace, --merge, and --profile-collision are only permitted with --remote-to-local or --local-to-remote."
            )

    @staticmethod
    def _resolve_supported_kwargs(
        target_fn,
        *,
        required_if_set: dict | None = None,
        optional_kwargs: dict | None = None,
    ) -> dict:
        try:
            sig = inspect.signature(target_fn)
        except (TypeError, ValueError):
            sig = None
        req = dict(required_if_set or {})
        opt = dict(optional_kwargs or {})
        if sig is None:
            return {**req, **opt}
        params = sig.parameters
        accepts_kw = any(p.kind == inspect.Parameter.VAR_KEYWORD for p in params.values())
        out: dict = {}
        for k, v in req.items():
            if not accepts_kw and k not in params:
                raise InvalidConfigurationError(
                    f"Target sync backend '{getattr(target_fn, '__name__', target_fn)}' does not support '{k}'."
                )
            out[k] = v
        for k, v in opt.items():
            if accepts_kw or k in params:
                out[k] = v
        return out

    def dispatch(self, args):
        action = getattr(args, "action", None)
        clear_pending = bool(getattr(args, "clear_pending", False))
        if clear_pending and action not in (None, "status", "clear_pending"):
            sync_parser = getattr(self.app, "sync_parser", None)
            msg = f"Cannot combine --clear-pending with --{action}"
            if sync_parser is not None and callable(getattr(sync_parser, "error", None)):
                sync_parser.error(msg)
            raise InvalidConfigurationError(msg)
        self._validate_action_flags(action, args)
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
            "prune": self.prune,
            "remote_to_local": self.import_remote_to_local,
            "local_to_remote": self.push_local_to_remote,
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
            printer.success("Cleared pending sync marker(s) (.sync.pending / .remote_sync.pending).")
        else:
            printer.info("No pending sync marker (.sync.pending / .remote_sync.pending) present.")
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
        cfg_obj = getattr(self.app, "config", None)
        cfg_dict = getattr(cfg_obj, "config", None) if cfg_obj is not None else None
        if isinstance(cfg_dict, dict):
            printer.info(f"Effective sync_instance: {get_effective_sync_instance(cfg_dict)}")
            printer.info(f"Effective sync_retention: {get_effective_sync_retention(cfg_dict)}")
        if remote and svc_mode == "remote":
            msg = (
                "Remote Auto-Sync (SPEC-22): Enabled — CLI remote mutations auto-backup to "
                "'--scope remote-user' (or run 'connpy sync --once --scope remote-user')."
                if enabled
                else "Remote Auto-Sync (SPEC-22): Use 'connpy sync --once --scope remote-user' for "
                "remote workspace Drive backups or '--remote-to-local' / '--local-to-remote' for node transfer."
            )
            printer.warning(msg)

        config_dir = getattr(cfg_obj, "defaultdir", None) if cfg_obj is not None else None
        if isinstance(config_dir, str) and not _is_mock_obj(cfg_obj) and os.path.isdir(config_dir):
            try:
                with SyncPendingLock(config_dir, non_blocking=True):
                    tok, obj = _read_pending_marker_raw(config_dir)
            except (VaultLockBusyError, KeybagIntegrityError, OSError) as exc:
                safe_exc = escape(sanitize_log_message(str(exc)))
                printer.warning(f"Pending Sync Marker: Unavailable ({safe_exc})")
            else:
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
                    safe_retry = escape(sanitize_log_message(str(retryable)))
                    safe_reason = (
                        escape(sanitize_log_message(str(reason)))
                        if reason is not None
                        else "None"
                    )
                    printer.info(
                        f"Pending Sync Marker: Present (token={safe_tok}..., "
                        f"retryable={safe_retry}, reason={safe_reason})"
                    )

            try:
                with RemoteSyncPendingLock(config_dir, non_blocking=True):
                    r_seq, r_obj = _read_remote_pending_marker_raw(config_dir)
            except (VaultLockBusyError, KeybagIntegrityError, OSError) as exc:
                safe_exc = escape(sanitize_log_message(str(exc)))
                printer.warning(f"Remote Pending Sync Marker: Unavailable ({safe_exc})")
            else:
                if r_seq is None:
                    printer.info("Remote Pending Sync Marker: None")
                elif r_seq == "present_malformed":
                    printer.warning(
                        "Remote Pending Sync Marker: MALFORMED — run 'connpy sync --once --scope remote-user' "
                        "or 'connpy sync --clear-pending' to discard."
                    )
                else:
                    r_reason = r_obj.get("reason") if isinstance(r_obj, dict) else None
                    r_retry = r_obj.get("retryable") if isinstance(r_obj, dict) else None
                    r_paused = r_obj.get("auth_paused") if isinstance(r_obj, dict) else None
                    safe_r_seq = escape(sanitize_log_message(str(r_seq)))
                    safe_r_retry = escape(sanitize_log_message(str(r_retry)))
                    safe_r_paused = escape(sanitize_log_message(str(r_paused)))
                    safe_r_reason = (
                        escape(sanitize_log_message(str(r_reason)))
                        if r_reason is not None
                        else "None"
                    )
                    printer.info(
                        f"Remote Pending Sync Marker: Present (seq={safe_r_seq}, retryable={safe_r_retry}, "
                        f"auth_paused={safe_r_paused}, reason={safe_r_reason})"
                    )

    def list_backups(self, args):
        list_fn = self.app.services.sync.list_backups
        f_kwargs: dict = {}
        for attr, kw in (
            ("scope", "scope"),
            ("sync_instance", "sync_instance"),
            ("server_instance", "server_instance"),
            ("from_user", "username"),
            ("from_host", "remote_host"),
        ):
            val = getattr(args, attr, None)
            if val is not None:
                f_kwargs[kw] = val
        if f_kwargs:
            supported = self._resolve_supported_kwargs(list_fn, required_if_set=f_kwargs)
            backups = list_fn(**supported) if supported else list_fn()
        else:
            backups = list_fn()
        if backups:
            yaml_output = yaml.dump(backups, sort_keys=False, default_flow_style=False)
            printer.custom("backups", "")
            print(yaml_output)
        else:
            printer.info("No backups found or not logged in.")

    def once(self, args):
        self._validate_action_flags("once", args)
        scope = getattr(args, "scope", None) or "local"
        sync_instance = getattr(args, "sync_instance", None)
        server_instance = getattr(args, "server_instance", None)
        dry_run = bool(getattr(args, "dry_run", False))

        if scope == "remote-user":
            if getattr(self.app.services, "mode", "local") != "remote":
                raise InvalidConfigurationError("--scope remote-user requires remote mode ('service_mode: remote').")
            ok = self.app.services.sync.sync_remote_user_backup(
                self.app,
                sync_instance=sync_instance,
                dry_run=dry_run,
            )
            if ok:
                printer.success("Remote-user backup completed." if not dry_run else "Dry-run succeeded.")
            return ok

        if scope == "server-admin":
            cfg_obj = getattr(self.app, "config", None)
            srv_root = getattr(cfg_obj, "defaultdir", None)
            bundle_pw = getattr(args, "passphrase", None) or getpass.getpass("Server backup passphrase: ")
            srv_cfg = None
            if getattr(self.app.services, "mode", "local") != "remote" and srv_root:
                from ..server_config import ServerConfig

                srv_cfg = ServerConfig(srv_root, raise_on_error=True)
            ok = self.app.services.sync.sync_server_admin_backup(
                server_cfg=srv_cfg,
                app_instance=self.app if srv_cfg is None else None,
                passphrase=bundle_pw,
                server_instance=server_instance,
                dry_run=dry_run,
            )
            if ok:
                printer.success("Server-admin backup completed." if not dry_run else "Dry-run succeeded.")
            return ok

        # Scope 1 (local): check if we should include remote nodes when legacy sync_remote is used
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
        req_kwargs: dict = {}
        if sync_instance is not None:
            req_kwargs["sync_instance"] = sync_instance
        if dry_run:
            req_kwargs["dry_run"] = True
        if scope != "local":
            req_kwargs["scope"] = scope
        extra_kwargs = self._resolve_supported_kwargs(
            upload_fn,
            required_if_set=req_kwargs,
            optional_kwargs={"heal_malformed_pending": True},
        )
        ok = upload_fn(remote_data, **extra_kwargs)
        if ok:
            printer.success("Manual backup completed." if not dry_run else "Dry-run succeeded.")
        return ok

    def restore(self, args):
        import inquirer

        self._validate_action_flags("restore", args)
        file_id = getattr(args, "id", None)
        scope = getattr(args, "scope", None)
        sync_instance = getattr(args, "sync_instance", None)
        server_instance = getattr(args, "server_instance", None)
        from_user = getattr(args, "from_user", None)
        from_host = getattr(args, "from_host", None)
        force_rekey = bool(getattr(args, "force_rekey", False))
        adopt_vault = bool(getattr(args, "adopt_vault", False))
        allow_high_kdf_cost = bool(getattr(args, "allow_high_kdf_cost", False))
        yes = bool(getattr(args, "yes", False))

        if allow_high_kdf_cost:
            printer.warning(
                "[HIGH KDF MEMORY WARNING] --allow-high-kdf-cost permits up to 2 GiB RAM / t=30 / p=16 during keybag unlock."
            )

        if force_rekey and scope != "remote-user" and getattr(self.app.services, "mode", "local") == "remote":
            raise InvalidConfigurationError(
                "--force-rekey is not supported in remote mode before SPEC-22; "
                "pass --scope remote-user --adopt-vault or switch to local mode."
            )

        if scope == "server-admin":
            if getattr(self.app.services, "mode", "local") == "remote":
                raise InvalidConfigurationError(
                    "Scope server-admin restore MUST run strictly locally on the server host (no RPC restore)."
                )
            srv_root = getattr(getattr(self.app, "config", None), "defaultdir", None)
            if not srv_root:
                raise InvalidConfigurationError("Server root directory could not be resolved.")
            if not yes:
                answers = inquirer.prompt(
                    [
                        inquirer.Confirm(
                            "confirm",
                            message=(
                                "[DESTRUCTIVE] Restore server-admin backup onto local server workspace "
                                f"'{srv_root}'? (Requires server restart afterward)"
                            ),
                            default=False,
                        )
                    ]
                )
                if not answers or not answers["confirm"]:
                    printer.info("Server restore cancelled.")
                    return False
            bundle_pw = getattr(args, "passphrase", None) or getpass.getpass("Server backup passphrase: ")
            from ..server_config import ServerConfig
            from ..services.user_service import UserService

            has_mode_b, _ = UserService(srv_root).get_mode_b_status_and_fp(srv_root)
            srv_cfg = ServerConfig(srv_root, has_mode_b_at_root=has_mode_b, raise_on_error=True)
            res = self.app.services.sync.restore_server_admin_backup(
                server_cfg=srv_cfg,
                passphrase=bundle_pw,
                file_id=file_id,
                server_instance=server_instance,
                allow_high_kdf_cost=allow_high_kdf_cost,
            )
            printer.success(f"Server restore completed ({res.get('status')}). Restart the connpy server process.")
            return res

        # Segmented / full flags
        restore_config = bool(getattr(args, "restore_config", False))
        restore_nodes = bool(getattr(args, "restore_nodes", False))
        restore_ai = bool(getattr(args, "restore_ai", False))
        restore_mcp = bool(getattr(args, "restore_mcp", False))
        restore_full = bool(getattr(args, "restore_full", False))
        include_host_tools = bool(getattr(args, "include_host_tools", False))

        if restore_full:
            restore_nodes = restore_config = restore_ai = restore_mcp = eff_restore_ai = eff_restore_mcp = True
        elif not (restore_config or restore_nodes or restore_ai or restore_mcp):
            restore_config = restore_nodes = True
            eff_restore_ai = eff_restore_mcp = None
        else:
            eff_restore_ai, eff_restore_mcp = restore_ai, restore_mcp

        if scope == "remote-user":
            if getattr(self.app.services, "mode", "local") != "remote":
                raise InvalidConfigurationError("--scope remote-user restore requires remote mode.")
            if restore_full:
                printer.info("Scope 'remote-user': --full excludes host-local tools and stdio MCP servers.")
            if not yes:
                msg = "[DESTRUCTIVE] Restore Drive backup (incl. AI/HTTP-MCP) into remote workspace?" if (restore_full or eff_restore_ai or eff_restore_mcp) else "[DESTRUCTIVE] Restore Drive backup into remote server user workspace?"
                answers = inquirer.prompt([inquirer.Confirm("confirm", message=msg, default=False)])
                if not answers or not answers["confirm"]:
                    printer.info("Restore cancelled.")
                    return False
            ok = self.app.services.sync.restore_remote_user_backup(
                self.app,
                file_id=file_id,
                from_user=from_user,
                from_host=from_host,
                force_rekey=force_rekey,
                allow_high_kdf_cost=allow_high_kdf_cost,
                adopt_vault=adopt_vault,
                restore_config=restore_config,
                restore_nodes=restore_nodes,
                restore_ai=bool(eff_restore_ai),
                restore_mcp=bool(eff_restore_mcp),
            )
            if ok:
                printer.success("Remote-user restore completed successfully.")
            return ok

        eff_ht = (not yes or include_host_tools) if restore_full else include_host_tools
        if restore_full and yes and not include_host_tools:
            printer.warning("Non-interactive '--full --yes' skips host tools; pass '--include-host-tools'.")
        cfg = getattr(self.app, "config", None)
        cf = getattr(cfg, "file", None) if (cfg is not None and not _is_mock_obj(cfg)) else None
        loc_ex, pre_fp = isinstance(cf, str) and os.path.lexists(cf), None
        if loc_ex:
            try:
                pre_fp = file_fp(cf)
            except (OSError, KeybagIntegrityError):
                pass
        az = self.app.services.sync.analyze_backup_content
        az_kw = self._resolve_supported_kwargs(az, optional_kwargs={k: v for k, v in (("scope", scope), ("sync_instance", sync_instance)) if v is not None})
        info = az(file_id, **az_kw) if az_kw else az(file_id)
        if not info:
            printer.error("Could not analyze backup content.")
            return
        if restore_full and info.get("has_portable_keybag") is False:
            raise LegacyCiphertextRejectedError("--full requires enc:v2 backup with keybag.portable.json")
        z_ok, ht_ok, fp_ok = bool(info.get("backup_zip_sha256")), bool(info.get("host_tools_sha256")), (not loc_ex or pre_fp is not None)
        up = info.get("unlock_posture") if isinstance(info.get("unlock_posture"), dict) else {}
        if eff_ht and not (z_ok and ht_ok and fp_ok):
            raise InvalidConfigurationError("Host-tool restore requires SHA-256 and fp pins.")
        if not yes and up.get("relaxes_posture") and not (z_ok and fp_ok):
            raise InvalidConfigurationError("Relaxed unlock requires SHA-256 and fp pins.")

        # 2. Show detailed info
        pkb = bool(info.get("has_portable_keybag", False))
        printer.info("Restoration Details:")
        if restore_config:
            print("    - Local Settings: Yes (safe scalar/theme/context allowlist)")
            if not pkb:
                print("    - RSA Key (.osk): Excluded (local .osk preserved; Zero-Knowledge key sync arrives in SPEC-20)")
            if info.get("has_key"):
                printer.warning(
                    "Backup archive contains a legacy .osk key, which will be ignored ("
                    + ("local .osk preserved; Zero-Knowledge key sync arrives in SPEC-20)." if not pkb else "local enc:v2 vault preserved).")
                )
        if restore_ai:
            print("    - AI Config (enc:v2 only): Yes")
        if restore_mcp:
            print("    - MCP Servers (enc:v2 only): Yes")
        if restore_nodes:
            target = "REMOTE" if self.app.services.mode == "remote" else "LOCAL"
            print(f"    - Nodes: {info['nodes']}")
            print(f"    - Folders: {info['folders']}")
            print(f"    - Profiles: {info['profiles']}")
            print(f"    - Destination: {target}")
            if not pkb:
                printer.warning(
                    "Encrypted node/profile passwords from another machine's backup cannot be decrypted with a different local .osk until SPEC-20 (Zero-Knowledge key sync)."
                )
        print("")

        if eff_ht or restore_full or (restore_config and (up.get("ttl_delta") or up.get("auto_cache_delta"))):
            _print_security_preview(info, eff_ht=eff_ht, restore_cfg=restore_config, yes=yes, up=up)

        if not yes:
            cmsg = "Proceed with restore (including host tools; use '--restore --config --nodes --ai --mcp' to omit)?" if eff_ht else "Do you want to proceed with the restoration?"
            answers = inquirer.prompt([inquirer.Confirm("confirm", message=cmsg, default=False)])
            if not answers or not answers["confirm"]:
                printer.info("Restore cancelled.")
                return

        # 3. Perform the actual restore
        eff_rel = bool(not yes and info.get("backup_zip_sha256") and fp_ok)
        restore_fn = self.app.services.sync.restore_backup
        r_kwargs: dict = {
            "file_id": file_id or info.get("selected_id"),
            "restore_config": restore_config,
            "restore_nodes": restore_nodes,
            "app_instance": self.app,
        }
        if force_rekey:
            r_kwargs["force_rekey"] = True
        req_kwargs: dict = {}
        opt_kwargs: dict = {}
        if restore_ai:
            req_kwargs["restore_ai"] = True
        elif eff_restore_ai is not None:
            opt_kwargs["restore_ai"] = eff_restore_ai
        if restore_mcp:
            req_kwargs["restore_mcp"] = True
        elif eff_restore_mcp is not None:
            opt_kwargs["restore_mcp"] = eff_restore_mcp
        if yes:
            req_kwargs["allow_relaxed_unlock"] = False
        elif eff_rel:
            req_kwargs["allow_relaxed_unlock"] = True
        if info.get("backup_zip_sha256") is not None:
            req_kwargs["expected_backup_zip_sha256"] = info["backup_zip_sha256"]
        if pre_fp is not None:
            req_kwargs["_expected_local_fp"] = pre_fp
        if eff_ht:
            req_kwargs["include_host_tools"] = True
            req_kwargs["expected_host_tools_sha256"] = info["host_tools_sha256"]
        if allow_high_kdf_cost:
            req_kwargs["allow_high_kdf_cost"] = True
        if scope is not None:
            req_kwargs["scope"] = scope
        if sync_instance is not None:
            req_kwargs["sync_instance"] = sync_instance
        r_kwargs.update(
            self._resolve_supported_kwargs(
                restore_fn,
                required_if_set=req_kwargs,
                optional_kwargs=opt_kwargs,
            )
        )
        if restore_fn(**r_kwargs):
            printer.success("Restore completed successfully.")

    def prune(self, args):
        self._validate_action_flags("prune", args)
        dry_run = bool(getattr(args, "dry_run", False))
        scope = getattr(args, "scope", None)
        sync_instance = getattr(args, "sync_instance", None)
        server_instance = getattr(args, "server_instance", None)
        from_user = getattr(args, "from_user", None)
        from_host = getattr(args, "from_host", None)
        keep_count = getattr(args, "keep", None)
        if scope == "server-admin" and not server_instance and getattr(self.app.services, "mode", "local") != "remote":
            srv_root = getattr(getattr(self.app, "config", None), "defaultdir", None)
            if srv_root and os.path.lexists(os.path.join(srv_root, SERVER_CONFIG_FILENAME)):
                from ..server_config import ServerConfig
                from ..services.user_service import UserService

                has_mode_b, _ = UserService(srv_root).get_mode_b_status_and_fp(srv_root)
                server_instance = ServerConfig(
                    srv_root,
                    has_mode_b_at_root=has_mode_b,
                    raise_on_error=True,
                ).get_effective_server_instance()
        res = self.app.services.sync.prune_backups(
            scope=scope,
            sync_instance=sync_instance,
            server_instance=server_instance,
            username=from_user,
            remote_host=from_host,
            keep_count=keep_count,
            dry_run=dry_run,
            all_scopes=False,
        )
        if dry_run:
            printer.info(
                f"Dry-run prune: {len(res['would_delete'])} would be deleted, "
                f"{len(res['kept'])} kept, {len(res['preserved_legacy'])} legacy v1 preserved."
            )
        else:
            printer.success(
                f"Pruned {len(res['deleted'])} v2 backup(s); "
                f"{len(res['kept'])} kept, {len(res['preserved_legacy'])} legacy v1 preserved."
            )
        return res

    def import_remote_to_local(self, args):
        import inquirer

        self._validate_action_flags("remote_to_local", args)
        if getattr(self.app.services, "mode", "local") != "remote":
            raise InvalidConfigurationError("--remote-to-local requires remote mode ('service_mode: remote').")
        replace = bool(getattr(args, "replace", False))
        merge = bool(getattr(args, "merge", False))
        adopt_vault = bool(getattr(args, "adopt_vault", False))
        profile_collision = getattr(args, "profile_collision", None) or "fail"
        allow_high_kdf_cost = bool(getattr(args, "allow_high_kdf_cost", False))
        yes = bool(getattr(args, "yes", False))

        if allow_high_kdf_cost:
            printer.warning(
                "[HIGH KDF MEMORY WARNING] --allow-high-kdf-cost permits up to 2 GiB RAM / t=30 / p=16 during keybag unlock."
            )
        if (replace or adopt_vault) and not yes:
            banner = (
                "[DESTRUCTIVE] Replace local nodes, profiles, AND adopt the remote vault keybag?"
                if adopt_vault
                else "[DESTRUCTIVE] Replace ALL local nodes and profiles with remote workspace inventory?"
            )
            answers = inquirer.prompt([inquirer.Confirm("confirm", message=banner, default=False)])
            if not answers or not answers["confirm"]:
                printer.info("Transfer cancelled.")
                return {"status": "cancelled"}

        res = self.app.services.sync.transfer_remote_to_local(
            self.app,
            replace=replace,
            merge=merge,
            adopt_vault=adopt_vault,
            profile_collision=profile_collision,
            allow_high_kdf_cost=allow_high_kdf_cost,
        )
        printer.success("Remote-to-local transfer completed.")
        return res

    remote_to_local = import_remote_to_local

    def push_local_to_remote(self, args):
        import inquirer

        self._validate_action_flags("local_to_remote", args)
        if getattr(self.app.services, "mode", "local") != "remote":
            raise InvalidConfigurationError("--local-to-remote requires remote mode ('service_mode: remote').")
        replace = bool(getattr(args, "replace", False))
        merge = bool(getattr(args, "merge", False))
        adopt_vault = bool(getattr(args, "adopt_vault", False))
        profile_collision = getattr(args, "profile_collision", None) or "fail"
        yes = bool(getattr(args, "yes", False))

        if (replace or adopt_vault) and not yes:
            banner = (
                "[DESTRUCTIVE] Replace remote user nodes, profiles, AND overwrite remote vault keybag?"
                if adopt_vault
                else "[DESTRUCTIVE] Replace ALL remote user nodes and profiles with local workspace inventory?"
            )
            answers = inquirer.prompt([inquirer.Confirm("confirm", message=banner, default=False)])
            if not answers or not answers["confirm"]:
                printer.info("Transfer cancelled.")
                return {"status": "cancelled"}

        res = self.app.services.sync.transfer_local_to_remote(
            self.app,
            replace=replace,
            merge=merge,
            adopt_vault=adopt_vault,
            profile_collision=profile_collision,
        )
        printer.success("Local-to-remote transfer completed.")
        return res

    local_to_remote = push_local_to_remote

    def start(self, args):
        self.app.services.config_svc.update_setting("sync", True)
        self.app.services.sync.sync_enabled = True
        printer.success("Auto-sync enabled.")

    def stop(self, args):
        self.app.services.config_svc.update_setting("sync", False)
        self.app.services.sync.sync_enabled = False
        printer.success("Auto-sync disabled.")
