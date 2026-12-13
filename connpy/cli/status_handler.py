"""Read-only `conn status [--check] [--json]` diagnostic subcommand and fast-path dispatcher."""

from __future__ import annotations

import argparse
import base64
import binascii
import datetime
import errno
import fcntl
import json
import math
import os
import re
import stat
import sys
import tempfile
from contextlib import suppress
from types import SimpleNamespace
from typing import TYPE_CHECKING, Any, Literal

from rich.markup import escape
from rich.panel import Panel
from rich.text import Text

from .. import printer
from ..auth_token_store import (
    KEYRING_RESOLVE_TIMEOUT_SECONDS,
    TokenStore,
    TokenStoreError,
    TokenStoreSecurityError,
    _is_mock_obj,
    resolve_allow_insecure_legacy,
)
from ..auth_utils import (
    compile_active_context_patterns_with_status,
    is_default_all_context_cfg,
    sanitize_log_message,
)
from ..completion import _is_unsafe_non_owner_writable
from ..configfile import (
    _fast_yaml_safe_load,
    _safe_read_regular_file_bytes,
    configfile,
    get_effective_sync_retention,
    resolve_sync_instance_with_source,
)
from ..grpc_layer import tls
from ..login_rate_limit import resolve_login_rate_limit_config
from ..secret_store import (
    MIGRATE_JOURNAL_FILENAME,
    PORTABLE_KEYBAG_PENDING_FILENAME,
    REMOTE_SYNC_PENDING_FILENAME,
    REMOTE_SYNC_PENDING_LOCK_FILENAME,
    RESTORE_JOURNAL_FILENAME,
    SERVER_CONFIG_FILENAME,
    SERVER_KEYBAG_FILENAME,
    SERVER_MIGRATE_JOURNAL_FILENAME,
    SERVER_RESTART_REQUIRED_FILENAME,
    SERVER_RESTORE_JOURNAL_FILENAME,
    SERVER_VAULT_LOCK_FILENAME,
    SYNC_PENDING_FILENAME,
    SYNC_PENDING_LOCK_FILENAME,
    VAULT_LOCK_FILENAME,
    SecretStore,
    _read_pending_marker_raw,
    _read_remote_pending_marker_raw,
    parse_cli_bootstrap_args_ex,
)
from ..server_config import (
    SERVER_ONLY_SETTING_KEYS,
    ServerConfig,
    extract_legacy_daemon_keys_from_config_dict,
    has_post_migration_evidence,
)
from ..services.exceptions import ConnpyError, InvalidConfigurationError

if TYPE_CHECKING:
    from collections.abc import Sequence

_UTC = datetime.timezone.utc  # noqa: UP017
STATUS_FAST_KEYRING_TIMEOUT_SECONDS = 0.08
STATUS_CHECK_RPC_TIMEOUT_SECONDS = 5.0
_MAX_RC_READ_BYTES = 64 * 1024
_MAX_GTOKEN_BYTES = 64 * 1024
_MAX_REGISTRY_BYTES = 4 * 1024 * 1024
_PAT_TOKEN_RE = re.compile(r"^cnp_pat_[0-9a-f]{64}$")
_BASE64URL_RE = re.compile(r"^[A-Za-z0-9_-]+$")
_VALUE_FLAGS = frozenset({"--config-dir"})


def _scan_leading_status_prefix(argv: Sequence[str]) -> int | None:
    """Return index of exact `'status'` subcommand if argv uses only supported global prefix flags."""
    tokens = [str(tok) for tok in (argv or ())]
    idx = 0
    while idx < len(tokens):
        tok = tokens[idx]
        if tok == "--":
            return None
        if tok == "--allow-insecure-legacy":
            idx += 1
            continue
        if tok.startswith("--config-dir="):
            if not tok.split("=", 1)[1].strip():
                return None
            idx += 1
            continue
        if tok == "--config-dir":
            if idx + 1 >= len(tokens) or not tokens[idx + 1].strip():
                return None
            idx += 2
            continue
        if tok.startswith("-"):
            return None
        return idx if tok == "status" else None
    return None


def is_status_fastpath_argv(argv: Sequence[str]) -> bool:
    """Return True only when argv invokes `status` cleanly with supported global prefix flags."""
    tokens = [str(tok) for tok in (argv or ())]
    if _scan_leading_status_prefix(tokens) is None:
        return False
    try:
        _, _, read_only = parse_cli_bootstrap_args_ex(["connpy", *tokens])
    except InvalidConfigurationError:
        return False
    return bool(read_only)


def _extract_status_subargs(argv: Sequence[str]) -> tuple[list[str], bool]:
    """Extract subcommand arguments after `'status'` and whether `--allow-insecure-legacy` is set."""
    tokens = [str(tok) for tok in (argv or ())]
    status_idx = _scan_leading_status_prefix(tokens)
    if status_idx is None:
        return list(tokens), False

    allow_insecure = False
    i = 0
    while i < status_idx:
        tok = tokens[i]
        if tok == "--allow-insecure-legacy":
            allow_insecure = True
            i += 1
        elif tok == "--config-dir":
            i += 2
        else:
            i += 1

    sub_argv = tokens[status_idx + 1 :]
    skip_next = False
    for tok in sub_argv:
        if skip_next:
            skip_next = False
            continue
        if tok == "--":
            break
        if tok == "--allow-insecure-legacy":
            allow_insecure = True
        elif tok in _VALUE_FLAGS:
            skip_next = True
    return sub_argv, allow_insecure


def _wants_status_help(status_argv: Sequence[str]) -> bool:
    skip_next = False
    for tok in status_argv:
        if skip_next:
            skip_next = False
            continue
        if tok == "--":
            break
        if tok in ("-h", "--help"):
            return True
        if tok in _VALUE_FLAGS:
            skip_next = True
    return False


def build_status_parser(*, use_rich_help: bool = False, error_handler=None) -> argparse.ArgumentParser:
    """Build standalone argparse parser for `connpy status` matching full `connapp` semantics."""
    if use_rich_help:
        from ..connapp import _get_rich_help_formatter

        formatter_cls = _get_rich_help_formatter()
    else:
        formatter_cls = argparse.HelpFormatter

    parser = argparse.ArgumentParser(
        prog="connpy status",
        description="Show consolidated diagnostic status across vault, auth/TLS, sync, and MCP",
        formatter_class=formatter_cls,
    )
    if error_handler is not None:
        parser.error = error_handler
    parser.add_argument(
        "--check",
        dest="check",
        action="store_true",
        default=False,
        help="Verify remote auth/TLS and exit non-zero on FAIL",
    )
    parser.add_argument(
        "--json",
        dest="json_output",
        action="store_true",
        default=False,
        help="Output diagnostic report as single-line UTF-8 JSON",
    )
    parser.add_argument(
        "--allow-insecure-legacy",
        dest="allow_insecure_legacy",
        action="store_true",
        default=argparse.SUPPRESS,
        help=argparse.SUPPRESS,
    )
    parser.add_argument(
        "--config-dir",
        dest="config_dir",
        nargs=1,
        default=argparse.SUPPRESS,
        help=argparse.SUPPRESS,
    )
    return parser


def _status_argparse_error(message: str) -> None:
    printer.error(sanitize_log_message(message))
    sys.exit(2)


def run_status_fastpath(cfg_path: str | None, argv: Sequence[str]) -> Any:
    """Execute `conn status` strictly read-only without ServiceProvider, inventory load, or plugins."""
    status_argv, allow_insecure = _extract_status_subargs(argv)
    parser = build_status_parser(
        use_rich_help=_wants_status_help(status_argv),
        error_handler=_status_argparse_error,
    )
    args = parser.parse_args(status_argv)
    eff_cfg_path = cfg_path
    if eff_cfg_path is None:
        eff_cfg_path, _, _ = parse_cli_bootstrap_args_ex(["connpy", *argv])

    json_output = bool(getattr(args, "json_output", False))

    def _exec() -> Any:
        conf = configfile(conf=eff_cfg_path, recovery_mode=True, read_only=True)
        if not _is_mock_obj(conf):
            conf._allow_insecure_legacy = allow_insecure
        user_theme = conf.config.get("theme", {}) if isinstance(getattr(conf, "config", None), dict) else {}
        if isinstance(user_theme, dict):
            active_styles = printer.apply_theme(user_theme)
            if "rich_argparse" in sys.modules:
                from ..connapp import _get_rich_help_formatter

                _get_rich_help_formatter(active_styles)
        app_stub = SimpleNamespace(
            config=conf,
            services=None,
            allow_insecure_legacy=allow_insecure,
        )
        return StatusHandler(app_stub).dispatch(args)

    try:
        if json_output:
            with printer.redirect_stdout_to_stderr():
                return _exec()
        return _exec()
    except ConnpyError as exc:
        printer.error(sanitize_log_message(str(exc)))
        sys.exit(1)
    except KeyboardInterrupt:
        printer.warning("Operation cancelled by user.")
        sys.exit(130)


def _sanitize_json_obj(val: Any) -> Any:
    if isinstance(val, str):
        return sanitize_log_message(val)
    if isinstance(val, dict):
        return {sanitize_log_message(str(k)): _sanitize_json_obj(v) for k, v in val.items()}
    if isinstance(val, list):
        return [_sanitize_json_obj(item) for item in val]
    if isinstance(val, tuple):
        return [_sanitize_json_obj(item) for item in val]
    return val


def _safe_read_bounded_rc(path: str, max_bytes: int = _MAX_RC_READ_BYTES) -> str | None:
    if not os.path.lexists(path):
        return None
    open_flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
    try:
        fd = os.open(path, open_flags)
    except OSError:
        return None
    fd_owned = True
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode) or st.st_uid != os.getuid():
            return None
        with os.fdopen(fd, "rb") as fp:
            fd_owned = False
            raw = fp.read(max_bytes)
        return raw.decode("utf-8", errors="replace")
    except OSError:
        return None
    finally:
        if fd_owned:
            with suppress(OSError):
                os.close(fd)


class StatusHandler:
    """Strictly read-only diagnostic collector and Rich/JSON renderer for `conn status`."""

    def __init__(self, app: Any) -> None:
        self.app = app

    @staticmethod
    def _probe_existing_lock_nonblocking(lock_path: str) -> Literal["free", "busy", "unsafe"]:
        """Probe lockfile non-blockingly WITHOUT creating it (`0` O_CREAT)."""
        if not lock_path or not os.path.lexists(lock_path):
            return "free"
        open_flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
        try:
            fd = os.open(lock_path, open_flags)
        except FileNotFoundError:
            return "free"
        except OSError:
            return "unsafe"

        try:
            st = os.fstat(fd)
            if not stat.S_ISREG(st.st_mode) or st.st_uid != os.getuid():
                return "unsafe"
            try:
                fcntl.flock(fd, fcntl.LOCK_SH | fcntl.LOCK_NB)
            except OSError as exc:
                busy_errnos = {
                    e
                    for e in (
                        errno.EAGAIN,
                        errno.EACCES,
                        getattr(errno, "EWOULDBLOCK", errno.EAGAIN),
                    )
                    if e is not None
                }
                if isinstance(exc, BlockingIOError) or exc.errno in busy_errnos:
                    return "busy"
                return "unsafe"
            with suppress(OSError):
                fcntl.flock(fd, fcntl.LOCK_UN)
            return "free"
        finally:
            with suppress(OSError):
                os.close(fd)

    @staticmethod
    def _add_finding(
        findings: list[dict[str, Any]],
        section: str,
        severity: Literal["WARN", "FAIL"],
        summary: str,
        fix: str | None = None,
    ) -> None:
        findings.append(
            {
                "section": section,
                "severity": severity,
                "summary": sanitize_log_message(summary),
                "fix": sanitize_log_message(fix) if fix else None,
            }
        )

    @staticmethod
    def _decode_jwt_metadata(token: str) -> tuple[bool, dict[str, Any]]:
        parts = token.split(".")
        if len(parts) != 3 or not all(parts):
            return False, {}
        b64_payload = parts[1]
        if not _BASE64URL_RE.fullmatch(b64_payload):
            return False, {}
        padded = b64_payload + "=" * ((4 - len(b64_payload) % 4) % 4)
        try:
            payload_bytes = base64.urlsafe_b64decode(padded.encode("ascii"))
            payload = json.loads(payload_bytes.decode("utf-8"))
        except (ValueError, UnicodeDecodeError, binascii.Error):
            return False, {}
        if not isinstance(payload, dict):
            return False, {}

        raw_sub = payload.get("sub")
        subject = sanitize_log_message(str(raw_sub)) if raw_sub is not None else None
        exp = payload.get("exp")
        if exp is None:
            return True, {"subject": subject, "expires_at": None, "remaining_seconds": None, "expired": False}

        if isinstance(exp, bool) or not isinstance(exp, (int, float)):
            return False, {}
        exp_f = float(exp)
        if not math.isfinite(exp_f):
            return False, {}
        try:
            exp_dt = datetime.datetime.fromtimestamp(exp_f, tz=_UTC)
        except (OverflowError, OSError, ValueError):
            return False, {}

        remaining = exp_f - datetime.datetime.now(_UTC).timestamp()
        return True, {
            "subject": subject,
            "expires_at": exp_dt.strftime("%Y-%m-%d %H:%M:%S UTC"),
            "remaining_seconds": int(remaining),
            "expired": remaining <= 0,
        }

    def _collect_mode_context(
        self,
        cfg_obj: Any,
        cfg_dict: dict[str, Any],
        findings: list[dict[str, Any]],
    ) -> dict[str, Any]:
        defaultdir = getattr(cfg_obj, "defaultdir", None)
        cfg_file = getattr(cfg_obj, "file", None)
        config_exists = bool(isinstance(cfg_file, str) and cfg_file and os.path.lexists(cfg_file))
        parse_failed = bool(getattr(cfg_obj, "_recovery_parse_failed", False))

        service_mode = cfg_dict.get("service_mode", "local") if not parse_failed else "local"
        if not isinstance(service_mode, str) or not service_mode:
            service_mode = "local"
        remote_host = cfg_dict.get("remote_host") if not parse_failed else None
        if isinstance(remote_host, str):
            remote_host = remote_host.strip() or None
        else:
            remote_host = None

        if parse_failed:
            self._add_finding(
                findings,
                "mode_context",
                "FAIL",
                "config.yaml exists on disk but failed read/YAML/schema validation",
                "conn sync --restore",
            )

        if service_mode == "remote" and not remote_host:
            self._add_finding(
                findings,
                "mode_context",
                "FAIL",
                "service_mode is 'remote' but remote_host is not configured",
                "conn config --remote grpcs://HOST:PORT",
            )
        elif service_mode not in ("local", "remote"):
            self._add_finding(
                findings,
                "mode_context",
                "WARN",
                f"Unexpected service_mode '{service_mode}'",
                "conn config --service-mode local",
            )

        active_context = cfg_dict.get("current_context", "all") if not parse_failed else "all"
        if not isinstance(active_context, str) or not active_context:
            active_context = "all"
        ctx_err = False
        is_all_ctx = True
        if not parse_failed and cfg_dict:
            is_all_ctx = is_default_all_context_cfg(cfg_dict)
            if not is_all_ctx:
                _, ctx_err = compile_active_context_patterns_with_status(cfg_dict)
        if ctx_err:
            self._add_finding(
                findings,
                "mode_context",
                "WARN",
                f"Active context '{active_context}' has invalid regex pattern(s)",
                "conn context all --set",
            )
        elif not is_all_ctx:
            self._add_finding(
                findings,
                "mode_context",
                "WARN",
                f"Active context '{active_context}' is filtering visible nodes/folders",
                "conn context all --set",
            )

        conns = getattr(cfg_obj, "connections", None)
        case_sensitive = bool(cfg_dict.get("case", False)) if isinstance(cfg_dict, dict) else False
        legacy_status_shadowed = False
        if isinstance(conns, dict):
            for k in conns:
                if k == "type" or not isinstance(k, str):
                    continue
                if (k == "status") or (not case_sensitive and k.lower() == "status"):
                    legacy_status_shadowed = True
                    break
        if legacy_status_shadowed:
            self._add_finding(
                findings,
                "mode_context",
                "WARN",
                "Legacy node/folder named 'status' is shadowed by 'conn status'; access it via 'conn node status'",
                "conn node -s status",
            )

        return {
            "configfolder": defaultdir,
            "config_file": cfg_file,
            "config_exists": config_exists,
            "parse_failed": parse_failed,
            "service_mode": service_mode,
            "remote_host": remote_host,
            "active_context": active_context,
            "context_is_all": is_all_ctx,
            "legacy_status_node_shadowed": legacy_status_shadowed,
        }

    def _inspect_registry_mode_b_readonly(
        self,
        defaultdir: str | None,
        findings: list[dict[str, Any]],
    ) -> tuple[bool, bool, str | None]:
        """Strictly read-only Mode B detection without instantiating UserService."""
        if not defaultdir or not os.path.isdir(defaultdir):
            return False, False, None
        reg_path = os.path.join(defaultdir, "users", "registry.yaml")
        if not os.path.lexists(reg_path):
            return False, False, None
        try:
            raw = _safe_read_regular_file_bytes(
                reg_path, max_bytes=_MAX_REGISTRY_BYTES, allow_symlink=False
            )
            doc = _fast_yaml_safe_load(raw.decode("utf-8"))
        except Exception as exc:  # noqa: BLE001
            self._add_finding(
                findings,
                "vault",
                "FAIL",
                f"User registry (users/registry.yaml) is unreadable or corrupt: {exc}",
                "conn user --list",
            )
            return False, True, str(exc)

        if not isinstance(doc, dict):
            return False, True, None
        users = doc.get("users")
        if not isinstance(users, dict):
            return False, True, None
        norm_root = os.path.realpath(os.path.abspath(defaultdir))
        has_mode_b = any(
            isinstance(entry, dict)
            and entry.get("enabled", True) is not False
            and bool(cp := entry.get("config_path"))
            and os.path.realpath(os.path.abspath(str(cp))) == norm_root
            for entry in users.values()
        )
        return has_mode_b, True, None

    def _collect_vault(
        self,
        cfg_obj: Any,
        cfg_dict: dict[str, Any],
        config_exists: bool,
        parse_failed: bool,
        check: bool,
        findings: list[dict[str, Any]],
    ) -> dict[str, Any]:
        defaultdir = getattr(cfg_obj, "defaultdir", None)
        dir_exists = bool(isinstance(defaultdir, str) and defaultdir and os.path.isdir(defaultdir))

        vault_lock_state = "free"
        mig_journal = False
        res_journal = False
        if dir_exists:
            assert isinstance(defaultdir, str)
            vault_lock_state = self._probe_existing_lock_nonblocking(
                os.path.join(defaultdir, VAULT_LOCK_FILENAME)
            )
            if vault_lock_state == "busy":
                self._add_finding(
                    findings,
                    "vault",
                    "WARN",
                    "User vault lock (.vault.lock) is currently held by another process",
                    None,
                )
            elif vault_lock_state == "unsafe":
                self._add_finding(
                    findings,
                    "vault",
                    "FAIL",
                    "User vault lock (.vault.lock) is unsafe (symlink/FIFO/owner mismatch)",
                    "conn security status",
                )
            mig_journal = os.path.lexists(os.path.join(defaultdir, MIGRATE_JOURNAL_FILENAME))
            res_journal = os.path.lexists(os.path.join(defaultdir, RESTORE_JOURNAL_FILENAME))
            if mig_journal:
                self._add_finding(
                    findings,
                    "vault",
                    "FAIL",
                    "Interrupted vault migration detected (.migrate.journal.json)",
                    "conn security migrate --resume",
                )
            if res_journal:
                self._add_finding(
                    findings,
                    "vault",
                    "FAIL",
                    "Interrupted Drive restore detected (.restore.journal.json)",
                    "conn security restore-recover --resume",
                )

        store = getattr(cfg_obj, "secret_store", None)
        key_path = getattr(cfg_obj, "key", None)
        residual_osk = bool(isinstance(key_path, str) and key_path and os.path.lexists(key_path))
        vault_mode = "uninitialized"
        vault_st: dict[str, Any] = {
            "v2_active": False,
            "keybag_exists": False,
            "unlocked": False,
            "unlock_source": None,
            "keyutils_ttl_remaining": None,
            "slots": [],
            "vault_keyset_consistent": True,
        }
        keybag_error: str | None = None
        if store is not None and not _is_mock_obj(store) and dir_exists:
            try:
                vault_st = store.get_status(repair_keyset=False, allow_keyring=check)
            except Exception as exc:  # noqa: BLE001
                keybag_error = sanitize_log_message(str(exc))
                self._add_finding(
                    findings,
                    "vault",
                    "FAIL",
                    f"Vault keybag error: {keybag_error}",
                    "conn security status",
                )
            else:
                if vault_st.get("v2_active"):
                    vault_mode = "enc:v2"
                    if not vault_st.get("vault_keyset_consistent", True):
                        self._add_finding(
                            findings,
                            "vault",
                            "WARN",
                            "Vault keyset marker (.vault.keyset) is missing or out of sync",
                            "conn security status",
                        )
                    if vault_st.get("portable_rekey_pending"):
                        self._add_finding(
                            findings,
                            "vault",
                            "WARN",
                            "Portable keybag rekey is pending unlock merge",
                            "conn security unlock",
                        )
                    if not vault_st.get("unlocked"):
                        self._add_finding(
                            findings,
                            "vault",
                            "WARN",
                            "enc:v2 vault is locked",
                            "conn security unlock",
                        )
                    if residual_osk:
                        self._add_finding(
                            findings,
                            "vault",
                            "WARN",
                            "Legacy .osk RSA key remains alongside enc:v2 vault",
                            "conn security retire-legacy",
                        )
                elif config_exists or residual_osk:
                    vault_mode = "v1_legacy"
                    self._add_finding(
                        findings,
                        "vault",
                        "WARN",
                        "Vault is using legacy v1 RSA encryption (.osk)",
                        "conn security migrate",
                    )
        elif config_exists or residual_osk:
            vault_mode = "v1_legacy"
            self._add_finding(
                findings,
                "vault",
                "WARN",
                "Vault is using legacy v1 RSA encryption (.osk)",
                "conn security migrate",
            )

        dup_uids = getattr(cfg_obj, "_diagnostic_duplicate_uids", None) or []
        if dup_uids:
            self._add_finding(
                findings,
                "vault",
                "WARN",
                f"Detected {len(dup_uids)} duplicate node unique_id(s)",
                "conn security repair-ids",
            )

        misplaced_keys: list[str] = []
        if not parse_failed and isinstance(cfg_dict, dict) and cfg_dict:
            _, legacy_present = extract_legacy_daemon_keys_from_config_dict({"config": cfg_dict})
            extra_srv = [k for k in sorted(SERVER_ONLY_SETTING_KEYS) if k in cfg_dict and k not in legacy_present]
            misplaced_keys = sorted(set(legacy_present) | set(extra_srv))
            if misplaced_keys:
                self._add_finding(
                    findings,
                    "vault",
                    "WARN",
                    f"Misplaced server setting(s) in config.yaml: {', '.join(misplaced_keys)}",
                    "conn server migrate",
                )

        srv_lock_state = "free"
        srv_mig_j = False
        srv_res_j = False
        srv_restart = False
        has_mode_b = False
        reg_exists = False
        srv_state: str | None = None
        srv_vault_info: dict[str, Any] | None = None
        login_rate_limit_enabled: bool | None = None

        if dir_exists:
            assert isinstance(defaultdir, str)
            srv_lock_state = self._probe_existing_lock_nonblocking(
                os.path.join(defaultdir, SERVER_VAULT_LOCK_FILENAME)
            )
            if srv_lock_state == "busy":
                self._add_finding(
                    findings,
                    "vault",
                    "WARN",
                    "Server vault lock (.server.vault.lock) is currently held",
                    None,
                )
            elif srv_lock_state == "unsafe":
                self._add_finding(
                    findings,
                    "vault",
                    "FAIL",
                    "Server vault lock (.server.vault.lock) is unsafe",
                    "conn security --server status",
                )
            srv_mig_j = os.path.lexists(os.path.join(defaultdir, SERVER_MIGRATE_JOURNAL_FILENAME))
            srv_res_j = os.path.lexists(os.path.join(defaultdir, SERVER_RESTORE_JOURNAL_FILENAME))
            srv_restart = os.path.lexists(os.path.join(defaultdir, SERVER_RESTART_REQUIRED_FILENAME))
            if srv_mig_j:
                self._add_finding(
                    findings,
                    "vault",
                    "FAIL",
                    "Interrupted server migration detected (.server_migrate.journal.json)",
                    "conn server migrate --resume",
                )
            if srv_res_j:
                self._add_finding(
                    findings,
                    "vault",
                    "FAIL",
                    "Interrupted server restore detected (.server_restore.journal.json)",
                    "conn server restore-recover --resume",
                )
            if srv_restart:
                self._add_finding(
                    findings,
                    "vault",
                    "WARN",
                    "Server restart required marker (.server_restart_required) is present",
                    None,
                )

            has_mode_b, reg_exists, reg_err = self._inspect_registry_mode_b_readonly(defaultdir, findings)
            if has_mode_b:
                self._add_finding(
                    findings,
                    "vault",
                    "WARN",
                    "Mode B user(s) in users/registry.yaml point to server root directory",
                    "conn server migrate",
                )

            srv_yaml_exists = os.path.lexists(os.path.join(defaultdir, SERVER_CONFIG_FILENAME))
            srv_kb_exists = os.path.lexists(os.path.join(defaultdir, SERVER_KEYBAG_FILENAME))
            has_server_context = bool(
                srv_yaml_exists
                or srv_kb_exists
                or has_post_migration_evidence(defaultdir)
                or reg_exists
                or reg_err
                or misplaced_keys
            )
            if has_server_context:
                srv_cfg = ServerConfig(
                    defaultdir,
                    has_mode_b_at_root=has_mode_b,
                    raise_on_error=False,
                    recovery_mode=True,
                )
                srv_state = srv_cfg.state
                if srv_state == "C":
                    self._add_finding(
                        findings,
                        "vault",
                        "FAIL",
                        "Server configuration is in fail-closed State C",
                        "conn server show",
                    )
                elif srv_state == "B" and (reg_exists or srv_kb_exists) and not misplaced_keys:
                    self._add_finding(
                        findings,
                        "vault",
                        "WARN",
                        "Server is in pre-migration State B fallback (server.yaml missing)",
                        "conn server migrate",
                    )
                elif srv_state == "A":
                    try:
                        rl_cfg = resolve_login_rate_limit_config(server_config=srv_cfg)
                        login_rate_limit_enabled = bool(rl_cfg.enabled)
                        if not rl_cfg.enabled:
                            self._add_finding(
                                findings,
                                "vault",
                                "WARN",
                                "Server login_rate_limit protection is disabled",
                                None,
                            )
                    except InvalidConfigurationError as rl_exc:
                        self._add_finding(
                            findings,
                            "vault",
                            "FAIL",
                            f"Invalid server login_rate_limit configuration: {rl_exc}",
                            "conn server show",
                        )

            if srv_kb_exists:
                srv_store = SecretStore(defaultdir, vault_domain="server")
                try:
                    srv_v = srv_store.get_status(repair_keyset=False, allow_keyring=check)
                    srv_vault_info = {
                        "v2_active": bool(srv_v.get("v2_active")),
                        "unlocked": bool(srv_v.get("unlocked")),
                        "unlock_source": srv_v.get("unlock_source"),
                        "keyutils_ttl_remaining": srv_v.get("keyutils_ttl_remaining"),
                        "slots": list(srv_v.get("slots") or []),
                        "vault_keyset_consistent": bool(srv_v.get("vault_keyset_consistent", True)),
                    }
                    if not srv_v.get("unlocked"):
                        self._add_finding(
                            findings,
                            "vault",
                            "WARN",
                            "Server enc:v2 vault is locked",
                            "conn security --server unlock",
                        )
                    if not srv_v.get("vault_keyset_consistent", True):
                        self._add_finding(
                            findings,
                            "vault",
                            "WARN",
                            "Server vault keyset marker (.server.vault.keyset) is out of sync",
                            "conn security --server status",
                        )
                except Exception as exc:  # noqa: BLE001
                    srv_vault_info = {"v2_active": True, "unlocked": False, "keybag_error": str(exc)}
                    self._add_finding(
                        findings,
                        "vault",
                        "FAIL",
                        f"Server vault keybag error: {exc}",
                        "conn security --server status",
                    )

        return {
            "mode": vault_mode,
            "v2_active": bool(vault_st.get("v2_active")),
            "unlocked": bool(vault_st.get("unlocked")),
            "unlock_source": vault_st.get("unlock_source"),
            "keyutils_ttl_remaining": vault_st.get("keyutils_ttl_remaining"),
            "slots": list(vault_st.get("slots") or []),
            "vault_keyset_consistent": bool(vault_st.get("vault_keyset_consistent", True)),
            "lock_state": vault_lock_state,
            "residual_osk": residual_osk,
            "migration_journal_present": mig_journal,
            "restore_journal_present": res_journal,
            "duplicate_uid_count": len(dup_uids),
            "misplaced_server_keys": misplaced_keys,
            "keybag_error": keybag_error,
            "server_state": srv_state,
            "server_lock_state": srv_lock_state,
            "server_migration_journal_present": srv_mig_j,
            "server_restore_journal_present": srv_res_j,
            "server_restart_required": srv_restart,
            "mode_b_at_root": has_mode_b,
            "server_vault": srv_vault_info,
            "login_rate_limit_enabled": login_rate_limit_enabled,
        }

    def _collect_auth_tls(
        self,
        cfg_obj: Any,
        cfg_dict: dict[str, Any],
        service_mode: str,
        remote_host: str | None,
        check: bool,
        allow_insecure: bool,
        findings: list[dict[str, Any]],
    ) -> dict[str, Any]:
        endpoint = None
        endpoint_valid = True
        if remote_host:
            try:
                endpoint = tls.parse_grpc_endpoint(
                    remote_host,
                    allow_insecure_legacy=allow_insecure,
                )
            except InvalidConfigurationError as exc:
                endpoint_valid = False
                self._add_finding(
                    findings,
                    "auth_tls",
                    "FAIL",
                    f"Invalid remote_host '{remote_host}': {exc}",
                    "conn config --remote grpcs://HOST:PORT",
                )
            else:
                if endpoint.scheme == "grpc" and not endpoint.is_loopback:
                    self._add_finding(
                        findings,
                        "auth_tls",
                        "WARN",
                        f"Non-loopback endpoint '{endpoint.target}' uses plaintext grpc://",
                        f"conn config --remote grpcs://{endpoint.target}",
                    )

        env_ca = (os.environ.get("CONNPY_TLS_CA_CERT") or "").strip()
        tls_sec = cfg_dict.get("tls") if isinstance(cfg_dict.get("tls"), dict) else {}
        cfg_ca = str(tls_sec.get("ca_cert") or "").strip()
        eff_ca = env_ca or cfg_ca or None
        ca_source = "CONNPY_TLS_CA_CERT" if env_ca else ("tls.ca_cert" if cfg_ca else None)
        ca_valid: bool | None = None
        ca_days_remaining: float | None = None
        ca_sha256: str | None = None
        if eff_ca:
            try:
                ca_info = tls.validate_client_ca_cert_file(eff_ca)
                ca_sha256 = ca_info["sha256"]
                ca_days_remaining = round(float(ca_info["days_remaining"]), 2)
                if not ca_info["is_time_valid"]:
                    ca_valid = False
                    self._add_finding(
                        findings,
                        "auth_tls",
                        "FAIL",
                        f"Configured CA certificate ({ca_source}) is expired or not yet valid",
                        "conn config --ca-cert /path/to/ca.crt",
                    )
                else:
                    ca_valid = True
                    if ca_info["days_remaining"] <= 14.0:
                        self._add_finding(
                            findings,
                            "auth_tls",
                            "WARN",
                            f"Configured CA certificate ({ca_source}) expires in {max(0, int(ca_info['days_remaining']))}d",
                            "conn config --ca-cert /path/to/ca.crt",
                        )
                if not ca_info["has_ca_basic_constraints"]:
                    self._add_finding(
                        findings,
                        "auth_tls",
                        "WARN",
                        f"Configured CA certificate ({ca_source}) lacks BasicConstraints CA:TRUE",
                        None,
                    )
            except InvalidConfigurationError as exc:
                ca_valid = False
                self._add_finding(
                    findings,
                    "auth_tls",
                    "FAIL",
                    f"Invalid CA certificate ({ca_source}): {exc}",
                    "conn config --ca-cert /path/to/ca.crt",
                )

        store = TokenStore.for_config(cfg_obj)
        scope_arg = endpoint.target if endpoint is not None else remote_host
        tok: str | None = None
        tok_source: str | None = None
        tok_type: str | None = None
        tok_masked: str | None = None
        tok_subject: str | None = None
        tok_expires_at: str | None = None
        tok_resolve_err = False

        try:
            tok, tok_source = store.resolve_token_with_source(
                scope_arg,
                keyring_timeout=(None if check else STATUS_FAST_KEYRING_TIMEOUT_SECONDS),
            )
        except TokenStoreSecurityError as exc:
            tok_resolve_err = True
            fix_cmd = f"chmod 600 {store.token_file}" if store.token_file else "conn login"
            self._add_finding(
                findings,
                "auth_tls",
                "FAIL",
                f"Token store security error: {exc}",
                fix_cmd,
            )
        except TokenStoreError as exc:
            tok_resolve_err = True
            if "timed out" in str(exc).lower():
                if not check:
                    self._add_finding(
                        findings,
                        "auth_tls",
                        "WARN",
                        "OS keyring lookup did not complete within 80ms (run 'conn status --check')",
                        "conn status --check",
                    )
                else:
                    sev: Literal["WARN", "FAIL"] = "FAIL" if service_mode == "remote" else "WARN"
                    self._add_finding(
                        findings,
                        "auth_tls",
                        sev,
                        f"OS keyring lookup timed out after {KEYRING_RESOLVE_TIMEOUT_SECONDS:.1f}s (check OS keyring daemon or export CONNPY_TOKEN)",
                        "conn login",
                    )
            else:
                self._add_finding(
                    findings,
                    "auth_tls",
                    "FAIL",
                    f"Token store error: {exc}",
                    "conn login",
                )

        if tok:
            if tok.startswith("cnp_pat_"):
                tok_type = "pat"
                if _PAT_TOKEN_RE.fullmatch(tok):
                    tok_masked = f"{tok[:16]}..."
                else:
                    tok_masked = "cnp_pat_***"
                    self._add_finding(
                        findings,
                        "auth_tls",
                        "WARN",
                        "Local Personal Access Token (PAT) has malformed format",
                        "conn login",
                    )
            else:
                ok_jwt, jwt_meta = self._decode_jwt_metadata(tok)
                if not ok_jwt:
                    tok_type = "unknown"
                    tok_masked = "***"
                    self._add_finding(
                        findings,
                        "auth_tls",
                        "WARN",
                        "Unparseable local session token",
                        "conn login",
                    )
                else:
                    tok_type = "jwt"
                    tok_subject = jwt_meta.get("subject")
                    tok_expires_at = jwt_meta.get("expires_at")
                    tok_masked = f"jwt:{tok_subject}" if tok_subject else "jwt:***"
                    rem_s = jwt_meta.get("remaining_seconds")
                    if rem_s is not None:
                        if rem_s <= 0:
                            self._add_finding(
                                findings,
                                "auth_tls",
                                "FAIL",
                                "Local session JWT has expired",
                                "conn login",
                            )
                        elif rem_s <= 7200:
                            self._add_finding(
                                findings,
                                "auth_tls",
                                "WARN",
                                f"Local session JWT expires in {max(0, int(rem_s // 60))}m",
                                "conn login",
                            )
        elif not tok_resolve_err and service_mode == "remote":
            self._add_finding(
                findings,
                "auth_tls",
                "WARN",
                "No local authentication token found for remote server",
                "conn login",
            )

        tls_probe: dict[str, Any] | None = None
        remote_reachable: bool | None = None
        sso_providers: list[str] | None = None
        auth_verified: bool | None = None
        pat_days_remaining: float | None = None

        if check and endpoint is not None:
            try:
                tls_probe = tls.probe_tls_handshake(
                    endpoint,
                    config=cfg_obj,
                    timeout=STATUS_CHECK_RPC_TIMEOUT_SECONDS,
                )
                cert_days = tls_probe.get("cert_days_remaining")
                if cert_days is not None:
                    if cert_days <= 0:
                        self._add_finding(
                            findings,
                            "auth_tls",
                            "FAIL",
                            "Server TLS leaf certificate has expired",
                            None,
                        )
                    elif cert_days <= 14.0:
                        self._add_finding(
                            findings,
                            "auth_tls",
                            "WARN",
                            f"Server TLS leaf certificate expires in {max(0, int(cert_days))}d",
                            None,
                        )
            except (ConnpyError, InvalidConfigurationError, Exception) as exc:  # noqa: BLE001
                tls_probe = {"tls_enabled": endpoint.scheme != "grpc", "error": sanitize_log_message(str(exc))}
                self._add_finding(
                    findings,
                    "auth_tls",
                    "FAIL",
                    f"TLS handshake check failed: {exc}",
                    "conn config --ca-cert /path/to/ca.crt",
                )

            from google.protobuf.empty_pb2 import Empty

            from ..grpc_layer import connpy_pb2_grpc
            from ..grpc_layer.stubs import AuthStub

            raw_ch = None
            try:
                ch, raw_ch, _ = tls.build_client_channel(
                    endpoint.normalized_config_value,
                    config=cfg_obj,
                    token_provider=(lambda: tok) if tok else None,
                    allow_insecure_legacy=allow_insecure,
                )
                try:
                    sso_resp = connpy_pb2_grpc.AuthServiceStub(ch).get_sso_providers(
                        Empty(),
                        timeout=STATUS_CHECK_RPC_TIMEOUT_SECONDS,
                    )
                    remote_reachable = True
                    sso_providers = [
                        sanitize_log_message(str(p)) for p in (getattr(sso_resp, "providers", None) or ())
                    ]
                except Exception as exc:  # noqa: BLE001
                    remote_reachable = False
                    self._add_finding(
                        findings,
                        "auth_tls",
                        "FAIL",
                        f"Remote gRPC probe failed: {tls.format_tls_error_hint(str(exc), endpoint)}",
                        None,
                    )

                if tok and remote_reachable is not False:
                    auth_stub = AuthStub(ch, remote_host=endpoint.normalized_config_value)
                    try:
                        tokens_list = auth_stub.list_api_tokens(timeout=STATUS_CHECK_RPC_TIMEOUT_SECONDS)
                        auth_verified = True
                        if tok.startswith("cnp_pat_"):
                            matches = [
                                t
                                for t in (tokens_list or [])
                                if isinstance(t, dict) and t.get("token_prefix") == tok[:16]
                            ]
                            if len(matches) == 1:
                                raw_exp = matches[0].get("expires_at")
                                if isinstance(raw_exp, str) and raw_exp.strip():
                                    iso = raw_exp.strip()
                                    if iso.endswith(("Z", "z")):
                                        iso = iso[:-1] + "+00:00"
                                    try:
                                        exp_dt = datetime.datetime.fromisoformat(iso)
                                        if exp_dt.tzinfo is None:
                                            exp_dt = exp_dt.replace(tzinfo=_UTC)
                                        days_rem = (exp_dt - datetime.datetime.now(_UTC)).total_seconds() / 86400.0
                                        pat_days_remaining = round(days_rem, 2)
                                        if days_rem <= 0:
                                            self._add_finding(
                                                findings,
                                                "auth_tls",
                                                "FAIL",
                                                "Remote PAT has expired",
                                                "conn login",
                                            )
                                        elif days_rem <= 7.0:
                                            self._add_finding(
                                                findings,
                                                "auth_tls",
                                                "WARN",
                                                f"Remote PAT expires in {max(0, int(days_rem))}d",
                                                "conn login --create-token <name> --save",
                                            )
                                    except (ValueError, TypeError, OverflowError):
                                        pass
                    except Exception as exc:  # noqa: BLE001
                        grpc_code = getattr(exc, "grpc_code", None)
                        if grpc_code is None and callable(getattr(exc, "code", None)):
                            with suppress(Exception):
                                grpc_code = exc.code()
                        import grpc

                        msg_low = str(exc).lower()
                        if grpc_code == grpc.StatusCode.UNAUTHENTICATED or any(
                            m in msg_low
                            for m in ("unauthenticated", "invalid or expired token", "authorization token is missing")
                        ):
                            auth_verified = False
                            self._add_finding(
                                findings,
                                "auth_tls",
                                "FAIL",
                                "Remote authentication failed (token invalid, revoked, or expired)",
                                "conn login",
                            )
                        elif grpc_code == grpc.StatusCode.PERMISSION_DENIED:
                            auth_verified = True
                            self._add_finding(
                                findings,
                                "auth_tls",
                                "WARN",
                                "Token accepted, but permission denied to inspect PAT metadata",
                                None,
                            )
                        else:
                            auth_verified = False
                            self._add_finding(
                                findings,
                                "auth_tls",
                                "FAIL",
                                f"Remote token verification failed: {tls.format_tls_error_hint(str(exc), endpoint)}",
                                "conn login",
                            )
            except Exception as exc:  # noqa: BLE001
                if remote_reachable is None:
                    remote_reachable = False
                    self._add_finding(
                        findings,
                        "auth_tls",
                        "FAIL",
                        f"Failed to construct remote gRPC channel: {tls.format_tls_error_hint(str(exc), endpoint)}",
                        "conn config --ca-cert /path/to/ca.crt",
                    )
            finally:
                if raw_ch is not None:
                    with suppress(Exception):
                        raw_ch.close()

        return {
            "endpoint": endpoint.normalized_config_value if endpoint is not None else remote_host,
            "endpoint_valid": endpoint_valid,
            "ca_cert_path": eff_ca,
            "ca_source": ca_source,
            "ca_valid": ca_valid,
            "ca_days_remaining": ca_days_remaining,
            "ca_sha256": ca_sha256,
            "token_present": bool(tok),
            "token_source": tok_source,
            "token_type": tok_type,
            "token_masked": tok_masked,
            "token_subject": tok_subject,
            "token_expires_at": tok_expires_at,
            "tls_probe": tls_probe,
            "remote_reachable": remote_reachable,
            "sso_providers": sso_providers,
            "auth_verified": auth_verified,
            "pat_days_remaining": pat_days_remaining,
        }

    def _collect_sync(
        self,
        cfg_obj: Any,
        cfg_dict: dict[str, Any],
        findings: list[dict[str, Any]],
    ) -> dict[str, Any]:
        defaultdir = getattr(cfg_obj, "defaultdir", None)
        dir_exists = bool(isinstance(defaultdir, str) and defaultdir and os.path.isdir(defaultdir))
        sync_enabled = bool(cfg_dict.get("sync", False))
        sync_remote = bool(cfg_dict.get("sync_remote", False))

        sync_instance: str | None = None
        sync_instance_src = "unknown"
        try:
            sync_instance, sync_instance_src = resolve_sync_instance_with_source(cfg_dict)
        except (TypeError, ValueError) as exc:
            self._add_finding(
                findings,
                "sync",
                "WARN",
                f"Invalid sync_instance setting: {exc}",
                "conn config --sync-instance <name>",
            )

        sync_retention: int | None = None
        try:
            sync_retention = get_effective_sync_retention(cfg_dict)
        except (TypeError, ValueError) as exc:
            self._add_finding(
                findings,
                "sync",
                "WARN",
                f"Invalid sync_retention setting: {exc}",
                "conn config --sync-retention 20",
            )

        gtoken_present = False
        gtoken_valid = False
        pending_lock_state = "free"
        pending_state: str = "absent"
        remote_pending_lock_state = "free"
        remote_pending_state: str = "absent"
        txn_marker_present = False
        portable_pending_present = False

        if dir_exists:
            assert isinstance(defaultdir, str)
            gtok_path = os.path.join(defaultdir, "gtoken.json")
            gtoken_present = os.path.lexists(gtok_path)
            if gtoken_present:
                open_flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
                fd = -1
                try:
                    fd = os.open(gtok_path, open_flags)
                    st = os.fstat(fd)
                    if (
                        stat.S_ISREG(st.st_mode)
                        and st.st_uid == os.getuid()
                        and (st.st_mode & 0o077) == 0
                        and st.st_size <= _MAX_GTOKEN_BYTES
                    ):
                        with os.fdopen(fd, "rb") as fp:
                            fd = -1
                            raw = fp.read(_MAX_GTOKEN_BYTES + 1)
                        if len(raw) <= _MAX_GTOKEN_BYTES:
                            parsed = json.loads(raw.decode("utf-8"))
                            if isinstance(parsed, dict) and (
                                parsed.get("refresh_token") or parsed.get("token")
                            ):
                                gtoken_valid = True
                except (OSError, ValueError, UnicodeDecodeError):
                    gtoken_valid = False
                finally:
                    if fd >= 0:
                        with suppress(OSError):
                            os.close(fd)
                if sync_enabled and not gtoken_valid:
                    self._add_finding(
                        findings,
                        "sync",
                        "WARN",
                        "Auto-sync is enabled but gtoken.json is invalid or has unsafe permissions",
                        "conn sync --login",
                    )
            elif sync_enabled:
                self._add_finding(
                    findings,
                    "sync",
                    "WARN",
                    "Auto-sync is enabled but Google Drive token (gtoken.json) is missing",
                    "conn sync --login",
                )

            pending_lock_state = self._probe_existing_lock_nonblocking(
                os.path.join(defaultdir, SYNC_PENDING_LOCK_FILENAME)
            )
            if pending_lock_state == "busy":
                pending_state = "busy"
                self._add_finding(
                    findings,
                    "sync",
                    "WARN",
                    "Local sync lock (.sync.pending.lock) is currently held",
                    "conn sync --once",
                )
            elif pending_lock_state == "unsafe":
                pending_state = "unsafe"
                self._add_finding(
                    findings,
                    "sync",
                    "FAIL",
                    "Local sync lock (.sync.pending.lock) is unsafe",
                    "conn sync --clear-pending",
                )
            elif os.path.lexists(os.path.join(defaultdir, SYNC_PENDING_FILENAME)):
                tok, _ = _read_pending_marker_raw(defaultdir)
                if tok == "present_malformed":
                    pending_state = "malformed"
                    self._add_finding(
                        findings,
                        "sync",
                        "FAIL",
                        "Malformed local pending sync marker (.sync.pending)",
                        "conn sync --clear-pending",
                    )
                elif tok is not None:
                    pending_state = "present"
                    self._add_finding(
                        findings,
                        "sync",
                        "WARN",
                        "Local pending Drive sync marker (.sync.pending) awaiting upload",
                        "conn sync --once",
                    )

            remote_pending_lock_state = self._probe_existing_lock_nonblocking(
                os.path.join(defaultdir, REMOTE_SYNC_PENDING_LOCK_FILENAME)
            )
            if remote_pending_lock_state == "busy":
                remote_pending_state = "busy"
                self._add_finding(
                    findings,
                    "sync",
                    "WARN",
                    "Remote sync lock (.remote_sync.pending.lock) is currently held",
                    "conn sync --once --scope remote-user",
                )
            elif remote_pending_lock_state == "unsafe":
                remote_pending_state = "unsafe"
                self._add_finding(
                    findings,
                    "sync",
                    "FAIL",
                    "Remote sync lock (.remote_sync.pending.lock) is unsafe",
                    "conn sync --clear-pending",
                )
            elif os.path.lexists(os.path.join(defaultdir, REMOTE_SYNC_PENDING_FILENAME)):
                r_seq, _ = _read_remote_pending_marker_raw(defaultdir)
                if r_seq == "present_malformed":
                    remote_pending_state = "malformed"
                    self._add_finding(
                        findings,
                        "sync",
                        "FAIL",
                        "Malformed remote pending sync marker (.remote_sync.pending)",
                        "conn sync --clear-pending",
                    )
                elif r_seq is not None:
                    remote_pending_state = "present"
                    self._add_finding(
                        findings,
                        "sync",
                        "WARN",
                        "Remote pending Drive sync marker (.remote_sync.pending) awaiting upload",
                        "conn sync --once --scope remote-user",
                    )

            txn_marker_present = os.path.lexists(
                os.path.join(defaultdir, ".restore.txn.json")
            ) or os.path.lexists(os.path.join(defaultdir, ".sync.txn"))
            if txn_marker_present:
                self._add_finding(
                    findings,
                    "sync",
                    "WARN",
                    "Residual sync/restore transaction marker present (.restore.txn.json / .sync.txn)",
                    "conn sync --status",
                )

            portable_pending_present = os.path.lexists(
                os.path.join(defaultdir, PORTABLE_KEYBAG_PENDING_FILENAME)
            )
            if portable_pending_present:
                self._add_finding(
                    findings,
                    "sync",
                    "WARN",
                    "Pending portable keybag sidecar (.keybag.portable.pending.json) awaiting unlock merge",
                    "conn security unlock",
                )

        return {
            "sync_enabled": sync_enabled,
            "sync_remote": sync_remote,
            "sync_instance": sync_instance,
            "sync_instance_source": sync_instance_src,
            "sync_retention": sync_retention,
            "gtoken_present": gtoken_present,
            "gtoken_valid": gtoken_valid,
            "pending_lock_state": pending_lock_state,
            "pending_state": pending_state,
            "remote_pending_lock_state": remote_pending_lock_state,
            "remote_pending_state": remote_pending_state,
            "txn_marker_present": txn_marker_present,
            "portable_keybag_pending_present": portable_pending_present,
        }

    def _collect_mcp_completion(
        self,
        cfg_obj: Any,
        cfg_dict: dict[str, Any],
        findings: list[dict[str, Any]],
    ) -> dict[str, Any]:
        defaultdir = getattr(cfg_obj, "defaultdir", None)
        dir_exists = bool(isinstance(defaultdir, str) and defaultdir and os.path.isdir(defaultdir))

        candidates: list[str] = []
        env_pdir = (os.environ.get("CONNPY_MCP_PROPOSAL_DIR") or "").strip()
        if env_pdir:
            candidates.append(env_pdir)
        ai_sec = cfg_dict.get("ai") if isinstance(cfg_dict.get("ai"), dict) else {}
        mcp_pol = ai_sec.get("mcp_policy") if isinstance(ai_sec.get("mcp_policy"), dict) else {}
        cfg_pdir = mcp_pol.get("proposal_dir") or ai_sec.get("proposal_dir")
        if isinstance(cfg_pdir, str) and cfg_pdir.strip():
            candidates.append(cfg_pdir.strip())
        if isinstance(defaultdir, str) and defaultdir:
            candidates.append(os.path.join(defaultdir, "proposals"))
        if not env_pdir and not (isinstance(cfg_pdir, str) and cfg_pdir.strip()):
            candidates.append(
                os.path.join(
                    os.path.realpath(tempfile.gettempdir()),
                    f"connpy_mcp_proposals_{os.getuid()}",
                )
            )

        checked_dirs: list[str] = []
        seen_dirs: set[str] = set()
        total_pending = 0
        integrity_failures: list[str] = []
        for raw_pdir in candidates:
            abs_pdir = os.path.abspath(os.path.expanduser(raw_pdir))
            if abs_pdir in seen_dirs:
                continue
            seen_dirs.add(abs_pdir)
            if not os.path.lexists(abs_pdir) or os.path.islink(abs_pdir) or not os.path.isdir(abs_pdir):
                continue
            if not os.path.lexists(os.path.join(abs_pdir, ".proposal_hmac.key")):
                continue
            checked_dirs.append(abs_pdir)
            from ..mcp_core.proposals import ProposalError, ProposalStore

            try:
                pstore = ProposalStore(
                    abs_pdir,
                    create_key=False,
                    read_only=True,
                    config_dir=defaultdir if isinstance(defaultdir, str) and defaultdir else None,
                )
                res = pstore.list_proposals()
            except (ProposalError, OSError) as exc:
                integrity_failures.append(f"{abs_pdir}: {exc}")
                self._add_finding(
                    findings,
                    "mcp_completion",
                    "FAIL",
                    f"MCP proposal store error in {abs_pdir}: {exc}",
                    "conn ai --mcp proposals list",
                )
                continue

            dir_failures = list(res.get("integrity_failures") or [])
            if dir_failures:
                integrity_failures.extend(str(f) for f in dir_failures)
                self._add_finding(
                    findings,
                    "mcp_completion",
                    "FAIL",
                    f"MCP proposal integrity failure(s) in {abs_pdir}: {', '.join(str(f) for f in dir_failures)}",
                    "conn ai --mcp proposals list",
                )
            pending_here = sum(
                1
                for item in (res.get("proposals") or [])
                if isinstance(item, dict) and item.get("status") in ("pending", "pending_unlock")
            )
            total_pending += pending_here

        if total_pending > 0:
            self._add_finding(
                findings,
                "mcp_completion",
                "WARN",
                f"{total_pending} pending MCP proposal(s) awaiting review",
                "conn ai --mcp proposals list",
            )

        home_dir = os.path.expanduser("~")
        completion_installed = False
        rc_checked: list[str] = []
        for rc_name in (".bashrc", ".bash_profile", ".zshrc"):
            rc_path = os.path.join(home_dir, rc_name)
            txt = _safe_read_bounded_rc(rc_path)
            if txt is not None:
                rc_checked.append(rc_name)
                if "connpy.completion" in txt or "connpy config --completion" in txt:
                    completion_installed = True

        unsafe_cache_files: list[str] = []
        if dir_exists:
            assert isinstance(defaultdir, str)
            parent_unsafe = False
            with suppress(OSError):
                p_st = os.lstat(defaultdir)
                parent_unsafe = (
                    stat.S_ISLNK(p_st.st_mode)
                    or not stat.S_ISDIR(p_st.st_mode)
                    or p_st.st_uid != os.getuid()
                    or _is_unsafe_non_owner_writable(p_st)
                )
            for cname in (
                ".fzf_nodes_cache.txt",
                ".folders_cache.txt",
                ".profiles_cache.txt",
                ".config.cache.json",
            ):
                cpath = os.path.join(defaultdir, cname)
                if not os.path.lexists(cpath):
                    continue
                try:
                    c_st = os.lstat(cpath)
                    bad_file = (
                        stat.S_ISLNK(c_st.st_mode)
                        or not stat.S_ISREG(c_st.st_mode)
                        or c_st.st_uid != os.getuid()
                        or (stat.S_IMODE(c_st.st_mode) & 0o077) != 0
                        or parent_unsafe
                    )
                except OSError:
                    bad_file = True
                if bad_file:
                    unsafe_cache_files.append(cname)
            if unsafe_cache_files:
                self._add_finding(
                    findings,
                    "mcp_completion",
                    "WARN",
                    f"Unsafe permissions on completion/config cache file(s): {', '.join(unsafe_cache_files)}",
                    "conn config",
                )

        return {
            "proposal_dirs_checked": checked_dirs,
            "pending_proposals": total_pending,
            "proposal_integrity_failures": integrity_failures,
            "completion_installed": completion_installed,
            "rc_files_checked": rc_checked,
            "unsafe_cache_files": unsafe_cache_files,
        }

    @staticmethod
    def _compute_overall_status(findings: list[dict[str, Any]]) -> Literal["OK", "WARN", "FAIL"]:
        if any(f.get("severity") == "FAIL" for f in findings):
            return "FAIL"
        if any(f.get("severity") == "WARN" for f in findings):
            return "WARN"
        return "OK"

    @staticmethod
    def _render_panel(report: dict[str, Any]) -> None:
        overall = report["overall_status"]
        if overall == "FAIL":
            title = "[fail]Connpy Status — ✗ FAIL[/fail]"
            border = "fail"
        elif overall == "WARN":
            title = "[warning]Connpy Status — ! WARN[/warning]"
            border = "warning"
        else:
            title = "[pass]Connpy Status — ✓ OK[/pass]"
            border = "pass"

        def _e(val: Any) -> str:
            return escape(sanitize_log_message(str(val)))

        mc = report["mode_context"]
        vt = report["vault"]
        at = report["auth_tls"]
        sy = report["sync"]
        mp = report["mcp_completion"]
        lines: list[str] = []

        lines.append("[header]Mode & Context[/header]")
        lines.append(
            f"  Config Dir: {_e(mc.get('configfolder') or 'n/a')} "
            f"(exists={mc.get('config_exists')}, mode={_e(mc.get('service_mode'))})"
        )
        if mc.get("remote_host"):
            lines.append(f"  Remote Host: {_e(mc['remote_host'])}")
        lines.append(f"  Active Context: {_e(mc.get('active_context'))}")

        lines.append("")
        lines.append("[header]Vault Security[/header]")
        ttl_str = f", ttl={_e(vt['keyutils_ttl_remaining'])}" if vt.get("keyutils_ttl_remaining") else ""
        src_str = f" via {_e(vt['unlock_source'])}{ttl_str}" if vt.get("unlock_source") else ""
        slots_str = ", ".join(_e(s) for s in (vt.get("slots") or [])) or "none"
        lines.append(
            f"  User Vault: {_e(vt.get('mode'))} "
            f"(unlocked={vt.get('unlocked')}{src_str}, slots=\\[{slots_str}], lock={_e(vt.get('lock_state'))})"
        )
        if vt.get("server_state") or vt.get("server_vault"):
            lines.append(
                f"  Server State: {_e(vt.get('server_state') or 'n/a')} "
                f"(mode_b_at_root={vt.get('mode_b_at_root')}, lock={_e(vt.get('server_lock_state'))})"
            )

        lines.append("")
        lines.append("[header]Auth & TLS[/header]")
        lines.append(
            f"  Endpoint: {_e(at.get('endpoint') or 'none')} "
            f"(ca={_e(at.get('ca_cert_path') or 'default')}, ca_source={_e(at.get('ca_source') or 'default')})"
        )
        if at.get("token_present"):
            exp_part = f", expires={_e(at['token_expires_at'])}" if at.get("token_expires_at") else ""
            lines.append(
                f"  Token: {_e(at.get('token_masked'))} "
                f"(type={_e(at.get('token_type'))}, source={_e(at.get('token_source'))}{exp_part})"
            )
        else:
            lines.append("  Token: none")
        probe = at.get("tls_probe")
        if isinstance(probe, dict):
            if probe.get("error"):
                lines.append(f"  TLS Probe: FAIL ({_e(probe['error'])})")
            else:
                sans_str = ", ".join(_e(s) for s in (probe.get("server_sans") or [])) or "none"
                lines.append(
                    f"  TLS Probe: {_e(probe.get('tls_version'))} "
                    f"CN={_e(probe.get('server_cn') or 'n/a')} SANs=\\[{sans_str}] "
                    f"CA={_e(probe.get('ca_source') or 'none')}"
                )
        if report.get("checked_remote"):
            sso_list = at.get("sso_providers")
            sso_str = ", ".join(_e(p) for p in sso_list) if isinstance(sso_list, list) else "n/a"
            lines.append(
                f"  Remote Check: reachable={at.get('remote_reachable')}, "
                f"auth_verified={at.get('auth_verified')}, sso=\\[{sso_str}]"
            )

        lines.append("")
        lines.append("[header]Drive Sync[/header]")
        lines.append(
            f"  Auto-Sync: {sy.get('sync_enabled')} (sync_remote={sy.get('sync_remote')}, "
            f"instance={_e(sy.get('sync_instance'))}, retention={sy.get('sync_retention')})"
        )
        lines.append(
            f"  Tokens/Markers: gtoken_valid={sy.get('gtoken_valid')}, "
            f"pending={_e(sy.get('pending_state'))}, remote_pending={_e(sy.get('remote_pending_state'))}"
        )

        lines.append("")
        lines.append("[header]MCP & Completion[/header]")
        lines.append(
            f"  Proposals: pending={mp.get('pending_proposals')}, "
            f"integrity_failures={len(mp.get('proposal_integrity_failures') or [])}"
        )
        lines.append(
            f"  Completion: rc_installed={mp.get('completion_installed')}, "
            f"unsafe_caches={len(mp.get('unsafe_cache_files') or [])}"
        )

        findings = report.get("findings") or []
        if findings:
            lines.append("")
            lines.append("[header]Actionable Fixes[/header]")
            seen_fixes: set[tuple[str, str, str | None]] = set()
            for f in findings:
                key = (str(f.get("severity")), str(f.get("summary")), f.get("fix"))
                if key in seen_fixes:
                    continue
                seen_fixes.add(key)
                sev = f.get("severity", "WARN")
                badge = "[fail]✗ FAIL[/fail]" if sev == "FAIL" else "[warning]! WARN[/warning]"
                fix_part = f" -> Fix: [info]{_e(f['fix'])}[/info]" if f.get("fix") else ""
                lines.append(f"  {badge} {_e(f.get('summary'))}{fix_part}")

        body = Text.from_markup("\n".join(lines))
        printer._get_console().print(
            Panel(body, title=title, border_style=border, expand=False)
        )

    def dispatch(self, args: Any) -> dict[str, Any]:
        check = bool(getattr(args, "check", False))
        json_output = bool(getattr(args, "json_output", False))
        allow_insecure = resolve_allow_insecure_legacy(args=args, app=self.app)

        cfg_obj = getattr(self.app, "config", None)
        raw_cfg = getattr(cfg_obj, "config", None)
        cfg_dict = dict(raw_cfg) if isinstance(raw_cfg, dict) else {}

        findings: list[dict[str, Any]] = []
        mode_context = self._collect_mode_context(cfg_obj, cfg_dict, findings)
        vault = self._collect_vault(
            cfg_obj,
            cfg_dict,
            bool(mode_context["config_exists"]),
            bool(mode_context["parse_failed"]),
            check,
            findings,
        )
        auth_tls = self._collect_auth_tls(
            cfg_obj,
            cfg_dict,
            str(mode_context["service_mode"]),
            mode_context["remote_host"],
            check,
            allow_insecure,
            findings,
        )
        sync_sec = self._collect_sync(cfg_obj, cfg_dict, findings)
        mcp_completion = self._collect_mcp_completion(cfg_obj, cfg_dict, findings)

        overall_status = self._compute_overall_status(findings)
        raw_report: dict[str, Any] = {
            "overall_status": overall_status,
            "checked_remote": check,
            "mode_context": mode_context,
            "vault": vault,
            "auth_tls": auth_tls,
            "sync": sync_sec,
            "mcp_completion": mcp_completion,
            "findings": findings,
        }
        report = _sanitize_json_obj(raw_report)

        if json_output:
            with printer.redirect_stdout_to_stderr():
                printer.write_json_stdout(report)
        else:
            self._render_panel(report)

        if check and overall_status == "FAIL":
            sys.exit(1)
        return report
