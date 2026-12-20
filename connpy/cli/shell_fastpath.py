"""Fast startup path for `connpy shell` avoiding eager inventory, gRPC, keyring, and plugins."""

from __future__ import annotations

import argparse
import os
import sys
import threading
from contextlib import suppress
from types import SimpleNamespace
from typing import TYPE_CHECKING

from .. import printer
from ..secret_store import (
    SYNC_PENDING_FILENAME,
    SyncPendingLock,
    _read_pending_marker_raw,
)
from ..exceptions import ConnpyError, KeybagIntegrityError, VaultLockBusyError
from .shell_handler import ShellHandler

if TYPE_CHECKING:
    from collections.abc import Sequence

_VALUE_FLAGS = frozenset({"-c", "--command", "--capture", "--config-dir"})
_LEADING_SESSION_FLAGS = frozenset({"--hud", "--no-hud", "--incognito"})


def _scan_leading_shell_prefix(argv: Sequence[str]) -> int | None:
    """Return index of exact `'shell'` subcommand if argv uses only supported global prefix flags."""
    tokens = [str(tok) for tok in (argv or ())]
    idx = 0
    while idx < len(tokens):
        tok = tokens[idx]
        if tok == "--":
            return None
        if tok == "--allow-insecure-legacy" or tok in _LEADING_SESSION_FLAGS:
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
        return idx if tok == "shell" else None
    return None


def is_shell_fastpath_argv(argv: Sequence[str], *, recovery_mode: bool = False) -> bool:
    """Return True only when argv invokes `shell` cleanly without recovery mode or ambiguous flags."""
    if recovery_mode:
        return False
    return _scan_leading_shell_prefix(argv) is not None


def _extract_shell_subargs(argv: Sequence[str]) -> tuple[list[str], bool]:
    """Extract subcommand arguments after `'shell'` and whether `--allow-insecure-legacy` is set."""
    tokens = [str(tok) for tok in (argv or ())]
    shell_idx = _scan_leading_shell_prefix(tokens)
    if shell_idx is None:
        return list(tokens), False

    allow_insecure = False
    leading_session_flags: list[str] = []
    i = 0
    while i < shell_idx:
        tok = tokens[i]
        if tok == "--allow-insecure-legacy":
            allow_insecure = True
            i += 1
        elif tok in _LEADING_SESSION_FLAGS:
            leading_session_flags.append(tok)
            i += 1
        elif tok == "--config-dir":
            i += 2
        else:
            i += 1

    shell_argv = leading_session_flags + tokens[shell_idx + 1 :]
    skip_next = False
    for tok in shell_argv:
        if skip_next:
            skip_next = False
            continue
        if tok == "--":
            break
        if tok == "--allow-insecure-legacy":
            allow_insecure = True
        elif tok in _VALUE_FLAGS:
            skip_next = True
    return shell_argv, allow_insecure


def _wants_shell_help(shell_argv: Sequence[str]) -> bool:
    skip_next = False
    for tok in shell_argv:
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


def build_shell_parser(*, use_rich_help: bool = False, error_handler=None) -> argparse.ArgumentParser:
    """Build standalone argparse parser for `connpy shell` matching full `connapp` semantics."""
    if use_rich_help:
        from ..connapp import _get_rich_help_formatter

        formatter_cls = _get_rich_help_formatter()
    else:
        formatter_cls = argparse.HelpFormatter

    parser = argparse.ArgumentParser(
        prog="connpy shell",
        description="Start local interactive shell with copilot",
        formatter_class=formatter_cls,
    )
    if error_handler is not None:
        parser.error = error_handler
    parser.add_argument("--command", "-c", dest="command_override", help="Override shell command")
    parser.add_argument("--capture", dest="capture_file", help="Capture session to file")
    parser.add_argument("-d", "--debug", action="store_true", help="Debug mode")
    hud_grp = parser.add_mutually_exclusive_group()
    hud_grp.add_argument("--hud", dest="hud", action="store_const", const=True, default=None, help="Force bottom HUD bar on for this session")
    hud_grp.add_argument("--no-hud", dest="hud", action="store_const", const=False, default=None, help="Disable bottom HUD bar for this session")
    parser.add_argument("--incognito", dest="incognito", action="store_true", default=False, help="Do not record commands to completion history for this session")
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


def _shell_argparse_error(message: str) -> None:
    printer.error(message)
    sys.exit(2)


def _maybe_trigger_fastpath_sync_drain(conf) -> None:
    """Trigger background `.sync.pending` drain ONLY when enabled and marker exists on disk."""
    cfg_dict = getattr(conf, "config", None)
    if not isinstance(cfg_dict, dict) or not cfg_dict.get("sync", False):
        return
    config_dir = getattr(conf, "defaultdir", None)
    if not isinstance(config_dir, str) or not os.path.lexists(
        os.path.join(config_dir, SYNC_PENDING_FILENAME)
    ):
        return
    try:
        with SyncPendingLock(config_dir, non_blocking=True):
            tok, obj = _read_pending_marker_raw(config_dir)
    except (VaultLockBusyError, KeybagIntegrityError, OSError):
        return
    if tok is None or tok == "present_malformed":
        return
    if not isinstance(obj, dict) or obj.get("retryable") is not True:
        return

    from ..services.sync_service import SyncService

    sync_svc = SyncService(conf)
    if sync_svc.check_login_status() is not True:
        return

    def _drain_worker() -> None:
        with suppress(Exception):
            sync_svc.compress_and_upload(
                remote_data=None,
                background=True,
                heal_malformed_pending=False,
            )

    threading.Thread(target=_drain_worker, daemon=True).start()


def run_shell_fastpath(conf, argv: Sequence[str]) -> None:
    """Execute `connpy shell` without ServiceProvider, gRPC inventory calls, keyring, or plugins."""
    shell_argv, allow_insecure = _extract_shell_subargs(argv)
    if not hasattr(conf, "assert_called"):
        conf._allow_insecure_legacy = allow_insecure

    user_theme = conf.config.get("theme", {}) if isinstance(getattr(conf, "config", None), dict) else {}
    active_styles = printer.apply_theme(user_theme)
    if "rich_argparse" in sys.modules:
        from ..connapp import _get_rich_help_formatter

        _get_rich_help_formatter(active_styles)

    parser = build_shell_parser(
        use_rich_help=_wants_shell_help(shell_argv),
        error_handler=_shell_argparse_error,
    )
    args = parser.parse_args(shell_argv)
    _maybe_trigger_fastpath_sync_drain(conf)

    app_stub = SimpleNamespace(config=conf, services=None)
    try:
        ShellHandler(app_stub).dispatch(args)
    except ConnpyError as exc:
        printer.error(str(exc))
        sys.exit(1)
    except KeyboardInterrupt:
        printer.warning("Operation cancelled by user.")
        sys.exit(130)
    finally:
        if "connpy.ai" in sys.modules:
            with suppress(ImportError, Exception):
                from ..ai import cleanup

                cleanup()
