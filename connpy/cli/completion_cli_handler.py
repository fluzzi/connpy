"""CLI handlers for `connpy history` and `connpy snippet` subcommands."""

from __future__ import annotations

import datetime
import re
import sys
from typing import Any

from rich.markup import escape as rich_escape

from .. import printer
from ..auth_utils import sanitize_log_message
from ..exceptions import ConnpyError

_UTC = datetime.timezone.utc  # noqa: UP017
_CTRL_BIDI_RE = re.compile(r"[\x00-\x1f\x7f-\x9f\u200e\u200f\u202a-\u202e\u2066-\u2069]")


def _clean_cell(val: Any) -> str:
    if val is None:
        return ""
    s = _CTRL_BIDI_RE.sub(" ", str(val))
    return rich_escape(s)


def _fmt_ts(ts_ms: int) -> str:
    if not ts_ms or ts_ms <= 0:
        return "-"
    try:
        dt = datetime.datetime.fromtimestamp(ts_ms / 1000.0, tz=_UTC)
        return dt.strftime("%Y-%m-%d %H:%M:%S")
    except (OSError, OverflowError, ValueError):
        return "-"


def _warn_legacy_node_collision(app: Any, name: str) -> None:
    nodes_list = getattr(app, "nodes_list", None)
    if not isinstance(nodes_list, (list, tuple, set)):
        return
    if name in nodes_list:
        err_stream = printer.get_original_stderr()
        err_stream.write(
            f"Warning: A node named '{name}' exists in inventory; "
            f"use 'connpy node {name}' to connect to it.\n"
        )
        err_stream.flush()


class HistoryHandler:
    """Handler for `connpy history {list,search,delete,clear}`."""

    def __init__(self, app: Any) -> None:
        self.app = app

    def dispatch(self, args: Any) -> None:
        _warn_legacy_node_collision(self.app, "history")
        action = getattr(args, "history_action", None)
        actions = {
            "list": self._list_or_search,
            "search": self._list_or_search,
            "delete": self._delete,
            "clear": self._clear,
        }
        fn = actions.get(action)
        if fn is None:
            printer.error(f"Unknown history action: {action!r}")
            sys.exit(2)
        fn(args)

    def _list_or_search(self, args: Any) -> None:
        json_out = getattr(args, "json_output", False) is True
        query = str(getattr(args, "query", "") or "")
        node_id = str(getattr(args, "node", "") or "")
        os_family = str(getattr(args, "os_family", "") or "")
        cli_mode = str(getattr(args, "cli_mode", "") or "")
        raw_limit = getattr(args, "limit", 0)
        limit = int(raw_limit) if raw_limit is not None else 0

        if json_out:
            with printer.redirect_stdout_to_stderr():
                try:
                    entries = self.app.services.completion.list_history(
                        query=query,
                        node_id=node_id,
                        os_family=os_family,
                        cli_mode=cli_mode,
                        limit=limit,
                    )
                    printer.write_json_stdout({
                        "status": "success",
                        "success": True,
                        "resource": "history",
                        "count": len(entries),
                        "items": entries,
                    })
                except ConnpyError as exc:
                    printer.write_json_stdout({
                        "status": "error",
                        "success": False,
                        "resource": "history",
                        "error": sanitize_log_message(str(exc)),
                        "items": [],
                    })
                    sys.exit(1)
            return

        entries = self.app.services.completion.list_history(
            query=query,
            node_id=node_id,
            os_family=os_family,
            cli_mode=cli_mode,
            limit=limit,
        )
        if not entries:
            printer.warning("No history entries found.")
            return
        rows = [
            [
                str(e.get("history_id", "")),
                _clean_cell(e.get("last_node_id") or e.get("node_scope") or "-"),
                _clean_cell(e.get("os_alias") or e.get("os_family") or "-"),
                _clean_cell(e.get("cli_mode") or "exec"),
                _clean_cell(e.get("risk_tier") or "UNKNOWN_CMD"),
                str(e.get("use_count", 0)),
                _fmt_ts(int(e.get("last_used_ms") or 0)),
                _clean_cell(e.get("command") or ""),
            ]
            for e in entries
        ]
        printer.table(
            "Command History",
            ["ID", "Node", "OS", "Mode", "Tier", "Uses", "Last Used (UTC)", "Command"],
            rows,
        )

    def _delete(self, args: Any) -> None:
        json_out = getattr(args, "json_output", False) is True
        raw_id = getattr(args, "history_id", None)
        history_id = int(raw_id) if raw_id is not None else 0
        cmd_hash = str(getattr(args, "cmd_hash", "") or "")
        command = str(getattr(args, "cmd", "") or "")
        node_id = str(getattr(args, "node", "") or "")
        cli_mode = str(getattr(args, "cli_mode", "") or "")

        if json_out:
            with printer.redirect_stdout_to_stderr():
                try:
                    deleted = self.app.services.completion.delete_history_entry(
                        history_id=history_id,
                        node_id=node_id,
                        cmd_hash=cmd_hash,
                        command=command,
                        cli_mode=cli_mode,
                    )
                    printer.write_json_stdout({
                        "status": "success",
                        "success": True,
                        "resource": "history",
                        "deleted_count": int(deleted),
                    })
                except ConnpyError as exc:
                    printer.write_json_stdout({
                        "status": "error",
                        "success": False,
                        "resource": "history",
                        "error": sanitize_log_message(str(exc)),
                        "deleted_count": 0,
                    })
                    sys.exit(1)
            return

        deleted = self.app.services.completion.delete_history_entry(
            history_id=history_id,
            node_id=node_id,
            cmd_hash=cmd_hash,
            command=command,
            cli_mode=cli_mode,
        )
        if deleted > 0:
            printer.success(f"Deleted {deleted} history entr{'y' if deleted == 1 else 'ies'}.")
        else:
            printer.warning("No matching history entry found.")

    def _clear(self, args: Any) -> None:
        json_out = getattr(args, "json_output", False) is True
        node_id = str(getattr(args, "node", "") or "")
        os_family = str(getattr(args, "os_family", "") or "")
        clear_all = getattr(args, "clear_all", False) is True
        skip_confirm = getattr(args, "yes", False) is True

        if not (node_id or os_family or clear_all):
            printer.error("Specify one of --node, --os, or --all.")
            sys.exit(2)

        if not skip_confirm and not json_out:
            import inquirer

            ans = inquirer.prompt([
                inquirer.Confirm("clear", message="Clear matching command history?", default=False)
            ])
            if not ans or not ans.get("clear"):
                printer.warning("Cancelled.")
                return

        if json_out:
            with printer.redirect_stdout_to_stderr():
                try:
                    deleted = self.app.services.completion.clear_history(
                        node_id=node_id,
                        os_family=os_family,
                        all=clear_all,
                    )
                    printer.write_json_stdout({
                        "status": "success",
                        "success": True,
                        "resource": "history",
                        "deleted_count": int(deleted),
                    })
                except ConnpyError as exc:
                    printer.write_json_stdout({
                        "status": "error",
                        "success": False,
                        "resource": "history",
                        "error": sanitize_log_message(str(exc)),
                        "deleted_count": 0,
                    })
                    sys.exit(1)
            return

        deleted = self.app.services.completion.clear_history(
            node_id=node_id,
            os_family=os_family,
            all=clear_all,
        )
        printer.success(f"Cleared {deleted} history entr{'y' if deleted == 1 else 'ies'}.")


class SnippetHandler:
    """Handler for `connpy snippet {list,add,delete}`."""

    def __init__(self, app: Any) -> None:
        self.app = app

    def dispatch(self, args: Any) -> None:
        _warn_legacy_node_collision(self.app, "snippet")
        action = getattr(args, "snippet_action", None)
        actions = {
            "list": self._list,
            "add": self._add,
            "delete": self._delete,
        }
        fn = actions.get(action)
        if fn is None:
            printer.error(f"Unknown snippet action: {action!r}")
            sys.exit(2)
        fn(args)

    def _list(self, args: Any) -> None:
        json_out = getattr(args, "json_output", False) is True
        os_family = str(getattr(args, "os_family", "") or "")
        protocol = str(getattr(args, "protocol", "") or "")
        folder_scope = str(getattr(args, "folder_scope", "") or "")
        query = str(getattr(args, "query", "") or "")

        if json_out:
            with printer.redirect_stdout_to_stderr():
                try:
                    items = self.app.services.completion.list_snippets(
                        os_family=os_family,
                        protocol=protocol,
                        folder_scope=folder_scope,
                        query=query,
                    )
                    printer.write_json_stdout({
                        "status": "success",
                        "success": True,
                        "resource": "snippet",
                        "count": len(items),
                        "items": items,
                    })
                except ConnpyError as exc:
                    printer.write_json_stdout({
                        "status": "error",
                        "success": False,
                        "resource": "snippet",
                        "error": sanitize_log_message(str(exc)),
                        "items": [],
                    })
                    sys.exit(1)
            return

        items = self.app.services.completion.list_snippets(
            os_family=os_family,
            protocol=protocol,
            folder_scope=folder_scope,
            query=query,
        )
        if not items:
            printer.warning("No snippets found.")
            return
        rows = [
            [
                _clean_cell(s.get("snippet_id") or ""),
                "*" if s.get("pinned") else "",
                _clean_cell(s.get("title") or ""),
                _clean_cell(s.get("os_family") or "*"),
                _clean_cell(s.get("protocol") or "*"),
                _clean_cell(s.get("risk_tier") or "UNKNOWN_CMD"),
                _clean_cell(s.get("command_template") or ""),
                _clean_cell(s.get("description") or ""),
            ]
            for s in items
        ]
        printer.table(
            "Snippets",
            ["ID", "Pin", "Title", "OS", "Proto", "Tier", "Command", "Description"],
            rows,
        )

    def _add(self, args: Any) -> None:
        json_out = getattr(args, "json_output", False) is True
        kwargs = {
            "snippet_id": str(getattr(args, "snippet_id", "") or ""),
            "title": str(getattr(args, "title", "") or ""),
            "command_template": str(getattr(args, "cmd", "") or ""),
            "description": str(getattr(args, "desc", "") or ""),
            "os_family": str(getattr(args, "os_family", "") or ""),
            "protocol": str(getattr(args, "protocol", "") or ""),
            "folder_scope": str(getattr(args, "folder_scope", "") or ""),
            "pinned": getattr(args, "pin", False) is True,
        }

        if json_out:
            with printer.redirect_stdout_to_stderr():
                try:
                    sn = self.app.services.completion.upsert_snippet(**kwargs)
                    printer.write_json_stdout({
                        "status": "success",
                        "success": True,
                        "resource": "snippet",
                        "item": sn,
                    })
                except ConnpyError as exc:
                    printer.write_json_stdout({
                        "status": "error",
                        "success": False,
                        "resource": "snippet",
                        "error": sanitize_log_message(str(exc)),
                    })
                    sys.exit(1)
            return

        sn = self.app.services.completion.upsert_snippet(**kwargs)
        printer.success(f"Saved snippet '{sn.get('snippet_id')}' ({sn.get('title')}).")

    def _delete(self, args: Any) -> None:
        json_out = getattr(args, "json_output", False) is True
        snippet_id = str(getattr(args, "snippet_id", "") or "")

        if json_out:
            with printer.redirect_stdout_to_stderr():
                try:
                    deleted = self.app.services.completion.delete_snippet(snippet_id=snippet_id)
                    printer.write_json_stdout({
                        "status": "success",
                        "success": True,
                        "resource": "snippet",
                        "deleted": bool(deleted),
                    })
                except ConnpyError as exc:
                    printer.write_json_stdout({
                        "status": "error",
                        "success": False,
                        "resource": "snippet",
                        "error": sanitize_log_message(str(exc)),
                        "deleted": False,
                    })
                    sys.exit(1)
            return

        deleted = self.app.services.completion.delete_snippet(snippet_id=snippet_id)
        if deleted:
            printer.success(f"Deleted snippet '{snippet_id}'.")
        else:
            printer.warning(f"Snippet '{snippet_id}' not found.")
