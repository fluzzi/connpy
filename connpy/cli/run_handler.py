import inspect
import os
import re
import sys
import threading
from typing import Any

import yaml
from rich.panel import Panel
from rich.rule import Rule

from .. import printer
from ..auth_token_store import _is_mock_obj
from ..auth_utils import sanitize_log_message
from ..exceptions import (
    ConnpyError,
    InvalidConfigurationError,
    NodeNotFoundError,
)
from .help_text import get_instructions

_DEFAULT_MAX_PINNED_REGEX_CHARS = 65536


def _get_max_pinned_regex_chars() -> int:
    """Return active pinned-regex char cap from loaded gRPC stubs or default."""
    stubs_mod = sys.modules.get("connpy.grpc_layer.stubs")
    if stubs_mod is not None:
        val = getattr(stubs_mod, "MAX_PINNED_REGEX_CHARS", None)
        if isinstance(val, int) and not isinstance(val, bool) and val > 0:
            return val
    return _DEFAULT_MAX_PINNED_REGEX_CHARS


def _sanitize_cli_display(text: Any, *, single_line: bool = False) -> str:
    """Lazily delegate CLI display sanitization to mcp_core.proposals."""
    from ..mcp_core.proposals import _sanitize_cli_display as _impl

    return _impl(text, single_line=single_line)


class RunHandler:
    def __init__(self, app):
        self.app = app
        self.print_lock = threading.Lock()

    def dispatch(self, args):
        orig_action = getattr(args, "action", "run")
        resolve_only = getattr(args, "resolve_only", False) is True
        confirm_over = getattr(args, "confirm_over", None)
        yes = getattr(args, "yes", False) is True
        cli_confirm = getattr(args, "confirm", False) is True
        json_output = getattr(args, "json_output", False) is True
        preflight_ai = getattr(args, "preflight_ai", False) is True
        analyze = getattr(args, "analyze", None)

        if orig_action not in ("generate", "generate_ai"):
            if len(args.data) > 1:
                args.action = "noderun"
            elif len(args.data) == 1:
                first_arg = str(args.data[0])
                if not (
                    os.path.isfile(first_arg)
                    or first_arg.lower().endswith((".yaml", ".yml"))
                ) and resolve_only:
                    args.action = "noderun"

        if json_output and (
            orig_action in ("generate", "generate_ai")
            or preflight_ai
            or analyze is not None
        ):
            printer.error(
                "--json cannot be combined with --generate, --generate-ai, --preflight-ai, or --analyze."
            )
            sys.exit(2)

        if resolve_only and (
            orig_action in ("generate", "generate_ai")
            or preflight_ai
            or analyze is not None
        ):
            printer.error(
                "--resolve cannot be combined with --generate, --generate-ai, --preflight-ai, or --analyze."
            )
            sys.exit(2)

        if (confirm_over is not None or yes or cli_confirm) and orig_action in ("generate", "generate_ai"):
            printer.error(
                "--confirm-over, -y/--yes, and --confirm cannot be combined with --generate or --generate-ai."
            )
            sys.exit(2)

        if confirm_over is not None and (
            isinstance(confirm_over, bool)
            or not isinstance(confirm_over, int)
            or confirm_over < 0
        ):
            printer.error(
                f"Invalid --confirm-over value {confirm_over!r}: expected non-negative integer >= 0."
            )
            sys.exit(2)

        actions = {
            "noderun": self.node_run,
            "generate": self.yaml_generate,
            "generate_ai": self.ai_generate,
            "run": self.yaml_run,
        }
        return actions.get(args.action)(args)

    @staticmethod
    def _classify_target_kind(target: str) -> str:
        t = str(target or "").strip()
        if t.startswith("@"):
            return "folder"
        if t.lower().startswith("tag:"):
            return "tag"
        return "node_or_regex"

    def _get_active_context_info(self) -> tuple[str, list[str]]:
        ctx_svc = getattr(getattr(self.app, "services", None), "context", None)
        if ctx_svc is None:
            return "all", [".*"]
        try:
            ctx_name = str(getattr(ctx_svc, "current_context", "all") or "all")
            pats_fn = getattr(ctx_svc, "get_active_regexes", None)
            if callable(pats_fn):
                raw_pats = pats_fn()
                patterns = [str(getattr(p, "pattern", p)) for p in raw_pats]
            else:
                patterns = [".*"]
            return ctx_name, patterns or [".*"]
        except Exception:  # noqa: BLE001
            return "all", [".*"]

    def _resolve_nodelist_raw(self, nodelist: Any) -> list[str]:
        if isinstance(nodelist, str):
            return list(self.app.services.nodes.list_nodes(nodelist))
        if isinstance(nodelist, (list, tuple)):
            resolved: list[str] = []
            seen: set[str] = set()
            for item in nodelist:
                for match in self.app.services.nodes.list_nodes(item):
                    if match not in seen:
                        seen.add(match)
                        resolved.append(match)
            return resolved
        return []

    @staticmethod
    def _should_pin_exact(raw_filter: Any, confirm_over: int | None) -> bool:
        if confirm_over is not None:
            return True
        if isinstance(raw_filter, str):
            return raw_filter.strip().lower().startswith("tag:")
        if isinstance(raw_filter, (list, tuple)):
            return any(
                isinstance(item, str) and item.strip().lower().startswith("tag:")
                for item in raw_filter
            )
        return False

    @staticmethod
    def _pin_confirmed_targets(exec_targets: list[str]) -> list[str]:
        max_chars = _get_max_pinned_regex_chars()
        pinned: list[str] = []
        for nid in exec_targets:
            pat = rf"(?-i:\A{re.escape(str(nid))}\Z)"
            if len(pat.encode("utf-8")) > max_chars:
                raise InvalidConfigurationError(
                    "Pinned target filter exceeds maximum safe regex/gRPC bound"
                )
            pinned.append(pat)
        return pinned

    def _resolve_public_nodes_info(
        self, matched_nodes: list[str], raw_filter: Any = None
    ) -> list[dict[str, Any]]:
        if not matched_nodes:
            return []
        nodes_svc = getattr(getattr(self.app, "services", None), "nodes", None)
        if nodes_svc is not None and not _is_mock_obj(nodes_svc):
            from ..services.node_service import (
                _scrub_public_field,
                format_host_port_display,
            )

            resolver = getattr(nodes_svc, "resolve_public_node_metadata", None)
            if callable(resolver) and not _is_mock_obj(resolver):
                out: list[dict[str, Any]] = []
                for idx, nid in enumerate(matched_nodes, start=1):
                    meta: dict[str, Any] = {}
                    try:
                        cand = resolver(nid)
                        if isinstance(cand, dict):
                            meta = cand
                    except (NodeNotFoundError, ConnpyError):
                        meta = {}
                    host_s = _scrub_public_field(meta.get("host", ""))
                    port_s = _scrub_public_field(meta.get("port", ""))
                    proto_s = _scrub_public_field(meta.get("protocol", "ssh") or "ssh") or "ssh"
                    os_s = _scrub_public_field(meta.get("os", "unknown") or "unknown") or "unknown"
                    jh_s = _scrub_public_field(meta.get("jumphost", ""))
                    out.append({
                        "order": idx,
                        "node": nid,
                        "host": host_s,
                        "port": port_s,
                        "host_port": format_host_port_display(host_s, port_s),
                        "protocol": proto_s,
                        "os": os_s,
                        "jumphost": jh_s,
                    })
                return out

            wide_rows: list[dict[str, Any]] | None = None
            if (
                "list_nodes_wide" in getattr(nodes_svc, "__dict__", {})
                and callable(nodes_svc.__dict__["list_nodes_wide"])
                and isinstance(raw_filter, str)
            ):
                wide_rows = nodes_svc.list_nodes_wide(raw_filter)
            elif callable(getattr(nodes_svc, "_fetch_wide_for_ids", None)):
                wide_rows = nodes_svc._fetch_wide_for_ids(matched_nodes)
            elif callable(getattr(nodes_svc, "list_nodes_wide", None)) and isinstance(raw_filter, str):
                wide_rows = nodes_svc.list_nodes_wide(raw_filter)

            if isinstance(wide_rows, list):
                cfg_dict = getattr(getattr(self.app, "config", None), "config", None)
                case_sens = bool(cfg_dict.get("case", False)) if isinstance(cfg_dict, dict) else False
                by_key: dict[str, dict[str, Any]] = {}
                for row in wide_rows:
                    if isinstance(row, dict) and row.get("node"):
                        rn = str(row["node"])
                        by_key[rn if case_sens else rn.lower()] = row
                out_wide: list[dict[str, Any]] = []
                for idx, nid in enumerate(matched_nodes, start=1):
                    row = by_key.get(nid if case_sens else nid.lower(), {})
                    host_s = _scrub_public_field(row.get("host", ""))
                    port_s = _scrub_public_field(row.get("port", ""))
                    proto_s = _scrub_public_field(row.get("protocol", "ssh") or "ssh") or "ssh"
                    os_s = _scrub_public_field(row.get("os", "unknown") or "unknown") or "unknown"
                    jh_s = _scrub_public_field(row.get("jumphost", ""))
                    hp_s = str(row.get("host_port") or format_host_port_display(host_s, port_s))
                    out_wide.append({
                        "order": idx,
                        "node": nid,
                        "host": host_s,
                        "port": port_s,
                        "host_port": hp_s,
                        "protocol": proto_s,
                        "os": os_s,
                        "jumphost": jh_s,
                    })
                return out_wide

        return [
            {
                "order": idx,
                "node": nid,
                "host": "",
                "port": "",
                "host_port": "-",
                "protocol": "ssh",
                "os": "unknown",
                "jumphost": "",
            }
            for idx, nid in enumerate(matched_nodes, start=1)
        ]

    def _handle_resolve_node(self, args) -> None:
        json_output = getattr(args, "json_output", False) is True
        target = str(args.data[0])
        commands = [" ".join(args.data[1:])] if len(args.data) > 1 else []
        confirm_over = getattr(args, "confirm_over", None)
        target_kind = self._classify_target_kind(target)
        active_context, context_patterns = self._get_active_context_info()

        def _fail(msg: str) -> None:
            safe_msg = sanitize_log_message(msg)
            if json_output:
                printer.write_json_stdout({
                    "status": "error",
                    "success": False,
                    "mode": "resolve",
                    "dry_run": True,
                    "target": target,
                    "target_kind": target_kind,
                    "active_context": active_context,
                    "context_patterns": context_patterns,
                    "commands": commands,
                    "count": 0,
                    "matched_nodes": [],
                    "nodes": [],
                    "confirm_over": confirm_over,
                    "would_confirm": False,
                    "error": safe_msg,
                })
            else:
                printer.error(_sanitize_cli_display(safe_msg, single_line=True))
            sys.exit(2)

        ctx_mgr = printer.redirect_stdout_to_stderr() if json_output else None
        if ctx_mgr is not None:
            ctx_mgr.__enter__()
        try:
            try:
                matched_nodes = list(self.app.services.nodes.list_nodes(target))
            except (InvalidConfigurationError, ConnpyError) as exc:
                _fail(str(exc))
                return

            nodes_out = self._resolve_public_nodes_info(matched_nodes, raw_filter=target)
            count = len(matched_nodes)
            would_confirm = bool(confirm_over is not None and count > confirm_over)

            if json_output:
                printer.write_json_stdout({
                    "status": "success",
                    "success": True,
                    "mode": "resolve",
                    "dry_run": True,
                    "target": target,
                    "target_kind": target_kind,
                    "active_context": active_context,
                    "context_patterns": context_patterns,
                    "commands": commands,
                    "count": count,
                    "matched_nodes": matched_nodes,
                    "nodes": nodes_out,
                    "confirm_over": confirm_over,
                    "would_confirm": would_confirm,
                })
                sys.exit(0)

            cmd_disp = ", ".join(_sanitize_cli_display(c, single_line=True) for c in commands) or "-"
            pats_disp = ", ".join(_sanitize_cli_display(p, single_line=True) for p in context_patterns)
            lines = [
                "[bold]Mode:[/bold] dry-run (--resolve)",
                f"[bold]Target:[/bold] {_sanitize_cli_display(target, single_line=True)} ({_sanitize_cli_display(target_kind, single_line=True)})",
                f"[bold]Active Context:[/bold] {_sanitize_cli_display(active_context, single_line=True)} \\[{pats_disp}]",
                f"[bold]Commands:[/bold] {cmd_disp}",
                f"[bold]Matched Nodes:[/bold] {count}",
            ]
            if confirm_over is not None:
                lines.append(
                    f"[bold]Confirm Over:[/bold] {confirm_over} (would_confirm={would_confirm})"
                )
            printer.console.print(
                Panel("\n".join(lines), title="[header]Target Resolution Preview[/header]", border_style="border", expand=False)
            )
            if nodes_out:
                table_rows = [
                    [
                        str(r["order"]),
                        _sanitize_cli_display(r["node"], single_line=True),
                        _sanitize_cli_display(r["host_port"], single_line=True),
                        _sanitize_cli_display(r["protocol"], single_line=True),
                        _sanitize_cli_display(r["os"], single_line=True),
                        _sanitize_cli_display(r["jumphost"] or "-", single_line=True),
                    ]
                    for r in nodes_out
                ]
                printer.table(
                    "Resolved Targets",
                    ["#", "Node", "Host:Port", "Proto", "OS", "Jumphost"],
                    table_rows,
                )
            else:
                printer.warning(
                    f"No nodes matched target: {_sanitize_cli_display(target, single_line=True)}"
                )
            sys.exit(0)
        finally:
            if ctx_mgr is not None:
                ctx_mgr.__exit__(None, None, None)

    def _normalize_playbook_task_commands(
        self,
        task: dict[str, Any],
        *,
        cli_confirm: bool,
        task_name: str,
    ) -> tuple[list[str], tuple[bool, ...]]:
        """Normalize playbook task commands with precedence: item.confirm > options.confirm > cli_confirm > False."""
        from ..mcp_core.models import normalize_command_specs

        raw_options = task.get("options")
        if raw_options is None:
            options: dict[str, Any] = {}
        elif isinstance(raw_options, dict):
            options = raw_options
        else:
            raise ValueError(f"[{task_name}] 'options' must be a mapping")

        if "confirm" in options:
            if type(options["confirm"]) is not bool:
                raise ValueError(f"[{task_name}] 'options.confirm' must be a strict bool")
            task_default_confirm = options["confirm"]
        else:
            task_default_confirm = bool(cli_confirm)

        try:
            return normalize_command_specs(
                task["commands"],
                default_confirm=task_default_confirm,
                allow_dict_items=True,
            )
        except (ValueError, TypeError) as exc:
            raise ValueError(f"[{task_name}] {exc}") from None

    def _resolve_node_os_family_for_preflight(self, node_id: str) -> str:
        from .. import utils as _utils

        nodes_info = self._resolve_public_nodes_info([node_id])
        os_val = nodes_info[0].get("os", "unknown") if nodes_info else "unknown"
        return _utils.resolve_os_family(os_val)

    def _check_preflight_always_prompts(
        self,
        target_nodes: list[str],
        cmd_strings: list[str],
        cmd_confirms: tuple[bool, ...],
        *,
        variables: dict[str, Any] | None = None,
        task_name: str | None = None,
    ) -> str | None:
        """0 ms Pre-Flight gate rejecting always_prompts=True commands when effective confirm is False."""
        from ..mcp_core.policy import (
            CommandTier,
            classify_command_sequence,
            normalize_command_for_interactive_match,
            resolve_interactive_rules_from_config,
        )

        rules = resolve_interactive_rules_from_config(getattr(self.app, "config", None))
        always_rules = [
            r for r in rules if r.rule.always_prompts and r.command_re is not None
        ]
        if not always_rules:
            return None

        prefix = f"[{task_name}] " if task_name else ""
        for nid in target_nodes:
            os_fam = self._resolve_node_os_family_for_preflight(nid)
            if os_fam == "linux":
                continue
            node_vars: dict[str, Any] = {}
            if isinstance(variables, dict):
                if isinstance(variables.get("__global__"), dict):
                    node_vars.update(variables["__global__"])
                for var_key, var_val in variables.items():
                    if (
                        var_key == "__global__"
                        or not isinstance(var_key, str)
                        or not isinstance(var_val, dict)
                    ):
                        continue
                    try:
                        matched = re.search(var_key, nid, re.IGNORECASE) is not None
                    except re.error:
                        matched = var_key == nid
                    if matched:
                        node_vars.update(var_val)
            eff_cmds: list[str] = []
            for raw_c in cmd_strings:
                if node_vars:
                    try:
                        eff_cmds.append(raw_c.format(**node_vars))
                    except (KeyError, ValueError):
                        eff_cmds.append(raw_c)
                else:
                    eff_cmds.append(raw_c)

            seq_tiers = [
                t for t, _ in classify_command_sequence(eff_cmds, os_family=os_fam)
            ]
            for idx, (cmd_str, tier) in enumerate(zip(eff_cmds, seq_tiers, strict=True)):
                if cmd_confirms[idx]:
                    continue
                if tier in (CommandTier.L0_READONLY, CommandTier.BLOCKED_INJECTION):
                    continue
                norm_cmd = normalize_command_for_interactive_match(
                    cmd_str, os_family=os_fam
                )
                for compiled_rule in always_rules:
                    if os_fam not in compiled_rule.rule.os_families:
                        continue
                    if compiled_rule.command_re.search(norm_cmd) is not None:
                        return (
                            f"{prefix}[CONFIRMATION_REQUIRED] Command {cmd_str!r} on target "
                            f"'{nid}' ({os_fam}) always prompts for confirmation "
                            f"(rule '{compiled_rule.rule.id}'); pass --confirm or set confirm: true"
                        )
        return None

    @staticmethod
    def _attach_confirm_kwargs(
        exec_fn: Any,
        kwargs: dict[str, Any],
        cmd_confirms: tuple[bool, ...],
    ) -> None:
        if not any(cmd_confirms):
            return
        try:
            target_fn = (
                exec_fn.side_effect
                if _is_mock_obj(exec_fn) and callable(getattr(exec_fn, "side_effect", None))
                else exec_fn
            )
            params = inspect.signature(target_fn).parameters
            has_var_kw = any(
                p.kind is inspect.Parameter.VAR_KEYWORD for p in params.values()
            )
            if has_var_kw or ("confirm" in params and "command_confirms" in params):
                kwargs["confirm"] = True
                kwargs["command_confirms"] = cmd_confirms
        except (TypeError, ValueError):
            pass

    def _detect_interactive_abort_in_raw(
        self,
        raw_results: Any,
    ) -> tuple[bool, list[str]]:
        aborted = False
        messages: list[str] = []
        if (
            isinstance(raw_results, dict)
            and raw_results
            and all(
                isinstance(val, dict)
                and "status" in val
                and type(val.get("status")) is int
                for val in raw_results.values()
            )
        ):
            for nid, val in raw_results.items():
                if val["status"] == 3:
                    aborted = True
                    err_txt = str(
                        val.get("interactive_error")
                        or "[CONFIRMATION_REQUIRED] Interactive confirmation prompt aborted"
                    )
                    messages.append(f"{nid}: {err_txt}")
            return aborted, messages

        if not isinstance(raw_results, dict) or not raw_results:
            return False, []

        exec_svc = getattr(getattr(self.app, "services", None), "execution", None)
        if exec_svc is None:
            return False, []

        svc_det = getattr(exec_svc, "last_test_details", None)
        if isinstance(svc_det, dict):
            for nid, det in svc_det.items():
                if isinstance(det, dict) and det.get("status") == 3:
                    aborted = True
                    err_txt = str(
                        det.get("interactive_error")
                        or "[CONFIRMATION_REQUIRED] Interactive confirmation prompt aborted"
                    )
                    messages.append(f"{nid}: {err_txt}")

        if not aborted:
            rem_stub = getattr(exec_svc, "remote_stub", None)
            rem_det = (
                getattr(rem_stub, "last_test_details", None)
                if rem_stub is not None
                else None
            )
            if isinstance(rem_det, dict):
                for nid, det in rem_det.items():
                    if isinstance(det, dict) and det.get("status") == 3:
                        aborted = True
                        err_txt = str(
                            det.get("interactive_error")
                            or "[CONFIRMATION_REQUIRED] Interactive confirmation prompt aborted"
                        )
                        messages.append(f"{nid}: {err_txt}")

        if not aborted:
            last_exec = getattr(exec_svc, "last_executor", None)
            st_map = getattr(last_exec, "status", None) if last_exec is not None else None
            ie_map = (
                getattr(last_exec, "interactive_errors", None)
                if last_exec is not None
                else None
            )
            if isinstance(st_map, dict):
                for nid, st in st_map.items():
                    if st == 3:
                        aborted = True
                        err_txt = str(
                            (ie_map or {}).get(nid)
                            if isinstance(ie_map, dict)
                            else ""
                        ) or "[CONFIRMATION_REQUIRED] Interactive confirmation prompt aborted"
                        messages.append(f"{nid}: {err_txt}")
        return aborted, messages

    def _handle_resolve_playbook(self, args) -> None:
        json_output = getattr(args, "json_output", False) is True
        path = str(args.data[0])
        confirm_over = getattr(args, "confirm_over", None)
        cli_confirm = getattr(args, "confirm", False) is True
        active_context, context_patterns = self._get_active_context_info()

        def _fail(msg: str) -> None:
            safe_msg = sanitize_log_message(msg)
            if json_output:
                printer.write_json_stdout({
                    "status": "error",
                    "success": False,
                    "mode": "resolve",
                    "dry_run": True,
                    "playbook": path,
                    "active_context": active_context,
                    "context_patterns": context_patterns,
                    "count": 0,
                    "matched_nodes": [],
                    "tasks": [],
                    "confirm_over": confirm_over,
                    "would_confirm": False,
                    "error": safe_msg,
                })
            else:
                printer.error(_sanitize_cli_display(safe_msg, single_line=True))
            sys.exit(2)

        ctx_mgr = printer.redirect_stdout_to_stderr() if json_output else None
        if ctx_mgr is not None:
            ctx_mgr.__enter__()
        try:
            try:
                with open(path, "r", encoding="utf-8") as fp:
                    playbook = yaml.safe_load(fp)
                if not isinstance(playbook, dict) or not isinstance(playbook.get("tasks"), list):
                    raise TypeError("Invalid playbook format: expected a dictionary with 'tasks'")
            except Exception as exc:  # noqa: BLE001
                _fail(f"Failed to load playbook {path}: {exc}")
                return

            tasks_out: list[dict[str, Any]] = []
            all_matched: list[str] = []
            seen_all: set[str] = set()

            for task in playbook.get("tasks", []):
                if not isinstance(task, dict):
                    _fail("Playbook task must be a dictionary")
                    return
                task_name = str(task.get("name", "Task"))
                for req_key in ("action", "nodes", "commands", "output"):
                    if req_key not in task:
                        _fail(f"[{task_name}] '{req_key}' is mandatory in script")
                        return
                action = str(task["action"])
                nodelist = task["nodes"]
                try:
                    commands, _ = self._normalize_playbook_task_commands(
                        task,
                        cli_confirm=cli_confirm,
                        task_name=task_name,
                    )
                except ValueError as exc:
                    _fail(str(exc))
                    return
                if not isinstance(nodelist, (str, list)):
                    _fail(f"[{task_name}] 'nodes' must be a string or list of strings")
                    return
                try:
                    resolved_nodes = self._resolve_nodelist_raw(nodelist)
                except (InvalidConfigurationError, ConnpyError) as exc:
                    _fail(f"[{task_name}] {exc}")
                    return
                task_nodes_info = self._resolve_public_nodes_info(
                    resolved_nodes,
                    raw_filter=(nodelist if isinstance(nodelist, str) else None),
                )
                for n_id in resolved_nodes:
                    if n_id not in seen_all:
                        seen_all.add(n_id)
                        all_matched.append(n_id)
                tasks_out.append({
                    "name": task_name,
                    "action": action,
                    "nodes_filter": nodelist,
                    "commands": commands,
                    "count": len(resolved_nodes),
                    "matched_nodes": resolved_nodes,
                    "nodes": task_nodes_info,
                })

            count = len(all_matched)
            would_confirm = bool(confirm_over is not None and count > confirm_over)
            if json_output:
                printer.write_json_stdout({
                    "status": "success",
                    "success": True,
                    "mode": "resolve",
                    "dry_run": True,
                    "playbook": path,
                    "active_context": active_context,
                    "context_patterns": context_patterns,
                    "count": count,
                    "matched_nodes": all_matched,
                    "tasks": tasks_out,
                    "confirm_over": confirm_over,
                    "would_confirm": would_confirm,
                })
                sys.exit(0)

            pats_disp = ", ".join(_sanitize_cli_display(p, single_line=True) for p in context_patterns)
            lines = [
                "[bold]Mode:[/bold] dry-run (--resolve playbook)",
                f"[bold]Playbook:[/bold] {_sanitize_cli_display(path, single_line=True)}",
                f"[bold]Active Context:[/bold] {_sanitize_cli_display(active_context, single_line=True)} \\[{pats_disp}]",
                f"[bold]Tasks:[/bold] {len(tasks_out)} | [bold]Unique Matched Nodes:[/bold] {count}",
            ]
            if confirm_over is not None:
                lines.append(
                    f"[bold]Confirm Over:[/bold] {confirm_over} (would_confirm={would_confirm})"
                )
            printer.console.print(
                Panel("\n".join(lines), title="[header]Playbook Resolution Preview[/header]", border_style="border", expand=False)
            )
            if tasks_out:
                t_rows = [
                    [
                        _sanitize_cli_display(t["name"], single_line=True),
                        _sanitize_cli_display(t["action"], single_line=True),
                        str(t["count"]),
                        _sanitize_cli_display(", ".join(t["matched_nodes"]) or "-", single_line=True),
                    ]
                    for t in tasks_out
                ]
                printer.table("Playbook Tasks", ["Task", "Action", "Count", "Matched Nodes"], t_rows)
            sys.exit(0)
        finally:
            if ctx_mgr is not None:
                ctx_mgr.__exit__(None, None, None)

    def _enforce_confirm_over(
        self,
        confirmed_nodes: list[str],
        *,
        confirm_over: int | None,
        yes: bool,
        json_output: bool,
        tasks_out: list[dict[str, Any]] | None = None,
    ) -> None:
        if confirm_over is None or len(confirmed_nodes) <= confirm_over or yes:
            return

        try:
            is_tty = bool(sys.stdin.isatty())
        except (OSError, ValueError):
            is_tty = False

        def _abort(reason: str, msg: str, exit_code: int) -> None:
            safe_msg = sanitize_log_message(msg)
            if json_output:
                payload: dict[str, Any] = {
                    "status": "aborted",
                    "success": False,
                    "aborted": True,
                    "reason": reason,
                    "matched_count": len(confirmed_nodes),
                    "confirm_over": confirm_over,
                    "matched_nodes": list(confirmed_nodes),
                    "error": safe_msg,
                }
                if tasks_out is not None:
                    payload["tasks"] = tasks_out
                else:
                    payload["results"] = []
                printer.write_json_stdout(payload)
            else:
                printer.error(_sanitize_cli_display(safe_msg, single_line=True))
            sys.exit(exit_code)

        if not is_tty:
            _abort(
                "confirmation_required_non_tty",
                (
                    f"Matched {len(confirmed_nodes)} nodes (exceeds --confirm-over {confirm_over}) "
                    "in non-interactive mode; re-run with -y/--yes or --resolve."
                ),
                1,
            )

        preview_items = [
            _sanitize_cli_display(n, single_line=True) for n in confirmed_nodes[:10]
        ]
        preview = ", ".join(preview_items)
        if len(confirmed_nodes) > 10:
            preview += f" (+{len(confirmed_nodes) - 10} more)"
        prompt_text = (
            f"About to execute on {len(confirmed_nodes)} nodes "
            f"(exceeds --confirm-over {confirm_over}): {preview}\n"
            "Proceed? [y/N]: "
        )
        err_stream = printer.get_original_stderr()
        err_stream.write(prompt_text)
        err_stream.flush()

        try:
            raw_line = sys.stdin.readline()
        except KeyboardInterrupt:
            _abort("interrupted", "Execution cancelled by user.", 130)
            return
        except EOFError:
            _abort("confirmation_declined", "Execution aborted by user (EOF).", 1)
            return

        if raw_line == "" or raw_line.strip().lower() not in ("y", "yes"):
            _abort("confirmation_declined", "Execution aborted by user.", 1)

    def _verify_and_pin_exec_targets(
        self,
        raw_filter: Any,
        task_confirmed_snapshot: list[str],
        confirmed_set: frozenset[str],
        *,
        confirm_over: int | None,
        json_output: bool,
        task_name: str | None = None,
        tasks_out: list[dict[str, Any]] | None = None,
    ) -> list[str]:
        if confirm_over is None:
            if self._should_pin_exact(raw_filter, confirm_over):
                return self._pin_confirmed_targets(task_confirmed_snapshot)
            return list(task_confirmed_snapshot)

        def _abort_toctou(reason: str, msg: str) -> None:
            safe_msg = sanitize_log_message(msg)
            if json_output:
                payload: dict[str, Any] = {
                    "status": "error",
                    "success": False,
                    "aborted": True,
                    "reason": reason,
                    "returncode_semantics": "transport",
                    "error": safe_msg,
                }
                if tasks_out is not None:
                    payload["tasks"] = tasks_out
                else:
                    payload["results"] = []
                printer.write_json_stdout(payload)
            else:
                printer.error(_sanitize_cli_display(safe_msg, single_line=True))
            sys.exit(1)

        try:
            resolved_at_exec = self._resolve_nodelist_raw(raw_filter)
        except Exception:  # noqa: BLE001
            resolved_at_exec = []

        live_set = set(resolved_at_exec)
        if not (live_set <= confirmed_set):
            msg = "Inventory changed after confirmation (unconfirmed targets detected); aborting."
            if task_name:
                msg = f"[{task_name}] {msg}"
            _abort_toctou("inventory_changed_after_confirmation", msg)

        exec_targets = [n for n in task_confirmed_snapshot if n in live_set]
        if not exec_targets:
            msg = "No confirmed targets remain at execution time; aborting."
            if task_name:
                msg = f"[{task_name}] {msg}"
            _abort_toctou("confirmed_targets_missing", msg)

        return self._pin_confirmed_targets(exec_targets)

    def _resolve_cli_node_meta_and_secrets(
        self, node_name: str, *, redact_enabled: bool
    ) -> tuple[dict[str, Any], set[str]]:
        public_meta: dict[str, Any] = {}
        nodes_svc = getattr(getattr(self.app, "services", None), "nodes", None)
        resolver = getattr(nodes_svc, "resolve_public_node_metadata", None)
        if callable(resolver):
            try:
                candidate = resolver(node_name)
                if isinstance(candidate, dict):
                    public_meta = candidate
            except Exception:  # noqa: BLE001
                public_meta = {}
        if redact_enabled:
            from ..mcp_core.redactor import collect_node_known_secrets

            known_secrets = collect_node_known_secrets(
                node_name, getattr(self.app, "config", None)
            )
        else:
            known_secrets = set()
        return public_meta, known_secrets

    def _get_cli_durations_map(self) -> dict[str, int]:
        exec_svc = getattr(getattr(self.app, "services", None), "execution", None)
        last_exec = getattr(exec_svc, "last_executor", None) if exec_svc is not None else None
        dur_map = getattr(last_exec, "durations_ms", None) if last_exec is not None else None
        return dur_map if isinstance(dur_map, dict) else {}

    def _get_cli_default_duration_ms(self) -> int:
        exec_svc = getattr(getattr(self.app, "services", None), "execution", None)
        raw_rem = getattr(exec_svc, "last_remote_duration_ms", None) if exec_svc is not None else None
        if isinstance(raw_rem, (int, float)) and type(raw_rem) is not bool:
            return max(0, int(raw_rem))
        return 0

    def _call_test_commands_detailed(self, **kwargs: Any) -> Any:
        test_fn = self.app.services.execution.test_commands
        try:
            return test_fn(**kwargs, include_details=True)
        except TypeError as exc:
            if "include_details" in str(exc):
                return test_fn(**kwargs)
            raise

    def _build_cli_results_list(
        self,
        raw_results: Any,
        *,
        commands: list[str],
        is_test: bool,
        redact_enabled: bool,
    ) -> list[dict[str, Any]]:
        durations_map = self._get_cli_durations_map()
        default_dur_ms = self._get_cli_default_duration_ms()
        items: list[dict[str, Any]] = []
        if not isinstance(raw_results, dict) or not raw_results:
            return items
        from ..mcp_core.models import build_node_execution_result

        for node_name, val in raw_results.items():
            public_meta, known_secrets = self._resolve_cli_node_meta_and_secrets(
                node_name, redact_enabled=redact_enabled
            )
            assertions: dict[str, bool] | None = None
            if is_test:
                if isinstance(val, dict) and "assertions" in val:
                    assertions = (
                        val["assertions"] if isinstance(val.get("assertions"), dict) else {}
                    )
                    raw_out = str(val.get("output", ""))
                    node_status = int(val.get("status", 0))
                    fb_used = bool(val.get("fallback_used", False))
                    dur_ms = int(val.get("duration_ms", durations_map.get(node_name, default_dur_ms)))
                else:
                    assertions = val if isinstance(val, dict) else {}
                    raw_out = ""
                    node_status = 0 if assertions else 1
                    fb_used = False
                    dur_ms = int(durations_map.get(node_name, default_dur_ms))
            else:
                if isinstance(val, dict):
                    raw_out = str(val.get("output", ""))
                    node_status = int(val.get("status", 0))
                    fb_used = bool(val.get("fallback_used", False))
                    dur_ms = int(val.get("duration_ms", durations_map.get(node_name, default_dur_ms)))
                else:
                    raw_out = str(val)
                    node_status = 0
                    fb_used = False
                    dur_ms = int(durations_map.get(node_name, default_dur_ms))

            res_obj = build_node_execution_result(
                node_name=node_name,
                public_meta=public_meta,
                commands=commands,
                raw_output=raw_out,
                node_status=node_status,
                duration_ms=dur_ms,
                fallback_used=fb_used,
                known_secrets=known_secrets,
                redact_enabled=redact_enabled,
                output_cache=None,
                assertions=assertions,
                interactive_error=(
                    str(val.get("interactive_error") or "")
                    if isinstance(val, dict)
                    else ""
                ),
                confirmations_sent=(
                    int(val.get("confirmations_sent") or 0)
                    if isinstance(val, dict)
                    else 0
                ),
            )
            items.append(res_obj.to_dict())
        return items

    @staticmethod
    def _compute_cli_status(results_list: list[dict[str, Any]], *, is_test: bool) -> str:
        if not results_list:
            return "error"
        if is_test:
            passes = [r.get("test_passed") is True for r in results_list]
        else:
            passes = [r.get("returncode") == 0 for r in results_list]
        if all(passes):
            return "success"
        if any(passes):
            return "partial_error"
        return "error"

    def _node_run_json(self, args) -> None:
        if getattr(args, "resolve_only", False) is True:
            return self._handle_resolve_node(args)
        nodes_filter = args.data[0]
        redact_enabled = getattr(args, "no_redact", False) is not True
        confirm_over = getattr(args, "confirm_over", None)
        yes = getattr(args, "yes", False) is True
        cli_confirm = getattr(args, "confirm", False) is True

        with printer.redirect_stdout_to_stderr():
            try:
                matched_nodes = self.app.services.nodes.list_nodes(nodes_filter)
            except InvalidConfigurationError as exc:
                printer.write_json_stdout({
                    "status": "error",
                    "success": False,
                    "returncode_semantics": "transport",
                    "error": sanitize_log_message(str(exc)),
                    "results": [],
                })
                sys.exit(2)
            except Exception:  # noqa: BLE001
                matched_nodes = []

            if not matched_nodes:
                printer.write_json_stdout({
                    "status": "error",
                    "success": False,
                    "returncode_semantics": "transport",
                    "error": sanitize_log_message(f"No nodes found matching filter: {nodes_filter}"),
                    "results": [],
                })
                sys.exit(2)

            from ..mcp_core.models import normalize_command_specs

            commands, cmd_confirms = normalize_command_specs(
                [" ".join(args.data[1:])],
                default_confirm=cli_confirm,
                allow_dict_items=False,
            )
            try:
                preflight_err = self._check_preflight_always_prompts(
                    list(matched_nodes), commands, cmd_confirms
                )
            except InvalidConfigurationError as exc:
                preflight_err = str(exc)
            if preflight_err is not None:
                printer.write_json_stdout({
                    "status": "error",
                    "success": False,
                    "returncode_semantics": "transport",
                    "error": sanitize_log_message(preflight_err),
                    "results": [],
                })
                sys.exit(2)

            confirmed_snapshot = list(matched_nodes)
            self._enforce_confirm_over(
                confirmed_snapshot,
                confirm_over=confirm_over,
                yes=yes,
                json_output=True,
            )
            exec_nodes = self._verify_and_pin_exec_targets(
                nodes_filter,
                confirmed_snapshot,
                frozenset(confirmed_snapshot),
                confirm_over=confirm_over,
                json_output=True,
            )

            is_test = bool(getattr(args, "test_expected", None))
            try:
                if is_test:
                    test_kwargs: dict[str, Any] = {
                        "nodes_filter": exec_nodes,
                        "commands": commands,
                        "expected": args.test_expected,
                        "on_node_complete": None,
                    }
                    self._attach_confirm_kwargs(
                        self.app.services.execution.test_commands,
                        test_kwargs,
                        cmd_confirms,
                    )
                    raw_results = self._call_test_commands_detailed(**test_kwargs)
                else:
                    run_kwargs: dict[str, Any] = {
                        "nodes_filter": exec_nodes,
                        "commands": commands,
                        "on_node_complete": None,
                    }
                    self._attach_confirm_kwargs(
                        self.app.services.execution.run_commands,
                        run_kwargs,
                        cmd_confirms,
                    )
                    raw_results = self.app.services.execution.run_commands(**run_kwargs)
                results_list = self._build_cli_results_list(
                    raw_results,
                    commands=commands,
                    is_test=is_test,
                    redact_enabled=redact_enabled,
                )
                overall_status = self._compute_cli_status(results_list, is_test=is_test)
                printer.write_json_stdout({
                    "status": overall_status,
                    "success": overall_status == "success",
                    "returncode_semantics": "transport",
                    "results": results_list,
                })
                sys.exit(0 if overall_status == "success" else 1)
            except Exception as e:  # noqa: BLE001
                printer.write_json_stdout({
                    "status": "error",
                    "success": False,
                    "returncode_semantics": "transport",
                    "error": sanitize_log_message(str(e)),
                    "results": [],
                })
                sys.exit(1)

    def node_run(self, args):
        if getattr(args, "resolve_only", False) is True:
            return self._handle_resolve_node(args)
        if getattr(args, "json_output", False) is True:
            return self._node_run_json(args)
        nodes_filter = args.data[0]
        confirm_over = getattr(args, "confirm_over", None)
        yes = getattr(args, "yes", False) is True
        cli_confirm = getattr(args, "confirm", False) is True
        
        # Resolve and filter nodes through context-aware list_nodes
        try:
            matched_nodes = self.app.services.nodes.list_nodes(nodes_filter)
        except InvalidConfigurationError as exc:
            printer.error(sanitize_log_message(str(exc)))
            sys.exit(2)
        except Exception:
            matched_nodes = []
            
        if not matched_nodes:
            printer.error(f"No nodes found matching filter: {nodes_filter}")
            sys.exit(2)
            
        from ..mcp_core.models import normalize_command_specs

        commands, cmd_confirms = normalize_command_specs(
            [" ".join(args.data[1:])],
            default_confirm=cli_confirm,
            allow_dict_items=False,
        )
        if not getattr(args, "preflight_ai", False):
            try:
                preflight_err = self._check_preflight_always_prompts(
                    list(matched_nodes), commands, cmd_confirms
                )
            except InvalidConfigurationError as exc:
                preflight_err = str(exc)
            if preflight_err is not None:
                printer.error(_sanitize_cli_display(sanitize_log_message(preflight_err), single_line=True))
                sys.exit(2)

        # Check for Preflight AI simulation
        if getattr(args, "preflight_ai", False):
            matched_node_names = [n.get("name") if isinstance(n, dict) else n for n in matched_nodes]
            
            renderer = printer.BlockMarkdownRenderer()
            first_chunk = True
            status_context = printer.console.status("[ai_status]Simulating execution...[/ai_status]")
            
            def callback(chunk):
                nonlocal first_chunk
                if first_chunk:
                    try: status_context.stop()
                    except: pass
                    printer.console.print(Rule(title="[engineer][bold]Preflight AI Simulation[/bold][/engineer]", style="engineer"))
                    first_chunk = False
                renderer.feed(chunk)
            
            try:
                status_context.start()
                self.app.services.ai.predict_execution_results(
                    matched_node_names,
                    commands,
                    chunk_callback=callback
                )
                if first_chunk:
                    try: status_context.stop()
                    except: pass
                    printer.console.print(Rule(title="[engineer][bold]Preflight AI Simulation[/bold][/engineer]", style="engineer"))
                renderer.flush()
                printer.console.print(Rule(style="engineer"))
            except Exception as e:
                printer.error(f"Preflight AI simulation failed: {e}")
                sys.exit(1)
            sys.exit(0)

        confirmed_snapshot = list(matched_nodes)
        self._enforce_confirm_over(
            confirmed_snapshot,
            confirm_over=confirm_over,
            yes=yes,
            json_output=False,
        )
        exec_nodes = self._verify_and_pin_exec_targets(
            nodes_filter,
            confirmed_snapshot,
            frozenset(confirmed_snapshot),
            confirm_over=confirm_over,
            json_output=False,
        )

        try:
            header_printed = False

            if hasattr(args, 'test_expected') and args.test_expected:
                # Mode: Test
                def _on_node_complete(unique, node_output, node_status, node_result):
                    nonlocal header_printed
                    with self.print_lock:
                        if not header_printed:
                            printer.console.print(Rule("OUTPUT", style="header"))
                            header_printed = True
                    printer.test_panel(unique, node_output, node_status, node_result)

                test_kwargs: dict[str, Any] = {
                    "nodes_filter": exec_nodes,
                    "commands": commands,
                    "expected": args.test_expected,
                    "on_node_complete": _on_node_complete,
                }
                self._attach_confirm_kwargs(
                    self.app.services.execution.test_commands,
                    test_kwargs,
                    cmd_confirms,
                )
                results = self.app.services.execution.test_commands(**test_kwargs)
                printer.test_summary(results)
            else:
                # Mode: Normal Run
                def _on_node_complete(unique, node_output, node_status):
                    nonlocal header_printed
                    with self.print_lock:
                        if not header_printed:
                            printer.console.print(Rule("OUTPUT", style="header"))
                            header_printed = True
                    printer.node_panel(unique, node_output, node_status)

                run_kwargs: dict[str, Any] = {
                    "nodes_filter": exec_nodes,
                    "commands": commands,
                    "on_node_complete": _on_node_complete,
                }
                self._attach_confirm_kwargs(
                    self.app.services.execution.run_commands,
                    run_kwargs,
                    cmd_confirms,
                )
                results = self.app.services.execution.run_commands(**run_kwargs)
                printer.run_summary(results)

            aborted_confirm, abort_msgs = self._detect_interactive_abort_in_raw(results)
            if aborted_confirm:
                for amsg in abort_msgs:
                    printer.error(_sanitize_cli_display(sanitize_log_message(amsg), single_line=True))
                sys.exit(1)

            # Analyze execution results if requested
            if getattr(args, "analyze", None) is not None:
                printer.console.print()
                
                renderer = printer.BlockMarkdownRenderer()
                first_chunk = True
                status_context = printer.console.status("[ai_status]Analyzing execution results...[/ai_status]")
                
                def callback(chunk):
                    nonlocal first_chunk
                    if first_chunk:
                        try: status_context.stop()
                        except: pass
                        printer.console.print(Rule(title="[architect][bold]Network Architect AI Analysis[/bold][/architect]", style="architect"))
                        first_chunk = False
                    renderer.feed(chunk)
                
                query = args.analyze if args.analyze else " ".join(args.data[1:])
                try:
                    status_context.start()
                    self.app.services.ai.analyze_execution_results(
                        results,
                        query=query,
                        chunk_callback=callback
                    )
                    if first_chunk:
                        try: status_context.stop()
                        except: pass
                        printer.console.print(Rule(title="[architect][bold]Network Architect AI Analysis[/bold][/architect]", style="architect"))
                    renderer.flush()
                    printer.console.print(Rule(style="architect"))
                except Exception as e:
                    printer.error(f"AI Analysis failed: {e}")

        except ConnpyError as e:
            printer.error(str(e))
            sys.exit(1)

    def yaml_generate(self, args):
        if os.path.exists(args.data[0]):
            printer.error(f"File '{args.data[0]}' already exists.")
            sys.exit(14)
        else:
            with open(args.data[0], "w") as file:
                file.write(get_instructions("generate"))
            printer.success(f"File {args.data[0]} generated successfully")
            sys.exit()

    def _yaml_run_json(self, args) -> None:
        if getattr(args, "resolve_only", False) is True:
            return self._handle_resolve_playbook(args)
        path = args.data[0]
        redact_enabled = getattr(args, "no_redact", False) is not True
        confirm_over = getattr(args, "confirm_over", None)
        yes = getattr(args, "yes", False) is True
        cli_confirm = getattr(args, "confirm", False) is True
        with printer.redirect_stdout_to_stderr():
            try:
                with open(path, "r") as f:
                    playbook = yaml.safe_load(f)
                if not isinstance(playbook, dict) or not isinstance(playbook.get("tasks"), list):
                    raise TypeError("Invalid playbook format: expected a dictionary with 'tasks'")
            except Exception as e:  # noqa: BLE001
                printer.write_json_stdout({
                    "status": "error",
                    "success": False,
                    "returncode_semantics": "transport",
                    "error": sanitize_log_message(f"Failed to load playbook {path}: {e}"),
                    "tasks": [],
                })
                sys.exit(2)

            tasks_out: list[dict[str, Any]] = []
            raw_tasks = playbook.get("tasks", [])
            confirmed_task_snapshots: list[list[str]] = []
            confirmed_union: list[str] = []
            confirmed_set: frozenset[str] = frozenset()
            prepared_cmd_specs: list[tuple[list[str], tuple[bool, ...]]] = []

            # Atomic schema + 0 ms Pre-Flight gate across ALL tasks before task 0 runs
            for task in raw_tasks:
                if not isinstance(task, dict):
                    printer.write_json_stdout({
                        "status": "error",
                        "success": False,
                        "returncode_semantics": "transport",
                        "error": "Playbook task must be a dictionary",
                        "tasks": [],
                    })
                    sys.exit(2)
                t_name = str(task.get("name", "Task"))
                for req_key in ("action", "nodes", "commands", "output"):
                    if req_key not in task:
                        printer.write_json_stdout({
                            "status": "error",
                            "success": False,
                            "returncode_semantics": "transport",
                            "error": sanitize_log_message(
                                f"[{t_name}] '{req_key}' is mandatory in script"
                            ),
                            "tasks": [],
                        })
                        sys.exit(2)
                try:
                    t_cmds, t_confirms = self._normalize_playbook_task_commands(
                        task,
                        cli_confirm=cli_confirm,
                        task_name=t_name,
                    )
                except ValueError as exc:
                    printer.write_json_stdout({
                        "status": "error",
                        "success": False,
                        "returncode_semantics": "transport",
                        "error": sanitize_log_message(str(exc)),
                        "tasks": [],
                    })
                    sys.exit(2)
                prepared_cmd_specs.append((t_cmds, t_confirms))

                nodelist = task["nodes"]
                try:
                    snap_nodes = self._resolve_nodelist_raw(nodelist)
                except InvalidConfigurationError as exc:
                    printer.write_json_stdout({
                        "status": "error",
                        "success": False,
                        "returncode_semantics": "transport",
                        "error": sanitize_log_message(f"[{t_name}] {exc}"),
                        "tasks": [],
                    })
                    sys.exit(2)
                except Exception:  # noqa: BLE001
                    snap_nodes = []
                if snap_nodes:
                    try:
                        pf_err = self._check_preflight_always_prompts(
                            snap_nodes,
                            t_cmds,
                            t_confirms,
                            variables=task.get("variables"),
                            task_name=t_name,
                        )
                    except InvalidConfigurationError as exc:
                        pf_err = str(exc)
                    if pf_err is not None:
                        printer.write_json_stdout({
                            "status": "error",
                            "success": False,
                            "returncode_semantics": "transport",
                            "error": sanitize_log_message(pf_err),
                            "tasks": [],
                        })
                        sys.exit(2)

                if confirm_over is not None:
                    if not snap_nodes:
                        printer.write_json_stdout({
                            "status": "error",
                            "success": False,
                            "returncode_semantics": "transport",
                            "error": sanitize_log_message(
                                f"[{t_name}] No nodes found matching filter: {nodelist}"
                            ),
                            "tasks": [],
                        })
                        sys.exit(2)
                    confirmed_task_snapshots.append(snap_nodes)

            if confirm_over is not None:
                seen_union: set[str] = set()
                for snap_nodes in confirmed_task_snapshots:
                    for n_id in snap_nodes:
                        if n_id not in seen_union:
                            seen_union.add(n_id)
                            confirmed_union.append(n_id)

                self._enforce_confirm_over(
                    confirmed_union,
                    confirm_over=confirm_over,
                    yes=yes,
                    json_output=True,
                    tasks_out=tasks_out,
                )
                confirmed_set = frozenset(confirmed_union)

            try:
                for task_idx, task in enumerate(raw_tasks):
                    if not isinstance(task, dict):
                        raise TypeError("Playbook task must be a dictionary")
                    task_name = str(task.get("name", "Task"))
                    try:
                        action = task["action"]
                        nodelist = task["nodes"]
                        _ = task["commands"]
                        variables = task.get("variables")
                        output_cfg = task["output"]
                        options = task.get("options", {}) or {}
                    except KeyError as e:
                        printer.write_json_stdout({
                            "status": "error",
                            "success": False,
                            "returncode_semantics": "transport",
                            "error": sanitize_log_message(
                                f"[{task_name}] '{e.args[0]}' is mandatory in script"
                            ),
                            "tasks": tasks_out,
                        })
                        sys.exit(2)

                    commands, cmd_confirms = prepared_cmd_specs[task_idx]
                    folder = output_cfg if output_cfg not in [None, "stdout", "null"] else None
                    prompt = options.get("prompt")

                    if confirm_over is not None:
                        exec_nodes = self._verify_and_pin_exec_targets(
                            nodelist,
                            confirmed_task_snapshots[task_idx],
                            confirmed_set,
                            confirm_over=confirm_over,
                            json_output=True,
                            task_name=task_name,
                            tasks_out=tasks_out,
                        )
                    else:
                        try:
                            resolved_nodes = self._resolve_nodelist_raw(nodelist)
                        except InvalidConfigurationError as exc:
                            printer.write_json_stdout({
                                "status": "error",
                                "success": False,
                                "returncode_semantics": "transport",
                                "error": sanitize_log_message(f"[{task_name}] {exc}"),
                                "tasks": tasks_out,
                            })
                            sys.exit(2)
                        except Exception:  # noqa: BLE001
                            resolved_nodes = []

                        if not resolved_nodes:
                            printer.write_json_stdout({
                                "status": "error",
                                "success": False,
                                "returncode_semantics": "transport",
                                "error": sanitize_log_message(
                                    f"[{task_name}] No nodes found matching filter: {nodelist}"
                                ),
                                "tasks": tasks_out,
                            })
                            sys.exit(2)
                        exec_nodes = (
                            self._pin_confirmed_targets(resolved_nodes)
                            if self._should_pin_exact(nodelist, None)
                            else resolved_nodes
                        )

                    if action in ("run", "configure"):
                        exec_fn = self.app.services.execution.run_commands
                        run_kwargs: dict[str, Any] = {
                            "nodes_filter": exec_nodes,
                            "commands": commands,
                            "variables": variables,
                            "parallel": options.get("parallel", 10),
                            "timeout": options.get("timeout", 20),
                            "folder": folder,
                            "prompt": prompt,
                            "on_node_complete": None,
                        }
                        try:
                            run_params = inspect.signature(exec_fn).parameters
                            if "capture_history" in run_params or any(
                                p.kind is inspect.Parameter.VAR_KEYWORD
                                for p in run_params.values()
                            ):
                                run_kwargs["capture_history"] = False
                        except (TypeError, ValueError):
                            pass
                        self._attach_confirm_kwargs(exec_fn, run_kwargs, cmd_confirms)
                        raw_results = exec_fn(**run_kwargs)
                        task_results = self._build_cli_results_list(
                            raw_results,
                            commands=commands,
                            is_test=False,
                            redact_enabled=redact_enabled,
                        )
                        task_status = self._compute_cli_status(task_results, is_test=False)
                    elif action == "test":
                        raw_expected = task.get("expected", [])
                        expected = (
                            [raw_expected]
                            if isinstance(raw_expected, str)
                            else list(raw_expected)
                        )
                        test_kwargs: dict[str, Any] = {
                            "nodes_filter": exec_nodes,
                            "commands": commands,
                            "expected": expected,
                            "variables": variables,
                            "parallel": options.get("parallel", 10),
                            "timeout": options.get("timeout", 20),
                            "folder": folder,
                            "prompt": prompt,
                            "on_node_complete": None,
                        }
                        self._attach_confirm_kwargs(
                            self.app.services.execution.test_commands,
                            test_kwargs,
                            cmd_confirms,
                        )
                        raw_results = self._call_test_commands_detailed(**test_kwargs)
                        task_results = self._build_cli_results_list(
                            raw_results,
                            commands=commands,
                            is_test=True,
                            redact_enabled=redact_enabled,
                        )
                        task_status = self._compute_cli_status(task_results, is_test=True)
                    else:
                        raise ValueError(f"Unsupported task action: {action}")

                    tasks_out.append({
                        "name": task_name,
                        "action": action,
                        "status": task_status,
                        "results": task_results,
                    })
                    if any(r.get("returncode") == 125 for r in task_results):
                        break

                if not tasks_out or all(t["status"] == "error" for t in tasks_out):
                    overall_status = "error"
                elif all(t["status"] == "success" for t in tasks_out):
                    overall_status = "success"
                else:
                    overall_status = "partial_error"

                printer.write_json_stdout({
                    "status": overall_status,
                    "success": overall_status == "success",
                    "returncode_semantics": "transport",
                    "tasks": tasks_out,
                })
                sys.exit(0 if overall_status == "success" else 1)
            except Exception as e:  # noqa: BLE001
                printer.write_json_stdout({
                    "status": "error",
                    "success": False,
                    "returncode_semantics": "transport",
                    "error": sanitize_log_message(f"Failed to run playbook {path}: {e}"),
                    "tasks": tasks_out,
                })
                sys.exit(1)

    def yaml_run(self, args):
        if getattr(args, "resolve_only", False) is True:
            return self._handle_resolve_playbook(args)
        if getattr(args, "json_output", False) is True:
            return self._yaml_run_json(args)
        path = args.data[0]
        confirm_over = getattr(args, "confirm_over", None)
        yes = getattr(args, "yes", False) is True
        cli_confirm = getattr(args, "confirm", False) is True
        try:
            with open(path, "r") as f:
                playbook = yaml.safe_load(f)

            if not isinstance(playbook, dict):
                raise TypeError("Invalid playbook format: expected a dictionary")

            # Check preflight first before any task runs
            if getattr(args, "preflight_ai", False):
                preflight_failed = False
                for task in playbook.get("tasks", []):
                    name = task.get("name", "Task")
                    nodelist = task.get("nodes", [])
                    commands = task.get("commands", [])
                    
                    # Resolve nodes to names
                    try:
                        resolved_nodes = self._resolve_nodelist_raw(nodelist)
                    except Exception:
                        resolved_nodes = []
                    
                    resolved_names = [n.get("name") if isinstance(n, dict) else n for n in resolved_nodes]
                    printer.console.print(f"\n[bold]Task: {name}[/bold] (Preflight for {len(resolved_names)} nodes)")
                    
                    renderer = printer.BlockMarkdownRenderer()
                    first_chunk = True
                    status_context = printer.console.status("[ai_status]Simulating execution...[/ai_status]")
                    
                    def callback(chunk):
                        nonlocal first_chunk
                        if first_chunk:
                            try: status_context.stop()
                            except: pass
                            printer.console.print(Rule(title=f"[engineer][bold]Preflight AI Simulation: {name}[/bold][/engineer]", style="engineer"))
                            first_chunk = False
                        renderer.feed(chunk)
                    try:
                        status_context.start()
                        self.app.services.ai.predict_execution_results(
                            resolved_names,
                            commands,
                            chunk_callback=callback
                        )
                        if first_chunk:
                            try: status_context.stop()
                            except: pass
                            printer.console.print(Rule(title=f"[engineer][bold]Preflight AI Simulation: {name}[/bold][/engineer]", style="engineer"))
                        renderer.flush()
                        printer.console.print(Rule(style="engineer"))
                    except Exception as e:
                        printer.error(f"Preflight AI simulation failed for task {name}: {e}")
                        preflight_failed = True
                if preflight_failed:
                    sys.exit(1)
                sys.exit(0)

            raw_tasks = playbook.get("tasks", [])
            confirmed_task_snapshots: list[list[str]] = []
            confirmed_set: frozenset[str] = frozenset()
            prepared_cmd_specs: list[tuple[list[str], tuple[bool, ...]]] = []

            # Atomic schema + 0 ms Pre-Flight gate across ALL tasks before task 0 runs
            for task in raw_tasks:
                if not isinstance(task, dict):
                    raise TypeError("Playbook task must be a dictionary")
                t_name = str(task.get("name", "Task"))
                try:
                    _ = task["action"]
                    nodelist = task["nodes"]
                    _ = task["commands"]
                    _ = task["output"]
                except KeyError as e:
                    printer.error(f"[{t_name}] '{e.args[0]}' is mandatory in script")
                    sys.exit(11)
                try:
                    t_cmds, t_confirms = self._normalize_playbook_task_commands(
                        task,
                        cli_confirm=cli_confirm,
                        task_name=t_name,
                    )
                except ValueError as exc:
                    printer.error(_sanitize_cli_display(sanitize_log_message(str(exc)), single_line=True))
                    sys.exit(2)
                prepared_cmd_specs.append((t_cmds, t_confirms))

                try:
                    snap_nodes = self._resolve_nodelist_raw(nodelist)
                except InvalidConfigurationError as exc:
                    printer.error(sanitize_log_message(f"[{t_name}] {exc}"))
                    sys.exit(2)
                except Exception:  # noqa: BLE001
                    snap_nodes = []
                if snap_nodes:
                    try:
                        pf_err = self._check_preflight_always_prompts(
                            snap_nodes,
                            t_cmds,
                            t_confirms,
                            variables=task.get("variables"),
                            task_name=t_name,
                        )
                    except InvalidConfigurationError as exc:
                        pf_err = str(exc)
                    if pf_err is not None:
                        printer.error(_sanitize_cli_display(sanitize_log_message(pf_err), single_line=True))
                        sys.exit(2)

                if confirm_over is not None:
                    if not snap_nodes:
                        printer.error(f"[{t_name}] No nodes found matching filter: {nodelist}")
                        sys.exit(11)
                    confirmed_task_snapshots.append(snap_nodes)

            if confirm_over is not None:
                confirmed_union: list[str] = []
                seen_union: set[str] = set()
                for snap_nodes in confirmed_task_snapshots:
                    for n_id in snap_nodes:
                        if n_id not in seen_union:
                            seen_union.add(n_id)
                            confirmed_union.append(n_id)
                self._enforce_confirm_over(
                    confirmed_union,
                    confirm_over=confirm_over,
                    yes=yes,
                    json_output=False,
                )
                confirmed_set = frozenset(confirmed_union)

            # Standard run
            results_all = {}
            halted_confirm = False
            halt_msgs: list[str] = []
            for task_idx, task in enumerate(raw_tasks):
                pre_resolved = None
                if confirm_over is not None:
                    pre_resolved = self._verify_and_pin_exec_targets(
                        task["nodes"],
                        confirmed_task_snapshots[task_idx],
                        confirmed_set,
                        confirm_over=confirm_over,
                        json_output=False,
                        task_name=str(task.get("name", "Task")),
                    )
                t_cmds, t_confirms = prepared_cmd_specs[task_idx]
                task_res = self.cli_run(
                    task,
                    pre_resolved_nodes=pre_resolved,
                    cli_confirm=cli_confirm,
                    normalized_cmds=t_cmds,
                    normalized_confirms=t_confirms,
                )
                if task_res:
                    results_all.update(task_res)
                aborted, abort_msgs = self._detect_interactive_abort_in_raw(task_res)
                if aborted:
                    halted_confirm = True
                    halt_msgs = abort_msgs
                    break

            if halted_confirm:
                for amsg in halt_msgs:
                    printer.error(_sanitize_cli_display(sanitize_log_message(amsg), single_line=True))
                sys.exit(1)

            # If analyze is enabled, run analysis on accumulated results
            if getattr(args, "analyze", None) is not None:
                printer.console.print()
                
                renderer = printer.BlockMarkdownRenderer()
                first_chunk = True
                status_context = printer.console.status("[ai_status]Analyzing playbook execution results...[/ai_status]")
                
                def callback(chunk):
                    nonlocal first_chunk
                    if first_chunk:
                        try: status_context.stop()
                        except: pass
                        printer.console.print(Rule(title="[architect][bold]Network Architect AI Playbook Analysis[/bold][/architect]", style="architect"))
                        first_chunk = False
                    renderer.feed(chunk)
                
                query = args.analyze if args.analyze else f"Playbook: {path}"
                try:
                    status_context.start()
                    self.app.services.ai.analyze_execution_results(
                        results_all,
                        query=query,
                        chunk_callback=callback
                    )
                    if first_chunk:
                        try: status_context.stop()
                        except: pass
                        printer.console.print(Rule(title="[architect][bold]Network Architect AI Playbook Analysis[/bold][/architect]", style="architect"))
                    renderer.flush()
                    printer.console.print(Rule(style="architect"))
                except Exception as e:
                    printer.error(f"AI Analysis failed: {e}")

        except Exception as e:
            printer.error(f"Failed to run playbook {path}: {e}")
            sys.exit(10)

    def cli_run(
        self,
        script,
        *,
        pre_resolved_nodes: list[str] | None = None,
        cli_confirm: bool = False,
        normalized_cmds: list[str] | None = None,
        normalized_confirms: tuple[bool, ...] | None = None,
    ):
        name = script.get("name", "Task")
        try:
            action = script["action"]
            nodelist = script["nodes"]
            _ = script["commands"]
            variables = script.get("variables")
            output_cfg = script["output"]
            options = script.get("options", {}) or {}
        except KeyError as e:
            printer.error(f"[{name}] '{e.args[0]}' is mandatory in script")
            sys.exit(11)

        if normalized_cmds is not None and normalized_confirms is not None:
            commands = list(normalized_cmds)
            cmd_confirms = normalized_confirms
        else:
            try:
                commands, cmd_confirms = self._normalize_playbook_task_commands(
                    script,
                    cli_confirm=cli_confirm,
                    task_name=str(name),
                )
            except ValueError as exc:
                printer.error(_sanitize_cli_display(sanitize_log_message(str(exc)), single_line=True))
                sys.exit(2)

        stdout = (output_cfg == "stdout")
        folder = output_cfg if output_cfg not in [None, "stdout"] else None
        prompt = options.get("prompt")

        if pre_resolved_nodes is not None:
            nodelist = list(pre_resolved_nodes)
        else:
            # Resolve and filter nodes through context-aware list_nodes
            try:
                resolved_nodes = self._resolve_nodelist_raw(nodelist)
            except InvalidConfigurationError as exc:
                printer.error(sanitize_log_message(f"[{name}] {exc}"))
                sys.exit(2)
            except Exception:  # noqa: BLE001
                resolved_nodes = []

            if not resolved_nodes:
                printer.error(f"[{name}] No nodes found matching filter: {nodelist}")
                sys.exit(11)

            if self._should_pin_exact(nodelist, None):
                resolved_nodes = self._pin_confirmed_targets(resolved_nodes)
            nodelist = resolved_nodes

        results = {}
        try:
            header_printed = False
            if action in ("run", "configure"):
                # If stdout is true, we stream results as they arrive
                def _on_run_complete(unique, node_output, node_status):
                    nonlocal header_printed
                    if stdout:
                        with self.print_lock:
                            if not header_printed:
                                printer.console.print(Rule(name.upper(), style="header"))
                                header_printed = True
                        printer.node_panel(unique, node_output, node_status)

                exec_fn = self.app.services.execution.run_commands
                run_kwargs: dict[str, Any] = {
                    "nodes_filter": nodelist,
                    "commands": commands,
                    "variables": variables,
                    "parallel": options.get("parallel", 10),
                    "timeout": options.get("timeout", 20),
                    "folder": folder,
                    "prompt": prompt,
                    "on_node_complete": _on_run_complete,
                }
                try:
                    run_params = inspect.signature(exec_fn).parameters
                    if "capture_history" in run_params or any(
                        p.kind is inspect.Parameter.VAR_KEYWORD
                        for p in run_params.values()
                    ):
                        run_kwargs["capture_history"] = False
                except (TypeError, ValueError):
                    pass
                self._attach_confirm_kwargs(exec_fn, run_kwargs, cmd_confirms)
                results = exec_fn(**run_kwargs)
                # Final Summary
                if not stdout and not folder:
                    with self.print_lock:
                        printer.console.print(Rule(name.upper(), style="header"))
                    for unique, data in results.items():
                        output = data["output"] if isinstance(data, dict) else data
                        actual_status = data.get("status", 0) if isinstance(data, dict) else 0
                        printer.node_panel(unique, output, actual_status)
                        if actual_status == 3 and isinstance(data, dict) and data.get("interactive_error"):
                            printer.error(
                                _sanitize_cli_display(
                                    sanitize_log_message(str(data["interactive_error"])),
                                    single_line=True,
                                )
                            )
                
                # ALWAYS show the aggregate execution summary at the end
                printer.run_summary(results)

            elif action == "test":
                expected = script.get("expected", [])
                # Show test_panel per node ONLY if stdout is True
                def _on_test_complete(unique, node_output, node_status, node_result):
                    nonlocal header_printed
                    if stdout:
                        with self.print_lock:
                            if not header_printed:
                                printer.console.print(Rule(name.upper(), style="header"))
                                header_printed = True
                        printer.test_panel(unique, node_output, node_status, node_result)

                test_kwargs: dict[str, Any] = {
                    "nodes_filter": nodelist,
                    "commands": commands,
                    "expected": expected,
                    "variables": variables,
                    "parallel": options.get("parallel", 10),
                    "timeout": options.get("timeout", 20),
                    "folder": folder,
                    "prompt": prompt,
                    "on_node_complete": _on_test_complete,
                }
                self._attach_confirm_kwargs(
                    self.app.services.execution.test_commands,
                    test_kwargs,
                    cmd_confirms,
                )
                results = self.app.services.execution.test_commands(**test_kwargs)
                # ALWAYS show the aggregate summary at the end
                printer.test_summary(results)
                
            return results

        except ConnpyError as e:
            printer.error(str(e))
            return {}

    def ai_generate(self, args):
        from rich.prompt import Prompt
        from rich.rule import Rule
        from rich.panel import Panel
        from rich.syntax import Syntax
        from prompt_toolkit import PromptSession
        from prompt_toolkit.formatted_text import HTML
        from prompt_toolkit.key_binding import KeyBindings

        # Helper to get active theme color
        def get_theme_color(style_name, fallback="white"):
            try:
                style = printer.connpy_theme.styles.get(style_name)
                if style and style.color:
                    if style.color.is_default: return fallback
                    return style.color.triplet.hex if style.color.triplet else style.color.name
            except: pass
            return fallback

        user_color = get_theme_color("user_prompt", "#00afd7")
        
        # Configure multiline key bindings: Enter to submit, Ctrl+Enter (c-j) or Alt+Enter for newlines
        kb = KeyBindings()
        
        @kb.add('enter')
        def _(event):
            event.current_buffer.validate_and_handle()

        @kb.add('c-j')
        @kb.add('escape', 'enter')
        def _(event):
            event.current_buffer.insert_text('\n')

        session = PromptSession(key_bindings=kb)

        dest_file = args.data[0]
        if os.path.exists(dest_file):
            printer.error(f"File '{dest_file}' already exists.")
            sys.exit(14)

        chat_history = []
        
        # Consistent layout opening matching global AI (engineer style)
        from rich.markdown import Markdown
        printer.console.print(Rule(style="engineer"))
        printer.console.print(Markdown("**Playbook Builder AI**: Welcome! Describe the automation workflow you want to design.\nType **exit** to quit.\n*Press Enter to submit, or Ctrl+Enter (Alt+Enter) to add a new line.*\n"))
        printer.console.print(Rule(style="engineer"))
        
        while True:
            try:
                user_prompt = session.prompt(
                    HTML(f'<style fg="{user_color}">User (Enter to submit, Ctrl+Enter for newline):</style>\n'),
                    multiline=True
                )
            except (KeyboardInterrupt, EOFError):
                printer.console.print()
                printer.warning("Operation cancelled by user.")
                break
                
            if user_prompt.strip().lower() in ["exit", "quit"]:
                printer.info("Exiting AI Assistant.")
                break
                
            if not user_prompt.strip():
                continue
                
            printer.console.print()
            
            renderer = printer.BlockMarkdownRenderer()
            first_chunk = True
            status_context = printer.console.status("[ai_status]Agent is thinking...[/ai_status]")
            
            def callback(chunk):
                nonlocal first_chunk
                if first_chunk:
                    try:
                        status_context.stop()
                    except:
                        pass
                    printer.console.print(Rule(title="[engineer][bold]Playbook Builder AI[/bold][/engineer]", style="engineer"))
                    first_chunk = False
                renderer.feed(chunk)
                
            try:
                status_context.start()
                res = self.app.services.ai.build_playbook_chat(
                    user_prompt,
                    chat_history=chat_history,
                    chunk_callback=callback
                )
                if first_chunk:
                    try:
                        status_context.stop()
                    except:
                        pass
                renderer.flush()
                if not first_chunk:
                    printer.console.print(Rule(style="engineer"))
                
                # Update history
                if res and "chat_history" in res:
                    chat_history = res["chat_history"]
                
                # Check if the agent returned a validated playbook YAML
                if res and "playbook_yaml" in res and res["playbook_yaml"]:
                    yaml_content = res["playbook_yaml"]
                    printer.console.print()
                    printer.success("Playbook YAML successfully generated and validated.")
                    
                    # Show the YAML inside a beautiful panel matching AI style (with engineer borders)
                    syntax = Syntax(yaml_content, "yaml", theme="ansi_dark", word_wrap=True, background_color="default")
                    panel = Panel(syntax, title="[engineer][bold]Resulting Playbook[/bold][/engineer]", border_style="engineer", expand=False)
                    printer.console.print(panel)
                    
                    # Ask if the user wants to save it
                    try:
                        save_confirm = Prompt.ask(
                            f"\nDo you want to save this playbook to '{dest_file}'?",
                            choices=["y", "n", "run"],
                            default="y"
                        )
                    except (KeyboardInterrupt, EOFError):
                        printer.console.print()
                        printer.warning("Saving skipped.")
                        break
                        
                    choice = save_confirm.strip().lower()
                    if choice in ["y", "yes", "run"]:
                        with open(dest_file, "w") as f:
                            f.write(yaml_content)
                        printer.success(f"Playbook saved successfully to '{dest_file}'")
                        if choice == "run":
                            printer.console.print()
                            printer.info("Executing the saved playbook...")
                            self.yaml_run(args)
                        break
                    else:
                        printer.warning("Playbook not saved. You can continue describing changes or exit.")
            except Exception as e:
                printer.error(f"Error in AI chat: {e}")
