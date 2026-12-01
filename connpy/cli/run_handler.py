import os
import sys
import threading
from typing import Any

import yaml
from rich.rule import Rule

from .. import printer
from ..auth_utils import sanitize_log_message
from ..mcp_core.models import build_node_execution_result
from ..mcp_core.redactor import collect_node_known_secrets
from ..services.exceptions import ConnpyError
from .help_text import get_instructions


class RunHandler:
    def __init__(self, app):
        self.app = app
        self.print_lock = threading.Lock()

    def dispatch(self, args):
        if len(args.data) > 1:
            args.action = "noderun"
        if getattr(args, "json_output", False) is True and (
            args.action in ("generate", "generate_ai")
            or getattr(args, "preflight_ai", False) is True
            or getattr(args, "analyze", None) is not None
        ):
            printer.error(
                "--json cannot be combined with --generate, --generate-ai, --preflight-ai, or --analyze."
            )
            sys.exit(2)
        actions = {
            "noderun": self.node_run,
            "generate": self.yaml_generate,
            "generate_ai": self.ai_generate,
            "run": self.yaml_run,
        }
        return actions.get(args.action)(args)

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
        known_secrets = (
            collect_node_known_secrets(node_name, getattr(self.app, "config", None))
            if redact_enabled
            else set()
        )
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
        if not isinstance(raw_results, dict):
            return items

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
        nodes_filter = args.data[0]
        redact_enabled = getattr(args, "no_redact", False) is not True
        with printer.redirect_stdout_to_stderr():
            try:
                matched_nodes = self.app.services.nodes.list_nodes(nodes_filter)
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

            commands = [" ".join(args.data[1:])]
            is_test = bool(getattr(args, "test_expected", None))
            try:
                if is_test:
                    raw_results = self._call_test_commands_detailed(
                        nodes_filter=matched_nodes,
                        commands=commands,
                        expected=args.test_expected,
                        on_node_complete=None,
                    )
                else:
                    raw_results = self.app.services.execution.run_commands(
                        nodes_filter=matched_nodes,
                        commands=commands,
                        on_node_complete=None,
                    )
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
        if getattr(args, "json_output", False) is True:
            return self._node_run_json(args)
        nodes_filter = args.data[0]
        
        # Resolve and filter nodes through context-aware list_nodes
        try:
            matched_nodes = self.app.services.nodes.list_nodes(nodes_filter)
        except Exception:
            matched_nodes = []
            
        if not matched_nodes:
            printer.error(f"No nodes found matching filter: {nodes_filter}")
            sys.exit(2)
            
        commands = [" ".join(args.data[1:])]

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

                results = self.app.services.execution.test_commands(
                    nodes_filter=matched_nodes,
                    commands=commands,
                    expected=args.test_expected,
                    on_node_complete=_on_node_complete
                )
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

                results = self.app.services.execution.run_commands(
                    nodes_filter=matched_nodes,
                    commands=commands,
                    on_node_complete=_on_node_complete
                )
                printer.run_summary(results)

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
        path = args.data[0]
        redact_enabled = getattr(args, "no_redact", False) is not True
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
            try:
                for task in playbook.get("tasks", []):
                    if not isinstance(task, dict):
                        raise TypeError("Playbook task must be a dictionary")
                    task_name = str(task.get("name", "Task"))
                    try:
                        action = task["action"]
                        nodelist = task["nodes"]
                        raw_commands = task["commands"]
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

                    commands = (
                        [raw_commands]
                        if isinstance(raw_commands, str)
                        else list(raw_commands)
                    )
                    folder = output_cfg if output_cfg not in [None, "stdout", "null"] else None
                    prompt = options.get("prompt")

                    try:
                        if isinstance(nodelist, str):
                            resolved_nodes = self.app.services.nodes.list_nodes(nodelist)
                        elif isinstance(nodelist, list):
                            resolved_nodes = []
                            for item in nodelist:
                                matches = self.app.services.nodes.list_nodes(item)
                                for m in matches:
                                    if m not in resolved_nodes:
                                        resolved_nodes.append(m)
                        else:
                            resolved_nodes = []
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

                    if action in ("run", "configure"):
                        raw_results = self.app.services.execution.run_commands(
                            nodes_filter=resolved_nodes,
                            commands=commands,
                            variables=variables,
                            parallel=options.get("parallel", 10),
                            timeout=options.get("timeout", 20),
                            folder=folder,
                            prompt=prompt,
                            on_node_complete=None,
                        )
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
                        raw_results = self._call_test_commands_detailed(
                            nodes_filter=resolved_nodes,
                            commands=commands,
                            expected=expected,
                            variables=variables,
                            parallel=options.get("parallel", 10),
                            timeout=options.get("timeout", 20),
                            folder=folder,
                            prompt=prompt,
                            on_node_complete=None,
                        )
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
        if getattr(args, "json_output", False) is True:
            return self._yaml_run_json(args)
        path = args.data[0]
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
                        if isinstance(nodelist, str):
                            resolved_nodes = self.app.services.nodes.list_nodes(nodelist)
                        elif isinstance(nodelist, list):
                            resolved_nodes = []
                            for item in nodelist:
                                matches = self.app.services.nodes.list_nodes(item)
                                for m in matches:
                                    if m not in resolved_nodes:
                                        resolved_nodes.append(m)
                        else:
                            resolved_nodes = []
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

            # Standard run
            results_all = {}
            for task in playbook.get("tasks", []):
                task_res = self.cli_run(task)
                if task_res:
                    results_all.update(task_res)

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

    def cli_run(self, script):
        name = script.get("name", "Task")
        try:
            action = script["action"]
            nodelist = script["nodes"]
            commands = script["commands"]
            variables = script.get("variables")
            output_cfg = script["output"]
            options = script.get("options", {})
        except KeyError as e:
            printer.error(f"[{name}] '{e.args[0]}' is mandatory in script")
            sys.exit(11)

        stdout = (output_cfg == "stdout")
        folder = output_cfg if output_cfg not in [None, "stdout"] else None
        prompt = options.get("prompt")

        # Resolve and filter nodes through context-aware list_nodes
        try:
            if isinstance(nodelist, str):
                resolved_nodes = self.app.services.nodes.list_nodes(nodelist)
            elif isinstance(nodelist, list):
                resolved_nodes = []
                for item in nodelist:
                    matches = self.app.services.nodes.list_nodes(item)
                    for m in matches:
                        if m not in resolved_nodes:
                            resolved_nodes.append(m)
            else:
                resolved_nodes = []
        except Exception:
            resolved_nodes = []

        if not resolved_nodes:
            printer.error(f"[{name}] No nodes found matching filter: {nodelist}")
            sys.exit(11)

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

                results = self.app.services.execution.run_commands(
                    nodes_filter=nodelist,
                    commands=commands,
                    variables=variables,
                    parallel=options.get("parallel", 10),
                    timeout=options.get("timeout", 20),
                    folder=folder,
                    prompt=prompt,
                    on_node_complete=_on_run_complete
                )
                # Final Summary
                if not stdout and not folder:
                    with self.print_lock:
                        printer.console.print(Rule(name.upper(), style="header"))
                    for unique, data in results.items():
                        output = data["output"] if isinstance(data, dict) else data
                        printer.node_panel(unique, output, 0)
                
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

                results = self.app.services.execution.test_commands(
                    nodes_filter=nodelist,
                    commands=commands,
                    expected=expected,
                    variables=variables,
                    parallel=options.get("parallel", 10),
                    timeout=options.get("timeout", 20),
                    folder=folder,
                    prompt=prompt,
                    on_node_complete=_on_test_complete
                )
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
