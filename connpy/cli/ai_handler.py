import argparse
import sys

from rich.panel import Panel
from rich.prompt import Prompt
from rich.rule import Rule

from .. import printer
from ..auth_utils import sanitize_log_message
from ..services.exceptions import InvalidConfigurationError

console = printer.console
mdprint = console.print


class _ServeArgumentParser(argparse.ArgumentParser):
    """Strict non-abbreviating argument parser for `connpy ai --mcp serve`."""

    def __init__(self) -> None:
        super().__init__(
            prog="connpy ai --mcp serve",
            add_help=False,
            allow_abbrev=False,
        )
        self.add_argument("--help", action="store_true", dest="help_flag")
        self.add_argument("--sse", action="store_true", dest="sse")
        self.add_argument("--stdio", action="store_true", dest="stdio")
        self.add_argument("-p", "--port", type=int, default=8000, dest="port")
        self.add_argument("-h", "--host", default="127.0.0.1", dest="host")
        self.add_argument("--trust", action=argparse.BooleanOptionalAction, default=None)
        self.add_argument(
            "--inventory-mode",
            choices=["readonly", "approval", "readwrite"],
            default=None,
            dest="inventory_mode",
        )
        self.add_argument(
            "--allow-inventory-delete",
            action=argparse.BooleanOptionalAction,
            default=None,
            dest="allow_inventory_delete",
        )
        self.add_argument("--backup-dir", default=None, dest="backup_dir")
        self.add_argument("--backup-keep", type=int, default=None, dest="backup_keep")
        self.add_argument(
            "--device-mode",
            choices=["readonly", "configure", "full"],
            default=None,
            dest="device_mode",
        )
        self.add_argument(
            "--allow-destructive",
            action=argparse.BooleanOptionalAction,
            default=None,
            dest="allow_destructive",
        )
        self.add_argument(
            "--max-target-nodes", type=int, default=None, dest="max_target_nodes"
        )
        self.add_argument(
            "--allow-folder-targets",
            action=argparse.BooleanOptionalAction,
            default=None,
            dest="allow_folder_targets",
        )
        self.add_argument(
            "--allow-wildcards",
            action=argparse.BooleanOptionalAction,
            default=None,
            dest="allow_wildcards",
        )
        self.add_argument(
            "--block-jumphosts",
            action=argparse.BooleanOptionalAction,
            default=None,
            dest="block_jumphosts",
        )
        self.add_argument(
            "--allow-jumphost-targets",
            action="store_true",
            default=None,
            dest="allow_jumphost_targets",
        )
        self.add_argument("--audit-log", default=None, dest="audit_log_path")
        self.add_argument(
            "--audit-fail-closed",
            action=argparse.BooleanOptionalAction,
            default=None,
            dest="audit_fail_closed",
        )

    def error(self, message: str) -> None:
        raise ValueError(message)

    def exit(self, status: int = 0, message: str | None = None) -> None:
        if message:
            raise ValueError(message)
        raise SystemExit(status)


_SERVE_VALUE_FLAGS = frozenset({
    "-p",
    "--port",
    "-h",
    "--host",
    "--inventory-mode",
    "--backup-dir",
    "--backup-keep",
    "--device-mode",
    "--max-target-nodes",
    "--audit-log",
})


def _parse_serve_cli_args(raw_tokens: list[str], *, base_trust: bool = False):
    bare_transport: str | None = None
    bare_trust = False
    filtered: list[str] = []
    idx = 0
    while idx < len(raw_tokens):
        tok = raw_tokens[idx]
        if tok in _SERVE_VALUE_FLAGS:
            filtered.append(tok)
            if idx + 1 < len(raw_tokens):
                filtered.append(raw_tokens[idx + 1])
                idx += 2
            else:
                idx += 1
            continue
        if tok == "sse":
            if bare_transport == "stdio":
                raise ValueError("Conflicting transport flags: sse and stdio")
            bare_transport = "sse"
        elif tok == "stdio":
            if bare_transport == "sse":
                raise ValueError("Conflicting transport flags: sse and stdio")
            bare_transport = "stdio"
        elif tok == "trust":
            bare_trust = True
        else:
            filtered.append(tok)
        idx += 1

    parser = _ServeArgumentParser()
    ns = parser.parse_args(filtered)
    if ns.help_flag:
        parser.print_help(file=printer.get_original_stderr())
        sys.exit(0)

    if ns.sse and ns.stdio:
        raise ValueError("Conflicting flags: --sse and --stdio cannot be combined")
    if bare_transport == "sse" and ns.stdio:
        raise ValueError("Conflicting flags: sse and --stdio cannot be combined")
    if bare_transport == "stdio" and ns.sse:
        raise ValueError("Conflicting flags: stdio and --sse cannot be combined")

    transport = "sse" if (ns.sse or bare_transport == "sse") else "stdio"
    if not (1 <= ns.port <= 65535):
        raise ValueError(f"Invalid port {ns.port}: must be in 1..65535")

    if ns.allow_jumphost_targets and ns.block_jumphosts is not None:
        raise ValueError(
            "Conflicting flags: --allow-jumphost-targets cannot be combined with --block-jumphosts/--no-block-jumphosts"
        )

    eff_block_jumphosts = (
        False if ns.allow_jumphost_targets else ns.block_jumphosts
    )
    if bare_trust and ns.trust is False:
        raise ValueError("Conflicting flags: trust and --no-trust cannot be combined")

    if ns.trust is not None:
        eff_trust = ns.trust
    elif bare_trust:
        eff_trust = True
    else:
        eff_trust = bool(base_trust)

    policy_overrides: dict[str, object] = {}
    if ns.trust is False:
        policy_overrides["trust_requested"] = False
    elif eff_trust:
        policy_overrides["trust_requested"] = True

    for key in (
        "inventory_mode",
        "allow_inventory_delete",
        "backup_dir",
        "backup_keep",
        "device_mode",
        "allow_destructive",
        "max_target_nodes",
        "allow_folder_targets",
        "allow_wildcards",
        "audit_log_path",
        "audit_fail_closed",
    ):
        val = getattr(ns, key)
        if val is not None:
            policy_overrides[key] = val
    if eff_block_jumphosts is not None:
        policy_overrides["block_jumphosts"] = eff_block_jumphosts

    return transport, ns.host, ns.port, eff_trust, policy_overrides

class AIHandler:
    def __init__(self, app):
        self.app = app

    def dispatch(self, args):
        if args.list_sessions:
            limit = 20 if not getattr(args, "all", False) else None
            sessions, total = self.app.services.ai.list_sessions(limit=limit)
            if not sessions:
                printer.info("No saved AI sessions found.")
                return
            
            columns = ["ID", "Title", "Created At", "Model"]
            rows = [[s["id"], s["title"], s["created_at"], s["model"]] for s in sessions]
            
            title = "AI Persisted Sessions"
            if limit and total > limit:
                title += f" (Showing last {limit} of {total})"
                
            printer.table(title, columns, rows)
            if limit and total > limit:
                printer.info(f"Use '--list --all' to see all {total} sessions.")
            return
            
        if args.delete_session:
            try:
                self.app.services.ai.delete_session(args.delete_session[0])
                printer.success(f"Session {args.delete_session[0]} deleted.")
            except Exception as e:  # noqa: BLE001
                printer.error(str(e))
            return

        if args.mcp is not None:
            return self.configure_mcp(args)
            
        # Determine session_id to resume
        session_id = None
        if args.resume:
            sessions, _ = self.app.services.ai.list_sessions()
            session_id = sessions[0]["id"] if sessions else None
            if not session_id:
                printer.warning("No previous session found to resume.")
        elif args.session:
            session_id = args.session[0]

        # Configure additional arguments for the AI service
        # Priority: CLI Args > Local Config
        settings = self.app.services.config_svc.get_settings().get("ai", {})
        arguments = {}
        
        for key in ["engineer_model", "engineer_api_key", "architect_model", "architect_api_key"]:
            cli_val = getattr(args, key, None)
            if cli_val:
                arguments[key] = cli_val[0]
            elif settings.get(key):
                arguments[key] = settings.get(key)

        for key in ["engineer_auth", "architect_auth"]:
            cli_val = getattr(args, key, None)
            if cli_val:
                arguments[key] = self._parse_auth_value(cli_val[0])
            elif settings.get(key):
                arguments[key] = settings.get(key)
        
        # Check keys only if running in local mode (not remote)
        if getattr(self.app.services, "mode", "local") == "local":
            if not arguments.get("engineer_api_key") and not arguments.get("engineer_auth"):
                printer.error("Engineer API key/auth not configured. The chat cannot start.")
                printer.info("Use 'connpy config --engineer-api-key <key>' or 'connpy config --engineer-auth <auth>' to set it.")
                sys.exit(1)
            if not arguments.get("architect_api_key") and not arguments.get("architect_auth"):
                printer.warning("Architect API key/auth not configured. Architect will be unavailable.")
                printer.info("Use 'connpy config --architect-api-key <key>' or 'connpy config --architect-auth <auth>' to enable it.")

        # The rest of the interaction is handled by the CLI with the underlying agent
        self.app.myai = self.app.services.ai
        self.ai_overrides = arguments
        
        if args.ask:
            self.single_question(args, session_id)
        else:
            self.interactive_chat(args, session_id)
            
    def single_question(self, args, session_id):
        query = " ".join(args.ask)
        with console.status("[ai_status]Agent is thinking and analyzing...[/ai_status]") as status:
            result = self.app.myai.ask(query, status=status, debug=args.debug, session_id=session_id, trust=args.trust, **self.ai_overrides)
        
        responder = result.get("responder", "engineer")
        border = "architect" if responder == "architect" else "engineer"
        title = "[architect][bold]Network Architect[/bold][/architect]" if responder == "architect" else "[engineer][bold]Network Engineer[/bold][/engineer]"
        
        if not result.get("streamed"):
            from rich.markdown import Markdown
            mdprint(Panel(Markdown(result["response"]), title=title, border_style=border, expand=False))
        
        if "usage" in result:
            u = result["usage"]
            console.print(f"[debug]Tokens: {u['total']} (Input: {u['input']}, Output: {u['output']})[/debug]")

    def interactive_chat(self, args, session_id):
        history = None
        if session_id:
            session_data = self.app.myai.load_session_data(session_id)
            if session_data:
                history = session_data.get("history", [])
                mdprint(Rule(title=f"[header] Resuming Session: {session_data.get('title')} [/header]", style="border"))
                if history:
                    mdprint(f"[debug]Analyzing {len(history)} previous messages...[/debug]\n")
            else:
                printer.info(f"Session '{session_id}' not found. Starting clean.")
        
        if not history:
            from rich.markdown import Markdown
            mdprint(Rule(style="engineer"))
            mdprint(Markdown("**Networking Expert Agent**: Hi! I'm your assistant. I can help you diagnose issues, run commands, and manage your nodes.\nType 'exit' to quit.\n"))
            mdprint(Rule(style="engineer"))
        
        while True:
            try:
                user_query = Prompt.ask("[user_prompt]User[/user_prompt]")
                if not user_query.strip(): continue
                if user_query.lower() in ['exit', 'quit', 'bye', 'cancel']: break
                
                with console.status("[ai_status]Agent is thinking...[/ai_status]") as status:
                    result = self.app.myai.ask(user_query, chat_history=history, status=status, debug=args.debug, trust=args.trust, session_id=session_id, **self.ai_overrides)
                
                new_history = result.get("chat_history")
                if new_history is not None:
                    history = new_history
                    
                responder = result.get("responder", "engineer")
                border = "architect" if responder == "architect" else "engineer"
                title = "[architect][bold]Network Architect[/bold][/architect]" if responder == "architect" else "[engineer][bold]Network Engineer[/bold][/engineer]"
                
                if not result.get("streamed"):
                    response_text = result.get("response", "")
                    if response_text:
                        mdprint(Panel(Markdown(response_text), title=title, border_style=border, expand=False))
                
                if "usage" in result:
                    u = result["usage"]
                    console.print(f"[debug]Tokens: {u['total']} (Input: {u['input']}, Output: {u['output']})[/debug]")
            except (KeyboardInterrupt, EOFError):
                console.print("\n[dim]Session closed.[/dim]")
                break

    def configure_mcp(self, args):
        """Handle MCP server configuration via CLI tokens or interactive wizard."""
        mcp_args = args.mcp
        
        # 1. Non-interactive CLI Mode (if arguments are provided)
        if mcp_args:
            action = mcp_args[0].lower()
            
            if action == "list":
                mcp_servers = self.app.services.ai.list_mcp_servers()
                if not mcp_servers:
                    printer.info("No MCP servers configured.")
                else:
                    columns = ["Name", "URL", "Enabled", "Auto-load OS"]
                    rows = []
                    for name, cfg in mcp_servers.items():
                        rows.append([
                            name, 
                            cfg.get("url", ""), 
                            "[green]Yes[/green]" if cfg.get("enabled", True) else "[red]No[/red]",
                            cfg.get("auto_load_on_os", "Any")
                        ])
                    printer.table("Configured MCP Servers", columns, rows)
                return

            elif action == "add":
                if len(mcp_args) < 3:
                    printer.error("Usage: connpy ai --mcp add <name> <url> [os_filter]")
                    return
                name, url = mcp_args[1], mcp_args[2]
                os_filter = mcp_args[3] if len(mcp_args) > 3 else None
                try:
                    self.app.services.ai.configure_mcp(name, url=url, auto_load_on_os=os_filter)
                    printer.success(f"MCP server '{name}' added/updated.")
                except Exception as e:  # noqa: BLE001
                    printer.error(str(e))
                return

            elif action == "remove":
                if len(mcp_args) < 2:
                    printer.error("Usage: connpy ai --mcp remove <name>")
                    return
                name = mcp_args[1]
                try:
                    self.app.services.ai.configure_mcp(name, remove=True)
                    printer.success(f"MCP server '{name}' removed.")
                except Exception as e:  # noqa: BLE001
                    printer.error(str(e))
                return

            elif action in ["enable", "disable"]:
                if len(mcp_args) < 2:
                    printer.error(f"Usage: connpy ai --mcp {action} <name>")
                    return
                name = mcp_args[1]
                enabled = (action == "enable")
                try:
                    self.app.services.ai.configure_mcp(name, enabled=enabled)
                    printer.success(f"MCP server '{name}' {'enabled' if enabled else 'disabled'}.")
                except Exception as e:  # noqa: BLE001
                    printer.error(str(e))
                return

            elif action == "serve":
                try:
                    transport, host, port, trust, policy_overrides = _parse_serve_cli_args(
                        list(mcp_args[1:]),
                        base_trust=bool(getattr(args, "trust", False)),
                    )
                    from ..mcp_server import ConnpyMCPServer

                    kwargs = {"policy": policy_overrides} if policy_overrides else {}
                    server = ConnpyMCPServer(
                        config=self.app.config,
                        services=self.app.services,
                        trust=trust,
                        **kwargs,
                    )
                except (ValueError, InvalidConfigurationError, OSError) as exc:
                    printer.error(sanitize_log_message(str(exc)))
                    sys.exit(2)
                return server.run(transport=transport, host=host, port=port)
            
            else:
                printer.error(f"Unknown MCP action: {action}")
                printer.info("Available actions: list, add, remove, enable, disable, serve")
                return

        # 2. Interactive Wizard Mode (if no arguments provided)
        # Import forms dynamically to avoid circular dependencies if any
        if not hasattr(self.app, "cli_forms"):
            from .forms import Forms
            self.app.cli_forms = Forms(self.app)
            
        mcp_servers = self.app.services.ai.list_mcp_servers()
        
        result = self.app.cli_forms.mcp_wizard(mcp_servers)
        if not result:
            return

        action = result["action"]
        try:
            if action == "list":
                # Recursive call to the non-interactive list logic
                args.mcp = ["list"]
                return self.configure_mcp(args)
            
            elif action == "add":
                self.app.services.ai.configure_mcp(
                    result["name"], 
                    url=result["url"], 
                    enabled=result["enabled"],
                    auto_load_on_os=result["os"]
                )
                printer.success(f"MCP server '{result['name']}' saved.")
            
            elif action == "update": # Used for toggle
                self.app.services.ai.configure_mcp(
                    result["name"], 
                    enabled=result["enabled"]
                )
                printer.success(f"MCP server '{result['name']}' updated.")
                
            elif action == "remove":
                self.app.services.ai.configure_mcp(result["name"], remove=True)
                printer.success(f"MCP server '{result['name']}' removed.")
                
        except Exception as e:  # noqa: BLE001
            printer.error(str(e))

    def _parse_auth_value(self, value):
        if not value or value.lower() in ["none", "clear"]:
            return None
        import json
        import os

        import yaml
        if os.path.exists(value):
            try:
                with open(value, "r") as f:
                    content = f.read()
                try:
                    return json.loads(content)
                except ValueError:
                    return yaml.safe_load(content)
            except Exception as e:  # noqa: BLE001
                printer.error(f"Failed to read/parse auth file '{value}': {e}")
                sys.exit(1)
        
        try:
            return json.loads(value)
        except ValueError:
            try:
                parsed = yaml.safe_load(value)
                if isinstance(parsed, dict):
                    return parsed
                raise ValueError()
            except Exception:  # noqa: BLE001
                printer.error("Auth parameter must be a valid JSON/YAML string, or a path to a JSON/YAML file.")
                sys.exit(1)
