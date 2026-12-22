#!/usr/bin/env python3
import argparse
import datetime
import os
import re
import sys
import threading
from contextlib import suppress

import yaml

from . import printer
from .auth_token_store import _is_mock_obj
from .cli.help_text import get_help
from .core import node, nodes
from .secret_store import (
    PENDING_SYNC_FLUSH_TIMEOUT_SECONDS,
    SyncPendingLock,
    _read_pending_marker_raw,
)
from .exceptions import ConnpyError, KeybagIntegrityError, VaultLockBusyError

_UTC = datetime.timezone.utc  # noqa: UP017
_TREE_META_KEYS = frozenset({"__extra__", "__takes_value__", "__alias_groups__", "__exclude_used__"})


def _get_rich_help_formatter(styles: dict | None = None):
    """Lazily import and configure RichHelpFormatter with active printer styles."""
    from rich_argparse import RichHelpFormatter

    RichHelpFormatter.console = printer.console
    RichHelpFormatter.group_name_formatter = str.upper
    active = styles or printer.STYLES
    RichHelpFormatter.styles.update({
        "argparse.args": active["info"],
        "argparse.groups": active["header"],
        "argparse.prog": active["pass"],
        "argparse.metavar": active["key"],
        "argparse.syntax": active["header"],
        "argparse.text": "default",
        "argparse.help": "default",
    })
    return RichHelpFormatter


_ALLOW_INSECURE_SKIP_NEXT_FLAGS = frozenset(
    {
        "-c",
        "--config",
        "-k",
        "--key",
        "-r",
        "--remote",
        "-e",
        "--exec",
        "--command",
        "--cmd",
        "-H",
        "--host",
        "-t",
        "--token",
        "-u",
        "--user",
        "-p",
        "--password",
        "--create-token",
        "--revoke-token",
        "--sso",
        "--folder",
        "--theme",
        "--mode",
        "--expires-days",
        "-f",
        "--file",
        "-m",
        "--message",
        "-q",
        "--query",
        "--config-dir",
        "--ttl",
        "--kek-dir",
        "--sync-instance",
        "--sync-retention",
        "--ca-cert",
        "--server-instance",
        "--from-user",
        "--from-host",
        "--scope",
        "--keep",
        "--profile-collision",
        "--provider",
        "--sub",
        "--iss",
        "--confirm-over",
        "--max-depth",
        "--max-results",
        "--timeout",
        "--hud-default",
        "--shell-hud",
        "--hud-hotkeys",
        "--node",
        "--os",
        "--limit",
        "--id",
        "--hash",
        "--title",
        "--desc",
        "--proto",
    }
)
_LEADING_SESSION_FLAGS = frozenset({"--hud", "--no-hud", "--incognito"})


def _parse_non_negative_int(raw: str) -> int:
    """Strictly parse a non-negative ASCII integer CLI argument (>= 0)."""
    if not isinstance(raw, str):
        raise argparse.ArgumentTypeError(f"invalid non-negative integer value: {raw!r}")
    cleaned = raw.strip()
    if not re.fullmatch(r"[0-9]+", cleaned, re.ASCII):
        raise argparse.ArgumentTypeError(f"invalid non-negative integer value: {raw!r}")
    return int(cleaned)


console = printer.console

def _argv_has_allow_insecure_legacy(argv) -> bool:
    skip_next = False
    for raw in argv or ():
        tok = str(raw)
        if skip_next:
            skip_next = False
            continue
        if tok == "--":
            return False
        if tok == "--allow-insecure-legacy":
            return True
        if tok in _ALLOW_INSECURE_SKIP_NEXT_FLAGS:
            skip_next = True
    return False

#functions and classes

class DeferredAIProxy:
    """Proxy for connapp.ai that defers importing connpy.ai until ai is actually invoked or accessed."""
    def __init__(self):
        self._deferred_modifications = []
        self._real_ai = None

    def _load_real_ai(self):
        if self._real_ai is None:
            from .ai import ai
            self._real_ai = ai
            for mod in self._deferred_modifications:
                self._real_ai.modify(mod)
        return self._real_ai

    def modify(self, modification_func):
        if self._real_ai is not None:
            self._real_ai.modify(modification_func)
        else:
            self._deferred_modifications.append(modification_func)

    def __call__(self, *args, **kwargs):
        return self._load_real_ai()(*args, **kwargs)

    def __getattr__(self, name):
        return getattr(self._load_real_ai(), name)

class connapp:
    ''' This class starts the connection manager app. It's normally used by connection manager but you can use it on a script to run the connection manager your way and use a different configfile and key.
        '''

    def __init__(self, config, *, recovery_mode: bool = False):
        ''' 
            
        ### Parameters:  

            - config (obj): Object generated with configfile class, it contains
                            the nodes configuration and the methods to manage
                            the config file.

        '''
        self.config = config
        self.recovery_mode = bool(recovery_mode)
        self._status_invocation = self._is_status_argv(sys.argv[1:])
        self.allow_insecure_legacy = _argv_has_allow_insecure_legacy(sys.argv[1:])
        if not hasattr(self.config, "assert_called"):
            self.config._allow_insecure_legacy = self.allow_insecure_legacy
        self._deferred_remote_init_error: str | None = None

        # Instantiate services
        from .services.provider import ServiceProvider
        mode = self.config.config.get("service_mode", "local")
        remote_host = self.config.config.get("remote_host", None)
        sp_kwargs = {"mode": mode, "remote_host": remote_host}
        if self.allow_insecure_legacy:
            sp_kwargs["allow_insecure_legacy"] = True
        if self._status_invocation:
            self.services = ServiceProvider(self.config, mode="local")
        else:
            try:
                self.services = ServiceProvider(self.config, **sp_kwargs)
            except ConnpyError as e:
                if mode == "remote" and (self.recovery_mode or self._is_recovery_argv(sys.argv[1:])):
                    self.services = ServiceProvider(self.config, mode="local")
                    self._deferred_remote_init_error = str(e)
                    printer.warning(f"Remote mode initialization deferred: {e}")
                else:
                    printer.error(f"Initialization error: {e}")
                    sys.exit(1)

        from .api import debug_api, start_api, stop_api

        self.node = node
        self.nodes = nodes
        self.start_api = start_api
        self.stop_api = stop_api # Using SystemService logic eventually
        self.debug_api = debug_api
        self.ai = DeferredAIProxy()

        # Register context filtering hooks (only on Client CLI, bypass on gRPC Server)
        self._register_context_hooks()

        # Apply theme from config if exists before remote connection attempts
        user_theme = self.config.config.get("theme", {})
        self._apply_app_theme(user_theme)

        # Populate data via services
        if not self.recovery_mode and not self._status_invocation:
            self._populate_initial_inventory(mode)
        else:
            self.nodes_list = []
            self.folders = []
            self.profiles = []
        
        # Get settings for CLI behavior from local config
        settings = self.services.config_svc.get_settings()
        self.case = settings.get("case", False)
        self.fzf = settings.get("fzf", False)
        
        from .cli.ai_handler import AIHandler
        from .cli.api_handler import APIHandler
        from .cli.completion_cli_handler import HistoryHandler, SnippetHandler
        from .cli.config_handler import ConfigHandler
        from .cli.context_handler import ContextHandler
        from .cli.import_export_handler import ImportExportHandler
        from .cli.login_handler import LoginHandler
        from .cli.node_handler import NodeHandler
        from .cli.plugin_handler import PluginHandler
        from .cli.profile_handler import ProfileHandler
        from .cli.run_handler import RunHandler
        from .cli.security_handler import SecurityHandler
        from .cli.server_handler import ServerHandler
        from .cli.sftp_handler import SftpHandler
        from .cli.shell_handler import ShellHandler
        from .cli.sso_handler import SSOHandler
        from .cli.status_handler import StatusHandler
        from .cli.sync_handler import SyncHandler
        from .cli.user_handler import UserHandler
        
        # Instantiate Handlers
        self._node = NodeHandler(self)
        self._profile = ProfileHandler(self)
        self._config = ConfigHandler(self)
        self._run = RunHandler(self)
        self._ai = AIHandler(self)
        self._api = APIHandler(self)
        self._plugin = PluginHandler(self)
        self._context = ContextHandler(self)
        self._import_export = ImportExportHandler(self)
        self._shell = ShellHandler(self)
        self._sftp = SftpHandler(self)
        self._status = StatusHandler(self)
        self._sync = SyncHandler(self)
        self._user = UserHandler(self)
        self._login = LoginHandler(self)
        self._security = SecurityHandler(self)
        self._server = ServerHandler(self)
        self._sso = SSOHandler(self)
        self._history = HistoryHandler(self)
        self._snippet = SnippetHandler(self)

        # Register auto-sync hook to trigger after config saves (disabled during recovery)
        if not self.recovery_mode:
            self._register_remote_mutation_hook()
            from .configfile import configfile
            def auto_sync_hook(*args, **kwargs):
                self.services.sync.perform_sync(self)
                return kwargs.get("result")

            configfile._saveconfig.register_post_hook(auto_sync_hook)

    def _register_remote_mutation_hook(self) -> None:
        if (
            not self.recovery_mode
            and getattr(getattr(self, "services", None), "mode", None) == "remote"
            and callable(getattr(self.services, "set_remote_mutation_callback", None))
        ):
            self.services.set_remote_mutation_callback(
                lambda reason="remote_mutation", spawn=True: self.services.sync.record_remote_mutation(
                    self,
                    reason=reason,
                    spawn=spawn,
                )
            )

    @staticmethod
    def _is_status_argv(argv_list) -> bool:
        from .cli.status_handler import _scan_leading_status_prefix

        return _scan_leading_status_prefix([str(tok) for tok in (argv_list or ())]) is not None

    @staticmethod
    def _is_recovery_argv(argv_list) -> bool:
        recovery = {"config", "login", "logout", "status", "sync", "security", "server", "sso", "user", "-h", "--help", "-v", "--version"}
        tokens = []
        skip_next = False
        after_double_dash = False
        for raw in argv_list or ():
            tok = str(raw)
            if after_double_dash:
                tokens.append(tok)
                continue
            if skip_next:
                skip_next = False
                tokens.append(tok)
                continue
            if tok == "--":
                after_double_dash = True
                continue
            if tok == "--allow-insecure-legacy":
                continue
            if tok in _ALLOW_INSECURE_SKIP_NEXT_FLAGS:
                skip_next = True
            tokens.append(tok)
        return (not tokens) or (tokens[0] in recovery)

    def _register_context_hooks(self) -> None:
        is_api_server = len(sys.argv) > 1 and sys.argv[1] == "api"
        if not is_api_server:
            self.services.context.config._getallnodes.register_post_hook(self.services.context.filter_node_list)
            self.services.context.config._getallfolders.register_post_hook(self.services.context.filter_node_list)
            self.services.context.config._getallnodesfull.register_post_hook(self.services.context.filter_node_dict)
            if hasattr(self.services.nodes, "list_nodes") and hasattr(self.services.nodes.list_nodes, "register_post_hook"):
                def _list_nodes_context_hook(*args, **kwargs):
                    fmt = kwargs.get("format_str")
                    if fmt is None and len(args) >= 3:
                        fmt = args[2]
                    if fmt:
                        return kwargs.get("result")
                    return self.services.context.filter_node_list(*args, **kwargs)

                self.services.nodes.list_nodes.register_post_hook(_list_nodes_context_hook)
            if hasattr(self.services.nodes, "list_folders") and hasattr(self.services.nodes.list_folders, "register_post_hook"):
                self.services.nodes.list_folders.register_post_hook(self.services.context.filter_node_list)

    def _populate_initial_inventory(self, mode: str) -> None:
        try:
            self.nodes_list = self.services.nodes.list_nodes()
            self.folders = self.services.nodes.list_folders()
            self.profiles = self.services.profiles.list_profiles()

            self.nodes_list = self.services.context.filter_node_list(result=self.nodes_list)
            self.folders = self.services.context.filter_node_list(result=self.folders)
        except NotImplementedError:
            self.nodes_list = []
            self.folders = []
            self.profiles = []
        except ConnpyError as e:
            if mode == "remote":
                argv_tokens = set(sys.argv[1:])
                is_local_only_or_auth = bool(
                    argv_tokens & {"login", "logout", "user", "server", "sso", "security"}
                )
                is_unauth = "unauthenticated" in str(e).lower() or "token" in str(e).lower()
                if not (is_local_only_or_auth or is_unauth):
                    printer.warning(f"Failed to fetch data from remote server: {e}")
            self.nodes_list = []
            self.folders = []
            self.profiles = []
        except Exception as e:  # noqa: BLE001
            if mode == "remote":
                argv_tokens = set(sys.argv[1:])
                if not (argv_tokens & {"server", "sso", "security", "user"}):
                    printer.warning(f"Unexpected error connecting to remote: {e}")
            self.nodes_list = []
            self.folders = []
            self.profiles = []

    def _apply_app_theme(self, styles):
        """Unified method to apply theme to printer and help formatter."""
        active_styles = printer.apply_theme(styles)
        if "rich_argparse" in sys.modules:
            _get_rich_help_formatter(active_styles)

    def _import_shared_plugins_to_argparse(self, shared_dir: str, user_plugins_dir: str, subparsers) -> None:
        """Load local shared_plugins/*.py safely after plugins/, skipping shadowed or built-in commands."""
        import stat as _stat
        RichHelpFormatter = _get_rich_help_formatter()
        if not os.path.lexists(shared_dir):
            return
        st_dir = os.lstat(shared_dir)
        if _stat.S_ISLNK(st_dir.st_mode) or not _stat.S_ISDIR(st_dir.st_mode):
            return
        if st_dir.st_uid != os.getuid() or (st_dir.st_mode & 0o077) != 0:
            return
        for fname in sorted(os.listdir(shared_dir)):
            if not fname.endswith(".py"):
                continue
            root_name = fname[:-3]
            if not re.fullmatch(r"[a-z]{1,15}", root_name):
                continue
            if root_name in subparsers.choices:
                continue
            if os.path.lexists(os.path.join(user_plugins_dir, f"{root_name}.py.bkp")):
                continue
            fpath = os.path.join(shared_dir, fname)
            try:
                st_f = os.lstat(fpath)
            except OSError:
                continue
            if _stat.S_ISLNK(st_f.st_mode) or not _stat.S_ISREG(st_f.st_mode) or st_f.st_uid != os.getuid():
                continue
            err = self.plugins.verify_script(fpath)
            if err:
                printer.error(f"Failed to load shared plugin: {fname}. Reason: {err}")
                continue
            mod = self.plugins._import_from_path(fpath)
            self.plugins.plugins[root_name] = mod
            if hasattr(mod, "Parser"):
                self.plugins.plugin_parsers[root_name] = mod.Parser()
                plugin = self.plugins.plugin_parsers[root_name]
                fmt = plugin.parser.formatter_class
                if fmt in (argparse.HelpFormatter, argparse.RawTextHelpFormatter, argparse.RawDescriptionHelpFormatter):
                    fmt = RichHelpFormatter
                subparsers.add_parser(
                    root_name,
                    parents=[plugin.parser],
                    add_help=False,
                    help=plugin.parser.description,
                    usage=plugin.parser.usage,
                    description=plugin.parser.description,
                    epilog=plugin.parser.epilog,
                    formatter_class=fmt,
                )
            if hasattr(mod, "Preload"):
                self.plugins.preloads[root_name] = mod

    def _service_logger(self, type, message):
        """Bridge between core services and CLI printer."""
        if type == "success":
            printer.success(message)
        elif type == "error":
            printer.error(message)
        elif type == "warning":
            printer.warning(message)
        elif type == "debug":
            printer.info(f"[DEBUG] {message}")
        elif type == "output":
            # Print raw output without tags for cleaner terminal experience
            printer.console.print(message)
        else:
            printer.info(message)

    def _custom_error(self, message):
        """Custom error handler for argparse to use the application's printer."""
        printer.error(message)
        sys.exit(2)

    def start(self,argv = sys.argv[1:]):
        ''' 
            
        ### Parameters:  

            - argv (list): List of arguments to pass to the app.
                           Default: sys.argv[1:]

        ''' 
    def get_parser(self):
        RichHelpFormatter = _get_rich_help_formatter()
        from .cli.helpers import folders_completer, nodes_completer
        from .plugins import Plugins

        #DEFAULTPARSER
        defaultparser = argparse.ArgumentParser(
            prog="connpy",
            description=(
                "Multi-protocol connection manager and network automation platform "
                "with hardened gRPC, zero-knowledge enc:v2 vault, AI Copilot, and MCP server"
            ),
            formatter_class=RichHelpFormatter,
        )
        defaultparser.error = self._custom_error
        # We add the node options to defaultparser purely so they show up in connpy --help, since 'node' is the default command.
        defaultparser.add_argument("-v","--version", dest="action", action="store_const", help="Show version", const="version", default="connect")
        defaultparser.add_argument("-a","--add", dest="action", action="store_const", help="Add new node[@subfolder][@folder] or [@subfolder]@folder", const="add", default="connect")
        defaultparser.add_argument("-r","--del", "--rm", dest="action", action="store_const", help="Delete node[@subfolder][@folder] or [@subfolder]@folder", const="del", default="connect")
        defaultparser.add_argument("-e","--mod", "--edit", dest="action", action="store_const", help="Modify node[@subfolder][@folder]", const="mod", default="connect")
        defaultparser.add_argument("-s","--show", dest="action", action="store_const", help="Show node[@subfolder][@folder]", const="show", default="connect")
        defaultparser.add_argument("-d","--debug", dest="debug", action="store_true", help="Display all conections steps")
        defaultparser.add_argument("-t","--sftp", dest="sftp", action="store_true", help="Connects using sftp instead of ssh")
        default_hud = defaultparser.add_mutually_exclusive_group()
        default_hud.add_argument("--hud", dest="hud", action="store_const", const=True, default=None, help="Force bottom HUD bar on for this session")
        default_hud.add_argument("--no-hud", dest="hud", action="store_const", const=False, default=None, help="Disable bottom HUD bar for this session")
        defaultparser.add_argument("--incognito", dest="incognito", action="store_true", default=False, help="Do not record commands to completion history for this session")
        defaultparser.add_argument("--config-dir", dest="config_dir", nargs=1, default=None, metavar="DIR", help=get_help("config-dir"))
        defaultparser.add_argument("--allow-insecure-legacy", dest="allow_insecure_legacy", action="store_true", default=False, help="Allow plaintext grpc:// connections to non-loopback hosts during migration")
        
        subparsers = defaultparser.add_subparsers(title="Commands", dest="subcommand", metavar="COMMAND")
        self.subparsers = subparsers
        #NODEPARSER
        nodeparser = subparsers.add_parser("node", help="Connect to specific node or show all matching nodes", formatter_class=RichHelpFormatter) 
        nodeparser.error = self._custom_error
        nodecrud = nodeparser.add_mutually_exclusive_group()
        nodeparser.add_argument("node", metavar="node|folder", nargs='?', default=None, action=self._store_type, help=get_help("node"))
        nodecrud.add_argument("-v","--version", dest="action", action="store_const", help="Show version", const="version", default="connect")
        nodecrud.add_argument("-a","--add", dest="action", action="store_const", help="Add new node[@subfolder][@folder] or [@subfolder]@folder", const="add", default="connect")
        nodecrud.add_argument("-r","--del", "--rm", dest="action", action="store_const", help="Delete node[@subfolder][@folder] or [@subfolder]@folder", const="del", default="connect")
        nodecrud.add_argument("-e","--mod", "--edit", dest="action", action="store_const", help="Modify node[@subfolder][@folder]", const="mod", default="connect")
        nodecrud.add_argument("-s","--show", dest="action", action="store_const", help="Show node[@subfolder][@folder]", const="show", default="connect")
        nodecrud.add_argument("-d","--debug", dest="debug", action="store_true", help="Display all conections steps")
        nodeparser.add_argument("-t","--sftp", dest="sftp", action="store_true", help="Connects using sftp instead of ssh")
        node_hud = nodeparser.add_mutually_exclusive_group()
        node_hud.add_argument("--hud", dest="hud", action="store_const", const=True, default=None, help="Force bottom HUD bar on for this session")
        node_hud.add_argument("--no-hud", dest="hud", action="store_const", const=False, default=None, help="Disable bottom HUD bar for this session")
        nodeparser.add_argument("--incognito", dest="incognito", action="store_true", default=False, help="Do not record commands to completion history for this session")
        nodeparser.set_defaults(func=self._node.dispatch)
        #PROFILEPARSER
        profileparser = subparsers.add_parser("profile", help="Manage profiles", description="Manage profiles", formatter_class=RichHelpFormatter) 
        profileparser.error = self._custom_error
        profileparser.add_argument("profile", nargs=1, action=self._store_type, type=self._type_profile, help="Name of profile to manage")
        profilecrud = profileparser.add_mutually_exclusive_group(required=True)
        profilecrud.add_argument("-a", "--add", dest="action", action="store_const", help="Add new profile", const="add")
        profilecrud.add_argument("-r", "--del", "--rm", dest="action", action="store_const", help="Delete profile", const="del")
        profilecrud.add_argument("-e", "--mod", "--edit", dest="action", action="store_const", help="Modify profile", const="mod")
        profilecrud.add_argument("-s", "--show", dest="action", action="store_const", help="Show profile", const="show")
        profileparser.set_defaults(func=self._profile.dispatch)
        #MOVEPARSER
        moveparser = subparsers.add_parser("move", aliases=["mv"], help="Move node", description="Move node", formatter_class=RichHelpFormatter) 
        moveparser.error = self._custom_error
        moveparser.add_argument("move", nargs=2, action=self._store_type, help="Move node[@subfolder][@folder] dest_node[@subfolder][@folder]", default="move", type=self._type_node)
        moveparser.set_defaults(func=self._mvcp)
        #COPYPARSER
        copyparser = subparsers.add_parser("copy", aliases=["cp"], help="Copy node", description="Copy node", formatter_class=RichHelpFormatter) 
        copyparser.error = self._custom_error
        copyparser.add_argument("cp", nargs=2, action=self._store_type, help="Copy node[@subfolder][@folder] new_node[@subfolder][@folder]", default="cp", type=self._type_node)
        copyparser.add_argument("--strip-secrets", dest="strip_secrets", action="store_true", default=False, help=get_help("strip-secrets"))
        copyparser.set_defaults(func=self._mvcp)
        #LISTPARSER
        lsparser = subparsers.add_parser("list", aliases=["ls"], help="List profiles, nodes or folders", description="List profiles, nodes or folders", formatter_class=RichHelpFormatter) 
        lsparser.error = self._custom_error
        lsparser.add_argument("ls", action=self._store_type, choices=["profiles","nodes","folders"], help="List profiles, nodes or folders", default=False)
        lsparser.add_argument("--filter", nargs=1, help="Filter results")
        lsparser.add_argument(
            "--format",
            nargs=1,
            help=(
                "Format node output using {name}, {location}, {id}, {folder}, {subfolder}, "
                "{host}, {port}, {protocol}, {user}, {os}, {jumphost} (and uppercase equivalents)"
            ),
        )
        lsparser.add_argument(
            "-l",
            "--wide",
            dest="wide",
            action="store_true",
            default=False,
            help="Display extended node metadata table (Node, Host:Port, Proto, User, OS, Jumphost)",
        )
        lsparser.add_argument("--json", dest="json_output", action="store_true", help="Output results as clean machine-readable JSON")
        lsparser.set_defaults(func=self._ls)
        #BULKPARSER
        bulkparser = subparsers.add_parser("bulk", help="Add nodes in bulk", description="Add nodes in bulk", formatter_class=RichHelpFormatter) 
        bulkparser.error = self._custom_error
        bulkparser.add_argument("-f", "--file", nargs=1, help="Import nodes from a file. First line nodes, second line hosts")
        bulkparser.set_defaults(func=self._import_export.bulk)
        # EXPORTPARSER
        exportparser = subparsers.add_parser("export", help="Export connection folder to YAML file", formatter_class=RichHelpFormatter) 
        exportparser.error = self._custom_error
        exportparser.add_argument("export", nargs="+", action=self._store_type, help=get_help("export")).completer = folders_completer
        exportparser.set_defaults(func=self._import_export.dispatch_export)
        # IMPORTPARSER
        importparser = subparsers.add_parser("import", help="Import connection folder from YAML file", formatter_class=RichHelpFormatter) 
        importparser.error = self._custom_error
        importparser.add_argument("file", nargs=1, action=self._store_type, help=get_help("import"))


        importparser.set_defaults(func=self._import_export.dispatch_import)
        # AIPARSER
        aiparser = subparsers.add_parser("ai", help="Make request to an AI", description="Make request to an AI", formatter_class=RichHelpFormatter) 
        aiparser.error = self._custom_error
        aiparser.add_argument("ask", nargs='*', help="Ask connpy AI something")
        aiparser.add_argument("--engineer-model", nargs=1, help="Override engineer model")
        aiparser.add_argument("--engineer-api-key", nargs=1, help="Override engineer api key")
        aiparser.add_argument("--engineer-auth", nargs=1, help="Override engineer auth (inline JSON/YAML or file path)")
        aiparser.add_argument("--architect-model", nargs=1, help="Override architect model")
        aiparser.add_argument("--architect-api-key", nargs=1, help="Override architect api key")
        aiparser.add_argument("--architect-auth", nargs=1, help="Override architect auth (inline JSON/YAML or file path)")
        aiparser.add_argument("--debug", action="store_true", help="Show AI reasoning and tool calls")
        aiparser.add_argument("-y", "--trust", action="store_true", help="Trust AI to execute unsafe commands without confirmation")
        aiparser.add_argument("--list", "--list-sessions", dest="list_sessions", action="store_true", help="List saved AI sessions")
        aiparser.add_argument("--all", action="store_true", help="Show all sessions without limit")
        aiparser.add_argument("--session", nargs=1, help="Resume a specific AI session by ID")
        aiparser.add_argument("--resume", action="store_true", help="Resume the most recent AI session")
        aiparser.add_argument("--delete", "--delete-session", dest="delete_session", nargs=1, help="Delete an AI session by ID")
        aiparser.add_argument(
            "--mcp",
            nargs=argparse.REMAINDER,
            metavar=('ACTION', 'NAME'),
            help=(
                "Manage MCP servers, print client config, explain policy, and approve proposals. "
                "Actions: list, add, remove, enable, disable, serve, print-config, explain, proposals. "
                "Leave empty for interactive wizard."
            ),
        )
        aiparser.set_defaults(func=self._ai.dispatch)
        #RUNPARSER
        runparser = subparsers.add_parser("run", help="Run scripts or commands on nodes", description="Run scripts or commands on nodes", formatter_class=RichHelpFormatter) 
        runparser.error = self._custom_error
        runparser.add_argument("run", nargs='+', action=self._store_type, help=get_help("run"), default="run").completer = nodes_completer
        runparser.add_argument("-t", "--test", dest="test_expected", nargs='+', help="Expected text(s) to validate in output. Converts the action from 'run' to 'test'")
        runparser.add_argument("-g","--generate", dest="action", action="store_const", help="Generate yaml file template", const="generate", default="run")
        runparser.add_argument("--generate-ai", dest="action", action="store_const", help="Generate a playbook interactively with AI assistance", const="generate_ai")
        runparser.add_argument("--analyze", nargs='?', const="", help="Analyze actual command execution results using AI")
        runparser.add_argument("--preflight-ai", action="store_true", help="Simulate and predict command execution on devices using AI preventively")
        runparser.add_argument("--json", dest="json_output", action="store_true", help="Output results as clean machine-readable JSON")
        runparser.add_argument("--no-redact", dest="no_redact", action="store_true", help="Disable automatic secret redaction in local CLI --json output")
        runparser.add_argument(
            "--resolve",
            dest="resolve_only",
            action="store_true",
            default=False,
            help="Dry-run target resolution showing matched nodes, order, and context without device execution",
        )
        runparser.add_argument(
            "--confirm-over",
            dest="confirm_over",
            type=_parse_non_negative_int,
            default=None,
            metavar="N",
            help="Require interactive confirmation when matched node count exceeds N",
        )
        runparser.add_argument(
            "-y",
            "--yes",
            dest="yes",
            action="store_true",
            default=False,
            help="Skip interactive confirmation when --confirm-over threshold is exceeded",
        )
        runparser.add_argument(
            "--confirm",
            dest="confirm",
            action="store_true",
            default=False,
            help="Authorize automatic confirmation of known interactive device prompts ([y/N], [confirm])",
        )
        runparser.set_defaults(func=self._run.dispatch)
        #APIPARSER
        apiparser = subparsers.add_parser("api", help="Start and stop connpy API", description="Start and stop connpy API", formatter_class=RichHelpFormatter) 
        apiparser.error = self._custom_error
        apicrud = apiparser.add_mutually_exclusive_group(required=True)
        apicrud.add_argument("-s","--start", dest="start", nargs="?", action=self._store_type, help="Start connpy api", type=int, default=8048, metavar="PORT")
        apicrud.add_argument("-r","--restart", dest="restart", nargs=0, action=self._store_type, help="Restart connpy api")
        apicrud.add_argument("-x","--stop", dest="stop", nargs=0, action=self._store_type, help="Stop connpy api")
        apicrud.add_argument("-d", "--debug", dest="debug", nargs="?", action=self._store_type, help="Run connpy server on debug mode", type=int, default=8048, metavar="PORT")
        apiparser.set_defaults(func=self._api.dispatch)
        #CONTEXTPARSER
        contextparser = subparsers.add_parser("context", help="Manage regex-based contexts", description="Manage regex-based contexts", formatter_class=RichHelpFormatter)
        contextparser.error = self._custom_error
        contextparser.add_argument("context_name", help="Name of the context", nargs='?')
        contextcrud = contextparser.add_mutually_exclusive_group(required=False)
        contextcrud.add_argument("-a", "--add", nargs='+', help='Add a new context with regex values')
        contextcrud.add_argument("-r", "--rm", "--del", dest="rm", action='store_true', help="Delete a context")
        contextcrud.add_argument("--ls", action='store_true', help="List all contexts")
        contextcrud.add_argument("--set", action='store_true', help="Set the active context")
        contextcrud.add_argument("-s", "--show", action='store_true', help="Show defined regex of a context")
        contextcrud.add_argument("-e", "--edit", "--mod", dest="edit", nargs='+', help='Modify an existing context')
        contextparser.set_defaults(func=self._context.dispatch)
        pluginparser = subparsers.add_parser("plugin", help="Manage plugins", description=get_help("plugin"), formatter_class=RichHelpFormatter)
        pluginparser.error = self._custom_error
        plugincrud = pluginparser.add_mutually_exclusive_group(required=True)
        plugincrud.add_argument("--add", metavar=("PLUGIN", "FILE"), nargs=2, help="Add new plugin")
        plugincrud.add_argument("--update", metavar=("PLUGIN", "FILE"), nargs=2, help="Update plugin")
        plugincrud.add_argument("--del", dest="delete", metavar="PLUGIN", nargs=1, help="Delete plugin")
        plugincrud.add_argument("--enable", metavar="PLUGIN", nargs=1, help="Enable plugin")
        plugincrud.add_argument("--disable", metavar="PLUGIN", nargs=1, help="Disable plugin")
        plugincrud.add_argument("--list", dest="list", action="store_true", help="List plugins")
        plugincrud.add_argument("--sync", dest="sync", action="store_true", help="Sync remote plugins cache")

        plugin_scope = pluginparser.add_mutually_exclusive_group()
        plugin_scope.add_argument("--remote", action="store_true", help="Target remote server plugins")
        plugin_scope.add_argument("--shared", action="store_true", help="Target local shared server plugins (<server_root>/shared_plugins/)")
        pluginparser.set_defaults(func=self._plugin.dispatch)
        #CONFIGPARSER
        configparser = subparsers.add_parser("config", help="Manage app config", description="Manage app config", formatter_class=RichHelpFormatter) 
        configparser.error = self._custom_error
        configcrud = configparser.add_mutually_exclusive_group(required=False)
        configcrud.add_argument("--allow-uppercase", dest="case", nargs=1, action=self._store_type, help="Allow case sensitive names", choices=["true","false"])
        configcrud.add_argument("--fzf", dest="fzf", nargs=1, action=self._store_type, help="Use fzf for lists", choices=["true","false"])
        configcrud.add_argument("--keepalive", dest="idletime", nargs=1, action=self._store_type, help="Set keepalive time in seconds, 0 to disable", type=int, metavar="INT")
        configcrud.add_argument("--completion", dest="completion", nargs=1, choices=["bash","zsh"], action=self._store_type, help="Get terminal completion configuration for conn")
        configcrud.add_argument("--fzf-wrapper", dest="fzf_wrapper", nargs=1, choices=["bash","zsh"], action=self._store_type, help="Get 0ms latency fzf bash/zsh wrapper")
        configcrud.add_argument("--configfolder", dest="configfolder", nargs=1, action=self._store_type, help="Set the default location for config file", metavar="FOLDER")
        configcrud.add_argument("--engineer-model", dest="engineer_model", nargs=1, action=self._store_type, help="Set engineer model", metavar="MODEL")
        configcrud.add_argument("--engineer-api-key", dest="engineer_api_key", nargs=1, action=self._store_type, help="Set engineer api_key", metavar="API_KEY")
        configcrud.add_argument("--engineer-auth", dest="engineer_auth", nargs=1, action=self._store_type, help="Set engineer auth (inline JSON/YAML or file path)", metavar="AUTH")
        configcrud.add_argument("--theme", dest="theme", nargs=1, action=self._store_type, help="Set application theme (dark, light, or YAML file path)", metavar="THEME")
        configcrud.add_argument("--service-mode", dest="service_mode", nargs=1, action=self._store_type, help="Set the backend service mode (local or remote)", choices=["local", "remote"])
        configcrud.add_argument("--remote", dest="remote_host", nargs=1, action=self._store_type, help="Connect to a remote connpy service via gRPC", metavar="HOST:PORT")
        configcrud.add_argument("--architect-model", dest="architect_model", nargs=1, action=self._store_type, help="Set architect model", metavar="MODEL")
        configcrud.add_argument("--architect-api-key", dest="architect_api_key", nargs=1, action=self._store_type, help="Set architect api_key", metavar="API_KEY")
        configcrud.add_argument("--architect-auth", dest="architect_auth", nargs=1, action=self._store_type, help="Set architect auth (inline JSON/YAML or file path)", metavar="AUTH")
        configcrud.add_argument("--sync-remote", dest="sync_remote", nargs=1, action=self._store_type, help="Sync remote nodes to Google Drive", choices=["true","false"])
        configcrud.add_argument("--shell-command", dest="shell_command", nargs=1, action=self._store_type, help="Set default shell command", metavar="COMMAND")
        configcrud.add_argument("--shell-prompt", dest="shell_prompt", nargs=1, action=self._store_type, help="Set shell prompt regex for AI", metavar="REGEX")
        configcrud.add_argument("--shell-os", dest="shell_os", nargs=1, action=self._store_type, help="Set shell OS hint for AI", metavar="OS")
        configcrud.add_argument("--max-auth-prompts", dest="max_auth_prompts", nargs=1, action=self._store_type, help="Set max auth prompts per connection (1-5, 0 to reset)", type=int, metavar="INT")
        configcrud.add_argument("--max-total-auth-attempts", dest="max_total_auth_attempts", nargs=1, action=self._store_type, help="Set max total auth attempts per host (1-10, 0 to reset)", type=int, metavar="INT")
        configcrud.add_argument("--max-hop-host-attempts", dest="max_hop_host_attempts", nargs=1, action=self._store_type, help="Set max auth attempts per jumphost (1-10, 0 to reset)", type=int, metavar="INT")
        configcrud.add_argument("--max-global-user-attempts", dest="max_global_user_attempts", nargs=1, action=self._store_type, help="Set max global auth attempts per user (1-1000, 0 to reset)", type=int, metavar="INT")
        configcrud.add_argument("--disable-fallback-on-insecure-hostkey", dest="disable_fallback_on_insecure_hostkey", nargs=1, action=self._store_type, help="Disable AAA fallback when StrictHostKeyChecking=no", choices=["true", "false"])
        configcrud.add_argument("--unlock-ttl", dest="unlock_ttl_seconds", nargs=1, action=self._store_type, help="Set enc:v2 kernel session cache TTL (e.g. 24h, 86400)", metavar="TTL")
        configcrud.add_argument("--auto-cache-unlock", dest="auto_cache_interactive_unlock", nargs=1, action=self._store_type, help="Cache interactive passphrase unlock to session keyring", choices=["true", "false"])
        configcrud.add_argument("--sync-instance", dest="sync_instance", nargs=1, action=self._store_type, help="Set host-local named Drive sync instance", metavar="NAME")
        configcrud.add_argument("--sync-retention", dest="sync_retention", nargs=1, action=self._store_type, type=int, help="Set host-local per-bucket Drive backup retention count (1-500)", metavar="INT")
        configcrud.add_argument("--ca-cert", dest="tls_ca_cert", nargs=1, action=self._store_type, help="Set client TLS CA certificate PEM path (or 'none'/'clear' to unset; use './none' for a literal file named none)", metavar="FILE")
        configcrud.add_argument("--hud-default", dest="hud_enabled", nargs=1, action=self._store_type, choices=["true", "false"], help="Enable or disable bottom HUD bar by default on node sessions")
        configcrud.add_argument("--shell-hud", dest="shell_hud_enabled", nargs=1, action=self._store_type, choices=["true", "false"], help="Enable or disable bottom HUD bar by default on 'connpy shell'")
        configcrud.add_argument("--hud-hotkeys", dest="hud_hotkeys", nargs=1, action=self._store_type, metavar="SPEC", help="Set HUD hotkeys (inline JSON/YAML, file <=16 KiB, or 'default'/'clear'/'none')")
        configparser.add_argument("--trusted-commands", dest="trusted_commands", nargs=1, action=self._store_type, help="Set custom trusted commands regexes (comma separated)", metavar="REGEX,REGEX")
        configparser.set_defaults(func=self._config.dispatch)

        #SECURITYPARSER
        securityparser = subparsers.add_parser("security", help="Manage enc:v2 vault encryption, migration, and recovery", description=get_help("security"), formatter_class=RichHelpFormatter)
        securityparser.error = self._custom_error
        securityparser.add_argument("--server", dest="server", action="store_true", default=False, help="Operate on <server_root>/server.keybag.json")
        sec_sub = securityparser.add_subparsers(title="Security Commands", dest="security_action", metavar="ACTION", required=True)
        sec_mig = sec_sub.add_parser("migrate", help="Migrate v1 RSA vault to enc:v2", formatter_class=RichHelpFormatter)
        sec_mig_grp = sec_mig.add_mutually_exclusive_group()
        sec_mig_grp.add_argument("--resume", action="store_true", help="Resume an interrupted migration from journal")
        sec_mig_grp.add_argument("--rollback", action="store_true", help="Roll back an interrupted migration to v1")
        sec_mig.add_argument("--reject-pending-proposals", action="store_true", help="Reject pending MCP v1 proposals prior to migration")
        sec_mig.add_argument("--json", dest="json_output", action="store_true", help="Output JSON")
        sec_mig.add_argument("--server", dest="server", action="store_true", default=argparse.SUPPRESS, help=argparse.SUPPRESS)

        sec_rep = sec_sub.add_parser("repair-ids", help="Assign missing node unique_ids and resolve duplicates", formatter_class=RichHelpFormatter)
        sec_rep.add_argument("--strip-secrets", action="store_true", help="Strip locked node-bound secrets on duplicate unique_ids")
        sec_rep.add_argument("--yes", action="store_true", help="Confirm secret stripping during ID repair")
        sec_rep.add_argument("--json", dest="json_output", action="store_true", help="Output JSON")

        sec_st = sec_sub.add_parser("status", help="Show vault enc:v2 status", formatter_class=RichHelpFormatter)
        sec_st.add_argument("--json", dest="json_output", action="store_true", help="Output JSON")
        sec_st.add_argument("--server", dest="server", action="store_true", default=argparse.SUPPRESS, help="Operate on server vault")

        sec_ver = sec_sub.add_parser("verify", help="Verify keybag, vault keyset, and all enc:v2 envelopes", formatter_class=RichHelpFormatter)
        sec_ver.add_argument("--json", dest="json_output", action="store_true", help="Output JSON")
        sec_ver.add_argument("--server", dest="server", action="store_true", default=argparse.SUPPRESS, help="Operate on server vault")

        sec_unl = sec_sub.add_parser("unlock", help="Unlock enc:v2 vault and optionally cache DEK in libkeyutils", formatter_class=RichHelpFormatter)
        sec_unl.add_argument("--ttl", default=None, help="Cache TTL duration (e.g. 24h, 3600)")
        sec_unl.add_argument("--no-cache", action="store_true", help="Do not populate kernel session keyring")
        sec_unl.add_argument("--recovery", action="store_true", help="Unlock using 200-bit recovery key")
        sec_unl.add_argument("--server", dest="server", action="store_true", default=argparse.SUPPRESS, help="Operate on server vault")

        sec_lock = sec_sub.add_parser("lock", help="Lock enc:v2 vault and purge session caches", formatter_class=RichHelpFormatter)
        sec_lock.add_argument("--server", dest="server", action="store_true", default=argparse.SUPPRESS, help="Operate on server vault")
        sec_ekr = sec_sub.add_parser("enroll-keyring", help="Enroll OS keyring auto-unlock slot", formatter_class=RichHelpFormatter)
        sec_ekr.add_argument("--server", dest="server", action="store_true", default=argparse.SUPPRESS, help="Operate on server vault")
        sec_k8s = sec_sub.add_parser("enroll-k8s", help="Enroll K8s mounted KEK slot", formatter_class=RichHelpFormatter)
        sec_k8s.add_argument("--kek-dir", dest="kek_dir", default=None, help="Directory holding kek.key")
        sec_k8s.add_argument("--server", dest="server", action="store_true", default=argparse.SUPPRESS, help="Operate on server vault")
        sec_pw = sec_sub.add_parser("passwd", help="Rotate vault passphrase", formatter_class=RichHelpFormatter)
        sec_pw.add_argument("--server", dest="server", action="store_true", default=argparse.SUPPRESS, help="Operate on server vault")
        sec_rot = sec_sub.add_parser("rotate-recovery", help="Rotate offline recovery key slot", formatter_class=RichHelpFormatter)
        sec_rot.add_argument("--server", dest="server", action="store_true", default=argparse.SUPPRESS, help="Operate on server vault")
        sec_ret = sec_sub.add_parser("retire-legacy", help="Delete legacy .osk after verifying enc:v2 readiness", formatter_class=RichHelpFormatter)
        sec_ret.add_argument("--yes", action="store_true", help="Confirm permanent deletion of legacy .osk")

        sec_rr = sec_sub.add_parser("restore-recover", help="Recover from an interrupted Drive restore (.restore.journal.json)", formatter_class=RichHelpFormatter)
        sec_rr_grp = sec_rr.add_mutually_exclusive_group(required=True)
        sec_rr_grp.add_argument("--resume", action="store_true", help="Resume and complete an interrupted Drive restore")
        sec_rr_grp.add_argument("--rollback", action="store_true", help="Roll back an uncommitted Drive restore to pre-image state")
        sec_rr_grp.add_argument("--abandon", action="store_true", help="Quarantine ONLY a corrupt/unreadable restore journal after coherence verification")
        sec_rr.add_argument("--yes", action="store_true", help="Confirm abandoning corrupt restore journal and renaming orphan files")
        sec_rr.add_argument("--json", dest="json_output", action="store_true", help="Output JSON")
        securityparser.set_defaults(func=self._security.dispatch)

        #SERVERPARSER
        serverparser = subparsers.add_parser("server", help="Manage server.yaml, server vault, and migration", description=get_help("server"), formatter_class=RichHelpFormatter)
        serverparser.error = self._custom_error
        serverparser.add_argument("--json", dest="json_output", action="store_true", help="Output JSON")
        serverparser.add_argument("--require-auth", dest="require_auth", default=None, help="Set require_auth (true/false)")
        serverparser.add_argument("--allow-remote-admin-backup", dest="allow_remote_admin_backup", default=None, help="Set allow_remote_admin_backup opt-in gate (true/false)")
        serverparser.add_argument("--server-instance", dest="server_instance", default=None, help="Set named server backup instance identity")
        serverparser.add_argument("--grpc-max-workers", dest="grpc_max_workers", default=None, help="Set gRPC server worker pool size (4-256, default 32)")
        serverparser.add_argument("--sftp-max-file-bytes", dest="sftp_max_file_bytes", default=None, help="Set SFTP max file transfer size in bytes (1024-10737418240)")
        serverparser.add_argument("--tls-cert", dest="tls_cert", default=None, help="Server TLS certificate PEM path")
        serverparser.add_argument("--tls-key", dest="tls_key", default=None, help="Server TLS private key PEM path")
        serverparser.add_argument("--tls-client-ca-cert", dest="tls_client_ca_cert", default=None, help="Server mTLS client CA cert path")
        serverparser.add_argument("--tls-require-client-cert", dest="tls_require_client_cert", default=None, help="Require client TLS certs (true/false)")
        serverparser.add_argument("--engineer-model", dest="engineer_model", default=None, help="Set shared AI engineer model")
        serverparser.add_argument("--engineer-api-key", dest="engineer_api_key", default=None, help="Set shared AI engineer API key")
        serverparser.add_argument("--engineer-auth", dest="engineer_auth", default=None, help="Set shared AI engineer auth (JSON or k=v)")
        serverparser.add_argument("--architect-model", dest="architect_model", default=None, help="Set shared AI architect model")
        serverparser.add_argument("--architect-api-key", dest="architect_api_key", default=None, help="Set shared AI architect API key")
        serverparser.add_argument("--architect-auth", dest="architect_auth", default=None, help="Set shared AI architect auth (JSON or k=v)")
        serverparser.add_argument("--trusted-commands", dest="trusted_commands", default=None, help="Set shared AI trusted command regexes")
        serverparser.add_argument("--mcp-add", dest="mcp_add", nargs="+", default=None, metavar=("NAME", "SPEC"), help="Add shared MCP server entry (URL or JSON)")
        serverparser.add_argument("--mcp-remove", dest="mcp_remove", default=None, metavar="NAME", help="Remove shared MCP server entry")
        serverparser.add_argument("--clear-ai", dest="clear_ai", action="store_true", default=False, help="Remove shared AI block from server.yaml")
        srv_sub = serverparser.add_subparsers(title="Server Actions", dest="server_action", metavar="ACTION", required=False)
        srv_show = srv_sub.add_parser("show", help="Display masked server.yaml settings", formatter_class=RichHelpFormatter)
        srv_show.add_argument("--json", dest="json_output", action="store_true", help="Output JSON")
        srv_init = srv_sub.add_parser("init-vault", help="Initialize server.keybag.json", formatter_class=RichHelpFormatter)
        srv_init.add_argument("--enroll-keyring", dest="enroll_keyring", action="store_true", help="Enroll OS keyring slot")
        srv_mig = srv_sub.add_parser("migrate", help="Migrate server settings from config.yaml/plugins to server.yaml", formatter_class=RichHelpFormatter)
        srv_mig.add_argument("--include-shared-ai", dest="include_shared_ai", action="store_true", help="Migrate personal ai section as shared server AI")
        srv_mig.add_argument("--include-shared-plugins", dest="include_shared_plugins", action="store_true", help="Move root plugins/ to shared_plugins/")
        srv_mig.add_argument("--enroll-keyring", dest="enroll_keyring", action="store_true", help="Enroll OS keyring slot for newly created server vault")
        srv_mig.add_argument("--yes", dest="yes", action="store_true", help="Confirm non-interactive server migration")
        srv_mig_grp = srv_mig.add_mutually_exclusive_group()
        srv_mig_grp.add_argument("--resume", dest="resume", action="store_true", help="Resume interrupted server migration")
        srv_mig_grp.add_argument("--rollback", dest="rollback", action="store_true", help="Roll back interrupted server migration")
        srv_rrec = srv_sub.add_parser("restore-recover", help="Recover from an interrupted server-admin restore (.server_restore.journal.json)", formatter_class=RichHelpFormatter)
        srv_rrec_grp = srv_rrec.add_mutually_exclusive_group(required=True)
        srv_rrec_grp.add_argument("--resume", dest="resume", action="store_true", help="Finish committed server restore cleanup")
        srv_rrec_grp.add_argument("--rollback", dest="rollback", action="store_true", help="Roll back server restore to pre-image backup")
        srv_bind = srv_sub.add_parser("bind-sso", help="Bind an existing local user to an explicit SSO provider and sub", formatter_class=RichHelpFormatter)
        srv_bind.add_argument("username", help="Local username to bind")
        srv_bind.add_argument("--provider", dest="provider", required=True, help="Configured SSO provider name")
        srv_bind.add_argument("--sub", dest="sub", required=True, help="Verified SSO subject ('sub')")
        srv_bind.add_argument("--iss", dest="iss", default=None, help="Expected issuer (defaults to provider issuer)")
        srv_ren = srv_sub.add_parser("rename-legacy-user", help="Migrate a quarantined legacy reserved username", formatter_class=RichHelpFormatter)
        srv_ren.add_argument("old_name", help="Quarantined legacy username")
        srv_ren.add_argument("new_name", help="Safe replacement username")
        serverparser.set_defaults(func=self._server.dispatch)

        #SHELLPARSER
        shellparser = subparsers.add_parser("shell", help="Start local interactive shell with copilot", formatter_class=RichHelpFormatter)
        shellparser.error = self._custom_error
        shellparser.add_argument("--command", "-c", dest="command_override", help="Override shell command")
        shellparser.add_argument("--capture", dest="capture_file", help="Capture session to file")
        shellparser.add_argument("-d", "--debug", action="store_true", help="Debug mode")
        shell_hud = shellparser.add_mutually_exclusive_group()
        shell_hud.add_argument("--hud", dest="hud", action="store_const", const=True, default=None, help="Force bottom HUD bar on for this session")
        shell_hud.add_argument("--no-hud", dest="hud", action="store_const", const=False, default=None, help="Disable bottom HUD bar for this session")
        shellparser.add_argument("--incognito", dest="incognito", action="store_true", default=False, help="Do not record commands to completion history for this session")
        shellparser.set_defaults(func=self._shell.dispatch)
        userparser = subparsers.add_parser("user", help="Manage server users", description=get_help("user"), formatter_class=RichHelpFormatter)
        userparser.error = self._custom_error
        usercrud = userparser.add_mutually_exclusive_group(required=True)
        usercrud.add_argument("--add", nargs=1, dest="add", help="Add new user", metavar="USERNAME")
        usercrud.add_argument("--del", "--rm", nargs=1, dest="delete", help="Delete user", metavar="USERNAME")
        usercrud.add_argument("--list", "--ls", dest="list", action="store_true", help="List all users")
        usercrud.add_argument("--show", nargs=1, dest="show", help="Show user details", metavar="USERNAME")
        usercrud.add_argument("--regen-password", nargs=1, dest="regen_password", help="Regenerate user password", metavar="USERNAME")
        usercrud.add_argument("--set-role", nargs=2, dest="set_role", metavar=("USERNAME", "ROLE"), help="Set explicit RBAC role ('user' or 'admin')")

        userparser.add_argument("--admin", dest="admin", action="store_true", default=False, help="Grant admin role on user creation (only with --add)")
        userparser.add_argument("--path", dest="path", nargs=1, help="Custom configuration path for user configuration (in Mode B, only with --add)")
        userparser.set_defaults(func=self._user.dispatch)

        #SSOPARSER
        ssoparser = subparsers.add_parser("sso", help="Manage SSO providers", description="Manage SSO providers", formatter_class=RichHelpFormatter)
        ssoparser.error = self._custom_error
        ssocrud = ssoparser.add_mutually_exclusive_group(required=True)
        ssocrud.add_argument("--add", nargs=1, dest="add", help="Add or update SSO provider", metavar="PROVIDER_NAME")
        ssocrud.add_argument("--del", "--rm", nargs=1, dest="delete", help="Delete SSO provider", metavar="PROVIDER_NAME")
        ssocrud.add_argument("--list", "--ls", dest="list", action="store_true", help="List all configured SSO providers")
        ssocrud.add_argument("--show", nargs=1, dest="show", help="Show SSO provider details", metavar="PROVIDER_NAME")
        ssoparser.set_defaults(func=self._sso.dispatch)

        #LOGINPARSER
        loginparser = subparsers.add_parser("login", help="Login to remote connpy server", description="Login to remote connpy server", formatter_class=RichHelpFormatter)
        loginparser.error = self._custom_error
        loginparser.add_argument("username", nargs='?', default=None, help="Username to authenticate")
        loginparser.add_argument("-s", "--status", action="store_true", help="Check current login status")
        loginparser.add_argument("--with-token", dest="with_token", action="store_true", default=False, help="Read authentication token from stdin and store securely")
        loginparser.add_argument("--create-token", dest="create_token", metavar="NAME", help="Create an API token with the given name")
        loginparser.add_argument("--list-tokens", dest="list_tokens", action="store_true", help="List all active API tokens")
        loginparser.add_argument("--revoke-token", dest="revoke_token", metavar="TOKEN_ID", help="Revoke an API token by its ID")
        loginparser.add_argument("--expires-days", dest="expires_days", type=int, default=None, metavar="DAYS", help="Expiration in days for --create-token (default: 90)")
        loginparser.add_argument("--permanent", dest="permanent", action="store_true", default=False, help="Create a non-expiring API token (with --create-token)")
        loginparser.add_argument("--save", dest="save_token", action="store_true", default=False, help="Save created API token locally (with --create-token)")
        loginparser.add_argument("--print", dest="print_token", action="store_true", default=False, help="Print created API token even when --save is set")
        loginparser.add_argument("--allow-file-store", dest="allow_file_store", action="store_true", default=False, help="Allow 0o600 .token fallback when no secure OS keyring is available")
        loginparser.add_argument("--remote", dest="remote_host", default=None, metavar="HOST:PORT", help="Target remote connpy server endpoint (grpcs://HOST:PORT or HOST:PORT)")
        loginparser.add_argument("--ca-cert", dest="tls_ca_cert", default=None, metavar="FILE", help="Client TLS CA certificate PEM path (or 'none'/'clear' to unset)")
        loginparser.add_argument("--switch-remote", dest="switch_remote", action="store_true", default=False, help="Persist service_mode='remote' and remote_host after successful onboarding")
        loginparser.add_argument("--dry-run", dest="dry_run", action="store_true", default=False, help="Validate CA certificate, endpoint, TLS handshake, and reachability without persisting changes")
        loginparser.set_defaults(func=self._login.dispatch, action="login")

        #STATUSPARSER
        statusparser = subparsers.add_parser("status", help="Show consolidated diagnostic status across vault, auth/TLS, sync, and MCP", description="Show consolidated diagnostic status across vault, auth/TLS, sync, and MCP", formatter_class=RichHelpFormatter)
        statusparser.error = self._custom_error
        statusparser.add_argument("--check", dest="check", action="store_true", default=False, help="Verify remote auth/TLS and exit non-zero on FAIL")
        statusparser.add_argument("--json", dest="json_output", action="store_true", default=False, help="Output diagnostic report as single-line UTF-8 JSON")
        statusparser.set_defaults(func=self._status.dispatch)

        #LOGOUTPARSER
        logoutparser = subparsers.add_parser("logout", help="Logout from remote connpy server", description="Logout from remote connpy server", formatter_class=RichHelpFormatter)
        logoutparser.error = self._custom_error
        logoutparser.set_defaults(func=self._login.dispatch, action="logout")

        #SYNCPARSER
        syncparser = subparsers.add_parser("sync", help="Sync config with Google Drive", description=get_help("sync"), formatter_class=RichHelpFormatter, allow_abbrev=False)
        syncparser.error = self._custom_error
        synccrud = syncparser.add_mutually_exclusive_group(required=False)
        synccrud.add_argument("--login", dest="action", action="store_const", const="login", help="Login to Google to enable synchronization")
        synccrud.add_argument("--logout", dest="action", action="store_const", const="logout", help="Logout from Google")
        synccrud.add_argument("--status", dest="action", action="store_const", const="status", help="Check the current status of synchronization")
        synccrud.add_argument("--list", dest="action", action="store_const", const="list", help="List all backups stored on Google")
        synccrud.add_argument("--once", dest="action", action="store_const", const="once", help="Backup current configuration to Google once (heals malformed .sync.pending)")
        synccrud.add_argument("--restore", dest="action", action="store_const", const="restore", help="Restore data from Google")
        synccrud.add_argument("--prune", dest="action", action="store_const", const="prune", help="Prune stale v2 Drive backups exceeding per-bucket sync_retention")
        synccrud.add_argument("--remote-to-local", dest="action", action="store_const", const="remote_to_local", help="Transfer nodes and profiles from remote server to local vault")
        synccrud.add_argument("--local-to-remote", dest="action", action="store_const", const="local_to_remote", help="Push local nodes and profiles to remote server")
        synccrud.add_argument("--start", dest="action", action="store_const", const="start", help="Enable auto-sync")
        synccrud.add_argument("--stop", dest="action", action="store_const", const="stop", help="Disable auto-sync")
        syncparser.add_argument("sync_pos_action", nargs="?", choices=["status"], default=None, help="Optional positional 'status' alias for --status")
        syncparser.add_argument("--clear-pending", dest="clear_pending", action="store_true", help="Discard .sync.pending marker (even if malformed or symlinked)")
        syncparser.add_argument("--force-rekey", dest="force_rekey", action="store_true", help="Replace mismatched local keybag with Drive backup keybag during --restore")
        syncparser.add_argument("--id", dest="id", type=str, help="Optional file ID to restore a specific backup", required=False)
        syncparser.add_argument("--nodes", dest="restore_nodes", action="store_true", help="Restore only nodes and profiles")
        syncparser.add_argument("--config", dest="restore_config", action="store_true", help="Restore only local settings")
        syncparser.add_argument("--ai", dest="restore_ai", action="store_true", help="Restore enc:v2 AI settings")
        syncparser.add_argument("--mcp", dest="restore_mcp", action="store_true", help="Restore enc:v2 MCP server definitions and headers")
        syncparser.add_argument("--full", dest="restore_full", action="store_true", help="Restore all enc:v2 sections (config, nodes, AI, MCP, plus host tools locally after preview)")
        syncparser.add_argument("--include-host-tools", dest="include_host_tools", action="store_true", help="Opt-in to restoring host-specific tool paths (wireshark_path, command_center_path, shell) locally")
        syncparser.add_argument("--scope", dest="scope", choices=["local", "remote-user", "server-admin"], default=None, help="Backup/restore scope")
        syncparser.add_argument("--sync-instance", dest="sync_instance", default=None, help="Override named sync_instance")
        syncparser.add_argument("--server-instance", dest="server_instance", default=None, help="Override named server_instance")
        syncparser.add_argument("--from-user", dest="from_user", default=None, help="Disambiguate/filter remote-user backups by username")
        syncparser.add_argument("--from-host", dest="from_host", default=None, help="Filter remote-user backups by remote host")
        syncparser.add_argument("--allow-high-kdf-cost", dest="allow_high_kdf_cost", action="store_true", help="Allow Argon2id unlock above 512 MiB default up to 2 GiB / t=30 / p=16 ceiling")
        syncparser.add_argument("--dry-run", dest="dry_run", action="store_true", help="Preview --once or --prune without mutating Drive")
        syncparser.add_argument("--keep", dest="keep", type=int, default=None, help="Override retention count for --prune (1-500)")
        syncparser.add_argument("--adopt-vault", dest="adopt_vault", action="store_true", help="Adopt source vault keyset during --replace transfer or --scope remote-user restore")
        syncparser.add_argument("--replace", dest="replace", action="store_true", help="Replace target inventory during transfer")
        syncparser.add_argument("--merge", dest="merge", action="store_true", help="Merge source and target inventories during transfer")
        syncparser.add_argument("--profile-collision", dest="profile_collision", choices=["fail", "keep-local", "take-remote"], default=None, help="Profile collision resolution policy for --merge")
        syncparser.add_argument("--yes", dest="yes", action="store_true", help="Skip confirmation prompt on destructive operations")
        syncparser.set_defaults(func=self._sync.dispatch)

        _orig_sync_parse_known = syncparser.parse_known_args

        def _validated_sync_parse_known(args=None, namespace=None):
            ns, rest = _orig_sync_parse_known(args=args, namespace=namespace)
            pos_act = getattr(ns, "sync_pos_action", None)
            opt_act = getattr(ns, "action", None)
            clr = bool(getattr(ns, "clear_pending", False))
            if pos_act == "status":
                if opt_act not in (None, "status"):
                    syncparser.error(f"Cannot combine positional 'status' with --{opt_act}")
                ns.action = "status"
            elif clr and opt_act not in (None, "status"):
                syncparser.error(f"Cannot combine --clear-pending with --{opt_act}")
            elif opt_act is None and not clr:
                syncparser.error(
                    "one of the arguments --login --logout --status status --list --once --restore --prune --remote-to-local --local-to-remote --start --stop --clear-pending is required"
                )
            elif clr and opt_act is None:
                ns.action = "clear_pending"
            eff_act = getattr(ns, "action", None)
            if getattr(ns, "allow_high_kdf_cost", False) and eff_act not in ("restore", "remote_to_local"):
                syncparser.error("--allow-high-kdf-cost can only be used with --restore or --remote-to-local")
            if getattr(ns, "dry_run", False) and eff_act not in ("prune", "once"):
                syncparser.error("--dry-run can only be used with --prune or --once")
            if (getattr(ns, "restore_ai", False) or getattr(ns, "restore_mcp", False)) and eff_act != "restore":
                syncparser.error("--ai / --mcp can only be used with --restore")
            if (getattr(ns, "restore_full", False) or getattr(ns, "include_host_tools", False)) and eff_act != "restore":
                syncparser.error("--full / --include-host-tools can only be used with --restore")
            if getattr(ns, "replace", False) and getattr(ns, "merge", False):
                syncparser.error("Cannot combine --replace and --merge")
            return ns, rest

        syncparser.parse_known_args = _validated_sync_parse_known

        # SFTPPARSER
        from .services.sftp_service import (
            DEFAULT_SEARCH_MAX_DEPTH,
            DEFAULT_SEARCH_MAX_RESULTS,
            DEFAULT_SEARCH_TIMEOUT_SECONDS,
        )

        sftpparser = subparsers.add_parser(
            "sftp",
            help="Non-interactive SFTP operations (local and remote gRPC)",
            description=get_help("sftp"),
            formatter_class=RichHelpFormatter,
            allow_abbrev=False,
        )
        sftpparser.error = self._custom_error
        sftpparser.set_defaults(func=self._sftp.dispatch)
        sftp_sub = sftpparser.add_subparsers(
            dest="sftp_action",
            required=True,
            metavar="{ls,stat,get,put,find,mkdir,rm,mv}",
        )

        sftp_ls = sftp_sub.add_parser(
            "ls",
            help="List remote directory entries",
            description="List files and directories on a remote node via SFTP",
            formatter_class=RichHelpFormatter,
            allow_abbrev=False,
        )
        sftp_ls.error = self._custom_error
        sftp_ls.add_argument("node", help="Target node identifier (concrete node or node@folder)")
        sftp_ls.add_argument("remote_path", nargs="?", default="", help="Remote directory path (default: home)")
        sftp_ls.add_argument("--hidden", action="store_true", default=False, help="Include dotfiles")
        sftp_ls.add_argument("--json", dest="json_output", action="store_true", default=False, help="Output result as single-line UTF-8 JSON")

        sftp_stat = sftp_sub.add_parser(
            "stat",
            help="Inspect remote path metadata",
            description="Fetch remote SFTP attributes for a file, directory, or symlink",
            formatter_class=RichHelpFormatter,
            allow_abbrev=False,
        )
        sftp_stat.error = self._custom_error
        sftp_stat.add_argument("node", help="Target node identifier")
        sftp_stat.add_argument("remote_path", nargs="?", default="", help="Remote path (default: home)")
        sftp_stat.add_argument("--no-follow", dest="no_follow", action="store_true", default=False, help="Use lstat instead of stat (do not follow symlinks)")
        sftp_stat.add_argument("--json", dest="json_output", action="store_true", default=False, help="Output result as single-line UTF-8 JSON")

        sftp_get = sftp_sub.add_parser(
            "get",
            help="Download a remote file locally",
            description="Stream a remote file to local disk atomically via SFTP",
            formatter_class=RichHelpFormatter,
            allow_abbrev=False,
        )
        sftp_get.error = self._custom_error
        sftp_get.add_argument("node", help="Target node identifier")
        sftp_get.add_argument("remote_path", help="Remote file path")
        sftp_get.add_argument("local_path", nargs="?", default=None, help="Optional local destination file or directory")
        sftp_get.add_argument("--overwrite", action="store_true", default=False, help="Replace existing local file atomically")
        sftp_get.add_argument("--quiet", action="store_true", default=False, help="Suppress stderr progress bar and human summary")
        sftp_get.add_argument("--json", dest="json_output", action="store_true", default=False, help="Output result as single-line UTF-8 JSON")

        sftp_put = sftp_sub.add_parser(
            "put",
            help="Upload a local file remotely",
            description="Stream a local file to a remote node atomically via SFTP",
            formatter_class=RichHelpFormatter,
            allow_abbrev=False,
        )
        sftp_put.error = self._custom_error
        sftp_put.add_argument("node", help="Target node identifier")
        sftp_put.add_argument("local_path", help="Local source regular file path")
        sftp_put.add_argument("remote_path", help="Remote destination file path")
        sftp_put_col = sftp_put.add_mutually_exclusive_group()
        sftp_put_col.add_argument("--overwrite", action="store_true", default=False, help="Overwrite existing remote file")
        sftp_put_col.add_argument("--create-copy", dest="create_copy", action="store_true", default=False, help="Create numbered suffix copy if remote file exists")
        sftp_put.add_argument("--mode", default=None, metavar="OCTAL", help="Strict octal POSIX permissions (0001..0777)")
        sftp_put.add_argument("--quiet", action="store_true", default=False, help="Suppress stderr progress bar and human summary")
        sftp_put.add_argument("--json", dest="json_output", action="store_true", default=False, help="Output result as single-line UTF-8 JSON")

        sftp_find = sftp_sub.add_parser(
            "find",
            help="Search remote directory tree",
            description="Bounded non-symlink-following SFTP filename search",
            formatter_class=RichHelpFormatter,
            allow_abbrev=False,
        )
        sftp_find.error = self._custom_error
        sftp_find.add_argument("node", help="Target node identifier")
        sftp_find.add_argument("find_args", nargs="+", metavar="[root_path] <query>", help="Optional root directory followed by filename substring query")
        sftp_find.add_argument("--max-depth", dest="max_depth", default=DEFAULT_SEARCH_MAX_DEPTH, metavar="INT", help="Maximum traversal depth (1..16)")
        sftp_find.add_argument("--max-results", dest="max_results", default=DEFAULT_SEARCH_MAX_RESULTS, metavar="INT", help="Maximum result count (1..500)")
        sftp_find.add_argument("--timeout", dest="timeout", default=DEFAULT_SEARCH_TIMEOUT_SECONDS, metavar="INT", help="Search timeout in seconds (1..60)")
        sftp_find.add_argument("--hidden", action="store_true", default=False, help="Include dotfiles and hidden directories")
        sftp_find.add_argument("--json", dest="json_output", action="store_true", default=False, help="Output result as single-line UTF-8 JSON")

        sftp_mkdir = sftp_sub.add_parser(
            "mkdir",
            help="Create a remote directory",
            description="Create a remote directory via SFTP",
            formatter_class=RichHelpFormatter,
            allow_abbrev=False,
        )
        sftp_mkdir.error = self._custom_error
        sftp_mkdir.add_argument("node", help="Target node identifier")
        sftp_mkdir.add_argument("remote_path", help="Remote directory path to create")
        sftp_mkdir.add_argument("--parents", action="store_true", default=False, help="Create missing parent directories")
        sftp_mkdir.add_argument("--mode", default=None, metavar="OCTAL", help="Strict octal POSIX permissions (0001..0777)")
        sftp_mkdir.add_argument("--json", dest="json_output", action="store_true", default=False, help="Output result as single-line UTF-8 JSON")

        sftp_rm = sftp_sub.add_parser(
            "rm",
            help="Remove a remote file or directory",
            description="Remove a remote file, symlink, empty directory, or directory tree via SFTP",
            formatter_class=RichHelpFormatter,
            allow_abbrev=False,
        )
        sftp_rm.error = self._custom_error
        sftp_rm.add_argument("node", help="Target node identifier")
        sftp_rm.add_argument("remote_path", help="Remote path to remove")
        sftp_rm.add_argument("--recursive", action="store_true", default=False, help="Recursively delete non-empty directory contents")
        sftp_rm.add_argument("--json", dest="json_output", action="store_true", default=False, help="Output result as single-line UTF-8 JSON")

        sftp_mv = sftp_sub.add_parser(
            "mv",
            help="Rename or move a remote file or directory",
            description="Atomically rename or move a remote path via SFTP",
            formatter_class=RichHelpFormatter,
            allow_abbrev=False,
        )
        sftp_mv.error = self._custom_error
        sftp_mv.add_argument("node", help="Target node identifier")
        sftp_mv.add_argument("old_path", help="Existing remote source path")
        sftp_mv.add_argument("new_path", help="New remote destination path")
        sftp_mv.add_argument("--overwrite", action="store_true", default=False, help="Allow overwriting existing destination")
        sftp_mv.add_argument("--json", dest="json_output", action="store_true", default=False, help="Output result as single-line UTF-8 JSON")

        # HISTORYPARSER
        historyparser = subparsers.add_parser(
            "history",
            help="Manage command completion history",
            description=get_help("history"),
            formatter_class=RichHelpFormatter,
            allow_abbrev=False,
        )
        historyparser.error = self._custom_error
        historyparser.set_defaults(func=self._history.dispatch)
        hist_sub = historyparser.add_subparsers(
            dest="history_action",
            required=True,
            metavar="{list,search,delete,clear}",
        )

        hist_list = hist_sub.add_parser("list", help="List recent command history", formatter_class=RichHelpFormatter, allow_abbrev=False)
        hist_list.error = self._custom_error
        hist_list.add_argument("--node", dest="node", default="", help="Filter by node identifier")
        hist_list.add_argument("--os", dest="os_family", default="", help="Filter by OS family or alias")
        hist_list.add_argument("--mode", dest="cli_mode", choices=["exec", "config"], default="", help="Filter by CLI mode")
        hist_list.add_argument("--limit", dest="limit", type=_parse_non_negative_int, default=0, help="Maximum entries (default 50, cap 500)")
        hist_list.add_argument("--json", dest="json_output", action="store_true", default=False, help="Output single-line UTF-8 JSON")

        hist_search = hist_sub.add_parser("search", help="Search command history", formatter_class=RichHelpFormatter, allow_abbrev=False)
        hist_search.error = self._custom_error
        hist_search.add_argument("query", help="Substring query to match")
        hist_search.add_argument("--node", dest="node", default="", help="Filter by node identifier")
        hist_search.add_argument("--os", dest="os_family", default="", help="Filter by OS family or alias")
        hist_search.add_argument("--mode", dest="cli_mode", choices=["exec", "config"], default="", help="Filter by CLI mode")
        hist_search.add_argument("--limit", dest="limit", type=_parse_non_negative_int, default=0, help="Maximum entries (default 50, cap 500)")
        hist_search.add_argument("--json", dest="json_output", action="store_true", default=False, help="Output single-line UTF-8 JSON")

        hist_delete = hist_sub.add_parser("delete", help="Delete a command history entry", formatter_class=RichHelpFormatter, allow_abbrev=False)
        hist_delete.error = self._custom_error
        hist_delete.add_argument("--id", dest="history_id", type=_parse_non_negative_int, default=0, help="History entry ID")
        hist_delete.add_argument("--hash", dest="cmd_hash", default="", help="Command SHA-256 hash")
        hist_delete.add_argument("--cmd", dest="cmd", default="", help="Exact command text")
        hist_delete.add_argument("--node", dest="node", default="", help="Restrict deletion to node")
        hist_delete.add_argument("--mode", dest="cli_mode", choices=["exec", "config"], default="", help="Restrict deletion to CLI mode")
        hist_delete.add_argument("--json", dest="json_output", action="store_true", default=False, help="Output single-line UTF-8 JSON")

        hist_clear = hist_sub.add_parser("clear", help="Clear command history", formatter_class=RichHelpFormatter, allow_abbrev=False)
        hist_clear.error = self._custom_error
        hist_clear.add_argument("--node", dest="node", default="", help="Clear history for a node")
        hist_clear.add_argument("--os", dest="os_family", default="", help="Clear history for an OS family")
        hist_clear.add_argument("--all", dest="clear_all", action="store_true", default=False, help="Clear all command history")
        hist_clear.add_argument("-y", "--yes", dest="yes", action="store_true", default=False, help="Skip confirmation prompt")
        hist_clear.add_argument("--json", dest="json_output", action="store_true", default=False, help="Output single-line UTF-8 JSON")

        # SNIPPETPARSER
        snippetparser = subparsers.add_parser(
            "snippet",
            help="Manage reusable command snippets",
            description=get_help("snippet"),
            formatter_class=RichHelpFormatter,
            allow_abbrev=False,
        )
        snippetparser.error = self._custom_error
        snippetparser.set_defaults(func=self._snippet.dispatch)
        snip_sub = snippetparser.add_subparsers(
            dest="snippet_action",
            required=True,
            metavar="{list,add,delete}",
        )

        snip_list = snip_sub.add_parser("list", help="List saved command snippets", formatter_class=RichHelpFormatter, allow_abbrev=False)
        snip_list.error = self._custom_error
        snip_list.add_argument("--os", dest="os_family", default="", help="Filter by OS family or alias")
        snip_list.add_argument("--proto", dest="protocol", default="", help="Filter by protocol")
        snip_list.add_argument("--folder", dest="folder_scope", default="", help="Filter by folder scope")
        snip_list.add_argument("-q", "--query", dest="query", default="", help="Filter by substring")
        snip_list.add_argument("--json", dest="json_output", action="store_true", default=False, help="Output single-line UTF-8 JSON")

        snip_add = snip_sub.add_parser("add", help="Add or update a command snippet", formatter_class=RichHelpFormatter, allow_abbrev=False)
        snip_add.error = self._custom_error
        snip_add.add_argument("--title", dest="title", required=True, help="Snippet title")
        snip_add.add_argument("--cmd", dest="cmd", required=True, help="Command template")
        snip_add.add_argument("--id", dest="snippet_id", default="", help="Optional snippet ID")
        snip_add.add_argument("--desc", dest="desc", default="", help="Snippet description")
        snip_add.add_argument("--os", dest="os_family", default="", help="Optional OS family")
        snip_add.add_argument("--proto", dest="protocol", default="", help="Optional protocol")
        snip_add.add_argument("--folder", dest="folder_scope", default="", help="Optional folder scope")
        snip_add.add_argument("--pin", dest="pin", action="store_true", default=False, help="Pin snippet to top")
        snip_add.add_argument("--json", dest="json_output", action="store_true", default=False, help="Output single-line UTF-8 JSON")

        snip_delete = snip_sub.add_parser("delete", help="Delete a command snippet", formatter_class=RichHelpFormatter, allow_abbrev=False)
        snip_delete.error = self._custom_error
        snip_delete.add_argument("snippet_id", help="Snippet ID to delete")
        snip_delete.add_argument("--json", dest="json_output", action="store_true", default=False, help="Output single-line UTF-8 JSON")

        #Add plugins

        self.plugins = Plugins()
        self.plugins._load_preferences(self.services.config_svc.get_default_dir())
        remote_enabled = (self.services.mode == "remote")
        force_sync = "--sync" in sys.argv and "plugin" in sys.argv

        try:
            core_path = os.path.dirname(os.path.realpath(__file__)) + "/core_plugins"
            self.plugins._import_plugins_to_argparse(core_path, subparsers, remote_enabled=remote_enabled)
        except Exception as e:
            printer.warning(e)
        try:
            file_path = self.services.config_svc.get_default_dir() + "/plugins"
            self.plugins._import_plugins_to_argparse(file_path, subparsers, remote_enabled=remote_enabled)
        except Exception as e:
            printer.warning(e)

        if not remote_enabled:
            try:
                user_plugins_dir = os.path.join(self.services.config_svc.get_default_dir(), "plugins")
                shared_plugins_dir = os.path.join(self.services.config_svc.get_default_dir(), "shared_plugins")
                self._import_shared_plugins_to_argparse(
                    shared_plugins_dir,
                    user_plugins_dir,
                    subparsers,
                )
            except (ConnpyError, OSError, ImportError, SyntaxError, AttributeError) as e:
                printer.warning(e)
            
        if remote_enabled and not getattr(self, "_status_invocation", False):
            cache_dir = os.path.join(self.services.config_svc.get_default_dir(), "remote_plugins")
            try:
                self.plugins._import_remote_plugins_to_argparse(
                    self.services.plugins,
                    subparsers,
                    cache_dir,
                    force_sync=force_sync
                )
            except Exception:
                pass


        for preload in self.plugins.preloads.values():
            preload.Preload(self)

        # Update internal state and force cache generation after all preloads (skip when recovery read-only)
        try:
            if not getattr(self, "_status_invocation", False):
                self.nodes_list = self.services.nodes.list_nodes()
                self.folders = self.services.nodes.list_folders()
                self.profiles = self.services.profiles.list_profiles()
                if not (self.recovery_mode or getattr(self.config, "_recovery_readonly", False)):
                    self.services.nodes.generate_cache(nodes=self.nodes_list, folders=self.folders, profiles=self.profiles)

                #Manage sys arguments
                self.commands = list(subparsers.choices.keys())
                self.services.nodes.set_reserved_names(self.commands)
                self.services.import_export.set_reserved_names(self.commands)
            else:
                self.commands = list(subparsers.choices.keys())
        except (NotImplementedError, ConnpyError, Exception):
            self.commands = list(subparsers.choices.keys())

        seen_subparsers = set()
        for subp in subparsers.choices.values():
            if id(subp) in seen_subparsers:
                continue
            seen_subparsers.add(id(subp))
            if "--allow-insecure-legacy" not in getattr(subp, "_option_string_actions", {}):
                subp.add_argument(
                    "--allow-insecure-legacy",
                    dest="allow_insecure_legacy",
                    action="store_true",
                    default=argparse.SUPPRESS,
                    help=argparse.SUPPRESS,
                )
            if "--config-dir" not in getattr(subp, "_option_string_actions", {}):
                subp.add_argument(
                    "--config-dir",
                    dest="config_dir",
                    nargs=1,
                    default=argparse.SUPPRESS,
                    help=argparse.SUPPRESS,
                )
            
        #Generate helps
        defaultparser.usage = get_help("usage", subparsers)
        nodeparser.help = get_help("node")
        profilecmds = []
        for action in profileparser._actions:
            profilecmds.extend(action.option_strings)
            
        return defaultparser, profilecmds

    def start(self, argv=sys.argv[1:]):
        """
        Starts the application CLI with the provided arguments.
        """
        if argv is None:
            argv = sys.argv[1:]
        argv = list(argv)
        self._status_invocation = self._is_status_argv(argv)

        if _argv_has_allow_insecure_legacy(argv) and not self.allow_insecure_legacy:
            self.allow_insecure_legacy = True
            if not hasattr(self.config, "assert_called"):
                self.config._allow_insecure_legacy = True
            mode = self.config.config.get("service_mode", "local")
            remote_host = self.config.config.get("remote_host", None)
            if mode == "remote" and not self._status_invocation:
                from .services.provider import ServiceProvider

                old_svc = getattr(self, "services", None)
                if old_svc is not None and hasattr(old_svc, "close"):
                    with suppress(Exception):
                        old_svc.close()
                try:
                    self.services = ServiceProvider(
                        self.config,
                        mode=mode,
                        remote_host=remote_host,
                        allow_insecure_legacy=True,
                    )
                    self._deferred_remote_init_error = None
                    self._register_remote_mutation_hook()
                    self._register_context_hooks()
                    self._populate_initial_inventory(mode)
                except ConnpyError as e:
                    printer.error(f"Initialization error: {e}")
                    sys.exit(1)

        defaultparser, profilecmds = self.get_parser()

        if len(argv) >= 2 and argv[1] == "profile" and argv[0] in profilecmds:
            argv[1] = argv[0]
            argv[0] = "profile"

        # Skip leading global flags and 0-arg session flags before routing or default 'node' insertion
        leading_globals = []
        leading_session_flags = []
        first_cmd_idx = 0
        while first_cmd_idx < len(argv):
            tok = argv[first_cmd_idx]
            if tok == "--allow-insecure-legacy" or tok.startswith("--config-dir="):
                leading_globals.append(tok)
                first_cmd_idx += 1
            elif tok == "--config-dir":
                leading_globals.extend(argv[first_cmd_idx : first_cmd_idx + 2])
                first_cmd_idx += 2
            elif tok in _LEADING_SESSION_FLAGS:
                leading_session_flags.append(tok)
                first_cmd_idx += 1
            else:
                break
        if first_cmd_idx < len(argv) and argv[first_cmd_idx] in self.commands:
            if leading_session_flags:
                cmd_tok = argv[first_cmd_idx]
                argv = leading_globals + [cmd_tok] + leading_session_flags + argv[first_cmd_idx + 1 :]
        elif first_cmd_idx >= len(argv) or argv[first_cmd_idx] not in ("-h", "--help"):
            argv = leading_globals + ["node"] + leading_session_flags + argv[first_cmd_idx:]
        args, unknown_args = defaultparser.parse_known_args(argv)
        if hasattr(args, "unknown_args"):
            args.unknown_args = unknown_args
        else:
            args = defaultparser.parse_args(argv)

        if self._deferred_remote_init_error:
            subcmd = getattr(args, "subcommand", None)
            action = getattr(args, "action", None)
            if subcmd not in ("config", "login", "logout", "status", "sync") and action != "version":
                printer.error(f"Initialization error: {self._deferred_remote_init_error}")
                sys.exit(1)

        if not self.recovery_mode:
            subcmd = getattr(args, "subcommand", None)
            action = getattr(args, "action", None)
            clear_p = bool(getattr(args, "clear_pending", False))
            mcp_arg = getattr(args, "mcp", None)
            is_mcp_serve = subcmd == "ai" and (
                mcp_arg == "serve"
                or (isinstance(mcp_arg, (list, tuple)) and len(mcp_arg) > 0 and mcp_arg[0] == "serve")
            )
            drain_excluded_cmd = (
                subcmd in ("shell", "login", "logout", "status", "api")
                or is_mcp_serve
                or action == "version"
            )
            if not drain_excluded_cmd and not (
                subcmd == "sync"
                and (
                    clear_p
                    or action
                    in (
                        "logout",
                        "restore",
                        "stop",
                        "clear_pending",
                        "prune",
                        "remote_to_local",
                        "local_to_remote",
                    )
                )
            ):
                self._maybe_trigger_startup_sync_drain()
                if (
                    not self._deferred_remote_init_error
                    and getattr(getattr(self, "services", None), "mode", None) == "remote"
                ):
                    self._maybe_trigger_remote_startup_sync_drain()

        try:
            if args.subcommand in getattr(self.plugins, "remote_plugins", {}):
                import json as _json
                for chunk in self.services.plugins.invoke_plugin(args.subcommand, args):
                    if "__interact__" in chunk:
                        try:
                            data = _json.loads(chunk.strip())
                            params = data.get("__interact__")
                            if params:
                                dyn_kwargs = {"debug": getattr(args, "debug", False)}
                                if getattr(args, "incognito", False) is True:
                                    dyn_kwargs["incognito"] = True
                                raw_hud = getattr(args, "hud", None)
                                if type(raw_hud) is bool:
                                    dyn_kwargs["hud"] = raw_hud
                                self.services.nodes.connect_dynamic(params, **dyn_kwargs)
                                break
                        except (ValueError, KeyError):
                            print(chunk, end="", flush=True)
                    else:
                        print(chunk, end="", flush=True)
            elif args.subcommand in self.plugins.plugins:
                self.plugins.plugins[args.subcommand].Entrypoint(args, self.plugins.plugin_parsers[args.subcommand].parser, self)
            else:
                return args.func(args)
        except ConnpyError as e:
            printer.error(str(e))
            sys.exit(1)
        except KeyboardInterrupt:
            # Handle global Ctrl+C gracefully
            printer.warning("Operation cancelled by user.")
            sys.exit(130)
        finally:
            services_obj = getattr(self, "services", None)
            sync_svc_loaded = getattr(services_obj, "_sync", None)
            if (
                sync_svc_loaded is None
                and services_obj is not None
                and not hasattr(type(services_obj), "sync")
            ):
                sync_svc_loaded = getattr(services_obj, "sync", None)
            if (
                sync_svc_loaded is not None
                and not _is_mock_obj(sync_svc_loaded)
                and callable(getattr(sync_svc_loaded, "flush_pending_sync", None))
            ):
                with suppress(Exception):
                    sync_svc_loaded.flush_pending_sync(
                        timeout=PENDING_SYNC_FLUSH_TIMEOUT_SECONDS
                    )
            sftp_svc_loaded = getattr(services_obj, "_sftp", None)
            if (
                sftp_svc_loaded is None
                and services_obj is not None
                and not hasattr(type(services_obj), "sftp")
            ):
                sftp_svc_loaded = getattr(services_obj, "sftp", None)
            if (
                sftp_svc_loaded is not None
                and not _is_mock_obj(sftp_svc_loaded)
                and callable(getattr(sftp_svc_loaded, "close", None))
            ):
                with suppress(Exception):
                    sftp_svc_loaded.close()
            # Safely cleanup AI sessions (litellm) if AI was loaded
            if "connpy.ai" in sys.modules:
                try:
                    from .ai import cleanup
                    cleanup()
                except (ImportError, Exception):
                    pass

    def _maybe_trigger_startup_sync_drain(self) -> None:
        """Non-blocking startup drain (0 prompts, LOCK_NB) ONLY for valid retryable=True .sync.pending."""
        sync_svc = getattr(getattr(self, "services", None), "sync", None)
        if sync_svc is None or _is_mock_obj(sync_svc):
            return
        cfg_obj = getattr(self, "config", None)
        if cfg_obj is None or _is_mock_obj(cfg_obj):
            return
        if not cfg_obj.config.get("sync", False):
            return
        config_dir = getattr(cfg_obj, "defaultdir", None)
        if not isinstance(config_dir, str) or not os.path.isdir(config_dir):
            return
        try:
            with SyncPendingLock(config_dir, non_blocking=True):
                tok, obj = _read_pending_marker_raw(config_dir)
        except (VaultLockBusyError, KeybagIntegrityError, OSError):
            return
        if tok is None:
            return
        if tok == "present_malformed":
            sync_svc._emit_bg_warning_dedup(
                "MalformedPendingMarker",
                "Malformed .sync.pending marker ignored at startup; run 'connpy sync --once' "
                "or 'connpy sync --clear-pending'.",
            )
            return
        if not isinstance(obj, dict) or obj.get("retryable") is not True:
            return
        has_token_fn = getattr(sync_svc, "has_local_drive_token", None)
        if callable(has_token_fn) and not _is_mock_obj(has_token_fn):
            if has_token_fn() is not True:
                return
        elif sync_svc.check_login_status() is not True:
            return

        def _drain_worker() -> None:
            with suppress(Exception):
                sync_svc.compress_and_upload(
                    remote_data=None,
                    background=True,
                    heal_malformed_pending=False,
                )

        threading.Thread(target=_drain_worker, daemon=True).start()

    def _maybe_trigger_remote_startup_sync_drain(self) -> None:
        """Non-blocking startup drain ONLY for valid retryable, non-auth-paused .remote_sync.pending."""
        sync_svc = getattr(getattr(self, "services", None), "sync", None)
        if sync_svc is None or _is_mock_obj(sync_svc):
            return
        drain_fn = getattr(sync_svc, "trigger_remote_startup_drain", None)
        if callable(drain_fn) and not _is_mock_obj(drain_fn):
            drain_fn(self)

    class _store_type(argparse.Action):
        #Custom store type for cli app.
        def __call__(self, parser, args, values, option_string=None):
            setattr(args, "data", values)
            delattr(args,self.dest)
            setattr(args, "command", self.dest)

    def _type_node(self, arg_value, pat=re.compile(r"^[0-9a-zA-Z_.$@#-]+$")):
        if arg_value == None:
            printer.error("Missing argument node")
            sys.exit(3)

        if arg_value in _TREE_META_KEYS:
            printer.error(f"Argument error: '{arg_value}' is a reserved name")
            sys.exit(2)
        
        # Check against reserved CLI commands
        if hasattr(self, "commands") and arg_value in self.commands:
            createrename = any(arg in ["-a", "--add", "add", "move", "mv", "copy", "cp", "bulk"] for arg in sys.argv)
            if createrename:
                printer.error(f"Argument error: '{arg_value}' is a reserved command name")
                sys.exit(2)
            
        if not pat.match(arg_value):
            printer.error(f"Argument error: {arg_value}")
            sys.exit(2)
        return arg_value
    
    def _type_profile(self, arg_value, pat=re.compile(r"^[0-9a-zA-Z_.$#-]+$")):
        if not pat.match(arg_value):
            printer.error(f"Argument error: {arg_value}")
            sys.exit(2)
        return arg_value

    def _ls(self, args):
        filter_str = args.filter[0] if args.filter else None
        format_str = args.format[0] if args.format else None
        wide = getattr(args, "wide", False) is True
        json_output = getattr(args, "json_output", False) is True

        if wide and args.data != "nodes":
            printer.error("-l/--wide is only supported with 'list nodes' / 'ls nodes'.")
            sys.exit(2)
        if wide and format_str is not None:
            printer.error("-l/--wide cannot be combined with --format.")
            sys.exit(2)
        if format_str is not None and args.data != "nodes":
            printer.error("--format is only supported with 'list nodes' / 'ls nodes'.")
            sys.exit(2)

        if json_output:
            from .auth_utils import sanitize_log_message

            with printer.redirect_stdout_to_stderr():
                try:
                    if wide:
                        items = self.services.nodes.list_nodes_wide(filter_str)
                        printer.write_json_stdout({
                            "status": "success",
                            "success": True,
                            "resource": "nodes",
                            "wide": True,
                            "count": len(items),
                            "items": items,
                        })
                    else:
                        if args.data == "nodes":
                            items = self.services.nodes.list_nodes(filter_str, format_str)
                        elif args.data == "folders":
                            items = self.services.nodes.list_folders(filter_str)
                        elif args.data == "profiles":
                            items = self.services.profiles.list_profiles(filter_str)
                        else:
                            items = []
                        printer.write_json_stdout({
                            "status": "success",
                            "success": True,
                            "resource": args.data,
                            "count": len(items),
                            "items": items,
                        })
                except Exception as e:  # noqa: BLE001
                    safe_err = sanitize_log_message(str(e))
                    printer.write_json_stdout({
                        "status": "error",
                        "success": False,
                        "resource": args.data,
                        "error": safe_err,
                        "items": [],
                    })
                    sys.exit(1)
            return

        from rich.markup import escape

        from .auth_utils import sanitize_log_message
        from .mcp_core.proposals import _sanitize_cli_display

        try:
            if wide:
                rows = self.services.nodes.list_nodes_wide(filter_str)
                if rows:
                    table_rows = [
                        [
                            _sanitize_cli_display(r.get("node", ""), single_line=True),
                            _sanitize_cli_display(r.get("host_port") or "-", single_line=True),
                            _sanitize_cli_display(r.get("protocol") or "ssh", single_line=True),
                            _sanitize_cli_display(r.get("user") or "-", single_line=True),
                            _sanitize_cli_display(r.get("os") or "unknown", single_line=True),
                            _sanitize_cli_display(r.get("jumphost") or "-", single_line=True),
                        ]
                        for r in rows
                    ]
                    printer.table(
                        "Nodes",
                        ["Node", "Host:Port", "Proto", "User", "OS", "Jumphost"],
                        table_rows,
                    )
                else:
                    msg = "No nodes found"
                    if filter_str:
                        msg += f" matching filter: {_sanitize_cli_display(filter_str, single_line=True)}"
                    printer.warning(msg)
                return

            if args.data == "nodes":
                items = self.services.nodes.list_nodes(filter_str, format_str)
            elif args.data == "folders":
                items = self.services.nodes.list_folders(filter_str)
            elif args.data == "profiles":
                items = self.services.profiles.list_profiles(filter_str)
            else:
                return

            if items:
                yaml_str = yaml.dump(items, sort_keys=False, default_flow_style=False)
                printer.data(args.data, yaml_str)
            else:
                msg = f"No {args.data} found"
                if filter_str:
                    msg += f" matching filter: {_sanitize_cli_display(filter_str, single_line=True)}"
                printer.warning(msg)
        except Exception as e:  # noqa: BLE001
            printer.error(escape(sanitize_log_message(str(e))))
            sys.exit(1)

    def _mvcp(self, args):
        src, dst = args.data[0], args.data[1]
        is_copy = (args.command == "cp")
        try:
            mv_kwargs = {"copy": is_copy}
            if is_copy and getattr(args, "strip_secrets", False):
                mv_kwargs["strip_secrets"] = True
            self.services.nodes.move_node(src, dst, **mv_kwargs)
            action = "moved" if not is_copy else "copied"
            printer.success(f"{src} {action} successfully to {dst}")
        except ConnpyError as e:
            printer.error(str(e))
            sys.exit(1)
