import inspect
import os
import shlex
import shutil
import socket
import sys

from .. import printer
from ..core import node
from .hud_mux import resolve_effective_hud_enabled


class ShellHandler:
    def __init__(self, app):
        self.app = app

    def dispatch(self, args):
        shell_config = self.app.config.config.get("shell", {}) if hasattr(self.app.config, "config") else {}
        command = getattr(args, 'command_override', None) or shell_config.get("command") or os.environ.get("SHELL", "/bin/bash")

        try:
            exe = shlex.split(command)[0]
        except Exception:
            exe = command

        if not shutil.which(exe):
            printer.error(f"Shell command executable not found: {exe}")
            sys.exit(1)

        node_info = self._build_local_identity(shell_config)

        tags = {
            "os": node_info["os"],
            "prompt": node_info["prompt"]
        }

        incognito = getattr(args, "incognito", False) is True
        eff_hud = resolve_effective_hud_enabled(
            self.app.config,
            cli_hud=getattr(args, "hud", None),
            is_shell=True,
        )

        node_kwargs = {
            "unique": node_info["name"],
            "host": command,
            "protocol": "local",
            "config": self.app.config,
            "tags": tags,
        }
        if incognito:
            node_kwargs["incognito"] = True
        n = node(**node_kwargs)

        capture_file = getattr(args, 'capture_file', None)
        if capture_file:
            n.logs = capture_file
        elif shell_config.get("logging"):
            n.logs = shell_config.get("log_path", os.path.expanduser("~/.config/conn/shell_logs/session.log"))

        ai_service = getattr(getattr(self.app, "services", None), "ai", None)
        interact_kwargs = {"debug": getattr(args, 'debug', False), "ai_service": ai_service}
        try:
            interact_params = inspect.signature(n.interact).parameters
        except (TypeError, ValueError):
            interact_params = {}
        if incognito and "incognito" in interact_params:
            interact_kwargs["incognito"] = True
        if "hud" in interact_params:
            interact_kwargs["hud"] = eff_hud
        n.interact(**interact_kwargs)

    def _build_local_identity(self, shell_config):
        return {
            "name": "local-shell",
            "host": socket.gethostname(),
            "os": shell_config.get("os", "linux"),
            "prompt": shell_config.get("prompt", r'\$\s*$|#\s*$')
        }
