"""Lazy PEP 562 entrypoint exports for connpy CLI handlers."""

import datetime
import importlib

_UTC = datetime.timezone.utc  # noqa: UP017

_LAZY_HANDLERS: dict[str, str] = {
    "AIHandler": "ai_handler",
    "APIHandler": "api_handler",
    "ConfigHandler": "config_handler",
    "ContextHandler": "context_handler",
    "ImportExportHandler": "import_export_handler",
    "NodeHandler": "node_handler",
    "PluginHandler": "plugin_handler",
    "ProfileHandler": "profile_handler",
    "RunHandler": "run_handler",
    "SSOHandler": "sso_handler",
    "SecurityHandler": "security_handler",
    "ServerHandler": "server_handler",
}


def __getattr__(name: str):
    mod_name = _LAZY_HANDLERS.get(name)
    if mod_name is not None:
        module = importlib.import_module(f".{mod_name}", __name__)
        attr = getattr(module, name)
        globals()[name] = attr
        return attr
    raise AttributeError(f"module '{__name__}' has no attribute '{name}'")


def __dir__() -> list[str]:
    return sorted(set(globals()) | set(__all__))


__all__ = [
    "AIHandler",
    "APIHandler",
    "ConfigHandler",
    "ContextHandler",
    "ImportExportHandler",
    "NodeHandler",
    "PluginHandler",
    "ProfileHandler",
    "RunHandler",
    "SSOHandler",
    "SecurityHandler",
    "ServerHandler",
]
