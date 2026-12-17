"""Lazy PEP 562 exports for connpy service classes and canonical exceptions."""

import importlib

from .exceptions import (
    AADOwnerMismatchError,
    ActiveKeyMismatchError,
    ConnpyError,
    ExecutionError,
    InvalidConfigurationError,
    KeybagIntegrityError,
    KeybagLockedError,
    KeybagSecurityFloorError,
    LegacyCiphertextRejectedError,
    NodeAlreadyExistsError,
    NodeNotFoundError,
    PlaintextSecretRejectedError,
    ProfileAlreadyExistsError,
    ProfileNotFoundError,
    ReservedNameError,
    SecretFormatSkewError,
    SecretKeyMismatchError,
    SecretStoreDependencyError,
    SecretStoreError,
    UnsupportedKeySlotError,
    VaultLockBusyError,
    VaultLockedError,
)

_LAZY_SERVICES: dict[str, str] = {
    "AIService": "ai_service",
    "ConfigService": "config_service",
    "ExecutionService": "execution_service",
    "ImportExportService": "import_export_service",
    "NodeService": "node_service",
    "PluginService": "plugin_service",
    "ProfileService": "profile_service",
    "SyncService": "sync_service",
    "SystemService": "system_service",
    "UserService": "user_service",
}


def __getattr__(name: str):
    mod_name = _LAZY_SERVICES.get(name)
    if mod_name is not None:
        module = importlib.import_module(f".{mod_name}", __name__)
        attr = getattr(module, name)
        globals()[name] = attr
        return attr
    raise AttributeError(f"module '{__name__}' has no attribute '{name}'")


def __dir__() -> list[str]:
    return sorted(set(globals()) | set(__all__))


__all__ = [
    "AADOwnerMismatchError",
    "AIService",
    "ActiveKeyMismatchError",
    "ConfigService",
    "ConnpyError",
    "ExecutionError",
    "ExecutionService",
    "ImportExportService",
    "InvalidConfigurationError",
    "KeybagIntegrityError",
    "KeybagLockedError",
    "KeybagSecurityFloorError",
    "LegacyCiphertextRejectedError",
    "NodeAlreadyExistsError",
    "NodeNotFoundError",
    "NodeService",
    "PlaintextSecretRejectedError",
    "PluginService",
    "ProfileAlreadyExistsError",
    "ProfileNotFoundError",
    "ProfileService",
    "ReservedNameError",
    "SecretFormatSkewError",
    "SecretKeyMismatchError",
    "SecretStoreDependencyError",
    "SecretStoreError",
    "SyncService",
    "SystemService",
    "UnsupportedKeySlotError",
    "UserService",
    "VaultLockBusyError",
    "VaultLockedError",
]
