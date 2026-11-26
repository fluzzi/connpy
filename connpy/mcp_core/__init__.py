"""Core MCP foundation package for connpy (named mcp_core to avoid shadowing the mcp SDK)."""

from __future__ import annotations

from .audit import AuditLogger
from .models import (
    ApprovalMode,
    DeviceMode,
    ExecutionStatus,
    InventoryMode,
    NodeExecutionResult,
    OutputConfig,
    SearchNodeItem,
    SupportedOS,
    build_node_execution_result,
    is_sensitive_key,
    validate_safe_regex,
)
from .output_cache import OutputCache
from .policy import (
    ENDPOINT_IDENTITY_FIELDS,
    OS_FAMILIES,
    SAFE_PIPE_FILTERS,
    CommandTier,
    PolicyConfig,
    PolicyDecision,
    PolicyEngine,
    classify_command,
    extract_secret_profile_refs,
    has_stored_secrets,
    resolve_os_family,
    validate_mcp_node_fields,
)
from .redactor import collect_node_known_secrets, redact_output
from .reloader import (
    FileFingerprint,
    HostBusyError,
    HostExecutionLocker,
    InventoryReloader,
    InventorySnapshot,
)

__all__ = [
    "ENDPOINT_IDENTITY_FIELDS",
    "OS_FAMILIES",
    "SAFE_PIPE_FILTERS",
    "ApprovalMode",
    "AuditLogger",
    "CommandTier",
    "DeviceMode",
    "ExecutionStatus",
    "FileFingerprint",
    "HostBusyError",
    "HostExecutionLocker",
    "InventoryMode",
    "InventoryReloader",
    "InventorySnapshot",
    "NodeExecutionResult",
    "OutputCache",
    "OutputConfig",
    "PolicyConfig",
    "PolicyDecision",
    "PolicyEngine",
    "SearchNodeItem",
    "SupportedOS",
    "build_node_execution_result",
    "classify_command",
    "collect_node_known_secrets",
    "extract_secret_profile_refs",
    "has_stored_secrets",
    "is_sensitive_key",
    "redact_output",
    "resolve_os_family",
    "validate_mcp_node_fields",
    "validate_safe_regex",
]
