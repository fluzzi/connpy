"""Core MCP foundation package for connpy (named mcp_core to avoid shadowing the mcp SDK)."""

from __future__ import annotations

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
from .redactor import collect_node_known_secrets, redact_output

__all__ = [
    "ApprovalMode",
    "DeviceMode",
    "ExecutionStatus",
    "InventoryMode",
    "NodeExecutionResult",
    "OutputCache",
    "OutputConfig",
    "SearchNodeItem",
    "SupportedOS",
    "build_node_execution_result",
    "collect_node_known_secrets",
    "is_sensitive_key",
    "redact_output",
    "validate_safe_regex",
]
