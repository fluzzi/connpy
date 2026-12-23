from __future__ import annotations

import asyncio
import base64
import contextlib
import datetime
import hashlib
import hmac
import inspect
import ipaddress
import json
import logging
import os
import posixpath
import re
import sys
import threading
import time
import weakref
from collections import OrderedDict
from collections.abc import Iterable, Mapping, Sequence
from copy import deepcopy
from dataclasses import dataclass
from types import SimpleNamespace
from typing import Any, ClassVar

_UTC = datetime.timezone.utc  # noqa: UP017

import yaml

from . import auth_utils as _auth_utils
from . import printer
from .auth_token_store import _is_mock_obj
from .auth_utils import (
    MAX_JSON_INPUT_BYTES,
    MAX_JSON_INPUT_DEPTH,
    SanitizedAuthError,
    mask_node_secrets,
    sanitize_exception,
    sanitize_log_message,
    validate_json_depth_and_size,
)
from .cli.sftp_handler import parse_octal_mode
from .configfile import ConcurrentModificationError, configfile
from .hooks import ClassHook
from .mcp_core.audit import AuditLogger
from .mcp_core.models import (
    MAX_PLAYBOOK_YAML_BYTES,
    OutputConfig,
    SearchNodeItem,
    build_node_execution_result,
    is_sensitive_key,
    normalize_command_specs,
    validate_safe_regex,
)
from .mcp_core.output_cache import OutputCache
from .mcp_core.policy import (
    ENDPOINT_IDENTITY_FIELDS,
    OS_FAMILIES,
    SFTP_CAPABLE_PROTOCOLS,
    SFTP_MCP_TOOL_TIERS,
    CommandTier,
    PolicyConfig,
    PolicyDecision,
    PolicyEngine,
    ProtocolResolutionError,
    _is_literal_secret_replacement,
    _norm_field_str,
    _normalize_os_raw_with_validity,
    _resolve_profile_field,
    check_profile_endpoint_binding,
    extract_secret_profile_refs,
    has_stored_secrets,
    normalize_os_alias,
    normalize_os_raw,
    resolve_effective_os_from_raw,
    resolve_effective_protocol_from_raw,
    resolve_os_family,
    validate_and_normalize_node_payload,
    validate_mcp_node_fields,
)
from .mcp_core.proposals import (
    MAX_PROPOSAL_DIFF_CHARS,
    ProposalError,
    ProposalExecutor,
    ProposalStatus,
    ProposalStore,
    _clone_config_in_memory,
    build_simulated_proposal_diff,
    compute_mutation_fingerprint,
    create_mandatory_backup,
    encrypt_payload_plaintext_secrets,
    encrypt_payload_plaintext_secrets_with_key_bytes,
    payload_has_plaintext_secrets,
)
from .mcp_core.redactor import (
    _REDACTED_MARKER_RE,
    ScopedSessionRedactor,
    _collect_fallback_spec,
    _collect_password_spec,
    collect_node_known_secrets,
    redact_output,
)
from .mcp_core.reloader import (
    HostBusyError,
    HostExecutionLocker,
    InventoryReloader,
    InventorySnapshot,
    _read_trusted_file_bytes,
)
from .mcp_core.sftp_staging import (
    PinnedUploadSource,
    SftpStagingSandbox,
    StagingSandboxError,
    resolve_trusted_staging_user,
)
from .secret_store import (
    decode_legacy_rsa_bytes_literal,
    generate_node_unique_id,
    is_enc_v2_blob,
    unwrap_scoped_secret,
)
from .services.exceptions import (
    AADOwnerMismatchError,
    ActiveKeyMismatchError,
    ConnpyError,
    InvalidConfigurationError,
    KeybagLockedError,
    NodeAlreadyExistsError,
    NodeNotFoundError,
    SecretKeyMismatchError,
)
from .services.execution_service import ExecutionService
from .services.node_service import (
    _ALLOWED_FORMAT_LOWER,
    NodeService,
    _merge_cloned_tags,
    _scrub_public_field,
    validate_safe_format_str,
)
from .services.provider import ServiceProvider
from .services.sftp_service import (
    DEFAULT_SEARCH_MAX_DEPTH,
    DEFAULT_SEARCH_TIMEOUT_SECONDS,
    MAX_SEARCH_MAX_DEPTH,
    MAX_SEARCH_MAX_RESULTS,
    MAX_SEARCH_QUERY_BYTES,
    SFTP_CHUNK_SIZE,
    SFTP_COLLISION_CREATE_COPY,
    SFTP_COLLISION_FAIL_IF_EXISTS,
    SFTP_COLLISION_OVERWRITE,
    SftpError,
    SftpService,
    SftpSessionPool,
    resolve_sftp_policy_config,
    validate_sftp_path_syntax,
)

try:
    from pydantic import (
        BaseModel,
        ConfigDict,
        Field,
        StrictInt,
        StrictStr,
        ValidationError,
    )
except ImportError:  # pragma: no cover
    BaseModel = object  # type: ignore[misc, assignment]
    ConfigDict = dict  # type: ignore[misc, assignment]
    StrictInt = int  # type: ignore[misc, assignment]
    StrictStr = str  # type: ignore[misc, assignment]
    ValidationError = ValueError  # type: ignore[misc, assignment]

    def Field(default: Any = None, **_kwargs: Any) -> Any:  # type: ignore[no-redef]
        return default

try:
    from mcp.shared.message import ServerMessageMetadata
except ImportError:  # pragma: no cover
    ServerMessageMetadata = None  # type: ignore[assignment]

try:
    from mcp.shared.exceptions import MCPError
except ImportError:  # pragma: no cover
    MCPError = None  # type: ignore[assignment]

try:
    from mcp.types import InputRequiredResult
except ImportError:  # pragma: no cover
    InputRequiredResult = None  # type: ignore[assignment]

MODERN_PROTOCOL_VERSIONS: tuple[str, ...]
try:
    from mcp_types.version import MODERN_PROTOCOL_VERSIONS, is_version_at_least
except ImportError:  # pragma: no cover
    MODERN_PROTOCOL_VERSIONS = ("2026-07-28",)
    is_version_at_least = None  # type: ignore[assignment]

try:
    from mcp.server.request_state import RequestStateSecurity
except ImportError:  # pragma: no cover
    RequestStateSecurity = None  # type: ignore[assignment]

try:
    from mcp.server.auth.middleware.auth_context import get_access_token
except ImportError:  # pragma: no cover
    get_access_token = None  # type: ignore[assignment]

try:
    from mcp.server.elicitation import (
        AcceptedElicitation,
        CancelledElicitation,
        DeclinedElicitation,
    )
except ImportError:  # pragma: no cover
    AcceptedElicitation = None  # type: ignore[assignment]
    DeclinedElicitation = None  # type: ignore[assignment]
    CancelledElicitation = None  # type: ignore[assignment]

try:
    from mcp.server.mcpserver import Context, MCPServer
    from mcp.server.mcpserver.exceptions import ToolError
    from mcp.server.mcpserver.tools.base import Tool as _MCPTool
    from mcp.server.mcpserver.tools.tool_manager import ToolManager as _MCPToolMgr
except ImportError:
    _MCPTool = None  # type: ignore[assignment]
    _MCPToolMgr = None  # type: ignore[assignment]
    try:
        from mcp.server.fastmcp import Context
        from mcp.server.fastmcp import FastMCP as MCPServer
        from mcp.server.fastmcp.exceptions import ToolError
    except ImportError:
        MCPServer = None
        ToolError = None
        Context = Any

_ORIG_SDK_CONTEXT_ELICIT: Any = (
    getattr(Context, "elicit", None) if Context is not Any else None
)

_COMPAT_CALL_TOOL_RESULT_LOCK = threading.Lock()
_COMPAT_CALL_TOOL_RESULT_CACHE: dict[type, type] = {}


class _FallbackCallToolResult:
    """Lightweight dual-SDK `CallToolResult`-compatible envelope for fallback paths."""

    __slots__ = (
        "content",
        "isError",
        "is_error",
        "meta",
        "structuredContent",
        "structured_content",
    )

    def __init__(
        self,
        *,
        content: list[Any],
        is_error: bool = False,
        structured_content: dict[str, Any] | None = None,
        meta: Any = None,
    ) -> None:
        self.content = content
        self.is_error = bool(is_error)
        self.isError = bool(is_error)
        self.structured_content = structured_content
        self.structuredContent = structured_content
        self.meta = meta

    def __repr__(self) -> str:
        return (
            f"_FallbackCallToolResult(content={self.content!r}, "
            f"is_error={self.is_error!r}, "
            f"structured_content={self.structured_content!r})"
        )


def _get_compat_call_tool_result_cls(base_cls: type) -> type:
    """Return a cached `base_cls` subclass exposing camelCase and snake_case result attrs."""
    with _COMPAT_CALL_TOOL_RESULT_LOCK:
        cached = _COMPAT_CALL_TOOL_RESULT_CACHE.get(base_cls)
        if cached is not None:
            return cached

        fields = getattr(base_cls, "model_fields", None) or {}
        ns: dict[str, Any] = {}

        if "is_error" in fields and "isError" not in fields:
            ns["isError"] = property(lambda self: bool(self.is_error))
        elif "isError" in fields and "is_error" not in fields:
            ns["is_error"] = property(lambda self: bool(self.isError))
        elif "is_error" not in fields and "isError" not in fields:
            def _read_extra_is_error(self: Any) -> bool:
                d = getattr(self, "__dict__", None)
                if isinstance(d, dict) and "_compat_is_error" in d:
                    return bool(d["_compat_is_error"])
                extra = getattr(self, "model_extra", None)
                if isinstance(extra, Mapping):
                    return bool(extra.get("is_error", extra.get("isError", False)))
                return False

            ns["is_error"] = property(_read_extra_is_error)
            ns["isError"] = property(_read_extra_is_error)

        if "structured_content" in fields and "structuredContent" not in fields:
            ns["structuredContent"] = property(lambda self: self.structured_content)
        elif "structuredContent" in fields and "structured_content" not in fields:
            ns["structured_content"] = property(lambda self: self.structuredContent)
        elif "structured_content" not in fields and "structuredContent" not in fields:
            def _read_extra_structured(self: Any) -> Any:
                d = getattr(self, "__dict__", None)
                if isinstance(d, dict) and "_compat_structured_content" in d:
                    return d["_compat_structured_content"]
                extra = getattr(self, "model_extra", None)
                if isinstance(extra, Mapping):
                    return extra.get("structuredContent")
                return None

            ns["structured_content"] = property(_read_extra_structured)
            ns["structuredContent"] = property(_read_extra_structured)

        compat_cls = type("_CompatCallToolResult", (base_cls,), ns)
        _COMPAT_CALL_TOOL_RESULT_CACHE[base_cls] = compat_cls
        return compat_cls

logger = logging.getLogger("connpy.mcp_server")

_WILDCARD_META_CHARS = frozenset("*?[]()|+{}^$\\")
MAX_VALIDATE_EVALUATIONS_PER_TASK = 50
MAX_VALIDATE_EVALUATIONS_GLOBAL = 5000
MAX_ELICITATION_MESSAGE_CHARS: int = 36_864
_ELICIT_TTL_MARGIN_SECONDS: float = 2.0
_MAX_PROGRESS_TOKEN_CHARS: int = 512
_MAX_JSON_SAFE_INT: int = (1 << 53) - 1
_FINGERPRINT_HMAC_KEY: bytes = os.urandom(32)
_AXIS_B_TOOL_LABELS: dict[str, str] = {
    "run_commands": "RUN_COMMANDS",
    "test_commands": "TEST_COMMANDS",
    "run_playbook": "RUN_PLAYBOOK",
}
DEFAULT_MCP_SFTP_TIMEOUT_SECONDS: int = 60
MAX_MCP_SFTP_TEXT_READ_BYTES: int = 4_194_304
MAX_MCP_SFTP_SEARCH_TIMEOUT_SECONDS: int = 30
_UNSAFE_ROUNDTRIP_MARKER_RE: re.Pattern[str] = re.compile(
    r"\[REDACTED(?:_[A-Z0-9_]+)?\]|\[\s*TRUNCATED\s*:|\[CACHE_CAPPED_AT_MAX_FILE_BYTES\]",
    re.IGNORECASE,
)
_SFTP_COLLISION_STR_TO_INT: dict[str, int] = {
    "FAIL_IF_EXISTS": SFTP_COLLISION_FAIL_IF_EXISTS,
    "OVERWRITE": SFTP_COLLISION_OVERWRITE,
    "CREATE_COPY": SFTP_COLLISION_CREATE_COPY,
}
_AXIS_A_ACTION_LABELS: dict[str, str] = {
    "add_node": "ADD_NODE",
    "update_node": "UPDATE_NODE",
    "clone_node": "CLONE_NODE",
    "delete_node": "DELETE_NODE",
}
_AXIS_A_DELIM_TRANS: dict[int, str] = str.maketrans({
    "\u2502": "\\u2502",
    "\u2022": "\\u2022",
    "]": "\\u005d",
    "|": "\\u007c",
    ";": "\\u003b",
})
_CONFIGFILE_CLS: type = configfile.cls if isinstance(configfile, ClassHook) else configfile
_TIER_SEVERITY: dict[str, int] = {
    CommandTier.L0_READONLY.value: 0,
    CommandTier.L1_CONFIGURE.value: 1,
    CommandTier.UNKNOWN_CMD.value: 2,
    CommandTier.L2_DESTRUCTIVE.value: 3,
    CommandTier.BLOCKED_INJECTION.value: 4,
}
_ELICITATION_SAFE_ERROR_KEYS: tuple[str, ...] = (
    "committed",
    "proposal_id",
    "proposal_status",
    "action",
    "target",
    "before_inventory_hash",
    "applied_inventory_hash",
    "inventory_hash",
    "backup_path",
    "policy_changed_since_proposal",
    "rejection_recorded",
    "reload_warning",
)
_WYSIWYS_CTRL_BIDI_SET: frozenset[int] = frozenset({
    0x7F,
    0x061C,
    0x200B,
    0x200C,
    0x200D,
    0x200E,
    0x200F,
    0x2028,
    0x2029,
    0xFEFF,
    *range(0x20),
    *range(0x80, 0xA0),
    *range(0x202A, 0x202F),
    *range(0x2066, 0x206A),
})
_VALIDATE_AUDIT_MAX_TARGETS = 50
_VALIDATE_AUDIT_MAX_COMMANDS = 50
_VALIDATE_AUDIT_MAX_ITEM_CHARS = 256
_VALIDATE_AUDIT_MAX_COMMANDS_TOTAL_CHARS = 8192
_VALIDATE_AUDIT_MAX_REASON_CHARS = 512
_ABS_PATH_RE = re.compile(r"(?<![A-Za-z0-9:/])/(?:[^\s'\"`<>()\[\]{},;:]+)")


def _sanitize_wysiwys_text(text: Any, *, single_line: bool = False) -> str:
    """Strip/escape C0, DEL, C1, and BiDi controls in WYSIWYS elicitation text."""
    raw = "" if text is None else str(text)
    out: list[str] = []
    for ch in raw:
        code = ord(ch)
        if code == 0x0A:
            out.append("\\n" if single_line else "\n")
        elif code == 0x0D:
            out.append("\\r")
        elif code == 0x09:
            out.append("\\t" if single_line else "\t")
        elif code == 0x1B:
            out.append("\\x1b")
        elif code in _WYSIWYS_CTRL_BIDI_SET:
            if code <= 0xFF:
                out.append(f"\\x{code:02x}")
            else:
                out.append(f"\\u{code:04x}")
        else:
            out.append(ch)
    return "".join(out)


class _ProposalElicitationForm(BaseModel):
    """Strict primitive MCP Elicitation Form schema for optional operator decision note."""

    model_config = ConfigDict(extra="forbid", strict=True, hide_input_in_errors=True)

    reason: str = Field(
        default="",
        max_length=500,
        title="Decision Reason",
        description="Optional operator reason recorded in the audit log upon approval.",
    )


@dataclass(frozen=True, slots=True)
class _PendingElicitationState:
    """Bounded, secret-free server-side state for SEP-2322 multi-round elicitation."""

    nonce_id: str
    request_key: str
    flow_kind: str
    tool_name: str
    args_hmac: str
    caller_binding_hmac: str
    active_context_name: str
    policy_hash: str
    created_mono: float
    expires_mono: float
    token_hmac: str
    # axis_b_device fields
    audit_event_type: str = ""
    snap1_inventory_hash: str = ""
    snap1_revision: int = 0
    snap1_stale: bool = False
    snap1_bindings: tuple[dict[str, Any], ...] = ()
    task_pinned_filters: tuple[str, ...] = ()
    task_resolved_targets: tuple[tuple[str, ...], ...] = ()
    snap1_host_keys: frozenset[tuple[str, str]] = frozenset()
    all_resolved: tuple[str, ...] = ()
    all_commands: tuple[str, ...] = ()
    # axis_b_sftp fields
    resolved_nid: str = ""
    summary_cmds: tuple[str, ...] = ()
    binding1_hmac: str = ""
    trusted_user: str = ""
    # axis_a_hybrid fields
    proposal_id: str = ""
    proposal_digest: str = ""
    before_inventory_hash: str = ""
    target: str = ""
    staged_response: dict[str, Any] | None = None


class _NoAliasSafeLoader(yaml.SafeLoader):
    """Safe YAML loader that rejects anchors and aliases in playbooks."""

    def compose_node(self, parent: Any, index: Any) -> Any:
        event = self.peek_event()
        if isinstance(event, yaml.AliasEvent) or getattr(event, "anchor", None) is not None:
            raise yaml.YAMLError("YAML anchors and aliases are not allowed in playbooks")
        return super().compose_node(parent, index)


def _redact_tags_leaves(value: Any) -> Any:
    """Recursively pass all string leaves inside public tags through redact_output."""
    if isinstance(value, dict):
        return {k: _redact_tags_leaves(v) for k, v in value.items()}
    if isinstance(value, list):
        return [_redact_tags_leaves(item) for item in value]
    if isinstance(value, str):
        redacted, _ = redact_output(value, enabled=True)
        return redacted
    return value


def _mutation_lock_for(cfg: Any):
    if cfg is None or hasattr(cfg, "assert_called"):
        return contextlib.nullcontext()
    lock = getattr(cfg, "_mutation_lock", None)
    return lock if lock is not None else contextlib.nullcontext()


_create_mandatory_backup = create_mandatory_backup


class _CrudPolicyDeniedError(PermissionError):
    """Raised inside CRUD pre-checks or CoW mutators when Axis A policy denies a mutation."""

    def __init__(
        self, reason: str, targets: list[str] | tuple[str, ...] = ()
    ) -> None:
        super().__init__(reason)
        self.reason = str(reason)
        self.targets = list(targets)


_MCP_TOOL_TEMPLATE_LOCK = threading.Lock()
_MCP_TOOL_TEMPLATE_CACHE: dict[tuple[Any, ...], Any] = {}
_MCP_TOOL_CACHE_SPEC: dict[str, Any] | None = None


def _cache_placeholder_tool_fn(*_args: Any, **_kwargs: Any) -> Any:
    """Placeholder callable stored on cached MCP Tool templates to avoid retaining server instances."""
    raise RuntimeError("Placeholder tool callable must never be invoked directly")


_PYTHON_CODE_TYPE = type(_cache_placeholder_tool_fn.__code__)


def _get_mcp_tool_cache_spec() -> dict[str, Any] | None:
    """Return unpatched MCP Tool schema primitives for cross-instance template reuse, or None."""
    global _MCP_TOOL_CACHE_SPEC
    with _MCP_TOOL_TEMPLATE_LOCK:
        if _MCP_TOOL_CACHE_SPEC is not None:
            return _MCP_TOOL_CACHE_SPEC
        if MCPServer is None or _MCPTool is None or _MCPToolMgr is None:
            return None
        exposes_attr = ConnpyMCPServer.__dict__.get("_tool_schema_exposes_ctx")
        exposes_fn = (
            exposes_attr.__func__
            if isinstance(exposes_attr, staticmethod)
            else getattr(ConnpyMCPServer, "_tool_schema_exposes_ctx", None)
        )
        if (
            getattr(_MCPTool.from_function, "__qualname__", None) != "Tool.from_function"
            or getattr(_MCPToolMgr.add_tool, "__qualname__", None) != "ToolManager.add_tool"
            or getattr(MCPServer.tool, "__qualname__", None) != "MCPServer.tool"
            or getattr(MCPServer.add_tool, "__qualname__", None) != "MCPServer.add_tool"
            or getattr(ConfigDict, "__name__", None) != "ConfigDict"
            or getattr(exposes_fn, "__qualname__", None) != "ConnpyMCPServer._tool_schema_exposes_ctx"
        ):
            return None
        _MCP_TOOL_CACHE_SPEC = {
            "tool_cls": _MCPTool,
            "tool_mgr_cls": _MCPToolMgr,
            "orig_from_function": _MCPTool.from_function,
            "orig_add_tool": _MCPToolMgr.add_tool,
            "orig_server_tool": MCPServer.tool,
            "orig_server_add_tool": MCPServer.add_tool,
            "orig_config_dict": ConfigDict,
            "orig_exposes_ctx": exposes_fn,
        }
        return _MCP_TOOL_CACHE_SPEC


class ConnpyMCPServer:
    """Native Model Context Protocol (MCP) Server for connpy."""

    MAX_CONCURRENT_ELICITATIONS: ClassVar[int] = 1
    MAX_GLOBAL_CONCURRENT_ELICITATIONS: ClassVar[int] = 8
    MAX_PENDING_INPUT_REQUIRED_STATES: ClassVar[int] = 64
    MAX_CONSUMED_INPUT_REQUIRED_NONCES: ClassVar[int] = 256
    MODERN_ZERO_TIMEOUT_MAX_TTL_SECONDS: ClassVar[float] = 86400.0

    SAFE_COMMANDS: ClassVar[list[str]] = [
        r"^show\s+",
        r"^ls\s*",
        r"^cat\s+",
        r"^ip\s+",
        r"^pwd$",
        r"^hostname$",
        r"^uname",
        r"^df\s*",
        r"^free\s*",
        r"^ps\s*",
        r"^ping\s+",
        r"^traceroute\s+",
        r"^whois\s+",
        r"^kubectl\s+(get|describe|version|logs|top|explain|cluster-info|api-resources|api-versions)\s+",
        r"^systemctl\s+status\s+",
        r"^journalctl\s+",
    ]

    def __init__(
        self,
        config=None,
        services=None,
        trust: bool = False,
        *,
        policy: PolicyConfig | dict[str, Any] | None = None,
        dry_run: bool = False,
    ):
        self._dry_run = bool(dry_run)
        self.config = config
        self.services = services
        if self.config is None and hasattr(self.services, "config"):
            self.config = self.services.config

        # Step 1: Build startup-frozen PolicyEngine BEFORE creating any dirs, caches, or threads
        self.policy_engine = PolicyEngine.from_sources(
            config=self.config,
            trust=trust,
            policy=policy,
        )
        self.trust = bool(self.policy_engine.config.legacy_trust_effective)
        self.safe_commands = list(self.SAFE_COMMANDS) + list(
            self.policy_engine.config.trusted_commands
        )

        # Isolate configfile clone and ServiceProvider with enforce_context=False when folder-scoped
        if self.policy_engine.config.has_folder_scope:
            if (
                self.config is not None
                and isinstance(_CONFIGFILE_CLS, type)
                and type(self.config) is _CONFIGFILE_CLS
            ):
                orig_cfg = self.config
                scoped_cfg = _clone_config_in_memory(orig_cfg)
                for attr_name in (
                    "file",
                    "defaultdir",
                    "anchor_path",
                    "key",
                    "cachefile",
                    "fzf_cachefile",
                    "folders_cachefile",
                    "profiles_cachefile",
                    "_privatekey_obj",
                    "_publickey_obj",
                    "_loaded_config_sha256",
                    "_allow_insecure_legacy",
                    "_readonly_snapshot",
                    "_readonly_mount",
                    "secret_store",
                ):
                    if hasattr(orig_cfg, attr_name):
                        setattr(scoped_cfg, attr_name, getattr(orig_cfg, attr_name))
                scoped_cfg._enforce_context = False
                with contextlib.suppress(Exception):
                    scoped_cfg._rebuild_uid_index_unlocked(allow_dup_diag=True)
                self.config = scoped_cfg

            if services is None:
                if self.config is not None:
                    self.services = ServiceProvider(self.config, enforce_context=False)
            elif type(services) is ServiceProvider:
                scoped_svcs = ServiceProvider(
                    self.config,
                    mode=getattr(services, "mode", "local"),
                    remote_host=getattr(services, "remote_host", None),
                    enforce_context=False,
                    allow_insecure_legacy=bool(
                        getattr(services, "allow_insecure_legacy", False)
                    ),
                    is_remote_user_workspace=bool(
                        getattr(services, "is_remote_user_workspace", False)
                    ),
                )
                if hasattr(services, "auth_tracker"):
                    scoped_svcs.auth_tracker = services.auth_tracker
                for attr_name in ("_sftp", "_execution"):
                    if attr_name in services.__dict__:
                        injected_val = services.__dict__[attr_name]
                        if (
                            attr_name == "_execution"
                            and type(injected_val) is ExecutionService
                            and "run_commands" not in injected_val.__dict__
                            and "test_commands" not in injected_val.__dict__
                            and getattr(injected_val, "remote_stub", None) is None
                        ):
                            continue
                        setattr(scoped_svcs, attr_name, injected_val)
                self.services = scoped_svcs
        elif self.services is None and self.config is not None:
            self.services = ServiceProvider(self.config)

        self._inv_hash_lock = threading.Lock()
        self._inv_hash_cache: tuple[tuple[int, int, int], str] | None = None
        self._elicit_sem_lock = threading.RLock()
        self._elicit_semaphores: weakref.WeakKeyDictionary[
            asyncio.AbstractEventLoop, asyncio.Semaphore
        ] = weakref.WeakKeyDictionary()
        self._elicit_global_semaphores: weakref.WeakKeyDictionary[
            asyncio.AbstractEventLoop, asyncio.Semaphore
        ] = weakref.WeakKeyDictionary()
        self._elicit_session_semaphores: weakref.WeakKeyDictionary[
            asyncio.AbstractEventLoop, dict[int, tuple[weakref.ref[Any], asyncio.Semaphore]]
        ] = weakref.WeakKeyDictionary()
        self._background_tasks_lock = threading.Lock()
        self._background_tasks: set[asyncio.Task[Any]] = set()
        self._fallback_proposal_hmac_key = os.urandom(32)
        self._input_required_hmac_key: bytes = os.urandom(32)
        self._pending_input_required_lock = threading.Lock()
        self._pending_input_required: OrderedDict[str, _PendingElicitationState] = OrderedDict()
        self._consumed_input_required_nonces: OrderedDict[str, float] = OrderedDict()
        self.proposal_store: ProposalStore | None = None
        self.host_locker = HostExecutionLocker()
        self.output_config = OutputConfig.from_config(self.config)
        if self._dry_run:
            self.output_cache = None
        else:
            try:
                self.output_cache: OutputCache | None = OutputCache(self.output_config)
            except OSError as exc:
                logger.warning(
                    "OutputCache unavailable (%s); falling back to inline truncation", exc
                )
                with contextlib.suppress(Exception):
                    printer.warning(f"OutputCache unavailable: {exc}")
                self.output_cache = None

        self._sftp_staging = SftpStagingSandbox(
            self.policy_engine.config.sftp_staging_dir,
            per_user=self.policy_engine.config.sftp_staging_per_user,
        )
        if not self._dry_run and self.policy_engine.config.sftp_staging_dir is not None:
            self._sftp_staging.verify_startup_root()
        self._sftp_pool = SftpSessionPool(
            policy=resolve_sftp_policy_config(),
            start_reaper=not self._dry_run,
        )
        self._sftp_pool_finalizer = weakref.finalize(self, self._sftp_pool.close_all)
        self._sftp_scopes_lock = threading.Lock()
        self._known_sftp_auth_scopes: set[tuple[str, str]] = {("local", "")}
        self._known_snapshot_node_ids: set[str] = set()

        # Step 2: Instantiate AuditLogger and verify writability (skipped in dry_run)
        if self._dry_run:
            self.audit_logger = AuditLogger(audit_log_path=None, fail_closed=False)
        else:
            self.audit_logger = AuditLogger(
                audit_log_path=self.policy_engine.config.audit_log_path,
                fail_closed=self.policy_engine.config.audit_fail_closed,
            )
            try:
                self.audit_logger.verify_writable()
            except OSError as exc:
                if self.policy_engine.config.audit_fail_closed:
                    raise
                logger.warning(
                    "Audit log unavailable (%s); consider '--audit-log stderr' or a writable path",
                    sanitize_log_message(str(exc)),
                )
                with contextlib.suppress(Exception):
                    printer.warning(
                        f"Audit log unavailable ({sanitize_log_message(str(exc))}); use --audit-log stderr"
                    )

        # Step 2b: Instantiate and verify durable ProposalStore strictly in approval mode (skipped in dry_run)
        if not self._dry_run and self.policy_engine.config.inventory_mode == "approval":
            pol_cfg = self.policy_engine.config
            cfg_dir_str = getattr(self.config, "defaultdir", None)
            self.proposal_store = ProposalStore(
                proposal_dir=str(pol_cfg.proposal_dir),
                proposal_key_file=pol_cfg.proposal_key_file,
                ttl_seconds=pol_cfg.proposal_ttl_seconds,
                max_pending_proposals=pol_cfg.max_pending_proposals,
                create_key=True,
                read_only=False,
                config_dir=cfg_dir_str if isinstance(cfg_dir_str, str) else None,
            )
            self.proposal_store.verify_writable()

        # Step 3: Initialize K8s-safe CoW InventoryReloader
        self.reloader = InventoryReloader(
            config=self.config,
            services=self.services,
            min_interval_ms=self.policy_engine.config.reload_min_interval_ms,
            inv_hash_fn=self._compute_memory_inventory_hash,
            on_publish=self._on_snapshot_published,
        )
        self._known_snapshot_node_ids = set(
            self._safe_list_snapshot_node_ids(self.reloader.current_snapshot)
        )

        if self._dry_run:
            self.server = None
            return

        # Step 4: Deprecation warning + startup audit event when trust_requested=True
        if self.policy_engine.config.trust_requested:
            logger.warning(
                "DEPRECATED: --trust / CONNPY_MCP_TRUST enables permissive legacy preset and is earmarked for removal; use explicit --device-mode / --inventory-mode flags instead."
            )
            with contextlib.suppress(Exception):
                printer.warning(
                    "DEPRECATED: --trust mode is deprecated; prefer explicit 2-axis policy flags."
                )
            init_snap = self.reloader.current_snapshot
            try:
                self._emit_audit(
                    event_type="startup",
                    tool="startup",
                    decision="allowed",
                    reason="MCP server started with trust_requested=True (deprecated)",
                    snap=init_snap,
                    status="success",
                )
            except OSError:
                if self.policy_engine.config.audit_fail_closed:
                    raise

        # Step 4b: Trust-model startup logging for approval_mode='hybrid' & Axis B elicit_write_folders
        pol_cfg = self.policy_engine.config
        if pol_cfg.inventory_mode == "approval" and pol_cfg.approval_mode == "hybrid":
            logger.warning(
                "Interactive approval_mode='hybrid' active: security equals the connected "
                "MCP client session UI (accepting empty defaults {} or {'reason': ''} approves "
                "on binary clients and auto-accepting clients degrade out-of-band human separation, "
                "while closing dialogs may emit permanent 'decline'); clients lacking Form Mode "
                "elicitation fall back fail-closed to 'cli-signed' (the strict offline default)."
            )
        elif pol_cfg.approval_mode == "hybrid":
            logger.info(
                "approval_mode='hybrid' configured with inventory_mode=%r; interactive "
                "elicitation has no effect outside inventory_mode='approval'.",
                pol_cfg.inventory_mode,
            )

        if pol_cfg.elicit_write_folders:
            logger.warning(
                "Axis B elicit_write_folders=%r active: operates independently of "
                "approval_mode (approval_mode='cli-signed' does NOT protect Axis B device "
                "commands); security equals client UI human-in-the-loop (auto-accepting or "
                "prompt-injected clients could confirm), and clients lacking Form Mode "
                "elicitation fail closed to 'denied'.",
                list(pol_cfg.elicit_write_folders),
            )
            if pol_cfg.allowed_write_folders and pol_cfg.inventory_mode != "readonly":
                logger.warning(
                    "Cross-axis trust interaction: elicit_write_folders and "
                    "allowed_write_folders are both configured with inventory_mode=%r; "
                    "Axis A inventory mutations into allowed_write_folders can create or "
                    "clone entries pointing at hosts from elicit_write_folders unless "
                    "guarded by inventory_mode='readonly' or human-reviewed "
                    "approval_mode='cli-signed'.",
                    pol_cfg.inventory_mode,
                )

        if pol_cfg.elicit_timeout_seconds == 0:
            logger.warning(
                "elicit_timeout_seconds=0 disables server-side wait timeout ONLY for Axis B "
                "device-execution elicitation (Axis A proposals remain governed exclusively by "
                "proposal_ttl_seconds=%d); unbounded waits rely on MCP client/transport "
                "disconnect (CancelledError) to free stalled requests, and up to "
                "MAX_GLOBAL_CONCURRENT_ELICITATIONS (%d) stalled sessions can exhaust global "
                "interactive capacity; callers with ctx=None or non-weakref-able sessions "
                "share the per-loop fallback semaphore (MAX_CONCURRENT_ELICITATIONS=%d), so "
                "one parked fallback call blocks subsequent fallback calls.",
                pol_cfg.proposal_ttl_seconds,
                self.MAX_GLOBAL_CONCURRENT_ELICITATIONS,
                self.MAX_CONCURRENT_ELICITATIONS,
            )

        # Initialize MCP Server
        if MCPServer is not None:
            rs_security: Any = None
            if RequestStateSecurity is not None:
                try:
                    sig = inspect.signature(MCPServer)
                except (TypeError, ValueError):
                    sig = None
                if sig is not None and "request_state_security" in sig.parameters:
                    outer_rs_ttl = float(
                        max(
                            86400,
                            pol_cfg.elicit_timeout_seconds,
                            pol_cfg.proposal_ttl_seconds,
                        )
                    )
                    rs_security = RequestStateSecurity.ephemeral(ttl=outer_rs_ttl)
            if rs_security is not None:
                self.server = MCPServer("connpy", request_state_security=rs_security)
            else:
                self.server = MCPServer("connpy")
            if isinstance(getattr(self.server, "middleware", None), list):
                self.server.middleware.insert(0, self._request_state_audit_middleware)
            self._register_tools_with_template_cache()
        else:
            self.server = None

    @property
    def _proposal_hmac_key(self) -> bytes:
        if self.proposal_store is not None:
            return self.proposal_store.hmac_key
        return self._fallback_proposal_hmac_key

    @staticmethod
    def _tool_schema_exposes_ctx(tool_obj: Any) -> bool:
        """Return True if a registered FastMCP tool leaks `ctx` into its schema or model."""
        for attr_name in ("parameters", "inputSchema", "input_schema"):
            schema = getattr(tool_obj, attr_name, None)
            if isinstance(schema, dict):
                props = schema.get("properties")
                reqs = schema.get("required")
                if (isinstance(props, dict) and "ctx" in props) or (
                    isinstance(reqs, (list, tuple, set)) and "ctx" in reqs
                ):
                    return True
        fn_meta = getattr(tool_obj, "fn_metadata", None)
        arg_model = getattr(fn_meta, "arg_model", None)
        model_fields = getattr(arg_model, "model_fields", None)
        return isinstance(model_fields, dict) and "ctx" in model_fields

    def _register_tools(self):
        """Register MCP tools according to the startup-frozen 2-axis policy."""
        if not self.server:
            return

        def _register_ctx_tool(
            tool_name: str,
            with_ctx_fn: Any,
            without_ctx_fn: Any,
        ) -> None:
            with_ctx_fn.__name__ = tool_name
            without_ctx_fn.__name__ = tool_name
            if Context is Any:
                self.server.tool()(without_ctx_fn)
                return
            self.server.tool()(with_ctx_fn)
            tool_mgr = getattr(self.server, "_tool_manager", None)
            tools_map = getattr(tool_mgr, "_tools", None)
            if (
                isinstance(tools_map, dict)
                and tool_name in tools_map
                and self._tool_schema_exposes_ctx(tools_map[tool_name])
            ):
                if hasattr(self.server, "remove_tool"):
                    with contextlib.suppress(Exception):
                        self.server.remove_tool(tool_name)
                tools_map.pop(tool_name, None)
                self.server.tool()(without_ctx_fn)

        async def _exec_get_active_context(ctx: Any = None) -> dict:
            result = await asyncio.to_thread(self.get_active_context)
            if isinstance(result, dict):
                result["client_supports_elicitation"] = self._client_supports_elicitation(ctx)
            return result

        async def _ctx_get_active_context(ctx: Context | None = None) -> dict:
            """Get active context name, matching regex patterns, reload state, and policy info."""
            return await _exec_get_active_context(ctx=ctx)

        async def _noctx_get_active_context() -> dict:
            """Get active context name, matching regex patterns, reload state, and policy info."""
            return await _exec_get_active_context(ctx=None)

        async def _exec_add_node(
            unique_id: str,
            data: dict[str, Any] | None = None,
            is_folder: bool = False,
            host: str | None = None,
            port: StrictInt | StrictStr | None = None,
            protocol: str | None = None,
            user: str | None = None,
            password: str | list[str] | None = None,
            jumphost: str | None = None,
            options: str | None = None,
            logs: str | None = None,
            tags: dict[str, Any] | str | None = None,
            fallback: Any = None,
            ctx: Any = None,
        ) -> dict[str, Any]:
            raw_args = {
                "unique_id": unique_id,
                "data": data,
                "is_folder": is_folder,
                "host": host,
                "port": port,
                "protocol": protocol,
                "user": user,
                "password": password,
                "jumphost": jumphost,
                "options": options,
                "logs": logs,
                "tags": tags,
                "fallback": fallback,
            }
            if self._has_inbound_input_required_round2(ctx):
                merged_payload_r2: dict[str, Any] = {}
                with contextlib.suppress(Exception):
                    merged_payload_r2 = self._merge_mcp_node_fields(
                        data,
                        payload_label="data",
                        host=host,
                        port=port,
                        protocol=protocol,
                        user=user,
                        password=password,
                        jumphost=jumphost,
                        options=options,
                        logs=logs,
                        tags=tags,
                        fallback=fallback,
                    )
                    merged_payload_r2 = self._validate_and_normalize_node_payload(
                        merged_payload_r2
                    )
                return await self._resume_hybrid_elicitation_round2(
                    ctx=ctx,
                    tool_name="add_node",
                    target=unique_id,
                    payload=merged_payload_r2,
                    is_folder=is_folder,
                    raw_args=raw_args,
                )
            staged = await asyncio.to_thread(
                self.add_node,
                unique_id,
                data=data,
                is_folder=is_folder,
                host=host,
                port=port,
                protocol=protocol,
                user=user,
                password=password,
                jumphost=jumphost,
                options=options,
                logs=logs,
                tags=tags,
                fallback=fallback,
            )
            if not (
                isinstance(staged, dict)
                and staged.get("status") == "approval_required"
                and self.policy_engine.config.inventory_mode == "approval"
                and self.policy_engine.config.approval_mode == "hybrid"
            ):
                return staged
            merged_payload: dict[str, Any] = {}
            with contextlib.suppress(Exception):
                merged_payload = self._merge_mcp_node_fields(
                    data,
                    payload_label="data",
                    host=host,
                    port=port,
                    protocol=protocol,
                    user=user,
                    password=password,
                    jumphost=jumphost,
                    options=options,
                    logs=logs,
                    tags=tags,
                    fallback=fallback,
                )
                merged_payload = self._validate_and_normalize_node_payload(merged_payload)
            return await self._maybe_resolve_hybrid_elicitation(
                ctx=ctx,
                tool_name="add_node",
                staged_response=staged,
                target=unique_id,
                payload=merged_payload,
                is_folder=is_folder,
                raw_args=raw_args,
            )

        async def _ctx_add_node(
            unique_id: str,
            data: dict[str, Any] | None = None,
            is_folder: bool = False,
            host: str | None = None,
            port: StrictInt | StrictStr | None = None,
            protocol: str | None = None,
            user: str | None = None,
            password: str | list[str] | None = None,
            jumphost: str | None = None,
            options: str | None = None,
            logs: str | None = None,
            tags: dict[str, Any] | str | None = None,
            fallback: Any = None,
            ctx: Context | None = None,
        ) -> dict[str, Any]:
            """Add a new node or folder to the inventory under Axis A policy."""
            return await _exec_add_node(
                unique_id,
                data=data,
                is_folder=is_folder,
                host=host,
                port=port,
                protocol=protocol,
                user=user,
                password=password,
                jumphost=jumphost,
                options=options,
                logs=logs,
                tags=tags,
                fallback=fallback,
                ctx=ctx,
            )

        async def _noctx_add_node(
            unique_id: str,
            data: dict[str, Any] | None = None,
            is_folder: bool = False,
            host: str | None = None,
            port: StrictInt | StrictStr | None = None,
            protocol: str | None = None,
            user: str | None = None,
            password: str | list[str] | None = None,
            jumphost: str | None = None,
            options: str | None = None,
            logs: str | None = None,
            tags: dict[str, Any] | str | None = None,
            fallback: Any = None,
        ) -> dict[str, Any]:
            """Add a new node or folder to the inventory under Axis A policy."""
            return await _exec_add_node(
                unique_id,
                data=data,
                is_folder=is_folder,
                host=host,
                port=port,
                protocol=protocol,
                user=user,
                password=password,
                jumphost=jumphost,
                options=options,
                logs=logs,
                tags=tags,
                fallback=fallback,
                ctx=None,
            )

        async def _exec_update_node(
            unique_id: str,
            updates: dict[str, Any] | None = None,
            host: str | None = None,
            port: StrictInt | StrictStr | None = None,
            protocol: str | None = None,
            user: str | None = None,
            password: str | list[str] | None = None,
            jumphost: str | None = None,
            options: str | None = None,
            logs: str | None = None,
            tags: dict[str, Any] | str | None = None,
            fallback: Any = None,
            ctx: Any = None,
        ) -> dict[str, Any]:
            raw_args = {
                "unique_id": unique_id,
                "updates": updates,
                "host": host,
                "port": port,
                "protocol": protocol,
                "user": user,
                "password": password,
                "jumphost": jumphost,
                "options": options,
                "logs": logs,
                "tags": tags,
                "fallback": fallback,
            }
            if self._has_inbound_input_required_round2(ctx):
                merged_updates_r2: dict[str, Any] = {}
                with contextlib.suppress(Exception):
                    merged_updates_r2 = self._merge_mcp_node_fields(
                        updates,
                        payload_label="updates",
                        host=host,
                        port=port,
                        protocol=protocol,
                        user=user,
                        password=password,
                        jumphost=jumphost,
                        options=options,
                        logs=logs,
                        tags=tags,
                        fallback=fallback,
                    )
                    merged_updates_r2 = self._validate_and_normalize_node_payload(
                        merged_updates_r2
                    )
                return await self._resume_hybrid_elicitation_round2(
                    ctx=ctx,
                    tool_name="update_node",
                    target=unique_id,
                    payload=merged_updates_r2,
                    raw_args=raw_args,
                )
            staged = await asyncio.to_thread(
                self.update_node,
                unique_id,
                updates=updates,
                host=host,
                port=port,
                protocol=protocol,
                user=user,
                password=password,
                jumphost=jumphost,
                options=options,
                logs=logs,
                tags=tags,
                fallback=fallback,
            )
            if not (
                isinstance(staged, dict)
                and staged.get("status") == "approval_required"
                and self.policy_engine.config.inventory_mode == "approval"
                and self.policy_engine.config.approval_mode == "hybrid"
            ):
                return staged
            merged_updates: dict[str, Any] = {}
            with contextlib.suppress(Exception):
                merged_updates = self._merge_mcp_node_fields(
                    updates,
                    payload_label="updates",
                    host=host,
                    port=port,
                    protocol=protocol,
                    user=user,
                    password=password,
                    jumphost=jumphost,
                    options=options,
                    logs=logs,
                    tags=tags,
                    fallback=fallback,
                )
                merged_updates = self._validate_and_normalize_node_payload(merged_updates)
            return await self._maybe_resolve_hybrid_elicitation(
                ctx=ctx,
                tool_name="update_node",
                staged_response=staged,
                target=unique_id,
                payload=merged_updates,
                raw_args=raw_args,
            )

        async def _ctx_update_node(
            unique_id: str,
            updates: dict[str, Any] | None = None,
            host: str | None = None,
            port: StrictInt | StrictStr | None = None,
            protocol: str | None = None,
            user: str | None = None,
            password: str | list[str] | None = None,
            jumphost: str | None = None,
            options: str | None = None,
            logs: str | None = None,
            tags: dict[str, Any] | str | None = None,
            fallback: Any = None,
            ctx: Context | None = None,
        ) -> dict[str, Any]:
            """Update an existing node configuration under Axis A policy."""
            return await _exec_update_node(
                unique_id,
                updates=updates,
                host=host,
                port=port,
                protocol=protocol,
                user=user,
                password=password,
                jumphost=jumphost,
                options=options,
                logs=logs,
                tags=tags,
                fallback=fallback,
                ctx=ctx,
            )

        async def _noctx_update_node(
            unique_id: str,
            updates: dict[str, Any] | None = None,
            host: str | None = None,
            port: StrictInt | StrictStr | None = None,
            protocol: str | None = None,
            user: str | None = None,
            password: str | list[str] | None = None,
            jumphost: str | None = None,
            options: str | None = None,
            logs: str | None = None,
            tags: dict[str, Any] | str | None = None,
            fallback: Any = None,
        ) -> dict[str, Any]:
            """Update an existing node configuration under Axis A policy."""
            return await _exec_update_node(
                unique_id,
                updates=updates,
                host=host,
                port=port,
                protocol=protocol,
                user=user,
                password=password,
                jumphost=jumphost,
                options=options,
                logs=logs,
                tags=tags,
                fallback=fallback,
                ctx=None,
            )

        async def _exec_clone_node(
            source_node: str,
            new_unique_id: str,
            host: str = "",
            port: str = "",
            protocol: str = "",
            jumphost: str = "",
            options: str = "",
            logs: str = "",
            tags: dict[str, Any] | str | None = None,
            copy_secrets: bool = True,
            ctx: Any = None,
        ) -> dict[str, Any]:
            raw_args = {
                "source_node": source_node,
                "new_unique_id": new_unique_id,
                "host": host,
                "port": port,
                "protocol": protocol,
                "jumphost": jumphost,
                "options": options,
                "logs": logs,
                "tags": tags,
                "copy_secrets": copy_secrets,
            }
            if self._has_inbound_input_required_round2(ctx):
                raw_overrides_r2: dict[str, Any] = {}
                for k, v in (
                    ("host", host),
                    ("port", port),
                    ("protocol", protocol),
                    ("jumphost", jumphost),
                    ("options", options),
                    ("logs", logs),
                ):
                    if v not in ("", None):
                        raw_overrides_r2[k] = v
                if tags not in ("", None):
                    raw_overrides_r2["tags"] = tags
                with contextlib.suppress(Exception):
                    raw_overrides_r2 = self._validate_and_normalize_node_payload(
                        raw_overrides_r2
                    )
                return await self._resume_hybrid_elicitation_round2(
                    ctx=ctx,
                    tool_name="clone_node",
                    target=new_unique_id,
                    payload=raw_overrides_r2,
                    source_node=source_node,
                    raw_args=raw_args,
                )
            staged = await asyncio.to_thread(
                self.clone_node,
                source_node,
                new_unique_id,
                host=host,
                port=port,
                protocol=protocol,
                jumphost=jumphost,
                options=options,
                logs=logs,
                tags=tags,
                copy_secrets=copy_secrets,
            )
            if not (
                isinstance(staged, dict)
                and staged.get("status") == "approval_required"
                and self.policy_engine.config.inventory_mode == "approval"
                and self.policy_engine.config.approval_mode == "hybrid"
            ):
                return staged
            raw_overrides: dict[str, Any] = {}
            for k, v in (
                ("host", host),
                ("port", port),
                ("protocol", protocol),
                ("jumphost", jumphost),
                ("options", options),
                ("logs", logs),
            ):
                if v not in ("", None):
                    raw_overrides[k] = v
            if tags not in ("", None):
                raw_overrides["tags"] = tags
            with contextlib.suppress(Exception):
                raw_overrides = self._validate_and_normalize_node_payload(raw_overrides)
            return await self._maybe_resolve_hybrid_elicitation(
                ctx=ctx,
                tool_name="clone_node",
                staged_response=staged,
                target=new_unique_id,
                payload=raw_overrides,
                source_node=source_node,
                raw_args=raw_args,
            )

        async def _ctx_clone_node(
            source_node: str,
            new_unique_id: str,
            host: str = "",
            port: str = "",
            protocol: str = "",
            jumphost: str = "",
            options: str = "",
            logs: str = "",
            tags: dict[str, Any] | str | None = None,
            copy_secrets: bool = True,
            ctx: Context | None = None,
        ) -> dict[str, Any]:
            """Secret-blind clone of an existing node under Axis A credential-redirection & protocol rules."""
            return await _exec_clone_node(
                source_node,
                new_unique_id,
                host=host,
                port=port,
                protocol=protocol,
                jumphost=jumphost,
                options=options,
                logs=logs,
                tags=tags,
                copy_secrets=copy_secrets,
                ctx=ctx,
            )

        async def _noctx_clone_node(
            source_node: str,
            new_unique_id: str,
            host: str = "",
            port: str = "",
            protocol: str = "",
            jumphost: str = "",
            options: str = "",
            logs: str = "",
            tags: dict[str, Any] | str | None = None,
            copy_secrets: bool = True,
        ) -> dict[str, Any]:
            """Secret-blind clone of an existing node under Axis A credential-redirection & protocol rules."""
            return await _exec_clone_node(
                source_node,
                new_unique_id,
                host=host,
                port=port,
                protocol=protocol,
                jumphost=jumphost,
                options=options,
                logs=logs,
                tags=tags,
                copy_secrets=copy_secrets,
                ctx=None,
            )

        async def _exec_delete_node(
            unique_id: str,
            is_folder: bool = False,
            ctx: Any = None,
        ) -> dict:
            raw_args = {"unique_id": unique_id, "is_folder": is_folder}
            if self._has_inbound_input_required_round2(ctx):
                return await self._resume_hybrid_elicitation_round2(
                    ctx=ctx,
                    tool_name="delete_node",
                    target=unique_id,
                    is_folder=is_folder,
                    raw_args=raw_args,
                )
            staged = await asyncio.to_thread(
                self.delete_node,
                unique_id,
                is_folder=is_folder,
            )
            if not (
                isinstance(staged, dict)
                and staged.get("status") == "approval_required"
                and self.policy_engine.config.inventory_mode == "approval"
                and self.policy_engine.config.approval_mode == "hybrid"
            ):
                return staged
            return await self._maybe_resolve_hybrid_elicitation(
                ctx=ctx,
                tool_name="delete_node",
                staged_response=staged,
                target=unique_id,
                is_folder=is_folder,
                raw_args=raw_args,
            )

        async def _ctx_delete_node(
            unique_id: str,
            is_folder: bool = False,
            ctx: Context | None = None,
        ) -> dict:
            """Delete a node or folder from the inventory under Axis A policy."""
            return await _exec_delete_node(unique_id, is_folder=is_folder, ctx=ctx)

        async def _noctx_delete_node(
            unique_id: str,
            is_folder: bool = False,
        ) -> dict:
            """Delete a node or folder from the inventory under Axis A policy."""
            return await _exec_delete_node(unique_id, is_folder=is_folder, ctx=None)

        async def _exec_run_commands(
            nodes_filter: str,
            commands: list[str] | str,
            parallel: bool = True,
            timeout: int = 30,
            confirm: bool = False,
            ctx: Any = None,
        ) -> dict:
            if type(confirm) is not bool:
                return self._execution_envelope(
                    status="error",
                    results=[],
                    snap=self._ensure_fresh_inventory(),
                    extra={"error": "Parameter 'confirm' must be a strict bool"},
                )
            raw_args = {
                "nodes_filter": nodes_filter,
                "commands": commands,
                "parallel": parallel,
                "timeout": timeout,
                "confirm": confirm,
            }
            if (
                not self.policy_engine.config.elicit_write_folders
                and not self._has_inbound_input_required_round2(ctx)
            ):
                return await asyncio.to_thread(
                    self.run_commands,
                    nodes_filter,
                    commands,
                    parallel=parallel,
                    timeout=timeout,
                    confirm=confirm,
                )
            return await self._authorize_and_elicit_device_execution(
                ctx=ctx,
                tool_name="run_commands",
                nodes_filter=nodes_filter,
                commands=commands,
                parallel=parallel,
                timeout=timeout,
                confirm=confirm,
                raw_args=raw_args,
            )

        async def _ctx_run_commands(
            nodes_filter: str,
            commands: list[str] | str,
            parallel: bool = True,
            timeout: int = 30,
            confirm: bool = False,
            ctx: Context | None = None,
        ) -> dict:
            """Execute commands on policy-authorized targets under per-host locking."""
            return await _exec_run_commands(
                nodes_filter,
                commands,
                parallel=parallel,
                timeout=timeout,
                confirm=confirm,
                ctx=ctx,
            )

        async def _noctx_run_commands(
            nodes_filter: str,
            commands: list[str] | str,
            parallel: bool = True,
            timeout: int = 30,
            confirm: bool = False,
        ) -> dict:
            """Execute commands on policy-authorized targets under per-host locking."""
            return await _exec_run_commands(
                nodes_filter,
                commands,
                parallel=parallel,
                timeout=timeout,
                confirm=confirm,
                ctx=None,
            )

        async def _exec_test_commands(
            nodes_filter: str,
            commands: list[str] | str,
            expected: list[str] | str = "",
            parallel: bool = True,
            timeout: int = 30,
            confirm: bool = False,
            ctx: Any = None,
        ) -> dict:
            if type(confirm) is not bool:
                return self._execution_envelope(
                    status="error",
                    results=[],
                    snap=self._ensure_fresh_inventory(),
                    extra={"error": "Parameter 'confirm' must be a strict bool"},
                )
            raw_args = {
                "nodes_filter": nodes_filter,
                "commands": commands,
                "expected": expected,
                "parallel": parallel,
                "timeout": timeout,
                "confirm": confirm,
            }
            if (
                not self.policy_engine.config.elicit_write_folders
                and not self._has_inbound_input_required_round2(ctx)
            ):
                return await asyncio.to_thread(
                    self.test_commands,
                    nodes_filter,
                    commands,
                    expected=expected,
                    parallel=parallel,
                    timeout=timeout,
                    confirm=confirm,
                )
            return await self._authorize_and_elicit_device_execution(
                ctx=ctx,
                tool_name="test_commands",
                nodes_filter=nodes_filter,
                commands=commands,
                expected=expected,
                parallel=parallel,
                timeout=timeout,
                confirm=confirm,
                raw_args=raw_args,
            )

        async def _ctx_test_commands(
            nodes_filter: str,
            commands: list[str] | str,
            expected: list[str] | str = "",
            parallel: bool = True,
            timeout: int = 30,
            confirm: bool = False,
            ctx: Context | None = None,
        ) -> dict:
            """Execute commands and assert expected patterns on policy-authorized targets."""
            return await _exec_test_commands(
                nodes_filter,
                commands,
                expected=expected,
                parallel=parallel,
                timeout=timeout,
                confirm=confirm,
                ctx=ctx,
            )

        async def _noctx_test_commands(
            nodes_filter: str,
            commands: list[str] | str,
            expected: list[str] | str = "",
            parallel: bool = True,
            timeout: int = 30,
            confirm: bool = False,
        ) -> dict:
            """Execute commands and assert expected patterns on policy-authorized targets."""
            return await _exec_test_commands(
                nodes_filter,
                commands,
                expected=expected,
                parallel=parallel,
                timeout=timeout,
                confirm=confirm,
                ctx=None,
            )

        async def _exec_run_playbook(
            playbook_yaml: str,
            *,
            timeout: int = 30,
            ctx: Any = None,
        ) -> dict:
            raw_args = {"playbook_yaml": playbook_yaml, "timeout": timeout}
            if (
                not self.policy_engine.config.elicit_write_folders
                and not self._has_inbound_input_required_round2(ctx)
            ):
                return await asyncio.to_thread(
                    self.run_playbook,
                    playbook_yaml,
                    timeout=timeout,
                )
            return await self._authorize_and_elicit_device_execution(
                ctx=ctx,
                tool_name="run_playbook",
                playbook_yaml=playbook_yaml,
                timeout=timeout,
                raw_args=raw_args,
            )

        async def _ctx_run_playbook(
            playbook_yaml: str,
            *,
            timeout: int = 30,
            ctx: Context | None = None,
        ) -> dict:
            """Validate, atomically pre-authorize, lock, and execute a YAML playbook without disk writes."""
            return await _exec_run_playbook(playbook_yaml, timeout=timeout, ctx=ctx)

        async def _noctx_run_playbook(
            playbook_yaml: str,
            *,
            timeout: int = 30,
        ) -> dict:
            """Validate, atomically pre-authorize, lock, and execute a YAML playbook without disk writes."""
            return await _exec_run_playbook(playbook_yaml, timeout=timeout, ctx=None)

        pol = self.policy_engine.config

        # Level 1 Tools (Read-Only)
        self.server.tool()(self.list_nodes)
        self.server.tool()(self.list_folders)
        self.server.tool()(self.get_node_info)
        if not pol.has_folder_scope:
            self.server.tool()(self.list_profiles)
        _register_ctx_tool(
            "get_active_context",
            _ctx_get_active_context,
            _noctx_get_active_context,
        )
        self.server.tool()(self.search_nodes)
        if not pol.hide_write_tools:
            self.server.tool()(self.reload_inventory)
        self.server.tool()(self.explain_policy)

        # Level 2 Tools (Execution, Testing, Playbooks, Output Cache)
        _register_ctx_tool("run_commands", _ctx_run_commands, _noctx_run_commands)
        _register_ctx_tool("test_commands", _ctx_test_commands, _noctx_test_commands)
        if not pol.hide_write_tools:
            self.server.tool()(self.validate_playbook)
            _register_ctx_tool("run_playbook", _ctx_run_playbook, _noctx_run_playbook)
        self.server.tool()(self.query_output)
        self.server.tool()(self.diff_outputs)

        # Level 2 SFTP Tools (Axis B: 5 L0_READONLY, 4 L1_CONFIGURE, 1 L2_DESTRUCTIVE)
        async def _ctx_sftp_download(
            node: str,
            remote_path: str,
            staging_relative_path: str = "",
            overwrite: bool = False,
            ctx: Context | None = None,
        ) -> dict:
            """Download a remote file via SFTP into the opt-in local staging sandbox."""
            return await self.sftp_download(
                node,
                remote_path,
                staging_relative_path=staging_relative_path,
                overwrite=overwrite,
                ctx=ctx,
            )

        async def _noctx_sftp_download(
            node: str,
            remote_path: str,
            staging_relative_path: str = "",
            overwrite: bool = False,
        ) -> dict:
            """Download a remote file via SFTP into the opt-in local staging sandbox."""
            return await self.sftp_download(
                node,
                remote_path,
                staging_relative_path=staging_relative_path,
                overwrite=overwrite,
                ctx=None,
            )

        async def _ctx_sftp_write_file(
            node: str,
            path: str,
            content: str,
            collision_mode: str = "FAIL_IF_EXISTS",
            mode: str = "",
            allow_redacted_placeholders: bool = False,
            ctx: Context | None = None,
        ) -> dict:
            """Write a UTF-8 text file to a remote node via SFTP under Axis B policy."""
            return await self.sftp_write_file(
                node,
                path,
                content,
                collision_mode=collision_mode,
                mode=mode,
                allow_redacted_placeholders=allow_redacted_placeholders,
                ctx=ctx,
            )

        async def _noctx_sftp_write_file(
            node: str,
            path: str,
            content: str,
            collision_mode: str = "FAIL_IF_EXISTS",
            mode: str = "",
            allow_redacted_placeholders: bool = False,
        ) -> dict:
            """Write a UTF-8 text file to a remote node via SFTP under Axis B policy."""
            return await self.sftp_write_file(
                node,
                path,
                content,
                collision_mode=collision_mode,
                mode=mode,
                allow_redacted_placeholders=allow_redacted_placeholders,
                ctx=None,
            )

        async def _ctx_sftp_upload(
            node: str,
            staging_relative_path: str,
            remote_path: str,
            collision_mode: str = "FAIL_IF_EXISTS",
            mode: str = "",
            ctx: Context | None = None,
        ) -> dict:
            """Upload a file from the opt-in staging sandbox to a remote node via SFTP."""
            return await self.sftp_upload(
                node,
                staging_relative_path,
                remote_path,
                collision_mode=collision_mode,
                mode=mode,
                ctx=ctx,
            )

        async def _noctx_sftp_upload(
            node: str,
            staging_relative_path: str,
            remote_path: str,
            collision_mode: str = "FAIL_IF_EXISTS",
            mode: str = "",
        ) -> dict:
            """Upload a file from the opt-in staging sandbox to a remote node via SFTP."""
            return await self.sftp_upload(
                node,
                staging_relative_path,
                remote_path,
                collision_mode=collision_mode,
                mode=mode,
                ctx=None,
            )

        async def _ctx_sftp_mkdir(
            node: str,
            path: str,
            parents: bool = False,
            mode: str = "",
            ctx: Context | None = None,
        ) -> dict:
            """Create a remote directory via SFTP under Axis B policy."""
            return await self.sftp_mkdir(
                node,
                path,
                parents=parents,
                mode=mode,
                ctx=ctx,
            )

        async def _noctx_sftp_mkdir(
            node: str,
            path: str,
            parents: bool = False,
            mode: str = "",
        ) -> dict:
            """Create a remote directory via SFTP under Axis B policy."""
            return await self.sftp_mkdir(
                node,
                path,
                parents=parents,
                mode=mode,
                ctx=None,
            )

        async def _ctx_sftp_rename(
            node: str,
            old_path: str,
            new_path: str,
            overwrite: bool = False,
            ctx: Context | None = None,
        ) -> dict:
            """Rename or move a remote file or directory via SFTP under Axis B policy."""
            return await self.sftp_rename(
                node,
                old_path,
                new_path,
                overwrite=overwrite,
                ctx=ctx,
            )

        async def _noctx_sftp_rename(
            node: str,
            old_path: str,
            new_path: str,
            overwrite: bool = False,
        ) -> dict:
            """Rename or move a remote file or directory via SFTP under Axis B policy."""
            return await self.sftp_rename(
                node,
                old_path,
                new_path,
                overwrite=overwrite,
                ctx=None,
            )

        async def _ctx_sftp_remove(
            node: str,
            path: str,
            recursive: bool = False,
            ctx: Context | None = None,
        ) -> dict:
            """Remove a remote file, symlink, or directory via SFTP (L2_DESTRUCTIVE)."""
            return await self.sftp_remove(
                node,
                path,
                recursive=recursive,
                ctx=ctx,
            )

        async def _noctx_sftp_remove(
            node: str,
            path: str,
            recursive: bool = False,
        ) -> dict:
            """Remove a remote file, symlink, or directory via SFTP (L2_DESTRUCTIVE)."""
            return await self.sftp_remove(
                node,
                path,
                recursive=recursive,
                ctx=None,
            )

        self.server.tool()(self.sftp_list_dir)
        self.server.tool()(self.sftp_stat)
        self.server.tool()(self.sftp_search)
        self.server.tool()(self.sftp_read_file)
        if not pol.hide_write_tools:
            _register_ctx_tool("sftp_download", _ctx_sftp_download, _noctx_sftp_download)
            _register_ctx_tool("sftp_write_file", _ctx_sftp_write_file, _noctx_sftp_write_file)
            _register_ctx_tool("sftp_upload", _ctx_sftp_upload, _noctx_sftp_upload)
            _register_ctx_tool("sftp_mkdir", _ctx_sftp_mkdir, _noctx_sftp_mkdir)
            _register_ctx_tool("sftp_rename", _ctx_sftp_rename, _noctx_sftp_rename)
            _register_ctx_tool("sftp_remove", _ctx_sftp_remove, _noctx_sftp_remove)

        # Level 3 Tools (CRUD - Conditionally registered per inventory_mode; NEVER register approve/reject)
        if not pol.hide_write_tools and pol.inventory_mode in ("readwrite", "approval"):
            _register_ctx_tool("add_node", _ctx_add_node, _noctx_add_node)
            _register_ctx_tool("update_node", _ctx_update_node, _noctx_update_node)
            _register_ctx_tool("clone_node", _ctx_clone_node, _noctx_clone_node)
            if pol.allow_inventory_delete:
                _register_ctx_tool("delete_node", _ctx_delete_node, _noctx_delete_node)
        if not pol.hide_write_tools and pol.inventory_mode == "approval":
            self.server.tool()(self.list_proposals)
            self.server.tool()(self.get_proposal)

        # Prevent Pydantic ValidationError from reflecting secret input values.
        tool_mgr = getattr(self.server, "_tool_manager", None)
        tools_map = getattr(tool_mgr, "_tools", None)
        if isinstance(tools_map, dict):
            for tool in tools_map.values():
                self._apply_hide_input_in_errors(tool)

    @staticmethod
    def _apply_hide_input_in_errors(tool: Any) -> None:
        """Apply ConfigDict(hide_input_in_errors=True) and rebuild arg_model once."""
        fn_meta = getattr(tool, "fn_metadata", None)
        arg_model = getattr(fn_meta, "arg_model", None)
        if (
            arg_model is not None
            and hasattr(arg_model, "model_config")
            and hasattr(arg_model, "model_rebuild")
        ):
            cfg_copy = dict(arg_model.model_config)
            if cfg_copy.get("hide_input_in_errors") is not True:
                cfg_copy["hide_input_in_errors"] = True
                arg_model.model_config = ConfigDict(**cfg_copy)
                arg_model.model_rebuild(force=True)

    def _register_tools_with_template_cache(self) -> None:
        """Register MCP tools, reusing rebuilt Pydantic Tool templates across instances."""
        spec = _get_mcp_tool_cache_spec()
        tool_mgr = getattr(self.server, "_tool_manager", None)
        tools_map = getattr(tool_mgr, "_tools", None)
        if (
            spec is None
            or not isinstance(tools_map, dict)
            or type(self.server) is not MCPServer
            or type(tool_mgr) is not spec["tool_mgr_cls"]
            or spec["tool_mgr_cls"].add_tool is not spec["orig_add_tool"]
            or spec["tool_cls"].from_function is not spec["orig_from_function"]
            or MCPServer.tool is not spec["orig_server_tool"]
            or MCPServer.add_tool is not spec["orig_server_add_tool"]
            or ConfigDict is not spec["orig_config_dict"]
            or ConnpyMCPServer._tool_schema_exposes_ctx is not spec["orig_exposes_ctx"]
            or self._tool_schema_exposes_ctx is not spec["orig_exposes_ctx"]
        ):
            self._register_tools()
            return

        orig_add_tool = spec["orig_add_tool"]

        def _cached_add_tool(
            fn: Any,
            name: str | None = None,
            title: str | None = None,
            description: str | None = None,
            annotations: Any = None,
            icons: Any = None,
            meta: dict[str, Any] | None = None,
            structured_output: bool | None = None,
        ) -> Any:
            code_obj = getattr(fn, "__code__", None)
            if (
                title is not None
                or description is not None
                or annotations is not None
                or icons is not None
                or meta is not None
                or not isinstance(code_obj, _PYTHON_CODE_TYPE)
            ):
                return orig_add_tool(
                    tool_mgr,
                    fn,
                    name=name,
                    title=title,
                    description=description,
                    annotations=annotations,
                    icons=icons,
                    meta=meta,
                    structured_output=structured_output,
                )
            func_name = name or getattr(fn, "__name__", "")
            nparams = getattr(code_obj, "co_argcount", 0) + getattr(code_obj, "co_kwonlyargcount", 0)
            has_ctx_param = "ctx" in getattr(code_obj, "co_varnames", ())[:nparams]
            cache_key = (func_name, has_ctx_param, code_obj, id(Context), structured_output)
            with _MCP_TOOL_TEMPLATE_LOCK:
                tmpl = _MCP_TOOL_TEMPLATE_CACHE.get(cache_key)
            if tmpl is not None:
                existing = tools_map.get(tmpl.name)
                if existing is not None:
                    return existing
                cloned = tmpl.model_copy(
                    update={"fn": fn, "parameters": deepcopy(tmpl.parameters)}
                )
                tools_map[cloned.name] = cloned
                return cloned

            built = orig_add_tool(
                tool_mgr,
                fn,
                name=name,
                title=title,
                description=description,
                annotations=annotations,
                icons=icons,
                meta=meta,
                structured_output=structured_output,
            )
            if built is not None and getattr(built, "fn", None) is fn:
                self._apply_hide_input_in_errors(built)
                _ = built.output_schema
                template = built.model_copy(
                    update={
                        "fn": _cache_placeholder_tool_fn,
                        "parameters": deepcopy(built.parameters),
                    }
                )
                with _MCP_TOOL_TEMPLATE_LOCK:
                    _MCP_TOOL_TEMPLATE_CACHE.setdefault(cache_key, template)
            return built

        tool_mgr.add_tool = _cached_add_tool
        try:
            self._register_tools()
        finally:
            if getattr(tool_mgr, "__dict__", None) is not None:
                tool_mgr.__dict__.pop("add_tool", None)

    # -------------------------------------------------------------------------
    # Snapshot Lifecycle, Lock-Free Fingerprinting & Health
    # -------------------------------------------------------------------------

    def close(self) -> None:
        """Close pooled SFTP sessions, background reaper, pending states, and output cache cleanly."""
        pending_lock = getattr(self, "_pending_input_required_lock", None)
        if pending_lock is not None:
            with pending_lock:
                pending_map = getattr(self, "_pending_input_required", None)
                if pending_map is not None:
                    pending_map.clear()
                consumed_map = getattr(self, "_consumed_input_required_nonces", None)
                if consumed_map is not None:
                    consumed_map.clear()
        finalizer = getattr(self, "_sftp_pool_finalizer", None)
        if finalizer is not None and getattr(finalizer, "alive", False):
            with contextlib.suppress(Exception):
                finalizer()
        else:
            pool = getattr(self, "_sftp_pool", None)
            if pool is not None:
                with contextlib.suppress(Exception):
                    pool.close_all()
        cache = getattr(self, "output_cache", None)
        if cache is not None and callable(getattr(cache, "close", None)):
            with contextlib.suppress(Exception):
                cache.close()

    def _safe_list_snapshot_node_ids(self, snap: InventorySnapshot) -> list[str]:
        cfg = getattr(snap, "config", None)
        if cfg is not None and not _is_mock_obj(cfg):
            with _mutation_lock_for(cfg), contextlib.suppress(Exception):
                if callable(getattr(cfg, "_getallnodes_unlocked", None)):
                    return list(cfg._getallnodes_unlocked())
                if callable(getattr(cfg, "_getallnodes", None)):
                    return list(cfg._getallnodes())
        svcs = getattr(snap, "services", None)
        nodes_svc = getattr(svcs, "nodes", None) if svcs is not None else None
        if nodes_svc is not None:
            with contextlib.suppress(Exception):
                return list(nodes_svc.list_nodes() or ())
        return []

    def _get_sftp_backend(
        self,
        snap: InventorySnapshot,
        *,
        auth_scope: tuple[str, str] = ("local", ""),
    ) -> Any:
        svcs = snap.services
        if svcs is not None:
            if getattr(svcs, "mode", "local") == "remote":
                return svcs.sftp
            injected = getattr(svcs, "_sftp", None)
            if injected is not None:
                return injected
            if not isinstance(svcs, ServiceProvider) and hasattr(svcs, "sftp"):
                return svcs.sftp

        with self._sftp_scopes_lock:
            self._known_sftp_auth_scopes.add(auth_scope)
        return SftpService(
            snap.config,
            pool=self._sftp_pool,
            owns_pool=False,
            auth_scope=auth_scope,
            auth_tracker=getattr(svcs, "auth_tracker", None) if svcs is not None else None,
        )

    def _on_snapshot_published(self, new_snap: InventorySnapshot) -> None:
        self.config = new_snap.config
        self.services = new_snap.services
        with self._inv_hash_lock:
            self._inv_hash_cache = None

        pool = getattr(self, "_sftp_pool", None)
        if pool is None:
            return
        new_nids = set(self._safe_list_snapshot_node_ids(new_snap))
        with self._sftp_scopes_lock:
            removed_nids = self._known_snapshot_node_ids - new_nids
            self._known_snapshot_node_ids = new_nids
            scopes = list(self._known_sftp_auth_scopes)

        if not new_nids and removed_nids:
            with contextlib.suppress(Exception):
                pool.evict_all()
        elif removed_nids:
            for nid in removed_nids:
                for scope in scopes:
                    with contextlib.suppress(Exception):
                        pool.evict_key((scope, nid))

    def _ensure_fresh_inventory(
        self,
        *,
        force: bool = False,
        allow_busy_fallback: bool = True,
        bypass_throttle: bool = False,
    ) -> InventorySnapshot:
        return self.reloader.ensure_fresh(
            force=force,
            allow_busy_fallback=allow_busy_fallback,
            bypass_throttle=bypass_throttle,
        )

    def _compute_memory_inventory_hash(self, cfg: Any = None) -> tuple[str, str]:
        """Compute in-memory canonical SHA-256 strictly outside _inv_hash_lock."""
        target_cfg = cfg if cfg is not None else self.config
        from .services.profile_service import ProfileService, _sanitize_public_tags

        nodes_payload: list[dict[str, Any]] = []
        folders_payload: list[str] = []
        profiles_payload: dict[str, Any] = {}

        if target_cfg is not None:
            with _mutation_lock_for(target_cfg):
                with contextlib.suppress(Exception):
                    if callable(getattr(target_cfg, "_getallfolders_unlocked", None)):
                        raw_folders = target_cfg._getallfolders_unlocked()
                    elif callable(getattr(target_cfg, "_getallfolders", None)):
                        raw_folders = target_cfg._getallfolders()
                    else:
                        raw_folders = []
                    if isinstance(raw_folders, list):
                        folders_payload = sorted(str(f) for f in raw_folders)

                prof_svc = ProfileService(target_cfg)
                raw_profiles = getattr(target_cfg, "profiles", None)
                profiles_snap = deepcopy(raw_profiles) if isinstance(raw_profiles, dict) else {}

                with contextlib.suppress(Exception):
                    if callable(getattr(target_cfg, "_getallnodes_unlocked", None)):
                        raw_nodes = target_cfg._getallnodes_unlocked()
                    elif callable(getattr(target_cfg, "_getallnodes", None)):
                        raw_nodes = target_cfg._getallnodes()
                    else:
                        raw_nodes = []
                    if isinstance(raw_nodes, list):
                        for nid in sorted(str(n) for n in raw_nodes):
                            details = None
                            with contextlib.suppress(Exception):
                                if callable(getattr(target_cfg, "getitem_unlocked", None)):
                                    details = target_cfg.getitem_unlocked(nid, extract=False)
                                else:
                                    details = target_cfg.getitem(nid, extract=False)
                            if isinstance(details, dict):
                                meta = prof_svc.resolve_node_metadata(
                                    details, _profiles_snapshot=profiles_snap
                                )
                                nodes_payload.append({"node": nid, **meta})
                            else:
                                nodes_payload.append({"node": nid})

                for pname in sorted(profiles_snap.keys()):
                    pval = profiles_snap[pname]
                    if not isinstance(pval, dict):
                        continue
                    pub_prof: dict[str, Any] = {}
                    for pk in ("host", "port", "protocol", "user", "jumphost"):
                        if pk in pval:
                            pub_prof[pk] = pval[pk]
                    if "tags" in pval:
                        raw_t = pval["tags"]
                        pub_prof["tags"] = (
                            {}
                            if raw_t in ("", None)
                            else _sanitize_public_tags(raw_t, depth=0)
                        )
                    profiles_payload[str(pname)] = pub_prof

        canonical = json.dumps(
            {
                "nodes": nodes_payload,
                "folders": folders_payload,
                "profiles": profiles_payload,
            },
            sort_keys=True,
            separators=(",", ":"),
            default=str,
        ).encode("utf-8", errors="replace")
        return f"mem:sha256:{hashlib.sha256(canonical).hexdigest()}", "memory"

    def _get_inventory_hash(self) -> tuple[str, str]:
        """Compute thread-safe TOCTOU-free inventory fingerprint without Level 2b->2a lock inversion."""
        cfg = self.config
        cfg_file = getattr(cfg, "file", None)
        if isinstance(cfg_file, str) and cfg_file and os.path.exists(cfg_file):
            try:
                fd = os.open(cfg_file, os.O_RDONLY)
                fd_owned = True
                try:
                    st = os.fstat(fd)
                    stat_key = (int(st.st_ino), int(st.st_mtime_ns), int(st.st_size))
                    with self._inv_hash_lock:
                        if self._inv_hash_cache is not None and self._inv_hash_cache[0] == stat_key:
                            return self._inv_hash_cache[1], "file"
                    fd_owned = False
                    with os.fdopen(fd, "rb") as fp:
                        digest = hashlib.sha256(fp.read()).hexdigest()
                    inv_hash = f"file:sha256:{digest}"
                    with self._inv_hash_lock:
                        self._inv_hash_cache = (stat_key, inv_hash)
                    return inv_hash, "file"
                finally:
                    if fd_owned:
                        with contextlib.suppress(OSError):
                            os.close(fd)
            except OSError:
                pass
        return self._compute_memory_inventory_hash(cfg)

    def get_health_status(self) -> dict[str, Any]:
        """Return server health, snapshot revision/staleness, audit, cache, and policy status."""
        snap = self.reloader.current_snapshot
        inv_loaded = snap.config is not None
        store_available = self.proposal_store is not None
        pending_proposals = 0
        if self.proposal_store is not None:
            try:
                pending_proposals = self.proposal_store.count_pending_proposals()
            except (ProposalError, OSError):
                store_available = False
        return {
            "healthy": (not snap.stale) and inv_loaded,
            "inventory_loaded": inv_loaded,
            "stale": snap.stale,
            "revision": snap.revision,
            "inventory_hash": snap.inventory_hash,
            "inventory_hash_source": snap.inventory_hash_source,
            "loaded_at": snap.loaded_at,
            "reload_count": self.reloader.reload_count,
            "reload_error_count": self.reloader.reload_error_count,
            "last_reload_error": snap.last_reload_error,
            "cache_available": self.output_cache is not None,
            "audit_writable": self.audit_logger.writable,
            "policy_mode": "native_2axis",
            "policy_hash": self.policy_engine.policy_hash,
            "device_mode": self.policy_engine.config.device_mode,
            "inventory_mode": self.policy_engine.config.inventory_mode,
            "approval_mode": self.policy_engine.config.approval_mode,
            "proposal_store_available": store_available,
            "pending_proposals": pending_proposals,
            "sftp_staging_enabled": bool(self.policy_engine.config.sftp_staging_dir is not None),
            "sftp_staging_per_user": bool(self.policy_engine.config.sftp_staging_per_user),
        }

    def reload_inventory(self, force: bool = False) -> dict[str, Any]:
        """Trigger inventory reload from disk and return reload status metadata.

        Args:
            force: When ``False`` (default), performs an O(1) stat + trust check
                (``st_ino``, ``st_mtime_ns``, ``st_size``, regular-file & ownership/mode checks)
                within cooldown/large-file fast-paths, returning ``reloaded=False`` without
                advancing ``revision`` or ``reload_count`` if tracked files are unchanged. When
                ``True``, bypasses all fast-paths and single-flight coalescing to unconditionally
                re-read and rebuild the snapshot from disk.

        Notes:
            - Remote and non-file-backed modes are safe no-ops (``success=True, reloaded=False``).
            - Accepted O(1) stat + trust trade-off: an in-place same-size overwrite with a
              preserved ``st_mtime_ns`` requires ``force=True`` to detect.
            - ``revision`` and ``reload_count`` advance monotonically on snapshot rebuilds;
              ``reloaded`` is ``True`` iff ``revision`` increased on this call.
        """
        try:
            res = self.reloader.reload_inventory(force=bool(force))
        except HostBusyError as exc:
            cur = self.reloader.current_snapshot
            err_msg = sanitize_log_message(str(exc))
            self._safe_audit_nonfatal(
                event_type="reload",
                tool="reload_inventory",
                decision="error",
                reason=err_msg,
                snap=cur,
                status="error",
            )
            return {
                "status": "error",
                "success": False,
                "reloaded": False,
                "stale": cur.stale,
                "revision": cur.revision,
                "inventory_hash": cur.inventory_hash,
                "inventory_hash_source": cur.inventory_hash_source,
                "loaded_at": cur.loaded_at,
                "reload_count": self.reloader.reload_count,
                "error": err_msg,
            }
        snap = self.reloader.current_snapshot
        if not getattr(self, "_dry_run", False):
            with contextlib.suppress(OSError):
                self.audit_logger.log(
                    event_type="reload",
                    tool="reload_inventory",
                    decision="allowed" if res["success"] else "error",
                    reason=str(res.get("error") or ("reloaded" if res.get("reloaded") else "unchanged")),
                    policy_mode="native_2axis",
                    policy_hash=self.policy_engine.policy_hash,
                    device_mode=self.policy_engine.config.device_mode,
                    inventory_mode=self.policy_engine.config.inventory_mode,
                    inventory_hash=snap.inventory_hash,
                    revision=snap.revision,
                    stale=snap.stale,
                    status=res["status"],
                )
        return res

    # -------------------------------------------------------------------------
    # Audit & Envelope Helpers
    # -------------------------------------------------------------------------

    def _emit_audit(
        self,
        *,
        event_type: str,
        tool: str,
        decision: str,
        reason: str = "",
        snap: InventorySnapshot | None = None,
        targets: list[str] | tuple[str, ...] = (),
        commands: list[str] | tuple[str, ...] = (),
        status: str = "success",
        duration_ms: int = 0,
        output_ids: list[str] | tuple[str, ...] = (),
        proposal_id: str | None = None,
        decided_by: str | None = None,
        known_secrets: Iterable[str] = (),
        confirm_authorized: bool | None = None,
        confirmations_sent: int | None = None,
    ) -> None:
        if getattr(self, "_dry_run", False):
            return
        cur = snap if snap is not None else self.reloader.current_snapshot
        log_kwargs: dict[str, Any] = {
            "event_type": event_type,
            "tool": tool,
            "decision": decision,
            "reason": reason,
            "policy_mode": "native_2axis",
            "policy_hash": self.policy_engine.policy_hash,
            "device_mode": self.policy_engine.config.device_mode,
            "inventory_mode": self.policy_engine.config.inventory_mode,
            "inventory_hash": cur.inventory_hash,
            "revision": cur.revision,
            "stale": cur.stale,
            "targets": targets,
            "commands": commands,
            "status": status,
            "duration_ms": duration_ms,
            "output_ids": output_ids,
            "proposal_id": proposal_id,
            "known_secrets": known_secrets,
        }
        if decided_by is not None:
            log_kwargs["decided_by"] = decided_by
        if confirm_authorized or (confirmations_sent is not None and confirmations_sent > 0):
            try:
                log_params = inspect.signature(self.audit_logger.log).parameters
                has_var_kw = any(
                    p.kind is inspect.Parameter.VAR_KEYWORD for p in log_params.values()
                )
                if confirm_authorized and (has_var_kw or "confirm_authorized" in log_params):
                    log_kwargs["confirm_authorized"] = True
                if (
                    confirmations_sent is not None
                    and confirmations_sent > 0
                    and (has_var_kw or "confirmations_sent" in log_params)
                ):
                    log_kwargs["confirmations_sent"] = int(confirmations_sent)
            except (TypeError, ValueError):
                pass
        self.audit_logger.log(**log_kwargs)

    def _safe_audit_nonfatal(self, **kwargs: Any) -> None:
        if getattr(self, "_dry_run", False):
            return
        with contextlib.suppress(OSError):
            self._emit_audit(**kwargs)

    def _emit_fallback_audit_nonfatal(
        self,
        *,
        tool: str,
        target: str,
        proposal_id: str | None,
        reason: str,
        known_secrets: Iterable[str] = (),
    ) -> None:
        """Emit a fail-safe non-decision audit record when hybrid elicitation falls back."""
        secrets_tuple = tuple(known_secrets)
        clean_reason = sanitize_log_message(
            self._format_crud_error(reason, known_secrets=secrets_tuple),
            secrets=secrets_tuple,
        )
        try:
            self._emit_audit(
                event_type="elicitation_fallback",
                tool=tool,
                decision="approval_required",
                reason=clean_reason,
                snap=self.reloader.current_snapshot,
                targets=[target] if target else (),
                status="approval_required",
                proposal_id=proposal_id,
                decided_by=None,
                known_secrets=secrets_tuple,
            )
        except Exception as exc:  # noqa: BLE001
            san_exc = self._format_crud_error(exc, known_secrets=secrets_tuple)
            logger.warning(
                "Non-fatal audit failure during elicitation fallback (%s): %s",
                tool,
                san_exc,
            )
            with contextlib.suppress(Exception):
                printer.warning(
                    f"Audit log unavailable during elicitation fallback: {san_exc}"
                )

    def _safe_context_name(self, snap: InventorySnapshot | None = None) -> str:
        if self.policy_engine.config.has_folder_scope:
            return "folder_scoped"
        svcs = snap.services if snap is not None else self.services
        if svcs and hasattr(svcs, "context"):
            with contextlib.suppress(Exception):
                name = getattr(svcs.context, "current_context", None)
                if isinstance(name, str) and name:
                    return name
        return "all"

    def _execution_envelope(
        self,
        *,
        status: str,
        results: Any = None,
        extra: dict[str, Any] | None = None,
        snap: InventorySnapshot | None = None,
    ) -> dict[str, Any]:
        if snap is not None:
            inv_hash, inv_source = snap.inventory_hash, snap.inventory_hash_source
            revision, stale = snap.revision, snap.stale
        else:
            inv_hash, inv_source = self._get_inventory_hash()
            cur = self.reloader.current_snapshot
            revision, stale = cur.revision, cur.stale

        payload: dict[str, Any] = {
            "status": status,
            "success": status == "success",
            "policy_mode": "native_2axis",
            "policy_hash": self.policy_engine.policy_hash,
            "returncode_semantics": "transport",
            "device_mode": self.policy_engine.config.device_mode,
            "inventory_mode": self.policy_engine.config.inventory_mode,
            "inventory_hash": inv_hash,
            "inventory_hash_source": inv_source,
            "revision": revision,
            "stale": stale,
        }
        if results is not None:
            payload["results"] = results
        if extra:
            payload.update(extra)
        return payload

    _CRUD_SENSITIVE_SUFFIX_ALT: ClassVar[str] = "|".join(
        re.escape(s) for s in sorted(_auth_utils._MASKED_SECRET_SUFFIXES, key=len, reverse=True)
    )
    _CRUD_SENSITIVE_EXACT_ALT: ClassVar[str] = "|".join(
        re.escape(k)
        for k in sorted(
            _auth_utils._MASKED_SECRET_EXACT_KEYS | {"fallback", "_fallback"},
            key=len,
            reverse=True,
        )
    )
    _CRUD_KV_SECRET_RE: ClassVar[re.Pattern[str]] = re.compile(
        rf"(?i)\b((?:[A-Za-z0-9_]{{0,48}}(?:{_CRUD_SENSITIVE_SUFFIX_ALT})|{_CRUD_SENSITIVE_EXACT_ALT}))"
        rf"([ \t]*[:=][ \t]*)"
        rf"""(b"[^"\r\n]{{0,4096}}"|b'[^'\r\n]{{0,4096}}'|"[^"\r\n]{{0,4096}}"|'[^'\r\n]{{0,4096}}'|[^\s,;]{{1,4096}})"""
    )
    _CRUD_RSA_BLOB_RE: ClassVar[re.Pattern[str]] = re.compile(
        r"""\bb(?:"[^"\r\n]{120,4096}"|'[^'\r\n]{120,4096}')"""
    )

    @staticmethod
    def _scrub_crud_kv_match(match: re.Match[str]) -> str:
        key_str = match.group(1)
        if not is_sensitive_key(key_str):
            return match.group(0)
        return f"{key_str}{match.group(2)}[REDACTED]"

    def _format_crud_error(
        self, exc: BaseException | str, known_secrets: Iterable[str] = ()
    ) -> str:
        """Sanitize control sequences and unconditionally redact secrets in CRUD error envelopes."""
        if isinstance(exc, KeybagLockedError):
            return str(sanitize_exception(exc, code="VAULT_LOCKED", context_label="vault operation"))
        if isinstance(exc, AADOwnerMismatchError):
            return str(sanitize_exception(exc, code="AAD_OWNER_MISMATCH", context_label="secret envelope"))
        if isinstance(exc, SecretKeyMismatchError):
            return str(sanitize_exception(exc, code="SECRET_KEY_MISMATCH", context_label="secret envelope"))
        raw_msg = str(exc)
        raw_msg = self._CRUD_KV_SECRET_RE.sub(self._scrub_crud_kv_match, raw_msg)
        raw_msg = self._CRUD_RSA_BLOB_RE.sub("[REDACTED_RSA_BLOB]", raw_msg)
        raw_msg, _ = redact_output(raw_msg, known_secrets=known_secrets, enabled=True)
        return sanitize_log_message(raw_msg, secrets=known_secrets)

    def _crud_envelope(
        self,
        *,
        status: str,
        snap: InventorySnapshot,
        extra: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        payload: dict[str, Any] = {
            "status": status,
            "success": status == "success",
            "policy_mode": "native_2axis",
            "policy_hash": self.policy_engine.policy_hash,
            "inventory_mode": self.policy_engine.config.inventory_mode,
            "inventory_hash": snap.inventory_hash,
            "inventory_hash_source": snap.inventory_hash_source,
            "revision": snap.revision,
            "stale": snap.stale,
            "vault_state": getattr(snap, "vault_state", "legacy_v1"),
        }
        if extra:
            clean_extra = {k: v for k, v in extra.items() if k != "proposal_hmac"}
            payload.update(clean_extra)
        return payload

    # -------------------------------------------------------------------------
    # Security Validation & Policy Target Resolution
    # -------------------------------------------------------------------------

    def is_safe_command(self, cmd: str, os_name: str = "unknown") -> bool:
        """Validate command safety via the startup-frozen PolicyEngine."""
        return self.policy_engine.is_command_allowed(cmd, os_name=os_name)

    def _mask_secrets(self, val: Any) -> Any:
        """Recursively mask passwords, passphrases, secrets, and auth tokens with '***'."""
        return mask_node_secrets(val)

    def deduce_jumphost_set(self, cfg: Any = None) -> set[str]:
        """Deduce normalized node IDs acting as jumphosts across connections & profiles."""
        target_cfg = cfg if cfg is not None else self.config
        if target_cfg is None or hasattr(target_cfg, "assert_called"):
            return set()

        jh_set: set[str] = set()
        with _mutation_lock_for(target_cfg):
            cfg_dict = getattr(target_cfg, "config", None)
            case_sens = bool(cfg_dict.get("case", False)) if isinstance(cfg_dict, dict) else False

            def _norm(val: str) -> str:
                return val if case_sens else val.lower()

            all_nodes: list[str] = []
            with contextlib.suppress(Exception):
                if callable(getattr(target_cfg, "_getallnodes_unlocked", None)):
                    all_nodes = list(target_cfg._getallnodes_unlocked())
                elif callable(getattr(target_cfg, "_getallnodes", None)):
                    all_nodes = list(target_cfg._getallnodes())

            short_to_full: dict[str, list[str]] = {}
            for nid in all_nodes:
                short = _norm(str(nid).split("@", 1)[0])
                short_to_full.setdefault(short, []).append(_norm(str(nid)))

            profiles_raw = getattr(target_cfg, "profiles", None)
            profiles = profiles_raw if isinstance(profiles_raw, dict) else {}

            raw_jh_strings: list[str] = []
            for pval in profiles.values():
                if isinstance(pval, dict) and pval.get("jumphost"):
                    raw_jh_strings.append(str(pval["jumphost"]))

            def _walk_conns(container: Any) -> None:
                if not isinstance(container, dict):
                    return
                for k, v in container.items():
                    if k == "type" or not isinstance(v, dict):
                        continue
                    etype = v.get("type")
                    if etype in ("folder", "subfolder"):
                        _walk_conns(v)
                    else:
                        jh_val = v.get("jumphost", "")
                        if (
                            isinstance(jh_val, str)
                            and jh_val.startswith("@")
                            and jh_val[1:] in profiles
                        ):
                            jh_val = _resolve_profile_field(jh_val[1:], "jumphost", profiles)
                        if not jh_val:
                            u_val = v.get("user", "")
                            if (
                                isinstance(u_val, str)
                                and u_val.startswith("@")
                                and u_val[1:] in profiles
                            ):
                                jh_val = _resolve_profile_field(u_val[1:], "jumphost", profiles)
                        if jh_val:
                            raw_jh_strings.append(str(jh_val))

            _walk_conns(getattr(target_cfg, "connections", None))

            for raw_jh in raw_jh_strings:
                for tok in raw_jh.split(","):
                    t_clean = _norm(tok.strip())
                    if not t_clean:
                        continue
                    if t_clean.startswith("@"):
                        resolved = _resolve_profile_field(t_clean[1:], "jumphost", profiles)
                        if resolved:
                            for sub in str(resolved).split(","):
                                s_clean = _norm(sub.strip())
                                if s_clean:
                                    jh_set.add(s_clean)
                                    if "@" not in s_clean:
                                        jh_set.update(short_to_full.get(s_clean, ()))
                        continue
                    jh_set.add(t_clean)
                    if "@" not in t_clean:
                        jh_set.update(short_to_full.get(t_clean, ()))
        return jh_set

    @staticmethod
    def _snapshot_case_sensitive(snap: InventorySnapshot | None) -> bool:
        cfg_dict = getattr(getattr(snap, "config", None), "config", None)
        return bool(cfg_dict.get("case", False)) if isinstance(cfg_dict, dict) else False

    def _is_node_in_scope(
        self, node_id: str, *, snap: InventorySnapshot | None = None
    ) -> bool:
        return self.policy_engine.is_in_folder_scope(
            node_id,
            is_folder=False,
            case_sensitive=self._snapshot_case_sensitive(snap),
        )

    def _is_folder_in_scope(
        self, folder_id: str, *, snap: InventorySnapshot | None = None
    ) -> bool:
        return self.policy_engine.is_in_folder_scope(
            folder_id,
            is_folder=True,
            case_sensitive=self._snapshot_case_sensitive(snap),
        )

    @staticmethod
    def _resolve_profile_jumphost_ref(raw_ref: str, profiles: dict[str, Any]) -> str:
        """Resolve a @profile jumphost reference, preserving raw_ref on circular/unresolved chains."""
        pname = raw_ref[1:]
        prof = profiles.get(pname)
        if not isinstance(prof, dict):
            return raw_ref
        resolved = _resolve_profile_field(pname, "jumphost", profiles)
        if isinstance(resolved, str) and resolved.strip():
            return resolved.strip()
        raw_pjh = prof.get("jumphost", "")
        if isinstance(raw_pjh, str) and raw_pjh.strip():
            # Non-empty profile jumphost collapsed to empty -> cycle or depth exceeded; preserve for fail-closed handling
            return raw_ref
        return ""

    def _extract_raw_node_jumphost_from_dict(
        self, raw_entry: Any, profiles: dict[str, Any], fallback_jh: str = ""
    ) -> str:
        if isinstance(raw_entry, dict):
            raw_jh = raw_entry.get("jumphost", "")
            if isinstance(raw_jh, str) and raw_jh.strip():
                if raw_jh.startswith("@") and raw_jh[1:] in profiles:
                    raw_jh = self._resolve_profile_jumphost_ref(raw_jh, profiles)
                if isinstance(raw_jh, str) and raw_jh.strip():
                    return raw_jh.strip()
            raw_user = raw_entry.get("user", "")
            if (
                isinstance(raw_user, str)
                and raw_user.startswith("@")
                and raw_user[1:] in profiles
            ):
                user_jh = self._resolve_profile_jumphost_ref(raw_user, profiles)
                if user_jh:
                    return user_jh
        return str(fallback_jh or "").strip()

    def _extract_raw_node_jumphost(
        self, cfg: Any, nid: str, fallback_jh: str = ""
    ) -> str:
        if cfg is None or _is_mock_obj(cfg):
            return str(fallback_jh or "").strip()
        with _mutation_lock_for(cfg):
            profiles_raw = getattr(cfg, "profiles", None)
            profiles = profiles_raw if isinstance(profiles_raw, dict) else {}
            raw_entry: Any = None
            with contextlib.suppress(Exception):
                if callable(getattr(cfg, "getitem_unlocked", None)):
                    raw_entry = cfg.getitem_unlocked(nid, extract=False)
                elif callable(getattr(cfg, "getitem", None)):
                    raw_entry = cfg.getitem(nid, extract=False)
            return self._extract_raw_node_jumphost_from_dict(
                raw_entry, profiles, fallback_jh=fallback_jh
            )

    def _jumphost_chain_is_in_scope(self, cfg: Any, raw_jumphost: str) -> bool:
        if not self.policy_engine.config.has_folder_scope or not str(
            raw_jumphost or ""
        ).strip():
            return True
        if cfg is None or _is_mock_obj(cfg):
            return False
        with _mutation_lock_for(cfg):
            profiles_raw = getattr(cfg, "profiles", None)
            profiles = profiles_raw if isinstance(profiles_raw, dict) else {}
            all_nodes: list[str] = []
            with contextlib.suppress(Exception):
                if callable(getattr(cfg, "_getallnodes_unlocked", None)):
                    all_nodes = list(cfg._getallnodes_unlocked())
                elif callable(getattr(cfg, "_getallnodes", None)):
                    all_nodes = list(cfg._getallnodes())
            cfg_dict = getattr(cfg, "config", None)
            case_sens = (
                bool(cfg_dict.get("case", False)) if isinstance(cfg_dict, dict) else False
            )

            def _resolve_hop_id(hop_token: str) -> str | None:
                ht = hop_token.strip()
                if not ht:
                    return None
                if ht in all_nodes:
                    return ht
                if not case_sens:
                    ci = [n for n in all_nodes if n.lower() == ht.lower()]
                    if len(ci) == 1:
                        return ci[0]
                    if len(ci) > 1:
                        return None
                if "@" not in ht:
                    short_matches = [
                        n
                        for n in all_nodes
                        if (
                            n.split("@", 1)[0] == ht
                            if case_sens
                            else n.split("@", 1)[0].lower() == ht.lower()
                        )
                    ]
                    if len(short_matches) == 1:
                        return short_matches[0]
                return None

            queue: list[tuple[str, int]] = [
                (h.strip(), 0) for h in str(raw_jumphost).split(",") if h.strip()
            ]
            visited_nodes: set[str] = set()
            visited_profiles: set[str] = set()
            while queue:
                hop_tok, depth = queue.pop(0)
                if depth >= 5:
                    return False
                if hop_tok.startswith("@"):
                    pname = hop_tok[1:]
                    if not pname or pname not in profiles or pname in visited_profiles:
                        return False
                    visited_profiles.add(pname)
                    resolved_p = _resolve_profile_field(pname, "jumphost", profiles)
                    if not isinstance(resolved_p, str) or not resolved_p.strip():
                        return False
                    for sub in resolved_p.split(","):
                        if sub.strip():
                            queue.append((sub.strip(), depth + 1))
                    continue
                hop_id = _resolve_hop_id(hop_tok)
                if hop_id is None:
                    return False
                if not self.policy_engine.is_in_folder_scope(
                    hop_id, is_folder=False, case_sensitive=case_sens
                ):
                    return False
                if hop_id in visited_nodes:
                    continue
                visited_nodes.add(hop_id)
                try:
                    hop_raw = (
                        cfg.getitem_unlocked(hop_id, extract=False)
                        if callable(getattr(cfg, "getitem_unlocked", None))
                        else cfg.getitem(hop_id, extract=False)
                    )
                except Exception:  # noqa: BLE001
                    return False
                if not isinstance(hop_raw, dict):
                    return False
                nested_jh = self._extract_raw_node_jumphost_from_dict(hop_raw, profiles)
                if nested_jh:
                    for sub in str(nested_jh).split(","):
                        if sub.strip():
                            queue.append((sub.strip(), depth + 1))
        return True

    def _mask_out_of_scope_jumphost(
        self, snap: InventorySnapshot, nid: str, jh_val: Any
    ) -> str:
        s = "" if jh_val is None else str(jh_val)
        if not self.policy_engine.config.has_folder_scope:
            return s
        mode = getattr(snap.services, "mode", "local") if snap.services is not None else "local"
        eff_jh = (
            s.strip()
            if mode == "remote"
            else self._extract_raw_node_jumphost(snap.config, nid, fallback_jh=s)
        )
        if not eff_jh:
            return s
        if mode == "remote" or not self._jumphost_chain_is_in_scope(snap.config, eff_jh):
            return "[OUT_OF_SCOPE]"
        return s

    def resolve_public_node_metadata(
        self,
        node_id: str,
        *,
        snap: InventorySnapshot | None = None,
        mask_jumphost: bool = True,
    ) -> dict[str, Any]:
        """Resolve public node metadata with fail-closed folder scoping and jumphost masking."""
        eff_snap = snap if snap is not None else self._ensure_fresh_inventory()
        if not self._is_node_in_scope(node_id, snap=eff_snap):
            raise NodeNotFoundError(f"Node '{node_id}' not found.")
        svcs = getattr(eff_snap, "services", None)
        nodes_svc = getattr(svcs, "nodes", None) if svcs is not None else None
        if nodes_svc is None:
            raise NodeNotFoundError(f"Node '{node_id}' not found.")
        with _mutation_lock_for(eff_snap.config):
            raw_meta = nodes_svc.resolve_public_node_metadata(node_id)
        out = dict(raw_meta) if isinstance(raw_meta, dict) else {}
        if mask_jumphost and self.policy_engine.config.has_folder_scope:
            out["jumphost"] = self._mask_out_of_scope_jumphost(
                eff_snap, node_id, out.get("jumphost", "")
            )
        return out

    def _list_scoped_node_ids(
        self, snap: InventorySnapshot, filter_str: str | None = None
    ) -> list[str]:
        """Return node IDs filtered by folder scope BEFORE tag:/regex evaluation."""
        nodes_svc = getattr(getattr(snap, "services", None), "nodes", None)
        if nodes_svc is None:
            return []
        if not self.policy_engine.config.has_folder_scope:
            return list(nodes_svc.list_nodes(filter_str=filter_str) or ())

        base_ids = [
            nid
            for nid in (nodes_svc.list_nodes(filter_str=None, format_str=None) or ())
            if self._is_node_in_scope(nid, snap=snap)
        ]
        if not filter_str:
            return base_ids

        f_str = str(filter_str)
        f_strip = f_str.strip()
        case_sens = self._snapshot_case_sensitive(snap)
        if f_strip.lower().startswith("tag:"):
            expr = f_strip[4:]
            if not expr:
                raise InvalidConfigurationError(
                    "Invalid tag filter 'tag:': expected 'tag:<key>' or 'tag:<key>=<value>'"
                )
            raw_key, sep, raw_val = expr.partition("=")
            tag_key = raw_key.strip()
            if not tag_key or tag_key.startswith("_") or is_sensitive_key(tag_key):
                raise InvalidConfigurationError(
                    f"Tag key '{tag_key}' is invalid or restricted and cannot be queried."
                )
            if sep == "=" and raw_val.strip() == "":
                raise InvalidConfigurationError(
                    "Tag filter value after '=' cannot be empty."
                )
            tag_key_low = tag_key.lower()
            raw_val_strip = raw_val.strip()
            target_norm_os = (
                normalize_os_alias(raw_val_strip)
                if (sep == "=" and tag_key_low == "os")
                else "unknown"
            )
            matched_nodes: list[str] = []
            for n_id in base_ids:
                try:
                    public_meta = self.resolve_public_node_metadata(n_id, snap=snap)
                except NodeNotFoundError:
                    continue
                public_tags = public_meta.get("tags")
                if not isinstance(public_tags, dict):
                    continue
                key_found = False
                found_val = None
                if case_sens:
                    if tag_key in public_tags:
                        key_found = True
                        found_val = public_tags[tag_key]
                else:
                    for tk, tv in public_tags.items():
                        if str(tk).lower() == tag_key_low:
                            key_found = True
                            found_val = tv
                            break
                if not key_found:
                    continue
                if sep == "":
                    matched_nodes.append(n_id)
                    continue
                val_str = "" if found_val is None else str(found_val)
                if tag_key_low == "os":
                    if val_str.strip().lower() == raw_val_strip.lower() or (
                        target_norm_os != "unknown"
                        and normalize_os_alias(val_str) == target_norm_os
                    ):
                        matched_nodes.append(n_id)
                elif case_sens:
                    if val_str == raw_val:
                        matched_nodes.append(n_id)
                elif val_str.lower() == raw_val.lower():
                    matched_nodes.append(n_id)
            return matched_nodes

        flags = 0 if case_sens else re.IGNORECASE
        try:
            pat = re.compile(f_str, flags)
        except re.error as exc:
            raise InvalidConfigurationError(f"Invalid filter regex: {exc}") from None
        return [n for n in base_ids if pat.search(n)]

    def _check_jumphost_chain_protocols(
        self, cfg: Any, raw_jumphost: str, *, target_nid: str = ""
    ) -> tuple[bool, str, str]:
        """Verify all jumphost hops against folder scope and allowed/denied protocols."""
        if not raw_jumphost:
            return True, "allowed", ""
        has_scope = self.policy_engine.config.has_folder_scope
        tgt_prefix = (
            f"Permission denied for target '{target_nid}'"
            if target_nid
            else "Permission denied"
        )
        if cfg is None or hasattr(cfg, "assert_called"):
            if has_scope:
                return (
                    False,
                    "denied",
                    f"{tgt_prefix}: jumphost chain references an out-of-scope or unresolvable hop",
                )
            return True, "allowed", ""
        with _mutation_lock_for(cfg):
            profiles_raw = getattr(cfg, "profiles", None)
            profiles = profiles_raw if isinstance(profiles_raw, dict) else {}
            all_nodes: list[str] = []
            with contextlib.suppress(Exception):
                if callable(getattr(cfg, "_getallnodes_unlocked", None)):
                    all_nodes = list(cfg._getallnodes_unlocked())
                elif callable(getattr(cfg, "_getallnodes", None)):
                    all_nodes = list(cfg._getallnodes())
            cfg_dict = getattr(cfg, "config", None)
            case_sens = bool(cfg_dict.get("case", False)) if isinstance(cfg_dict, dict) else False

            def _resolve_hop_id(hop_token: str) -> str | None:
                ht = hop_token.strip()
                if not ht:
                    return None
                if ht in all_nodes:
                    return ht
                if not case_sens:
                    ci = [n for n in all_nodes if n.lower() == ht.lower()]
                    if len(ci) == 1:
                        return ci[0]
                    if len(ci) > 1:
                        return None
                if "@" not in ht:
                    short_matches = [
                        n
                        for n in all_nodes
                        if (n.split("@", 1)[0] == ht if case_sens else n.split("@", 1)[0].lower() == ht.lower())
                    ]
                    if len(short_matches) == 1:
                        return short_matches[0]
                return None

            queue: list[tuple[str, int]] = [
                (h.strip(), 0) for h in raw_jumphost.split(",") if h.strip()
            ]
            visited: set[str] = set()
            visited_profiles: set[str] = set()
            while queue:
                hop_tok, depth = queue.pop(0)
                if depth >= 5:
                    if has_scope:
                        return (
                            False,
                            "denied",
                            f"{tgt_prefix}: jumphost chain exceeds maximum verification depth",
                        )
                    return False, "error", "Jumphost chain exceeds maximum verification depth"
                if hop_tok.startswith("@"):
                    pname = hop_tok[1:]
                    if not pname or pname not in profiles or pname in visited_profiles:
                        if has_scope:
                            return (
                                False,
                                "denied",
                                f"{tgt_prefix}: jumphost chain references an out-of-scope or unresolvable hop",
                            )
                        return (
                            False,
                            "error",
                            f"Cannot resolve or ambiguous jumphost hop '{hop_tok}' for protocol verification",
                        )
                    visited_profiles.add(pname)
                    resolved_p = _resolve_profile_field(pname, "jumphost", profiles)
                    if not isinstance(resolved_p, str) or not resolved_p.strip():
                        if has_scope:
                            return (
                                False,
                                "denied",
                                f"{tgt_prefix}: jumphost chain references an out-of-scope or unresolvable hop",
                            )
                        return (
                            False,
                            "error",
                            f"Cannot resolve or ambiguous jumphost hop '{hop_tok}' for protocol verification",
                        )
                    for sub in resolved_p.split(","):
                        if sub.strip():
                            queue.append((sub.strip(), depth + 1))
                    continue
                hop_id = _resolve_hop_id(hop_tok)
                if hop_id is None:
                    if has_scope:
                        return (
                            False,
                            "denied",
                            f"{tgt_prefix}: jumphost chain references an out-of-scope or unresolvable hop",
                        )
                    return (
                        False,
                        "error",
                        f"Cannot resolve or ambiguous jumphost hop '{hop_tok}' for protocol verification",
                    )
                if has_scope and not self.policy_engine.is_in_folder_scope(
                    hop_id, is_folder=False, case_sensitive=case_sens
                ):
                    return (
                        False,
                        "denied",
                        f"{tgt_prefix}: jumphost chain crosses outside allowed folder scope",
                    )
                if hop_id in visited:
                    continue
                visited.add(hop_id)
                try:
                    hop_raw = (
                        cfg.getitem_unlocked(hop_id, extract=False)
                        if callable(getattr(cfg, "getitem_unlocked", None))
                        else cfg.getitem(hop_id, extract=False)
                    )
                except Exception:  # noqa: BLE001
                    if has_scope:
                        return (
                            False,
                            "error",
                            (
                                f"Failed to inspect jumphost chain for target '{target_nid}'"
                                if target_nid
                                else "Failed to inspect jumphost chain"
                            ),
                        )
                    return False, "error", f"Failed to inspect jumphost '{hop_id}'"
                if not isinstance(hop_raw, dict):
                    if has_scope:
                        return (
                            False,
                            "error",
                            (
                                f"Invalid jumphost chain metadata for target '{target_nid}'"
                                if target_nid
                                else "Invalid jumphost chain metadata"
                            ),
                        )
                    return False, "error", f"Invalid jumphost metadata for '{hop_id}'"
                hop_proto = hop_raw.get("protocol", "")
                if isinstance(hop_proto, str) and hop_proto.startswith("@"):
                    hop_proto = _resolve_profile_field(hop_proto[1:], "protocol", profiles)
                if not hop_proto:
                    hop_proto = (
                        profiles.get("default", {}).get("protocol", "ssh")
                        if isinstance(profiles.get("default"), dict)
                        else "ssh"
                    ) or "ssh"
                hop_proto_norm = str(hop_proto).strip().lower() or "ssh"
                if hop_proto_norm == "sftp":
                    return (
                        False,
                        "denied",
                        f"Jumphost '{hop_id}': protocol 'sftp' cannot be used as a jumphost (`ssh -W` forwarding unsupported)",
                    )
                ok_proto, proto_err = self.policy_engine.check_protocol_allowed(hop_proto_norm)
                if not ok_proto:
                    return False, "denied", f"Jumphost '{hop_id}': {proto_err}"
                nested_jh = self._extract_raw_node_jumphost_from_dict(hop_raw, profiles)
                if nested_jh:
                    for sub in str(nested_jh).split(","):
                        if sub.strip():
                            queue.append((sub.strip(), depth + 1))
        return True, "allowed", ""

    def _authorize_jumphost_chain(
        self,
        snap: InventorySnapshot,
        nid: str,
        jh_val: str,
        *,
        mode: str,
        legacy_trust_effective: bool,
    ) -> tuple[bool, str, str]:
        """Authorize a target's jumphost chain, always denying out-of-scope or local sftp hops."""
        eff_jh = (
            str(jh_val or "").strip()
            if mode == "remote"
            else self._extract_raw_node_jumphost(snap.config, nid, fallback_jh=jh_val)
        )
        if not eff_jh:
            return True, "allowed", ""
        if mode == "remote":
            if self.policy_engine.config.has_folder_scope:
                return (
                    False,
                    "denied",
                    f"Permission denied for target '{nid}': jumphost folder scope cannot be verified in remote mode",
                )
            if not legacy_trust_effective:
                return (
                    False,
                    "error",
                    f"Remote mode cannot verify jumphost chain protocols for target '{nid}'",
                )
            return True, "allowed", ""
        ok_jh, jh_status, jh_err = self._check_jumphost_chain_protocols(
            snap.config, eff_jh, target_nid=nid
        )
        if not ok_jh and (not legacy_trust_effective or jh_status == "denied"):
            return False, ("denied" if jh_status == "denied" else "error"), jh_err
        return True, "allowed", ""

    def _fetch_target_metadata(
        self,
        snap: InventorySnapshot,
        node_id: str,
    ) -> tuple[dict[str, Any] | None, str | None]:
        """Fetch target metadata safely for both local and remote modes."""
        if not self._is_node_in_scope(node_id, snap=snap):
            return None, f"Node '{node_id}' not found."
        svcs = snap.services
        mode = getattr(svcs, "mode", "local") if svcs is not None else "local"
        nodes_svc = getattr(svcs, "nodes", None) if svcs is not None else None
        if nodes_svc is None:
            return None, "Node service unavailable"

        if mode == "remote":
            meta: Any = None
            resolver = getattr(nodes_svc, "resolve_public_node_metadata", None)
            if callable(resolver) and not hasattr(resolver, "assert_called"):
                with contextlib.suppress(Exception):
                    meta = resolver(node_id)
            if meta is None:
                getter = getattr(nodes_svc, "get_node_details", None)
                if callable(getter):
                    try:
                        meta = getter(node_id)
                    except Exception as exc:  # noqa: BLE001
                        if not self.policy_engine.config.legacy_trust_effective:
                            return (
                                None,
                                f"Remote metadata unavailable for '{node_id}': {sanitize_log_message(str(exc))}",
                            )
                        meta = {}
            if not self.policy_engine.config.legacy_trust_effective:
                if (
                    not isinstance(meta, dict)
                    or "protocol" not in meta
                    or "jumphost" not in meta
                ):
                    return (
                        None,
                        f"Remote metadata for '{node_id}' is incomplete (missing protocol/jumphost verification)",
                    )
                tags = meta.get("tags")
                has_os = bool(meta.get("os")) or (
                    isinstance(tags, dict) and "os" in tags
                )
                if not has_os and "tags" not in meta:
                    return (
                        None,
                        f"Remote metadata for '{node_id}' is incomplete (missing OS metadata)",
                    )
            if isinstance(meta, dict):
                out = dict(meta)
                if "os" not in out:
                    tags = out.get("tags")
                    out["os"] = (
                        str(tags.get("os") or "unknown").lower()
                        if isinstance(tags, dict)
                        else "unknown"
                    )
                return out, None
            return {}, None

        # Local mode
        with _mutation_lock_for(snap.config):
            resolver = getattr(nodes_svc, "resolve_public_node_metadata", None)
            if callable(resolver):
                try:
                    meta = self.resolve_public_node_metadata(
                        node_id, snap=snap, mask_jumphost=False
                    )
                    if isinstance(meta, dict):
                        return meta, None
                except Exception as exc:  # noqa: BLE001
                    return None, str(exc)
        return {}, None

    def _resolve_and_authorize_targets(
        self,
        snap: InventorySnapshot,
        raw_nodes: str | list[str],
        commands: list[str],
        action: str = "run",
        allow_sftp_protocol: bool = False,
        command_confirms: Sequence[bool] | None = None,
    ) -> tuple[str, list[str], str, dict[str, dict[str, Any]], str | None]:
        """Resolve targets from snap, validate Axis B guards, and return pinned filter.

        Maps ``elicit_required`` fail-closed to ``denied`` for synchronous callers.
        Returns:
            (decision_status, resolved_nodes, pinned_filter, node_meta_map, error_msg)
            decision_status in {"allowed", "denied", "error"}
        """
        decision_status, resolved, pinned, node_meta_map, err_msg, _ = (
            self._resolve_and_authorize_targets_detailed(
                snap,
                raw_nodes,
                commands,
                action=action,
                allow_sftp_protocol=allow_sftp_protocol,
                command_confirms=command_confirms,
            )
        )
        if decision_status == "elicit_required":
            return "denied", resolved, "", node_meta_map, err_msg
        return decision_status, resolved, pinned, node_meta_map, err_msg

    def _resolve_and_authorize_targets_detailed(
        self,
        snap: InventorySnapshot,
        raw_nodes: str | list[str],
        commands: list[str],
        action: str = "run",
        allow_sftp_protocol: bool = False,
        command_confirms: Sequence[bool] | None = None,
    ) -> tuple[str, list[str], str, dict[str, dict[str, Any]], str | None, frozenset[str]]:
        """Resolve targets from snap, validate Axis B guards, and surface per-target elicit status.

        Returns:
            (decision_status, resolved_nodes, pinned_filter, node_meta_map, error_msg, elicit_targets)
            decision_status in {"allowed", "elicit_required", "denied", "error"}
        """
        pol = self.policy_engine.config
        svcs = snap.services
        nodes_svc = getattr(svcs, "nodes", None) if svcs is not None else None
        if nodes_svc is None:
            return "error", [], "", {}, "Node service unavailable.", frozenset()

        raw_list = [raw_nodes] if isinstance(raw_nodes, str) else list(raw_nodes)
        if not raw_list:
            return "error", [], "", {}, "Target node filter cannot be empty", frozenset()

        cfg_dict = getattr(snap.config, "config", None)
        case_sens = bool(cfg_dict.get("case", False)) if isinstance(cfg_dict, dict) else False

        # Step 1: Raw Filter Guards
        for pat in raw_list:
            if not isinstance(pat, str):
                return "error", [], "", {}, "Target node filter must be string", frozenset()
            p_strip = pat.strip()
            if not pol.allow_folder_targets and p_strip.startswith("@"):
                return (
                    "denied",
                    [],
                    "",
                    {},
                    "Permission denied: folder targets (@folder) require allow_folder_targets=True",
                    frozenset(),
                )
            if p_strip:
                try:
                    validate_safe_regex(pat)
                except ValueError as exc:
                    return "error", [], "", {}, str(exc), frozenset()
            if not pol.allow_wildcards:
                if not p_strip:
                    return (
                        "denied",
                        [],
                        "",
                        {},
                        "Permission denied: empty wildcard filter disallowed when allow_wildcards=False",
                        frozenset(),
                    )
                if p_strip.lower().startswith("tag:"):
                    return (
                        "denied",
                        [],
                        "",
                        {},
                        f"Permission denied: tag target '{pat}' disallowed when allow_wildcards=False",
                        frozenset(),
                    )
                if any(ch in _WILDCARD_META_CHARS for ch in pat):
                    return (
                        "denied",
                        [],
                        "",
                        {},
                        f"Permission denied: wildcard/regex target '{pat}' disallowed when allow_wildcards=False",
                        frozenset(),
                    )

        # Step 2: Resolve concrete targets against current immutable snapshot
        resolved: list[str] = []
        seen: set[str] = set()
        try:
            if not pol.allow_wildcards:
                all_candidates = self._list_scoped_node_ids(snap, filter_str=None)
                for pat in raw_list:
                    p_clean = pat.strip()
                    for cand in all_candidates:
                        matched = (cand == p_clean) if case_sens else (cand.lower() == p_clean.lower())
                        if matched and cand not in seen:
                            seen.add(cand)
                            resolved.append(cand)
            else:
                for pat in raw_list:
                    f_arg = pat if pat else None
                    for cand in self._list_scoped_node_ids(snap, filter_str=f_arg):
                        if cand not in seen:
                            seen.add(cand)
                            resolved.append(cand)
        except InvalidConfigurationError as exc:
            return "error", [], "", {}, str(exc), frozenset()
        except Exception as exc:  # noqa: BLE001
            return "error", [], "", {}, sanitize_log_message(str(exc)), frozenset()

        if not resolved:
            return "error", [], "", {}, f"No nodes found matching filter: {raw_nodes}", frozenset()

        # Step 3: Post-resolution Target Guards
        if pol.max_target_nodes > 0 and len(resolved) > pol.max_target_nodes:
            return (
                "denied",
                resolved,
                "",
                {},
                f"Permission denied: matched {len(resolved)} targets exceeds max_target_nodes={pol.max_target_nodes}",
                frozenset(),
            )

        node_meta_map: dict[str, dict[str, Any]] = {}
        mode = getattr(svcs, "mode", "local") if svcs is not None else "local"
        if mode == "remote" and pol.block_jumphosts and not pol.legacy_trust_effective:
            return (
                "error",
                resolved,
                "",
                node_meta_map,
                "Remote mode cannot verify jumphost membership across inventory; set block_jumphosts=False explicitly or use local mode",
                frozenset(),
            )
        jh_set = self.deduce_jumphost_set(snap.config) if mode == "local" else set()

        for nid in resolved:
            deny_pat = self.policy_engine.check_target_pattern_denylist(nid)
            if deny_pat is not None:
                return (
                    "denied",
                    resolved,
                    "",
                    node_meta_map,
                    f"Permission denied: target '{nid}' matches deny_target_patterns ({deny_pat!r})",
                    frozenset(),
                )

            meta, meta_err = self._fetch_target_metadata(snap, nid)
            if meta_err is not None or meta is None:
                return (
                    "error",
                    resolved,
                    "",
                    node_meta_map,
                    meta_err or f"Metadata unavailable for target '{nid}'",
                    frozenset(),
                )
            node_meta_map[nid] = meta

            jh_val = str(meta.get("jumphost") or "").strip()
            nid_norm = nid if case_sens else nid.lower()
            if pol.block_jumphosts and nid_norm in jh_set:
                return (
                    "denied",
                    resolved,
                    "",
                    node_meta_map,
                    f"Permission denied: target '{nid}' acts as a jumphost (block_jumphosts=True)",
                    frozenset(),
                )

            proto = str(meta.get("protocol") or "ssh").strip().lower() or "ssh"
            if proto == "sftp" and not allow_sftp_protocol:
                return (
                    "denied",
                    resolved,
                    "",
                    node_meta_map,
                    f"Permission denied for target '{nid}': protocol 'sftp' does not support shell command execution; use structured sftp_* MCP tools",
                    frozenset(),
                )
            ok_proto, proto_err = self.policy_engine.check_protocol_allowed(proto)
            if not ok_proto:
                return (
                    "denied",
                    resolved,
                    "",
                    node_meta_map,
                    f"Permission denied for target '{nid}': {proto_err}",
                    frozenset(),
                )

            ok_jh, jh_status, jh_err = self._authorize_jumphost_chain(
                snap,
                nid,
                jh_val,
                mode=mode,
                legacy_trust_effective=pol.legacy_trust_effective,
            )
            if not ok_jh:
                return (
                    jh_status,
                    resolved,
                    "",
                    node_meta_map,
                    jh_err,
                    frozenset(),
                )

        # Step 4: Per-target command classification, 0 ms always_prompts gate & write-folder enforcement
        secrets_cache: dict[str, set[str]] = {}
        elicit_targets: set[str] = set()
        elicit_reasons: list[str] = []
        first_confirm_err: str | None = None
        cmds_seq = commands if isinstance(commands, (list, tuple)) else [commands]
        if command_confirms is not None and (
            not isinstance(command_confirms, (list, tuple))
            or len(command_confirms) != len(cmds_seq)
            or not all(type(x) is bool for x in command_confirms)
        ):
            return (
                "error",
                resolved,
                "",
                node_meta_map,
                "Internal error: invalid command_confirms vector",
                frozenset(),
            )
        for nid in resolved:
            meta = node_meta_map[nid]
            os_name = self._resolve_meta_os_name(meta, snap)
            decisions = self.policy_engine.evaluate_commands(commands, os_name=os_name)
            for idx, (cmd, decision) in enumerate(zip(cmds_seq, decisions, strict=True)):
                eff_allowed = decision.allowed
                eff_reason = decision.reason
                if (
                    eff_allowed
                    and action == "configure"
                    and not pol.legacy_trust_effective
                    and pol.device_mode not in ("configure", "full")
                ):
                    eff_allowed = False
                    eff_reason = f"Device mode '{pol.device_mode}' denies action='configure'"
                if not eff_allowed:
                    sec_map = self._collect_node_secrets_map(snap, [nid], secrets_cache)
                    nsec = sec_map.get(nid, set())
                    redact_on = bool(self.output_config.redact_secrets)
                    red_cmd, _ = redact_output(str(cmd), known_secrets=nsec, enabled=redact_on)
                    red_reason, _ = redact_output(
                        eff_reason, known_secrets=nsec, enabled=redact_on
                    )
                    return (
                        "denied",
                        resolved,
                        "",
                        node_meta_map,
                        f"Permission denied on target '{nid}' ({decision.os_family}): command {red_cmd!r} blocked ({red_reason})",
                        frozenset(),
                    )
                if (action == "configure" and not pol.legacy_trust_effective) or decision.tier in (
                    CommandTier.L1_CONFIGURE,
                    CommandTier.L2_DESTRUCTIVE,
                    CommandTier.UNKNOWN_CMD,
                    CommandTier.BLOCKED_INJECTION,
                ):
                    wf_status, wf_err = self.policy_engine.evaluate_device_write_folder(
                        nid, is_folder=False, case_sensitive=case_sens
                    )
                    if wf_status == "denied":
                        return (
                            "denied",
                            resolved,
                            "",
                            node_meta_map,
                            f"Permission denied: {wf_err}",
                            frozenset(),
                        )
                    if wf_status == "elicit_required":
                        elicit_targets.add(nid)
                        if len(elicit_reasons) < 5:
                            elicit_reasons.append(wf_err)

                cmd_confirm = (
                    bool(command_confirms[idx]) if command_confirms is not None else False
                )
                always_rule = self.policy_engine.find_command_interactive_rule(
                    str(cmd),
                    os_family=decision.os_family,
                    tier=decision.tier,
                    only_always_prompts=True,
                )
                if always_rule is not None and not cmd_confirm and first_confirm_err is None:
                    sec_map = self._collect_node_secrets_map(snap, [nid], secrets_cache)
                    nsec = sec_map.get(nid, set())
                    redact_on = bool(self.output_config.redact_secrets)
                    red_cmd, _ = redact_output(str(cmd), known_secrets=nsec, enabled=redact_on)
                    first_confirm_err = (
                        f"[CONFIRMATION_REQUIRED] Command {red_cmd!r} on target '{nid}' "
                        f"({decision.os_family}) always prompts for confirmation "
                        f"(rule '{always_rule.rule.id}'); pass confirm=True to authorize confirmation"
                    )

        if first_confirm_err is not None:
            return (
                "error",
                resolved,
                "",
                node_meta_map,
                first_confirm_err,
                frozenset(),
            )

        # Step 5: Anti-TOCTOU String Pinning
        if len(resolved) == 1:
            pinned = rf"\A{re.escape(resolved[0])}\Z"
        else:
            pinned = rf"\A(?:{'|'.join(re.escape(n) for n in resolved)})\Z"

        if elicit_targets:
            summary_msg = (
                "; ".join(dict.fromkeys(elicit_reasons))
                or "Write target requires MCP elicitation approval (elicit_write_folders)"
            )
            return (
                "elicit_required",
                resolved,
                pinned,
                node_meta_map,
                summary_msg,
                frozenset(elicit_targets),
            )

        return "allowed", resolved, pinned, node_meta_map, None, frozenset()

    def _resolve_meta_os_name(self, meta: dict[str, Any], snap: InventorySnapshot) -> str:
        """Resolve effective OS string from public node metadata with @profile fallback."""
        raw_os = meta.get("os")
        tags = meta.get("tags")
        if raw_os and str(raw_os).strip().lower() != "unknown":
            return str(raw_os)
        if isinstance(tags, dict) and tags.get("os"):
            return str(tags["os"])
        if (
            isinstance(tags, str)
            and tags.startswith("@")
            and snap.config is not None
            and not hasattr(snap.config, "assert_called")
        ):
            with _mutation_lock_for(snap.config):
                profiles_raw = getattr(snap.config, "profiles", None)
                if isinstance(profiles_raw, dict):
                    return resolve_effective_os_from_raw(meta, profiles_raw)
        return str(raw_os or "unknown")

    def _collect_node_secrets_map(
        self,
        snap: InventorySnapshot,
        nids: Iterable[str],
        cache: dict[str, set[str]],
        *,
        decrypt_secrets: bool = True,
    ) -> dict[str, set[str]]:
        """Lazily collect and cache per-node known secrets when redaction is enabled locally."""
        if (
            not self.output_config.redact_secrets
            or snap.config is None
            or (snap.services is not None and getattr(snap.services, "mode", "local") == "remote")
        ):
            return cache
        missing = [nid for nid in nids if nid not in cache]
        if not missing:
            return cache
        with _mutation_lock_for(snap.config):
            for nid in missing:
                if nid not in cache:
                    cache[nid] = collect_node_known_secrets(
                        nid,
                        snap.config,
                        decrypt_secrets=decrypt_secrets,
                    )
        return cache

    def _evaluate_commands_for_node(
        self,
        *,
        nid: str,
        commands: Sequence[str],
        actual_os: str,
        os_override: str = "",
        known_secrets: Iterable[str] = (),
        case_sensitive: bool = False,
        target_decision_status: str = "allowed",
        target_err_msg: str | None = None,
        action: str = "run",
        command_confirms: Sequence[bool] | None = None,
    ) -> list[dict[str, Any]]:
        """Evaluate a sequence of commands on a resolved node and return redacted structured metadata."""
        pol = self.policy_engine.config
        actual_normalized_os = normalize_os_alias(actual_os)
        actual_os_family = resolve_os_family(actual_os)
        eff_os = os_override or actual_os
        cmds_seq = commands if isinstance(commands, (list, tuple)) else [commands]
        decisions = self.policy_engine.evaluate_commands(commands, os_name=eff_os)
        redact_on = bool(self.output_config.redact_secrets)
        out: list[dict[str, Any]] = []

        for idx, (cmd, dec) in enumerate(zip(cmds_seq, decisions, strict=True)):
            cmd_confirm = (
                bool(command_confirms[idx]) if command_confirms is not None else False
            )
            matched_rule = self.policy_engine.find_command_interactive_rule(
                str(cmd),
                os_family=dec.os_family,
                tier=dec.tier,
                only_always_prompts=False,
            )
            requires_confirm = bool(
                matched_rule is not None and matched_rule.rule.always_prompts
            )
            cmd_allowed = dec.allowed
            reason = dec.reason
            write_folder_ok = True
            requires_elicitation = False
            decision_str = "allowed" if cmd_allowed else "denied"
            if (
                cmd_allowed
                and action == "configure"
                and not pol.legacy_trust_effective
                and pol.device_mode not in ("configure", "full")
            ):
                cmd_allowed = False
                requires_elicitation = False
                decision_str = "denied"
                reason = f"Device mode '{pol.device_mode}' denies action='configure'"
            if cmd_allowed and (
                (action == "configure" and not pol.legacy_trust_effective)
                or dec.tier
                in (
                    CommandTier.L1_CONFIGURE,
                    CommandTier.L2_DESTRUCTIVE,
                    CommandTier.UNKNOWN_CMD,
                    CommandTier.BLOCKED_INJECTION,
                )
            ):
                wf_status, wf_err = self.policy_engine.evaluate_device_write_folder(
                    nid, is_folder=False, case_sensitive=case_sensitive
                )
                if wf_status == "denied":
                    write_folder_ok = False
                    cmd_allowed = False
                    requires_elicitation = False
                    decision_str = "denied"
                    reason = wf_err
                elif wf_status == "elicit_required":
                    write_folder_ok = False
                    cmd_allowed = False
                    requires_elicitation = True
                    decision_str = "elicit_required"
                    reason = wf_err
            if (
                decision_str in ("allowed", "elicit_required")
                and requires_confirm
                and not cmd_confirm
            ):
                cmd_allowed = False
                requires_elicitation = False
                decision_str = "error"
                reason = (
                    f"[CONFIRMATION_REQUIRED] Command {str(cmd)!r} always prompts for "
                    f"confirmation (rule '{matched_rule.rule.id}'); pass confirm=True to authorize confirmation"
                )
            if target_decision_status != "allowed" and decision_str in (
                "allowed",
                "elicit_required",
                "error",
            ):
                cmd_allowed = False
                requires_elicitation = False
                decision_str = "denied"
                reason = target_err_msg or reason
            red_cmd, _ = redact_output(str(cmd), known_secrets=known_secrets, enabled=redact_on)
            red_reason, _ = redact_output(reason, known_secrets=known_secrets, enabled=redact_on)
            out.append({
                "node": nid,
                "normalized_os": dec.normalized_os,
                "actual_normalized_os": actual_normalized_os,
                "os_family": dec.os_family,
                "actual_os_family": actual_os_family,
                "os_override_used": bool(os_override),
                "command": red_cmd,
                "tier": dec.tier.value if dec.tier else None,
                "allowed": cmd_allowed,
                "decision": decision_str,
                "requires_elicitation": requires_elicitation,
                "confirm": cmd_confirm,
                "interactive_rule": matched_rule.rule.id if matched_rule is not None else None,
                "requires_confirm": requires_confirm,
                "reason": red_reason,
                "warnings": list(dec.warnings) if cmd_allowed else [],
                "write_folder_ok": write_folder_ok,
            })
        return out

    def _evaluate_command_for_node(
        self,
        *,
        nid: str,
        cmd: str,
        actual_os: str,
        os_override: str = "",
        known_secrets: Iterable[str] = (),
        case_sensitive: bool = False,
        target_decision_status: str = "allowed",
        target_err_msg: str | None = None,
    ) -> dict[str, Any]:
        """Evaluate a single command on a resolved node and return redacted structured metadata."""
        return self._evaluate_commands_for_node(
            nid=nid,
            commands=[cmd],
            actual_os=actual_os,
            os_override=os_override,
            known_secrets=known_secrets,
            case_sensitive=case_sensitive,
            target_decision_status=target_decision_status,
            target_err_msg=target_err_msg,
            action="run",
        )[0]

    @staticmethod
    def _detect_os_retag(
        before_raw: dict[str, Any],
        after_raw: dict[str, Any],
        profiles: dict[str, Any],
    ) -> tuple[bool, str, str]:
        """Detect cross-family OS changes or transitions involving unknown OS."""
        before_os = resolve_effective_os_from_raw(before_raw, profiles)
        after_os = resolve_effective_os_from_raw(after_raw, profiles)
        before_fam = resolve_os_family(before_os)
        after_fam = resolve_os_family(after_os)
        before_norm = normalize_os_alias(before_os)
        after_norm = normalize_os_alias(after_os)
        changed = (after_fam != before_fam) or (
            (before_fam == "unknown" or after_fam == "unknown") and after_norm != before_norm
        )
        return changed, before_fam, after_fam

    def _host_lock_keys_for_targets(
        self,
        resolved: list[str],
        node_meta_map: dict[str, dict[str, Any]],
    ) -> list[tuple[str, str]]:
        keys: list[tuple[str, str]] = []
        for nid in resolved:
            meta = node_meta_map.get(nid, {})
            host = str(meta.get("host") or nid).strip().lower()
            port = str(meta.get("port") or "").strip()
            keys.append((host, port))
        return keys

    # -------------------------------------------------------------------------
    # Execution Result Builders & Lock-Free Internal Helpers
    # -------------------------------------------------------------------------

    def _collect_targets_known_secrets(
        self,
        snap: InventorySnapshot,
        targets: list[str] | tuple[str, ...],
    ) -> set[str]:
        """Collect known secrets for targets when redaction is enabled in local mode."""
        if (
            not self.output_config.redact_secrets
            or not targets
            or snap.config is None
            or (snap.services is not None and getattr(snap.services, "mode", "local") == "remote")
        ):
            return set()
        secrets_out: set[str] = set()
        with _mutation_lock_for(snap.config):
            for nid in targets:
                secrets_out.update(collect_node_known_secrets(nid, snap.config))
        return secrets_out

    def _resolve_node_exec_context(
        self,
        node_name: str,
        *,
        snap: InventorySnapshot | None = None,
    ) -> tuple[dict[str, Any], set[str]]:
        eff_snap = snap if snap is not None else self.reloader.current_snapshot
        if not self._is_node_in_scope(node_name, snap=eff_snap):
            return {}, set()
        svcs = snap.services if snap is not None else self.services
        cfg = snap.config if snap is not None else self.config
        public_meta: dict[str, Any] = {}
        nodes_svc = getattr(svcs, "nodes", None) if svcs else None
        resolver = getattr(nodes_svc, "resolve_public_node_metadata", None)
        with _mutation_lock_for(cfg):
            if callable(resolver):
                with contextlib.suppress(Exception):
                    candidate = self.resolve_public_node_metadata(
                        node_name, snap=eff_snap, mask_jumphost=True
                    )
                    if isinstance(candidate, dict):
                        public_meta = candidate
            known_secrets = (
                collect_node_known_secrets(node_name, cfg)
                if self.output_config.redact_secrets
                else set()
            )
        return public_meta, known_secrets

    def _get_durations_map(self, snap: InventorySnapshot | None = None) -> dict[str, int]:
        svcs = snap.services if snap is not None else self.services
        exec_svc = getattr(svcs, "execution", None) if svcs else None
        last_exec = getattr(exec_svc, "last_executor", None) if exec_svc is not None else None
        dur_map = getattr(last_exec, "durations_ms", None) if last_exec is not None else None
        return dur_map if isinstance(dur_map, dict) else {}

    def _get_default_duration_ms(self, snap: InventorySnapshot | None = None) -> int:
        svcs = snap.services if snap is not None else self.services
        exec_svc = getattr(svcs, "execution", None) if svcs else None
        raw_rem = getattr(exec_svc, "last_remote_duration_ms", None) if exec_svc is not None else None
        if isinstance(raw_rem, (int, float)) and type(raw_rem) is not bool:
            return max(0, int(raw_rem))
        return 0

    def _call_test_commands_detailed(
        self,
        *,
        snap: InventorySnapshot | None = None,
        **kwargs: Any,
    ) -> Any:
        svcs = snap.services if snap is not None else self.services
        test_fn = svcs.execution.test_commands
        try:
            return test_fn(**kwargs, include_details=True)
        except TypeError as exc:
            if "include_details" in str(exc):
                return test_fn(**kwargs)
            raise

    def _build_mcp_results_list(
        self,
        raw_results: Any,
        *,
        commands: list[str],
        is_test: bool,
        context_name: str,
        snap: InventorySnapshot | None = None,
    ) -> tuple[list[dict[str, Any]], set[str]]:
        durations_map = self._get_durations_map(snap=snap)
        default_dur_ms = self._get_default_duration_ms(snap=snap)
        items: list[dict[str, Any]] = []
        all_secrets: set[str] = set()
        if not isinstance(raw_results, dict):
            return items, all_secrets

        for node_name, val in raw_results.items():
            public_meta, known_secrets = self._resolve_node_exec_context(
                node_name, snap=snap
            )
            all_secrets.update(known_secrets)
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
                redact_enabled=self.output_config.redact_secrets,
                output_cache=self.output_cache,
                max_inline_chars=self.output_config.max_inline_chars,
                max_file_bytes=self.output_config.max_file_bytes,
                context_name=context_name,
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
        return items, all_secrets

    @staticmethod
    def _compute_exec_status(results_list: list[dict[str, Any]], *, is_test: bool) -> str:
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

    def _execute_run_locked(
        self,
        *,
        snap: InventorySnapshot,
        pinned_filter: str,
        commands: list[str],
        parallel: int | bool | None = None,
        timeout: int | None = None,
        command_confirms: Sequence[bool] | None = None,
    ) -> tuple[str, list[dict[str, Any]], bool, set[str]]:
        exec_kwargs: dict[str, Any] = {
            "nodes_filter": pinned_filter,
            "commands": commands,
        }
        if parallel is not None:
            exec_kwargs["parallel"] = (
                10
                if parallel is True
                else (parallel if type(parallel) is int and parallel >= 1 else 1)
            )
        if timeout is not None:
            exec_kwargs["timeout"] = timeout

        exec_fn = snap.services.execution.run_commands
        eff_confirms = (
            tuple(bool(x) for x in command_confirms)
            if command_confirms is not None
            else (False,) * len(commands)
        )
        try:
            exec_params = inspect.signature(exec_fn).parameters
            has_var_kw = any(
                p.kind is inspect.Parameter.VAR_KEYWORD for p in exec_params.values()
            )
            if has_var_kw or "capture_history" in exec_params:
                exec_kwargs["capture_history"] = False
            if any(eff_confirms):
                confirm_target = (
                    exec_fn.side_effect
                    if _is_mock_obj(exec_fn) and callable(getattr(exec_fn, "side_effect", None))
                    else exec_fn
                )
                confirm_params = inspect.signature(confirm_target).parameters
                confirm_has_var_kw = any(
                    p.kind is inspect.Parameter.VAR_KEYWORD for p in confirm_params.values()
                )
                if confirm_has_var_kw or (
                    "confirm" in confirm_params and "command_confirms" in confirm_params
                ):
                    exec_kwargs["confirm"] = True
                    exec_kwargs["command_confirms"] = eff_confirms
        except (TypeError, ValueError):
            pass
        raw_results = exec_fn(**exec_kwargs)
        results_list, known_secrets = self._build_mcp_results_list(
            raw_results,
            commands=commands,
            is_test=False,
            context_name=self._safe_context_name(snap),
            snap=snap,
        )
        fb_used = any(bool(r.get("fallback_used", False)) for r in results_list)
        if not fb_used:
            fb_map = getattr(snap.services.execution, "last_fallback_used", {})
            if isinstance(fb_map, dict):
                fb_used = any(bool(v) for v in fb_map.values())
        overall_status = self._compute_exec_status(results_list, is_test=False)
        return overall_status, results_list, fb_used, known_secrets

    def _execute_test_locked(
        self,
        *,
        snap: InventorySnapshot,
        pinned_filter: str,
        commands: list[str],
        expected: list[str],
        parallel: int | bool | None = None,
        timeout: int | None = None,
        command_confirms: Sequence[bool] | None = None,
    ) -> tuple[str, list[dict[str, Any]], bool, set[str]]:
        test_kwargs: dict[str, Any] = {
            "nodes_filter": pinned_filter,
            "commands": commands,
            "expected": expected,
        }
        if parallel is not None:
            test_kwargs["parallel"] = (
                10
                if parallel is True
                else (parallel if type(parallel) is int and parallel >= 1 else 1)
            )
        if timeout is not None:
            test_kwargs["timeout"] = timeout

        eff_confirms = (
            tuple(bool(x) for x in command_confirms)
            if command_confirms is not None
            else (False,) * len(commands)
        )
        if any(eff_confirms):
            try:
                test_fn = snap.services.execution.test_commands
                test_target = (
                    test_fn.side_effect
                    if _is_mock_obj(test_fn) and callable(getattr(test_fn, "side_effect", None))
                    else test_fn
                )
                test_params = inspect.signature(test_target).parameters
                has_var_kw = any(
                    p.kind is inspect.Parameter.VAR_KEYWORD for p in test_params.values()
                )
                if has_var_kw or (
                    "confirm" in test_params and "command_confirms" in test_params
                ):
                    test_kwargs["confirm"] = True
                    test_kwargs["command_confirms"] = eff_confirms
            except (TypeError, ValueError):
                pass

        raw_results = self._call_test_commands_detailed(snap=snap, **test_kwargs)
        results_list, known_secrets = self._build_mcp_results_list(
            raw_results,
            commands=commands,
            is_test=True,
            context_name=self._safe_context_name(snap),
            snap=snap,
        )
        fb_used = any(bool(r.get("fallback_used", False)) for r in results_list)
        if not fb_used:
            fb_map = getattr(snap.services.execution, "last_fallback_used", {})
            if isinstance(fb_map, dict):
                fb_used = any(bool(v) for v in fb_map.values())
        overall_status = self._compute_exec_status(results_list, is_test=True)
        return overall_status, results_list, fb_used, known_secrets

    # -------------------------------------------------------------------------
    # Level 1: Read-Only Inventory, Context & Policy Introspection Tools
    # -------------------------------------------------------------------------

    def list_nodes(self, filter_pattern: str = "", format_str: str = "") -> list[str]:
        """List inventory nodes, optionally filtered by regex pattern and formatted."""
        f = filter_pattern if filter_pattern else None
        fmt = format_str if format_str else None
        has_scope = self.policy_engine.config.has_folder_scope
        if filter_pattern and (
            not has_scope or not filter_pattern.strip().lower().startswith("tag:")
        ):
            validate_safe_regex(filter_pattern)
        snap = self._ensure_fresh_inventory()
        if not snap.services or not hasattr(snap.services, "nodes"):
            return []
        try:
            if not has_scope:
                with _mutation_lock_for(snap.config):
                    return snap.services.nodes.list_nodes(filter_str=f, format_str=fmt)
            if fmt:
                validate_safe_format_str(fmt)
            with _mutation_lock_for(snap.config):
                matched_ids = self._list_scoped_node_ids(snap, filter_str=f)
                if not fmt:
                    return matched_ids
                formatted_nodes: list[str] = []
                explode_fn = getattr(snap.services.nodes, "explode_unique", None)
                for n_id in matched_ids:
                    try:
                        public_meta = self.resolve_public_node_metadata(n_id, snap=snap)
                    except NodeNotFoundError:
                        continue
                    name = n_id.split("@")[0]
                    location = n_id.partition("@")[2] or "root"
                    safe_context: dict[str, str] = {k: "" for k in _ALLOWED_FORMAT_LOWER}
                    for key in ("host", "port", "protocol", "user", "jumphost"):
                        safe_context[key] = _scrub_public_field(public_meta.get(key, ""))
                    if not safe_context["protocol"]:
                        safe_context["protocol"] = "ssh"
                    safe_context["name"] = (
                        name.replace("\t", " ").replace("\r", " ").replace("\n", " ")[:1024]
                    )
                    safe_context["location"] = (
                        location.replace("\t", " ").replace("\r", " ").replace("\n", " ")[:1024]
                    )
                    safe_context["os"] = (
                        _scrub_public_field(public_meta.get("os") or "unknown") or "unknown"
                    )
                    uniques = explode_fn(n_id) if callable(explode_fn) else {}
                    if isinstance(uniques, dict):
                        for key in ("id", "folder", "subfolder"):
                            if key in uniques and uniques[key] is not None:
                                safe_context[key] = (
                                    str(uniques[key])
                                    .replace("\t", " ")
                                    .replace("\r", " ")
                                    .replace("\n", " ")[:1024]
                                )
                    for key in _ALLOWED_FORMAT_LOWER:
                        safe_context[key.upper()] = safe_context[key].upper()
                    try:
                        formatted_nodes.append(fmt.format_map(safe_context))
                    except (KeyError, IndexError, ValueError):
                        formatted_nodes.append(n_id)
                return formatted_nodes
        except InvalidConfigurationError as exc:
            raise ValueError(str(exc)) from None

    def list_folders(self, filter_pattern: str = "") -> list[str]:
        """List inventory folders, optionally filtered by regex pattern."""
        if filter_pattern:
            validate_safe_regex(filter_pattern)
        snap = self._ensure_fresh_inventory()
        if not snap.services or not hasattr(snap.services, "nodes"):
            return []
        f = filter_pattern if filter_pattern else None
        with _mutation_lock_for(snap.config):
            folders = list(snap.services.nodes.list_folders(filter_str=f) or ())
            if self.policy_engine.config.has_folder_scope:
                return [fld for fld in folders if self._is_folder_in_scope(fld, snap=snap)]
            return folders

    def get_node_info(self, node_name: str) -> dict:
        """Get full configuration metadata for a specific node with secrets masked."""
        snap = self._ensure_fresh_inventory()
        if not snap.services or not hasattr(snap.services, "nodes"):
            return {"error": "Node service unavailable."}
        try:
            with _mutation_lock_for(snap.config):
                canonical_nid = node_name
                if self.policy_engine.config.has_folder_scope:
                    case_sens = self._snapshot_case_sensitive(snap)
                    in_scope_ids = self._list_scoped_node_ids(snap)
                    if case_sens:
                        exact = [n for n in in_scope_ids if n == node_name]
                    else:
                        q_low = str(node_name).lower()
                        exact = [n for n in in_scope_ids if n.lower() == q_low]
                    if len(exact) != 1:
                        return {
                            "error": f"Node '{node_name}' not found: Node '{node_name}' not found."
                        }
                    canonical_nid = exact[0]
                details = snap.services.nodes.get_node_details(canonical_nid)
                if hasattr(snap.services, "profiles"):
                    with contextlib.suppress(Exception):
                        details = snap.services.profiles.resolve_node_data(details)
                masked = self._mask_secrets(details)
                if isinstance(masked, dict) and self.policy_engine.config.has_folder_scope:
                    jh_masked = self._mask_out_of_scope_jumphost(
                        snap, canonical_nid, masked.get("jumphost", "")
                    )
                    if "jumphost" in masked or jh_masked:
                        masked["jumphost"] = jh_masked
                return masked
        except Exception as e:  # noqa: BLE001
            return {"error": f"Node '{node_name}' not found: {e}"}

    def list_profiles(self, filter_pattern: str = "") -> list[str]:
        """List all available node connection profiles."""
        if self.policy_engine.config.has_folder_scope:
            self._safe_audit_nonfatal(
                event_type="read",
                tool="list_profiles",
                decision="denied",
                reason="list_profiles is disabled when folder scoping is active",
                status="denied",
            )
            raise PermissionError(
                "Permission denied: list_profiles is disabled when folder scoping is active"
            )
        if filter_pattern:
            validate_safe_regex(filter_pattern)
        snap = self._ensure_fresh_inventory()
        if not snap.services or not hasattr(snap.services, "profiles"):
            return []
        f = filter_pattern if filter_pattern else None
        with _mutation_lock_for(snap.config):
            return snap.services.profiles.list_profiles(filter_str=f)

    def get_active_context(self) -> dict:
        """Get active context name, matching regex patterns, reload state, and policy info."""
        snap = self._ensure_fresh_inventory()
        pol = self.policy_engine.config
        base_fields = {
            "inventory_hash": snap.inventory_hash,
            "inventory_hash_source": snap.inventory_hash_source,
            "loaded_at": snap.loaded_at,
            "reload_count": self.reloader.reload_count,
            "revision": snap.revision,
            "stale": snap.stale,
            "last_reload_error": snap.last_reload_error,
            "policy_mode": "native_2axis",
            "policy_hash": self.policy_engine.policy_hash,
            "device_mode": pol.device_mode,
            "inventory_mode": pol.inventory_mode,
            "approval_mode": pol.approval_mode,
            "client_supports_elicitation": False,
            "proposal_store_available": self.proposal_store is not None,
            "allow_inventory_delete": pol.allow_inventory_delete,
            "allow_destructive": pol.allow_destructive,
            "elicit_write_folders": list(pol.elicit_write_folders),
            "elicit_timeout_seconds": pol.elicit_timeout_seconds,
            "sftp_staging_enabled": bool(pol.sftp_staging_dir is not None),
            "sftp_staging_per_user": bool(pol.sftp_staging_per_user),
            "allowed_folders": list(pol.allowed_folders),
            "deny_folders": list(pol.deny_folders),
            "hide_write_tools": bool(pol.hide_write_tools),
            "context_enforced": not pol.has_folder_scope,
        }
        if pol.has_folder_scope:
            return {
                "context": "folder_scoped",
                "patterns": [],
                **base_fields,
            }
        if not snap.services or not hasattr(snap.services, "context"):
            return {
                "context": "all",
                "patterns": [".*"],
                **base_fields,
            }
        try:
            with _mutation_lock_for(snap.config):
                ctx_name = snap.services.context.current_context
                patterns = [p.pattern for p in snap.services.context.get_active_regexes()]
            return {
                "context": ctx_name,
                "patterns": patterns,
                **base_fields,
            }
        except Exception as e:  # noqa: BLE001
            return {
                "context": "unknown",
                "error": str(e),
                **base_fields,
            }

    def search_nodes(
        self,
        os: str = "",
        folder: str = "",
        tag_key: str = "",
        tag_value: str = "",
        host_or_cidr: str = "",
        protocol: str = "",
        jumphost: str = "",
        filter_pattern: str = "",
        max_results: int = 200,
    ) -> dict[str, Any]:
        """Search inventory nodes using public non-secret metadata only."""
        snap = self._ensure_fresh_inventory()
        if not snap.services or not hasattr(snap.services, "nodes"):
            return {
                "status": "error",
                "success": False,
                "error": "Node service unavailable.",
                "nodes": [],
            }

        if tag_key and (str(tag_key).strip().startswith("_") or is_sensitive_key(tag_key)):
            return {
                "status": "error",
                "success": False,
                "error": f"Tag key '{tag_key}' is restricted and cannot be queried",
                "nodes": [],
            }

        if filter_pattern:
            try:
                validate_safe_regex(filter_pattern)
            except ValueError as exc:
                return {"status": "error", "success": False, "error": str(exc), "nodes": []}

        if type(max_results) is not int or max_results < 1:
            return {
                "status": "error",
                "success": False,
                "error": "max_results must be an integer >= 1",
                "nodes": [],
            }
        eff_max = min(max_results, 1000)

        target_net: ipaddress.IPv4Network | ipaddress.IPv6Network | None = None
        host_needle = str(host_or_cidr or "").strip()
        if host_needle and "/" in host_needle:
            try:
                target_net = ipaddress.ip_network(host_needle, strict=False)
            except ValueError:
                return {
                    "status": "error",
                    "success": False,
                    "error": f"Invalid CIDR filter: '{host_needle}'",
                    "nodes": [],
                }

        has_os_query = (isinstance(os, str) and os.strip(" ") != "") or (
            os is not None and not isinstance(os, str) and os != ""
        )
        raw_os_q = "unknown"
        norm_os_q = "unknown"
        if has_os_query:
            raw_os_q, os_query_valid = _normalize_os_raw_with_validity(os)
            if not os_query_valid:
                return {
                    "status": "success",
                    "success": True,
                    "count": 0,
                    "total_matched": 0,
                    "truncated": False,
                    "nodes": [],
                }
            norm_os_q = normalize_os_alias(raw_os_q)
        folder_q = str(folder or "").strip().lower().lstrip("@")
        proto_q = str(protocol or "").strip().lower()
        jump_q = str(jumphost or "").strip().lower()
        tk_q = str(tag_key or "").strip()
        tv_q = str(tag_value or "")

        matched: list[dict[str, Any]] = []
        with _mutation_lock_for(snap.config):
            candidate_nodes = self._list_scoped_node_ids(
                snap, filter_str=filter_pattern or None
            )
            for n_id in candidate_nodes:
                try:
                    public_meta = self.resolve_public_node_metadata(n_id, snap=snap)
                except Exception as exc:  # noqa: BLE001
                    logger.debug("Skipping node '%s' during search_nodes: %s", n_id, exc)
                    continue

                explode_fn = getattr(snap.services.nodes, "explode_unique", None)
                uniques = explode_fn(n_id) if callable(explode_fn) else {}
                uniques_dict = uniques if isinstance(uniques, dict) else {}
                short_id = str(uniques_dict.get("id") or n_id.split("@")[0])
                node_folder = str(uniques_dict.get("folder") or "")
                node_subfolder = str(uniques_dict.get("subfolder") or "")
                node_host = str(public_meta.get("host") or "")
                node_proto = str(public_meta.get("protocol") or "ssh")
                node_user = str(public_meta.get("user") or "")
                node_jump = str(public_meta.get("jumphost") or "")
                raw_node_os = normalize_os_raw(public_meta.get("os") or "unknown")

                raw_port = public_meta.get("port")
                port_val: int | None = None
                if raw_port not in (None, "") and type(raw_port) is not bool:
                    with contextlib.suppress(ValueError, TypeError):
                        port_val = int(raw_port)

                raw_tags = public_meta.get("tags")
                clean_tags = _redact_tags_leaves(raw_tags) if isinstance(raw_tags, dict) else {}

                if has_os_query:
                    node_os_match = (
                        raw_node_os == raw_os_q
                        or (
                            norm_os_q != "unknown"
                            and normalize_os_alias(raw_node_os) == norm_os_q
                        )
                        or (
                            raw_os_q in OS_FAMILIES
                            and resolve_os_family(raw_node_os) == raw_os_q
                        )
                    )
                    if not node_os_match:
                        continue
                if folder_q:
                    loc_str = n_id.partition("@")[2].lower()
                    sub_combo = f"{node_subfolder}@{node_folder}".lower() if node_subfolder else ""
                    if (
                        node_folder.lower() != folder_q
                        and loc_str != folder_q
                        and sub_combo != folder_q
                    ):
                        continue
                if proto_q and node_proto.lower() != proto_q:
                    continue
                if jump_q and node_jump.lower() != jump_q:
                    continue
                if host_needle:
                    if target_net is not None:
                        try:
                            if ipaddress.ip_address(node_host) not in target_net:
                                continue
                        except ValueError:
                            continue
                    elif node_host.lower() != host_needle.lower():
                        continue
                if tk_q:
                    if tk_q not in clean_tags:
                        continue
                    if tv_q != "" and str(clean_tags[tk_q]) != tv_q:
                        continue
                elif tv_q != "" and not any(str(v) == tv_q for v in clean_tags.values()):
                    continue

                item = SearchNodeItem(
                    node=n_id,
                    id=short_id,
                    folder=node_folder,
                    subfolder=node_subfolder,
                    host=node_host,
                    port=port_val,
                    protocol=node_proto,
                    user=node_user,
                    jumphost=node_jump,
                    os=raw_node_os,
                    tags=clean_tags,
                )
                matched.append(item.to_dict())

        out = matched[:eff_max]
        return {
            "status": "success",
            "success": True,
            "count": len(out),
            "total_matched": len(matched),
            "truncated": len(matched) > eff_max,
            "nodes": out,
        }

    def explain_policy(
        self,
        nodes_filter: str,
        commands: list[str] | str,
        os_name: str = "",
        confirm: bool = False,
    ) -> dict[str, Any]:
        """Dry-run Axis B policy evaluation against resolved inventory without SSH connections."""
        snap = self._ensure_fresh_inventory()
        if type(confirm) is not bool:
            return self._execution_envelope(
                status="error",
                snap=snap,
                extra={
                    "allowed": False,
                    "decision": "error",
                    "requires_elicitation": False,
                    "evaluations": [],
                    "error": "Parameter 'confirm' must be a strict bool",
                },
            )
        try:
            raw_commands = self._parse_json_list_or_lines(commands, allow_empty_str=False)
            parsed_commands, cmd_confirms = normalize_command_specs(
                raw_commands,
                default_confirm=confirm,
                allow_dict_items=False,
            )
        except (ValueError, TypeError) as exc:
            return self._execution_envelope(
                status="error",
                snap=snap,
                extra={
                    "allowed": False,
                    "decision": "error",
                    "requires_elicitation": False,
                    "evaluations": [],
                    "error": str(exc),
                },
            )
        if not parsed_commands:
            return self._execution_envelope(
                status="error",
                snap=snap,
                extra={
                    "allowed": False,
                    "decision": "error",
                    "requires_elicitation": False,
                    "evaluations": [],
                    "error": "Parameter 'commands' must contain at least one command",
                },
            )

        decision_status, resolved, _, node_meta_map, err_msg = self._resolve_and_authorize_targets(
            snap, nodes_filter, [], allow_sftp_protocol=True
        )
        evaluations: list[dict[str, Any]] = []
        cfg_dict = getattr(snap.config, "config", None)
        case_sens = bool(cfg_dict.get("case", False)) if isinstance(cfg_dict, dict) else False
        redact_on = bool(self.output_config.redact_secrets)
        node_secrets_map: dict[str, set[str]] = {}
        self._collect_node_secrets_map(
            snap, resolved, node_secrets_map, decrypt_secrets=False
        )
        all_known_secrets: set[str] = set()
        for nsec in node_secrets_map.values():
            all_known_secrets.update(nsec)

        for nid in resolved:
            meta = node_meta_map.get(nid, {})
            nsec = node_secrets_map.get(nid, set())
            actual_os = self._resolve_meta_os_name(meta, snap)
            eff_proto = str(meta.get("protocol") or "ssh").strip().lower() or "ssh"
            evs = self._evaluate_explain_items_for_node(
                nid=nid,
                meta=meta,
                proto=eff_proto,
                commands=parsed_commands,
                actual_os=actual_os,
                os_override=os_name,
                known_secrets=nsec,
                case_sensitive=case_sens,
                target_decision_status=decision_status,
                target_err_msg=err_msg,
                command_confirms=cmd_confirms,
            )
            for ev in evs:
                evaluations.append(
                    {
                        "node": ev["node"],
                        "normalized_os": ev["normalized_os"],
                        "actual_normalized_os": ev["actual_normalized_os"],
                        "os_family": ev["os_family"],
                        "actual_os_family": ev["actual_os_family"],
                        "os_override_used": ev["os_override_used"],
                        "command": ev["command"],
                        "tier": ev["tier"],
                        "allowed": ev["allowed"],
                        "decision": ev["decision"],
                        "requires_elicitation": ev["requires_elicitation"],
                        "confirm": ev.get("confirm", False),
                        "interactive_rule": ev.get("interactive_rule"),
                        "requires_confirm": ev.get("requires_confirm", False),
                        "reason": ev["reason"],
                        "warnings": ev["warnings"],
                    }
                )

        red_err_msg = (
            redact_output(err_msg, known_secrets=all_known_secrets, enabled=redact_on)[0]
            if err_msg
            else None
        )
        any_denied = (decision_status == "denied") or any(
            e["decision"] == "denied" for e in evaluations
        )
        any_cmd_err = any(e["decision"] == "error" for e in evaluations)
        any_elicit = bool(evaluations) and any(
            e["requires_elicitation"] for e in evaluations
        )
        if any_denied:
            overall_allowed = False
            overall_decision = "denied"
            overall_requires_elicit = False
        elif decision_status == "error" or any_cmd_err or not evaluations:
            overall_allowed = False
            overall_decision = "error"
            overall_requires_elicit = False
            if red_err_msg is None and any_cmd_err:
                red_err_msg = next(
                    e["reason"] for e in evaluations if e["decision"] == "error"
                )
        elif any_elicit:
            overall_allowed = False
            overall_decision = "elicit_required"
            overall_requires_elicit = True
        else:
            overall_allowed = True
            overall_decision = "allowed"
            overall_requires_elicit = False

        audit_reason = red_err_msg or (
            "Policy allows execution"
            if overall_allowed
            else (
                "Policy requires MCP elicitation for execution"
                if overall_requires_elicit
                else "Policy denies execution"
            )
        )
        self._safe_audit_nonfatal(
            event_type="explain",
            tool="explain_policy",
            decision=overall_decision,
            reason=audit_reason,
            snap=snap,
            targets=resolved,
            commands=parsed_commands,
            status="success" if decision_status != "error" else "error",
            known_secrets=all_known_secrets,
        )
        return self._execution_envelope(
            status="success" if decision_status != "error" else "error",
            snap=snap,
            extra={
                "allowed": overall_allowed,
                "decision": overall_decision,
                "requires_elicitation": overall_requires_elicit,
                "resolved_nodes": resolved,
                "evaluations": evaluations,
                "sftp_staging_enabled": bool(self.policy_engine.config.sftp_staging_dir is not None),
                "sftp_staging_per_user": bool(self.policy_engine.config.sftp_staging_per_user),
                "error": red_err_msg,
            },
        )

    # -------------------------------------------------------------------------
    # Level 2: Execution, Testing, and Playbooks Tools
    # -------------------------------------------------------------------------

    @staticmethod
    def _parse_json_list_or_lines(
        raw_val: list[str] | str, *, allow_empty_str: bool = False
    ) -> list[str]:
        if isinstance(raw_val, str):
            if len(raw_val.encode("utf-8", errors="replace")) > MAX_JSON_INPUT_BYTES:
                raise ValueError(f"Input exceeds maximum size of {MAX_JSON_INPUT_BYTES} bytes")
            stripped = raw_val.strip()
            if stripped.startswith(("[", "{")):
                parsed = validate_json_depth_and_size(
                    stripped,
                    max_bytes=MAX_JSON_INPUT_BYTES,
                    max_depth=MAX_JSON_INPUT_DEPTH,
                )
                return parsed if isinstance(parsed, list) else [raw_val]
            return (
                ([raw_val] if raw_val else [])
                if allow_empty_str
                else [c.strip() for c in raw_val.splitlines() if c.strip()]
            )
        if isinstance(raw_val, list):
            validate_json_depth_and_size(
                raw_val,
                max_bytes=MAX_JSON_INPUT_BYTES,
                max_depth=MAX_JSON_INPUT_DEPTH,
            )
            return raw_val
        return [str(raw_val)] if (raw_val or not allow_empty_str) else []

    def _execute_commands_inner_locked(
        self,
        *,
        snap: InventorySnapshot,
        tool_name: str,
        event_type: str,
        pinned_filter: str,
        resolved: list[str],
        parsed_commands: list[str],
        expected: list[str] | None,
        parallel: int | bool | None,
        timeout: int,
        t0: float,
        decided_by: str | None = None,
        extra_envelope: dict[str, Any] | None = None,
        extra_known_secrets: Iterable[str] = (),
        command_confirms: Sequence[bool] | None = None,
    ) -> dict[str, Any]:
        """Run or test commands under already-held host locks, handling sanitization and audit."""
        redact_on = bool(self.output_config.redact_secrets)
        extra_secs = {s for s in extra_known_secrets if isinstance(s, str) and len(s) >= 4}
        eff_confirms = (
            tuple(bool(x) for x in command_confirms)
            if command_confirms is not None
            else (False,) * len(parsed_commands)
        )
        confirm_auth = bool(any(eff_confirms))
        with ScopedSessionRedactor(
            config_obj=snap.config,
            targets=resolved,
            enabled=redact_on,
            decrypt_secrets=True,
        ) as jit_redactor:
            try:
                if expected is not None:
                    overall_status, results_list, fb_used, known_secrets = self._execute_test_locked(
                        snap=snap,
                        pinned_filter=pinned_filter,
                        commands=parsed_commands,
                        expected=expected,
                        parallel=parallel,
                        timeout=timeout,
                        command_confirms=eff_confirms,
                    )
                else:
                    overall_status, results_list, fb_used, known_secrets = self._execute_run_locked(
                        snap=snap,
                        pinned_filter=pinned_filter,
                        commands=parsed_commands,
                        parallel=parallel,
                        timeout=timeout,
                        command_confirms=eff_confirms,
                    )
            except Exception as e:  # noqa: BLE001
                ctx_label = "test execution failed" if expected is not None else "command execution failed"
                if isinstance(e, KeybagLockedError):
                    err_code = "VAULT_LOCKED"
                elif isinstance(e, AADOwnerMismatchError):
                    err_code = "AAD_OWNER_MISMATCH"
                elif isinstance(e, SecretKeyMismatchError):
                    err_code = "SECRET_KEY_MISMATCH"
                elif isinstance(e, ActiveKeyMismatchError):
                    err_code = "ACTIVE_KEY_MISMATCH"
                else:
                    err_code = "AUTH_FAILED"
                san = sanitize_exception(e, code=err_code, context_label=ctx_label)
                err_known = (
                    set(jit_redactor.known_secrets)
                    | self._collect_targets_known_secrets(snap, resolved)
                    | extra_secs
                )
                self._safe_audit_nonfatal(
                    event_type=event_type,
                    tool=tool_name,
                    decision="error",
                    reason=str(san),
                    snap=snap,
                    targets=resolved,
                    commands=parsed_commands,
                    status="error",
                    duration_ms=int((time.monotonic() - t0) * 1000),
                    decided_by=decided_by,
                    known_secrets=err_known,
                )
                err_extra: dict[str, Any] = {"error": str(san)}
                if extra_envelope:
                    for k in ("elicitation_approved", "decided_by", "decision_reason"):
                        if k in extra_envelope:
                            err_extra[k] = extra_envelope[k]
                return self._execution_envelope(
                    status="error",
                    results=[],
                    snap=snap,
                    extra=err_extra,
                )

        if extra_secs:
            for item in results_list:
                if isinstance(item, dict):
                    if isinstance(item.get("command"), str):
                        item["command"], _ = redact_output(
                            item["command"], known_secrets=extra_secs, enabled=True
                        )
                    if isinstance(item.get("commands"), list):
                        item["commands"] = [
                            redact_output(str(c), known_secrets=extra_secs, enabled=True)[0]
                            for c in item["commands"]
                        ]
                    if isinstance(item.get("stdout"), str):
                        item["stdout"], _ = redact_output(
                            item["stdout"], known_secrets=extra_secs, enabled=True
                        )
                    if isinstance(item.get("stderr"), str):
                        item["stderr"], _ = redact_output(
                            item["stderr"], known_secrets=extra_secs, enabled=True
                        )

        dur_ms = max(0, int((time.monotonic() - t0) * 1000))
        output_ids = [str(r["output_id"]) for r in results_list if r.get("output_id")]
        total_confirmations = sum(
            int(r.get("confirmations_sent", 0) or 0) for r in results_list
        )
        audit_reason = (
            "Test execution completed" if expected is not None else "Command execution completed"
        )
        try:
            self._emit_audit(
                event_type=event_type,
                tool=tool_name,
                decision="allowed",
                reason=audit_reason,
                snap=snap,
                targets=resolved,
                commands=parsed_commands,
                status=overall_status,
                duration_ms=dur_ms,
                output_ids=output_ids,
                decided_by=decided_by,
                known_secrets=set(known_secrets) | extra_secs,
                confirm_authorized=confirm_auth,
                confirmations_sent=total_confirmations,
            )
        except OSError as exc:
            if self.policy_engine.config.audit_fail_closed:
                fail_extra: dict[str, Any] = {
                    "fallback_used": fb_used,
                    "audit_error": sanitize_log_message(str(exc)),
                    "error": f"Audit logging failed (fail-closed): {sanitize_log_message(str(exc))}",
                }
                if extra_envelope:
                    fail_extra.update(extra_envelope)
                return self._execution_envelope(
                    status="error",
                    results=results_list,
                    snap=snap,
                    extra=fail_extra,
                )

        ok_extra: dict[str, Any] = {"fallback_used": fb_used}
        if extra_envelope:
            ok_extra.update(extra_envelope)
        return self._execution_envelope(
            status=overall_status,
            results=results_list,
            snap=snap,
            extra=ok_extra,
        )

    def _run_or_test_with_resolved(
        self,
        *,
        snap: InventorySnapshot,
        tool_name: str,
        event_type: str,
        parsed_commands: list[str],
        expected: list[str] | None,
        resolved: list[str],
        pinned_filter: str,
        node_meta_map: dict[str, dict[str, Any]],
        parallel: int | bool | None,
        timeout: int,
        t0: float,
        command_confirms: Sequence[bool] | None = None,
    ) -> dict[str, Any]:
        """Verify fail-closed audit, acquire per-host lock, and execute commands/tests."""
        if self.policy_engine.config.audit_fail_closed:
            try:
                self.audit_logger.verify_writable()
            except OSError as exc:
                return self._execution_envelope(
                    status="error",
                    results=[],
                    snap=snap,
                    extra={
                        "error": f"Audit log unavailable (fail-closed): {sanitize_log_message(str(exc))}"
                    },
                )

        host_keys = self._host_lock_keys_for_targets(resolved, node_meta_map)
        wait_budget = HostExecutionLocker.compute_wait_budget(timeout)
        try:
            with self.host_locker.acquire(host_keys, timeout=wait_budget):
                return self._execute_commands_inner_locked(
                    snap=snap,
                    tool_name=tool_name,
                    event_type=event_type,
                    pinned_filter=pinned_filter,
                    resolved=resolved,
                    parsed_commands=parsed_commands,
                    expected=expected,
                    parallel=parallel,
                    timeout=timeout,
                    t0=t0,
                    command_confirms=command_confirms,
                )
        except HostBusyError as exc:
            self._safe_audit_nonfatal(
                event_type=event_type,
                tool=tool_name,
                decision="error",
                reason=str(exc),
                snap=snap,
                targets=resolved,
                commands=parsed_commands,
                status="error",
                duration_ms=int((time.monotonic() - t0) * 1000),
                known_secrets=self._collect_targets_known_secrets(snap, resolved),
            )
            return self._execution_envelope(
                status="error",
                results=[],
                snap=snap,
                extra={"error": str(exc)},
            )

    def run_commands(
        self,
        nodes_filter: str,
        commands: list[str] | str,
        parallel: bool = True,
        timeout: int = 30,
        confirm: bool = False,
    ) -> dict:
        """Execute commands on policy-authorized targets under per-host locking."""
        t0 = time.monotonic()
        snap = self._ensure_fresh_inventory()
        if not snap.services or not hasattr(snap.services, "execution"):
            return self._execution_envelope(
                status="error",
                results=[],
                snap=snap,
                extra={"error": "Execution service unavailable."},
            )
        if type(confirm) is not bool:
            return self._execution_envelope(
                status="error",
                results=[],
                snap=snap,
                extra={"error": "Parameter 'confirm' must be a strict bool"},
            )

        try:
            raw_commands = self._parse_json_list_or_lines(commands, allow_empty_str=False)
            parsed_commands, cmd_confirms = normalize_command_specs(
                raw_commands,
                default_confirm=confirm,
                allow_dict_items=False,
            )
        except (ValueError, TypeError) as exc:
            return self._execution_envelope(
                status="error",
                results=[],
                snap=snap,
                extra={"error": str(exc)},
            )
        if not parsed_commands:
            return self._execution_envelope(
                status="error",
                results=[],
                snap=snap,
                extra={"error": "Parameter 'commands' must contain at least one command"},
            )

        decision_status, resolved, pinned_filter, node_meta_map, err_msg = (
            self._resolve_and_authorize_targets(
                snap,
                nodes_filter,
                parsed_commands,
                command_confirms=cmd_confirms,
            )
        )
        if decision_status != "allowed":
            self._safe_audit_nonfatal(
                event_type="exec",
                tool="run_commands",
                decision=decision_status,
                reason=err_msg or "Policy denied execution",
                snap=snap,
                targets=resolved,
                commands=parsed_commands,
                status=decision_status,
                known_secrets=self._collect_targets_known_secrets(snap, resolved),
            )
            return self._execution_envelope(
                status=decision_status,
                results=[],
                snap=snap,
                extra={"error": err_msg},
            )

        return self._run_or_test_with_resolved(
            snap=snap,
            tool_name="run_commands",
            event_type="exec",
            parsed_commands=parsed_commands,
            expected=None,
            resolved=resolved,
            pinned_filter=pinned_filter,
            node_meta_map=node_meta_map,
            parallel=parallel,
            timeout=timeout,
            t0=t0,
            command_confirms=cmd_confirms,
        )

    def test_commands(
        self,
        nodes_filter: str,
        commands: list[str] | str,
        expected: list[str] | str = "",
        parallel: bool = True,
        timeout: int = 30,
        confirm: bool = False,
    ) -> dict:
        """Execute commands and assert expected patterns on policy-authorized targets."""
        t0 = time.monotonic()
        snap = self._ensure_fresh_inventory()
        if not snap.services or not hasattr(snap.services, "execution"):
            return self._execution_envelope(
                status="error",
                results=[],
                snap=snap,
                extra={"error": "Execution service unavailable."},
            )
        if type(confirm) is not bool:
            return self._execution_envelope(
                status="error",
                results=[],
                snap=snap,
                extra={"error": "Parameter 'confirm' must be a strict bool"},
            )

        try:
            raw_commands = self._parse_json_list_or_lines(commands, allow_empty_str=False)
            parsed_commands, cmd_confirms = normalize_command_specs(
                raw_commands,
                default_confirm=confirm,
                allow_dict_items=False,
            )
            parsed_expected = self._parse_json_list_or_lines(expected, allow_empty_str=True)
        except (ValueError, TypeError) as exc:
            return self._execution_envelope(
                status="error",
                results=[],
                snap=snap,
                extra={"error": str(exc)},
            )

        non_empty_expected = [e for e in parsed_expected if isinstance(e, str) and e != ""]
        if not non_empty_expected:
            return self._execution_envelope(
                status="error",
                results=[],
                snap=snap,
                extra={"error": "Parameter 'expected' must contain at least one non-empty pattern"},
            )
        for pat in non_empty_expected:
            try:
                validate_safe_regex(pat)
            except ValueError as exc:
                return self._execution_envelope(
                    status="error",
                    results=[],
                    snap=snap,
                    extra={"error": str(exc)},
                )

        decision_status, resolved, pinned_filter, node_meta_map, err_msg = (
            self._resolve_and_authorize_targets(
                snap,
                nodes_filter,
                parsed_commands,
                command_confirms=cmd_confirms,
            )
        )
        if decision_status != "allowed":
            self._safe_audit_nonfatal(
                event_type="test",
                tool="test_commands",
                decision=decision_status,
                reason=err_msg or "Policy denied execution",
                snap=snap,
                targets=resolved,
                commands=parsed_commands,
                status=decision_status,
                known_secrets=self._collect_targets_known_secrets(snap, resolved),
            )
            return self._execution_envelope(
                status=decision_status,
                results=[],
                snap=snap,
                extra={"error": err_msg},
            )

        return self._run_or_test_with_resolved(
            snap=snap,
            tool_name="test_commands",
            event_type="test",
            parsed_commands=parsed_commands,
            expected=non_empty_expected,
            resolved=resolved,
            pinned_filter=pinned_filter,
            node_meta_map=node_meta_map,
            parallel=parallel,
            timeout=timeout,
            t0=t0,
            command_confirms=cmd_confirms,
        )

    @staticmethod
    def _load_playbook_yaml(playbook_yaml: str) -> Any:
        if not isinstance(playbook_yaml, str):
            raise TypeError("Playbook YAML must be a string.")
        if len(playbook_yaml.encode("utf-8", errors="replace")) > MAX_PLAYBOOK_YAML_BYTES:
            raise ValueError(
                f"Playbook YAML exceeds maximum allowed size of {MAX_PLAYBOOK_YAML_BYTES} bytes."
            )
        return yaml.load(playbook_yaml, Loader=_NoAliasSafeLoader)

    def _validate_playbook_schema(
        self, playbook_yaml: str
    ) -> tuple[bool, list[dict[str, Any]], str | None]:
        """Validate playbook YAML syntax, schema, unique task names, commands, and regexes."""
        try:
            data = self._load_playbook_yaml(playbook_yaml)
        except (TypeError, ValueError) as exc:
            return False, [], sanitize_log_message(str(exc))
        except Exception as exc:  # noqa: BLE001
            return False, [], f"YAML Syntax Error: {sanitize_log_message(str(exc))}"

        if not isinstance(data, dict):
            return False, [], "Playbook must be a YAML dictionary."

        if "tasks" not in data:
            return False, [], "Playbook missing mandatory root 'tasks' key."

        tasks = data["tasks"]
        if not isinstance(tasks, list):
            return False, [], "'tasks' must be a list of tasks."

        normalized_tasks: list[dict[str, Any]] = []
        seen_names: set[str] = set()

        for idx, task in enumerate(tasks):
            if not isinstance(task, dict):
                return False, [], f"Task index {idx} must be a dictionary."

            raw_name = task.get("name", f"Task {idx}")
            mandatory = ["name", "action", "nodes", "commands", "output"]
            missing = [f for f in mandatory if f not in task]
            if missing:
                return (
                    False,
                    [],
                    f"Task '{raw_name}' (index {idx}) is missing mandatory fields: {missing}",
                )

            name = str(task.get("name", f"task_{idx}"))
            if name in seen_names:
                return False, [], f"Duplicate playbook task name: '{name}'"
            seen_names.add(name)

            nodes = task["nodes"]
            if not isinstance(nodes, (str, list)):
                return (
                    False,
                    [],
                    f"Task '{name}' (index {idx}) 'nodes' must be a string or list of strings.",
                )
            if isinstance(nodes, list):
                for n_idx, node_item in enumerate(nodes):
                    if not isinstance(node_item, str):
                        return (
                            False,
                            [],
                            f"Task '{name}' (index {idx}) 'nodes' contains non-string at index {n_idx}: {node_item}",
                        )
                norm_nodes: str | list[str] = list(nodes)
            else:
                norm_nodes = nodes

            action = task["action"]
            if action not in ["run", "test", "configure"]:
                return (
                    False,
                    [],
                    f"Task '{name}' (index {idx}) invalid action '{action}'. Choices: 'run', 'test', 'configure'.",
                )

            if action == "test" and "expected" not in task:
                return (
                    False,
                    [],
                    f"Task '{name}' (index {idx}) action 'test' requires 'expected' key.",
                )

            output = task["output"]
            if output not in [None, "stdout", "null"] and not str(output).startswith("/"):
                return (
                    False,
                    [],
                    f"Task '{name}' (index {idx}) output '{output}' must be 'stdout', 'null' or an absolute path.",
                )

            raw_options = task.get("options")
            if raw_options is None:
                task_options: dict[str, Any] = {}
            elif isinstance(raw_options, dict):
                bad_opt_keys = sorted(
                    str(k) for k in raw_options if k not in {"confirm", "parallel", "timeout"}
                )
                if bad_opt_keys:
                    return (
                        False,
                        [],
                        f"Task '{name}' contains unsupported option(s): {bad_opt_keys}",
                    )
                task_options = raw_options
            else:
                return (
                    False,
                    [],
                    f"Task '{name}' 'options' must be a dictionary.",
                )
            task_confirm = task_options.get("confirm", False)
            if type(task_confirm) is not bool:
                return (
                    False,
                    [],
                    f"Task '{name}' 'options.confirm' must be a strict bool.",
                )

            try:
                raw_cmds = self._parse_json_list_or_lines(
                    task.get("commands", []), allow_empty_str=False
                )
                commands, cmd_confirms = normalize_command_specs(
                    raw_cmds,
                    default_confirm=task_confirm,
                    allow_dict_items=True,
                )
            except (ValueError, TypeError) as exc:
                return (
                    False,
                    [],
                    f"Invalid commands in task '{name}': {sanitize_log_message(str(exc))}",
                )
            if not commands:
                return False, [], f"Task '{name}' must specify at least one command"

            expected_list: list[str] = []
            if action == "test":
                try:
                    raw_exp = self._parse_json_list_or_lines(
                        task.get("expected", []), allow_empty_str=True
                    )
                except ValueError as exc:
                    return (
                        False,
                        [],
                        f"Invalid expected in task '{name}': {sanitize_log_message(str(exc))}",
                    )
                expected_list = [e for e in raw_exp if isinstance(e, str) and e != ""]
                if not expected_list:
                    return (
                        False,
                        [],
                        f"Task '{name}' action 'test' requires at least one non-empty expected pattern",
                    )
                for pat in expected_list:
                    try:
                        validate_safe_regex(pat)
                    except ValueError as exc:
                        return (
                            False,
                            [],
                            f"Invalid expected pattern in task '{name}': {sanitize_log_message(str(exc))}",
                        )

            normalized_tasks.append(
                {
                    "name": name,
                    "action": str(action),
                    "nodes": norm_nodes,
                    "commands": commands,
                    "command_confirms": list(cmd_confirms),
                    "expected": expected_list,
                    "output": output,
                }
            )

        return True, normalized_tasks, None

    def _sanitize_validate_error(
        self,
        exc: BaseException,
        *,
        known_secrets: Iterable[str] = (),
    ) -> str:
        """Sanitize control chars, redact secrets, and replace absolute paths with <redacted-path>."""
        redact_enabled = bool(self.output_config.redact_secrets)
        msg = sanitize_log_message(str(exc))
        msg, _ = redact_output(msg, known_secrets=known_secrets, enabled=redact_enabled)
        msg = _ABS_PATH_RE.sub("<redacted-path>", msg)
        msg, _ = redact_output(msg, known_secrets=known_secrets, enabled=redact_enabled)
        return msg

    def _bound_validate_audit_payload(
        self,
        *,
        targets: Sequence[str],
        commands: Sequence[str],
        reason: str,
        known_secrets: Iterable[str] = (),
    ) -> tuple[list[str], list[str], str]:
        """Redact secrets BEFORE truncating targets, commands, and reason for bounded audit logs."""
        redact_enabled = bool(self.output_config.redact_secrets)
        secrets_list = list(known_secrets)

        def _redact_then_trim(raw_val: Any, max_chars: int) -> str:
            cleaned = sanitize_log_message(str(raw_val))
            redacted, _ = redact_output(
                cleaned, known_secrets=secrets_list, enabled=redact_enabled
            )
            if len(redacted) <= max_chars:
                return redacted
            if max_chars <= 3:
                return redacted[:max_chars]
            return redacted[: max_chars - 3] + "..."

        bounded_targets = [
            _redact_then_trim(t, _VALIDATE_AUDIT_MAX_ITEM_CHARS)
            for t in targets[:_VALIDATE_AUDIT_MAX_TARGETS]
        ]
        bounded_commands: list[str] = []
        cmd_total_chars = 0
        for raw_cmd in commands[:_VALIDATE_AUDIT_MAX_COMMANDS]:
            item = _redact_then_trim(raw_cmd, _VALIDATE_AUDIT_MAX_ITEM_CHARS)
            if cmd_total_chars + len(item) > _VALIDATE_AUDIT_MAX_COMMANDS_TOTAL_CHARS:
                rem = _VALIDATE_AUDIT_MAX_COMMANDS_TOTAL_CHARS - cmd_total_chars
                if rem > 3:
                    bounded_commands.append(item[: rem - 3] + "...")
                break
            bounded_commands.append(item)
            cmd_total_chars += len(item)

        bounded_reason = _redact_then_trim(reason, _VALIDATE_AUDIT_MAX_REASON_CHARS)
        return bounded_targets, bounded_commands, bounded_reason

    def validate_playbook(self, playbook_yaml: str) -> dict:
        """Validate playbook syntax, schema, targets, and Axis B device policy (dry-run)."""
        ok_schema, normalized_tasks, schema_err = self._validate_playbook_schema(playbook_yaml)
        if not ok_schema:
            return {
                "valid": False,
                "decision": "error",
                "requires_elicitation": False,
                "error": schema_err,
            }

        if self.policy_engine is None:
            return {
                "valid": False,
                "decision": "error",
                "error": "PolicyEngine is unavailable",
            }

        try:
            snap = self._ensure_fresh_inventory(allow_busy_fallback=False)
            svcs = snap.services
            mode = getattr(svcs, "mode", "local") if svcs is not None else "local"
            cfg_dict = getattr(snap.config, "config", None)
            case_sens = bool(cfg_dict.get("case", False)) if isinstance(cfg_dict, dict) else False
            redact_on = bool(self.output_config.redact_secrets)

            # Step 4A: Target resolution & precomputed command budget gate
            node_secrets_cache: dict[str, set[str]] = {}
            all_secrets: set[str] = set()
            all_targets: list[str] = []
            all_commands: list[str] = []
            prepared_step4a: list[
                tuple[dict[str, Any], str, list[str], dict[str, dict[str, Any]], str | None]
            ] = []

            for task in normalized_tasks:
                decision_status, resolved, _, node_meta_map, err_msg = (
                    self._resolve_and_authorize_targets(
                        snap, task["nodes"], [], action=task["action"]
                    )
                )
                prepared_step4a.append((task, decision_status, resolved, node_meta_map, err_msg))
                all_commands.extend(task["commands"])
                if resolved:
                    all_targets.extend(n for n in resolved if n not in all_targets)
                    self._collect_node_secrets_map(
                        snap, resolved, node_secrets_cache, decrypt_secrets=False
                    )
                    for nid in resolved:
                        all_secrets.update(node_secrets_cache.get(nid, ()))
                else:
                    raw_nodes = (
                        [task["nodes"]]
                        if isinstance(task["nodes"], str)
                        else list(task["nodes"])
                    )
                    all_targets.extend(str(n) for n in raw_nodes if str(n) not in all_targets)

            total_planned = sum(
                len(resolved) * len(task["commands"])
                for task, dec_st, resolved, _, _ in prepared_step4a
                if dec_st == "allowed"
            )
            if total_planned > MAX_VALIDATE_EVALUATIONS_GLOBAL:
                budget_err = (
                    "Playbook validation exceeds maximum command evaluation budget "
                    f"({MAX_VALIDATE_EVALUATIONS_GLOBAL})"
                )
                b_targets, b_cmds, b_reason = self._bound_validate_audit_payload(
                    targets=all_targets,
                    commands=all_commands,
                    reason=budget_err,
                    known_secrets=all_secrets,
                )
                self._safe_audit_nonfatal(
                    event_type="validate",
                    tool="validate_playbook",
                    decision="error",
                    reason=b_reason,
                    snap=snap,
                    targets=b_targets,
                    commands=b_cmds,
                    status="error",
                    known_secrets=all_secrets,
                )
                budget_res: dict[str, Any] = {
                    "valid": False,
                    "decision": "error",
                    "requires_elicitation": False,
                    "budget_exceeded": True,
                    "planned_command_evaluations": total_planned,
                    "max_command_evaluations": MAX_VALIDATE_EVALUATIONS_GLOBAL,
                    "error": budget_err,
                    "advisory": True,
                    "inventory_revision": snap.revision,
                    "inventory_stale": bool(snap.stale),
                    "inventory_mode_remote": bool(mode == "remote"),
                    "policy_mode": "native_2axis",
                    "policy_hash": self.policy_engine.policy_hash,
                    "device_mode": self.policy_engine.config.device_mode,
                    "task_evaluations": [],
                }
                if snap.stale and snap.last_reload_error:
                    budget_res["inventory_stale_error"] = self._sanitize_validate_error(
                        RuntimeError(snap.last_reload_error),
                        known_secrets=all_secrets,
                    )
                return budget_res

            # Step 4B: Per-command Axis B policy dry-run evaluation
            task_evaluations: list[dict[str, Any]] = []
            any_denied = False
            any_error = False
            any_elicit = False
            first_denied_reason: str | None = None
            first_error_reason: str | None = None
            first_elicit_reason: str | None = None

            for task, decision_status, resolved, node_meta_map, err_msg in prepared_step4a:
                t_name = task["name"]
                t_action = task["action"]
                if decision_status != "allowed":
                    red_err, _ = redact_output(
                        sanitize_log_message(
                            err_msg or f"Task '{t_name}' failed target authorization"
                        ),
                        known_secrets=all_secrets,
                        enabled=redact_on,
                    )
                    task_err = f"Task '{t_name}': {red_err}"
                    if decision_status == "denied":
                        any_denied = True
                        if first_denied_reason is None:
                            first_denied_reason = task_err
                    else:
                        any_error = True
                        if first_error_reason is None:
                            first_error_reason = task_err
                    task_evaluations.append(
                        {
                            "name": t_name,
                            "action": t_action,
                            "decision": decision_status,
                            "allowed": False,
                            "requires_elicitation": False,
                            "resolved_nodes": list(resolved),
                            "total_command_evaluations": 0,
                            "evaluations_truncated": False,
                            "evaluations": [],
                            "error": task_err,
                        }
                    )
                    continue

                evals_shown: list[dict[str, Any]] = []
                total_cmd_evals = 0
                task_denied_reason: str | None = None
                task_error_reason: str | None = None
                task_elicit_reason: str | None = None

                for nid in resolved:
                    meta = node_meta_map.get(nid, {})
                    nsec = node_secrets_cache.get(nid, set())
                    actual_os = self._resolve_meta_os_name(meta, snap)
                    evs = self._evaluate_commands_for_node(
                        nid=nid,
                        commands=task["commands"],
                        actual_os=actual_os,
                        os_override="",
                        known_secrets=nsec,
                        case_sensitive=case_sens,
                        target_decision_status="allowed",
                        target_err_msg=None,
                        action=t_action,
                        command_confirms=task.get("command_confirms"),
                    )
                    for ev in evs:
                        total_cmd_evals += 1
                        if len(evals_shown) < MAX_VALIDATE_EVALUATIONS_PER_TASK:
                            evals_shown.append(ev)
                        if ev["decision"] == "denied" and task_denied_reason is None:
                            if not ev["write_folder_ok"]:
                                cmd_err = f"Permission denied: {ev['reason']}"
                            else:
                                cmd_err = (
                                    f"Permission denied on target '{nid}' ({ev['os_family']}): "
                                    f"command {ev['command']!r} blocked ({ev['reason']})"
                                )
                            task_denied_reason = f"Task '{t_name}': {cmd_err}"
                        elif ev["decision"] == "error" and task_error_reason is None:
                            task_error_reason = f"Task '{t_name}': {ev['reason']}"
                        elif ev["requires_elicitation"] and task_elicit_reason is None:
                            task_elicit_reason = f"Task '{t_name}': {ev['reason']}"

                if task_denied_reason is not None:
                    task_decision = "denied"
                    task_allowed = False
                    task_requires_elicit = False
                    task_err_out = task_denied_reason
                    any_denied = True
                    if first_denied_reason is None:
                        first_denied_reason = task_denied_reason
                elif task_error_reason is not None:
                    task_decision = "error"
                    task_allowed = False
                    task_requires_elicit = False
                    task_err_out = task_error_reason
                    any_error = True
                    if first_error_reason is None:
                        first_error_reason = task_error_reason
                elif task_elicit_reason is not None:
                    task_decision = "elicit_required"
                    task_allowed = False
                    task_requires_elicit = True
                    task_err_out = task_elicit_reason
                    any_elicit = True
                    if first_elicit_reason is None:
                        first_elicit_reason = task_elicit_reason
                else:
                    task_decision = "allowed"
                    task_allowed = True
                    task_requires_elicit = False
                    task_err_out = None

                task_evaluations.append(
                    {
                        "name": t_name,
                        "action": t_action,
                        "decision": task_decision,
                        "allowed": task_allowed,
                        "requires_elicitation": task_requires_elicit,
                        "resolved_nodes": list(resolved),
                        "total_command_evaluations": total_cmd_evals,
                        "evaluations_truncated": total_cmd_evals > MAX_VALIDATE_EVALUATIONS_PER_TASK,
                        "evaluations": evals_shown,
                        "error": task_err_out,
                    }
                )
        except (HostBusyError, OSError, InvalidConfigurationError) as exc:
            return {
                "valid": False,
                "decision": "error",
                "requires_elicitation": False,
                "advisory": True,
                "error": self._sanitize_validate_error(exc),
            }

        # Step 5: Overall decision precedence (denied > error > elicit_required > allowed)
        if any_denied:
            overall_decision = "denied"
            overall_error = first_denied_reason
        elif any_error:
            overall_decision = "error"
            overall_error = first_error_reason
        elif any_elicit:
            overall_decision = "elicit_required"
            overall_error = first_elicit_reason
        else:
            overall_decision = "allowed"
            overall_error = None

        # Step 6: Single bounded non-fatal audit event
        audit_reason = (
            overall_error
            or "Playbook schema, targets, and commands are valid under current policy."
        )
        b_targets, b_cmds, b_reason = self._bound_validate_audit_payload(
            targets=all_targets,
            commands=all_commands,
            reason=audit_reason,
            known_secrets=all_secrets,
        )
        self._safe_audit_nonfatal(
            event_type="validate",
            tool="validate_playbook",
            decision=overall_decision,
            reason=b_reason,
            snap=snap,
            targets=b_targets,
            commands=b_cmds,
            status="success" if overall_decision == "allowed" else overall_decision,
            known_secrets=all_secrets,
        )

        # Step 7: Advisory dry-run response
        overall_valid = overall_decision in ("allowed", "elicit_required")
        result: dict[str, Any] = {
            "valid": overall_valid,
            "decision": overall_decision,
            "requires_elicitation": overall_decision == "elicit_required",
            "advisory": True,
            "inventory_revision": snap.revision,
            "inventory_stale": bool(snap.stale),
            "inventory_mode_remote": bool(mode == "remote"),
            "policy_mode": "native_2axis",
            "policy_hash": self.policy_engine.policy_hash,
            "device_mode": self.policy_engine.config.device_mode,
            "task_evaluations": task_evaluations,
        }
        if snap.stale and snap.last_reload_error:
            result["inventory_stale_error"] = self._sanitize_validate_error(
                RuntimeError(snap.last_reload_error),
                known_secrets=all_secrets,
            )
        if overall_decision == "allowed":
            result["message"] = (
                "Playbook schema, targets, and commands are valid under current policy."
            )
        elif overall_decision == "elicit_required":
            result["message"] = (
                overall_error
                or "Playbook requires interactive MCP elicitation approval for write targets."
            )
        else:
            result["error"] = overall_error
        return result

    def _execute_playbook_inner_locked(
        self,
        *,
        snap: InventorySnapshot,
        prepared_tasks: list[tuple[str, str, str, list[str], list[str], tuple[bool, ...]]],
        all_resolved: list[str],
        all_commands: list[str],
        timeout: int,
        t0: float,
        decided_by: str | None = None,
        extra_envelope: dict[str, Any] | None = None,
        extra_known_secrets: Iterable[str] = (),
    ) -> dict[str, Any]:
        """Execute prepared playbook tasks under already-held host locks, with audit & error bounds."""
        playbook_cap = min(300.0, max(30.0, float(timeout)))
        playbook_deadline = time.monotonic() + playbook_cap

        results: dict[str, dict[str, Any]] = {}
        all_secrets: set[str] = {
            s for s in extra_known_secrets if isinstance(s, str) and len(s) >= 4
        }
        output_ids: list[str] = []
        total_confirmations = 0
        any_confirm_auth = False

        for name, action, pinned_filter, commands, expected_list, cmd_confirms in prepared_tasks:
            any_confirm_auth = any_confirm_auth or bool(any(cmd_confirms))
            remaining = playbook_deadline - time.monotonic()
            if remaining <= 0:
                deadline_extra: dict[str, Any] = {
                    "error": f"Playbook global execution deadline ({int(playbook_cap)}s) exceeded before task '{name}'"
                }
                if extra_envelope:
                    for k in ("elicitation_approved", "decided_by", "decision_reason"):
                        if k in extra_envelope:
                            deadline_extra[k] = extra_envelope[k]
                return self._execution_envelope(
                    status="error",
                    results=results,
                    snap=snap,
                    extra=deadline_extra,
                )
            try:
                if action in ("run", "configure"):
                    task_status, task_node_results, task_fb_used, task_secs = (
                        self._execute_run_locked(
                            snap=snap,
                            pinned_filter=pinned_filter,
                            commands=commands,
                            command_confirms=cmd_confirms,
                        )
                    )
                elif action == "test":
                    task_status, task_node_results, task_fb_used, task_secs = (
                        self._execute_test_locked(
                            snap=snap,
                            pinned_filter=pinned_filter,
                            commands=commands,
                            expected=expected_list,
                            command_confirms=cmd_confirms,
                        )
                    )
                else:
                    unsup_extra: dict[str, Any] = {
                        "error": f"Unsupported action '{action}' in task '{name}'"
                    }
                    if extra_envelope:
                        for k in ("elicitation_approved", "decided_by", "decision_reason"):
                            if k in extra_envelope:
                                unsup_extra[k] = extra_envelope[k]
                    return self._execution_envelope(
                        status="error",
                        results={},
                        snap=snap,
                        extra=unsup_extra,
                    )
                if extra_known_secrets:
                    pb_extra_secs = {
                        s for s in extra_known_secrets if isinstance(s, str) and len(s) >= 4
                    }
                    if pb_extra_secs:
                        for item in task_node_results:
                            if isinstance(item, dict):
                                if isinstance(item.get("command"), str):
                                    item["command"], _ = redact_output(
                                        item["command"],
                                        known_secrets=pb_extra_secs,
                                        enabled=True,
                                    )
                                if isinstance(item.get("commands"), list):
                                    item["commands"] = [
                                        redact_output(
                                            str(c),
                                            known_secrets=pb_extra_secs,
                                            enabled=True,
                                        )[0]
                                        for c in item["commands"]
                                    ]
                                if isinstance(item.get("stdout"), str):
                                    item["stdout"], _ = redact_output(
                                        item["stdout"],
                                        known_secrets=pb_extra_secs,
                                        enabled=True,
                                    )
                                if isinstance(item.get("stderr"), str):
                                    item["stderr"], _ = redact_output(
                                        item["stderr"],
                                        known_secrets=pb_extra_secs,
                                        enabled=True,
                                    )
                all_secrets.update(task_secs)
                output_ids.extend(
                    str(r["output_id"]) for r in task_node_results if r.get("output_id")
                )
                total_confirmations += sum(
                    int(r.get("confirmations_sent", 0) or 0) for r in task_node_results
                )
                results[name] = {
                    "action": action,
                    "status": task_status,
                    "fallback_used": task_fb_used,
                    "results": task_node_results,
                }
                if any(r.get("returncode") == 125 for r in task_node_results):
                    halted_status = (
                        "partial_error"
                        if any(t["status"] == "success" for t in results.values())
                        else "error"
                    )
                    halted_fb = any(bool(t.get("fallback_used", False)) for t in results.values())
                    halted_err = (
                        f"Playbook halted at task '{name}': interactive confirmation aborted"
                    )
                    dur_ms = max(0, int((time.monotonic() - t0) * 1000))
                    try:
                        self._emit_audit(
                            event_type="playbook",
                            tool="run_playbook",
                            decision="allowed",
                            reason=halted_err,
                            snap=snap,
                            targets=all_resolved,
                            commands=all_commands,
                            status=halted_status,
                            duration_ms=dur_ms,
                            output_ids=output_ids,
                            decided_by=decided_by,
                            known_secrets=all_secrets,
                            confirm_authorized=any_confirm_auth,
                            confirmations_sent=total_confirmations,
                        )
                    except OSError as exc:
                        if self.policy_engine.config.audit_fail_closed:
                            fail_extra: dict[str, Any] = {
                                "fallback_used": halted_fb,
                                "audit_error": sanitize_log_message(str(exc)),
                                "error": f"Audit logging failed (fail-closed): {sanitize_log_message(str(exc))}",
                            }
                            if extra_envelope:
                                fail_extra.update(extra_envelope)
                            return self._execution_envelope(
                                status="error",
                                results=results,
                                snap=snap,
                                extra=fail_extra,
                            )
                    halt_extra: dict[str, Any] = {
                        "fallback_used": halted_fb,
                        "error": halted_err,
                    }
                    if extra_envelope:
                        halt_extra.update(extra_envelope)
                    return self._execution_envelope(
                        status=halted_status,
                        results=results,
                        snap=snap,
                        extra=halt_extra,
                    )
            except Exception as e:  # noqa: BLE001
                if isinstance(e, KeybagLockedError):
                    pb_code = "VAULT_LOCKED"
                elif isinstance(e, AADOwnerMismatchError):
                    pb_code = "AAD_OWNER_MISMATCH"
                elif isinstance(e, SecretKeyMismatchError):
                    pb_code = "SECRET_KEY_MISMATCH"
                else:
                    pb_code = "AUTH_FAILED"
                san = sanitize_exception(
                    e,
                    code=pb_code,
                    context_label=f"playbook task '{name}' failed",
                )
                self._safe_audit_nonfatal(
                    event_type="playbook",
                    tool="run_playbook",
                    decision="error",
                    reason=str(san),
                    snap=snap,
                    targets=all_resolved,
                    commands=all_commands,
                    status="error",
                    duration_ms=int((time.monotonic() - t0) * 1000),
                    output_ids=output_ids,
                    decided_by=decided_by,
                    known_secrets=all_secrets
                    | self._collect_targets_known_secrets(snap, all_resolved),
                )
                err_extra: dict[str, Any] = {"error": f"Execution failed at task '{name}': {san}"}
                if extra_envelope:
                    for k in ("elicitation_approved", "decided_by", "decision_reason"):
                        if k in extra_envelope:
                            err_extra[k] = extra_envelope[k]
                return self._execution_envelope(
                    status="error",
                    results=results,
                    snap=snap,
                    extra=err_extra,
                )

        if not results or all(t["status"] == "error" for t in results.values()):
            overall_status = "error"
        elif all(t["status"] == "success" for t in results.values()):
            overall_status = "success"
        else:
            overall_status = "partial_error"

        overall_fb = any(bool(t.get("fallback_used", False)) for t in results.values())
        dur_ms = max(0, int((time.monotonic() - t0) * 1000))
        try:
            self._emit_audit(
                event_type="playbook",
                tool="run_playbook",
                decision="allowed",
                reason="Playbook execution completed",
                snap=snap,
                targets=all_resolved,
                commands=all_commands,
                status=overall_status,
                duration_ms=dur_ms,
                output_ids=output_ids,
                decided_by=decided_by,
                known_secrets=all_secrets,
                confirm_authorized=any_confirm_auth,
                confirmations_sent=total_confirmations,
            )
        except OSError as exc:
            if self.policy_engine.config.audit_fail_closed:
                fail_extra: dict[str, Any] = {
                    "fallback_used": overall_fb,
                    "audit_error": sanitize_log_message(str(exc)),
                    "error": f"Audit logging failed (fail-closed): {sanitize_log_message(str(exc))}",
                }
                if extra_envelope:
                    fail_extra.update(extra_envelope)
                return self._execution_envelope(
                    status="error",
                    results=results,
                    snap=snap,
                    extra=fail_extra,
                )

        ok_extra: dict[str, Any] = {"fallback_used": overall_fb}
        if extra_envelope:
            ok_extra.update(extra_envelope)
        return self._execution_envelope(
            status=overall_status,
            results=results,
            snap=snap,
            extra=ok_extra,
        )

    def _run_playbook_with_resolved(
        self,
        *,
        snap: InventorySnapshot,
        prepared_tasks: list[tuple[str, str, str, list[str], list[str], tuple[bool, ...]]],
        all_resolved: list[str],
        all_commands: list[str],
        all_host_keys: set[tuple[str, str]],
        timeout: int,
        t0: float,
    ) -> dict[str, Any]:
        """Verify fail-closed audit, acquire per-host lock, and run playbook tasks."""
        if self.policy_engine.config.audit_fail_closed:
            try:
                self.audit_logger.verify_writable()
            except OSError as exc:
                return self._execution_envelope(
                    status="error",
                    results={},
                    snap=snap,
                    extra={
                        "error": f"Audit log unavailable (fail-closed): {sanitize_log_message(str(exc))}"
                    },
                )

        wait_budget = HostExecutionLocker.compute_wait_budget(timeout)
        try:
            with self.host_locker.acquire(all_host_keys, timeout=wait_budget):
                return self._execute_playbook_inner_locked(
                    snap=snap,
                    prepared_tasks=prepared_tasks,
                    all_resolved=all_resolved,
                    all_commands=all_commands,
                    timeout=timeout,
                    t0=t0,
                )
        except HostBusyError as exc:
            self._safe_audit_nonfatal(
                event_type="playbook",
                tool="run_playbook",
                decision="error",
                reason=str(exc),
                snap=snap,
                targets=all_resolved,
                commands=all_commands,
                status="error",
                duration_ms=int((time.monotonic() - t0) * 1000),
                known_secrets=self._collect_targets_known_secrets(snap, all_resolved),
            )
            return self._execution_envelope(
                status="error",
                results={},
                snap=snap,
                extra={"error": str(exc)},
            )

    def run_playbook(self, playbook_yaml: str, *, timeout: int = 30) -> dict:
        """Validate, atomically pre-authorize, lock, and execute a YAML playbook without disk writes."""
        t0 = time.monotonic()
        snap = self._ensure_fresh_inventory()
        if not snap.services or not hasattr(snap.services, "execution"):
            return self._execution_envelope(
                status="error",
                results={},
                snap=snap,
                extra={"error": "Execution service unavailable."},
            )

        ok_schema, normalized_tasks, schema_err = self._validate_playbook_schema(playbook_yaml)
        if not ok_schema:
            return self._execution_envelope(
                status="error",
                results={},
                snap=snap,
                extra={"error": f"Invalid playbook: {schema_err}"},
            )

        # Atomic pre-flight across ALL tasks before locking or running task 0
        prepared_tasks: list[tuple[str, str, str, list[str], list[str], tuple[bool, ...]]] = []
        all_resolved: list[str] = []
        all_commands: list[str] = []
        all_host_keys: set[tuple[str, str]] = set()

        for task in normalized_tasks:
            name = task["name"]
            action = task["action"]
            nodes = task["nodes"]
            commands = task["commands"]
            cmd_confirms = tuple(bool(x) for x in task.get("command_confirms", ()))
            if len(cmd_confirms) != len(commands):
                cmd_confirms = (False,) * len(commands)
            expected_list = task["expected"]

            decision_status, resolved, pinned_filter, node_meta_map, err_msg = (
                self._resolve_and_authorize_targets(
                    snap,
                    nodes,
                    commands,
                    action=action,
                    command_confirms=cmd_confirms,
                )
            )
            if decision_status != "allowed":
                self._safe_audit_nonfatal(
                    event_type="playbook",
                    tool="run_playbook",
                    decision=decision_status,
                    reason=f"Task '{name}': {err_msg}",
                    snap=snap,
                    targets=resolved,
                    commands=commands,
                    status=decision_status,
                    known_secrets=self._collect_targets_known_secrets(snap, resolved),
                )
                return self._execution_envelope(
                    status=decision_status,
                    results={},
                    snap=snap,
                    extra={"error": f"Task '{name}': {err_msg}"},
                )

            all_resolved.extend(n for n in resolved if n not in all_resolved)
            all_commands.extend(commands)
            all_host_keys.update(self._host_lock_keys_for_targets(resolved, node_meta_map))
            prepared_tasks.append(
                (name, action, pinned_filter, commands, expected_list, cmd_confirms)
            )

        return self._run_playbook_with_resolved(
            snap=snap,
            prepared_tasks=prepared_tasks,
            all_resolved=all_resolved,
            all_commands=all_commands,
            all_host_keys=all_host_keys,
            timeout=timeout,
            t0=t0,
        )

    # -------------------------------------------------------------------------
    # Axis B Device Elicitation (elicit_write_folders), WYSIWYS & Anti-TOCTOU
    # -------------------------------------------------------------------------

    @staticmethod
    def _has_wysiwys_ctrl_or_bidi(text: Any) -> bool:
        """Return True if text contains any C0, DEL, C1, or Unicode BiDi control character."""
        if text is None:
            return False
        return any(ord(ch) in _WYSIWYS_CTRL_BIDI_SET for ch in str(text))

    _SNAP1_BINDING_FIELDS: ClassVar[tuple[str, ...]] = (
        "task_name",
        "action",
        "raw_nodes",
        "task_decision_status",
        "resolved",
        "scope_tags",
        "commands",
        "command_confirms",
        "expected",
        "tiers",
        "fingerprints",
    )

    @staticmethod
    def _hmac_digest(val: Any) -> str:
        """Return ephemeral keyed HMAC-SHA256 digest (internal anti-TOCTOU use only)."""
        encoded = json.dumps(val, sort_keys=True, separators=(",", ":"), default=str).encode(
            "utf-8", errors="replace"
        )
        return hmac.new(_FINGERPRINT_HMAC_KEY, encoded, hashlib.sha256).hexdigest()

    def _compute_snap1_binding_hmac(self, binding: Mapping[str, Any]) -> str:
        """Compute keyed HMAC-SHA256 digest covering all 10 snap1 binding fields."""
        payload = {k: binding.get(k) for k in self._SNAP1_BINDING_FIELDS}
        return self._hmac_digest(payload)

    @classmethod
    def _hmac_sanitize_tree(cls, val: Any) -> Any:
        """Recursively replace sensitive keys/leaves with keyed HMAC digests."""
        if isinstance(val, dict):
            out: dict[str, Any] = {}
            for k in sorted(val.keys(), key=str):
                ks = str(k)
                v = val[k]
                if ks.lower() in ("password", "fallback", "_fallback") or is_sensitive_key(ks):
                    out[ks] = {"__hmac__": cls._hmac_digest(v)}
                else:
                    out[ks] = cls._hmac_sanitize_tree(v)
            return out
        if isinstance(val, list):
            return [cls._hmac_sanitize_tree(item) for item in val]
        return val

    def _compute_target_exec_fingerprint(
        self,
        snap: InventorySnapshot,
        nid: str,
        meta: dict[str, Any],
    ) -> str:
        """Compute keyed-HMAC anti-TOCTOU execution fingerprint for target under snap.config."""
        from .services.profile_service import _sanitize_public_tags

        cfg = snap.config
        with _mutation_lock_for(cfg):
            decrypted_secrets = (
                sorted(collect_node_known_secrets(nid, cfg)) if cfg is not None else []
            )
            secret_digests = [self._hmac_digest(s) for s in decrypted_secrets]

            raw_entry: Any = None
            ext_entry: Any = None
            raw_missing = False
            if cfg is not None and callable(getattr(cfg, "getitem_unlocked", None)):
                try:
                    raw_entry = cfg.getitem_unlocked(nid, extract=False)
                except Exception:  # noqa: BLE001
                    raw_missing = True
                with contextlib.suppress(Exception):
                    ext_entry = cfg.getitem_unlocked(nid, extract=True)

            endpoint: dict[str, Any] = {}
            for field in ENDPOINT_IDENTITY_FIELDS:
                ext_val = ext_entry.get(field) if isinstance(ext_entry, dict) else None
                raw_val = raw_entry.get(field) if isinstance(raw_entry, dict) else None
                meta_val = meta.get(field) if isinstance(meta, dict) else None
                eff_val = ext_val if ext_val not in (None, "") else meta_val
                endpoint[field] = [
                    "" if eff_val is None else str(eff_val),
                    "" if raw_val is None else str(raw_val),
                ]
            endpoint["options"] = [
                ext_entry.get("options") if isinstance(ext_entry, dict) else None,
                raw_entry.get("options") if isinstance(raw_entry, dict) else None,
            ]
            endpoint["logs"] = [
                ext_entry.get("logs") if isinstance(ext_entry, dict) else None,
                raw_entry.get("logs") if isinstance(raw_entry, dict) else None,
            ]

            eff_os = self._resolve_meta_os_name(meta, snap)
            raw_tags = raw_entry.get("tags") if isinstance(raw_entry, dict) else None
            raw_tags_os = raw_tags.get("os") if isinstance(raw_tags, dict) else None
            sanitized_pub_tags = (
                {}
                if meta.get("tags") in ("", None)
                else _sanitize_public_tags(meta.get("tags"), depth=0)
            )

            profiles_raw = getattr(cfg, "profiles", None) if cfg is not None else None
            profiles = profiles_raw if isinstance(profiles_raw, dict) else {}
            ref_profiles: set[str] = set()
            if "default" in profiles:
                ref_profiles.add("default")
            if isinstance(raw_entry, dict) and profiles:
                ref_profiles.update(extract_secret_profile_refs(raw_entry, profiles))
                scan_q: list[str] = []
                for v in raw_entry.values():
                    if isinstance(v, str) and v.startswith("@"):
                        scan_q.append(v[1:])
                    elif isinstance(v, list):
                        for item in v:
                            if isinstance(item, str) and item.startswith("@"):
                                scan_q.append(item[1:])
                    elif isinstance(v, dict):
                        for dv in v.values():
                            if isinstance(dv, str) and dv.startswith("@"):
                                scan_q.append(dv[1:])
                while scan_q:
                    pname = scan_q.pop()
                    if not pname or pname in ref_profiles or pname not in profiles:
                        continue
                    ref_profiles.add(pname)
                    pdict = profiles.get(pname)
                    if isinstance(pdict, dict):
                        for pv in pdict.values():
                            if isinstance(pv, str) and pv.startswith("@"):
                                scan_q.append(pv[1:])
                            elif isinstance(pv, list):
                                for pitem in pv:
                                    if isinstance(pitem, str) and pitem.startswith("@"):
                                        scan_q.append(pitem[1:])

            profile_digests = {
                pname: self._hmac_sanitize_tree(profiles[pname])
                for pname in sorted(ref_profiles)
                if isinstance(profiles.get(pname), dict)
            }

            cfg_dict = getattr(cfg, "config", None) if cfg is not None else None
            case_sens = bool(cfg_dict.get("case", False)) if isinstance(cfg_dict, dict) else False
            priv_obj = getattr(cfg, "_privatekey_obj", None) if cfg is not None else None
            priv_mod = getattr(priv_obj, "n", None) if priv_obj is not None else None
            if priv_obj is None and cfg is not None:
                key_path = getattr(cfg, "key", None)
                if isinstance(key_path, str) and key_path and os.path.exists(key_path):
                    with contextlib.suppress(Exception):
                        from Crypto.PublicKey import RSA

                        _, osk_bytes = _read_trusted_file_bytes(key_path)
                        priv_mod = getattr(RSA.import_key(osk_bytes), "n", None)
            cfg_bindings = {
                "defaultdir": getattr(cfg, "defaultdir", "") if cfg is not None else "",
                "key": getattr(cfg, "key", "") if cfg is not None else "",
                "privkey_present": (priv_obj is not None) or (priv_mod is not None),
                "privkey_mod_hmac": self._hmac_digest(str(priv_mod)) if priv_mod is not None else None,
                "case": case_sens,
                "config_section": self._hmac_sanitize_tree(cfg_dict)
                if isinstance(cfg_dict, dict)
                else {},
            }

            # Recursive jumphost chain endpoint + credential digests (cycle & depth guarded)
            all_nodes: list[str] = []
            if cfg is not None:
                with contextlib.suppress(Exception):
                    if callable(getattr(cfg, "_getallnodes_unlocked", None)):
                        all_nodes = list(cfg._getallnodes_unlocked())
                    elif callable(getattr(cfg, "_getallnodes", None)):
                        all_nodes = list(cfg._getallnodes())

            def _resolve_hop(tok: str) -> str | None:
                ht = tok.strip()
                if not ht:
                    return None
                if ht in all_nodes:
                    return ht
                if not case_sens:
                    ci = [n for n in all_nodes if n.lower() == ht.lower()]
                    if len(ci) == 1:
                        return ci[0]
                    if len(ci) > 1:
                        return None
                if "@" not in ht:
                    matches = [
                        n
                        for n in all_nodes
                        if (
                            n.split("@", 1)[0] == ht
                            if case_sens
                            else n.split("@", 1)[0].lower() == ht.lower()
                        )
                    ]
                    if len(matches) == 1:
                        return matches[0]
                return None

            raw_jh = endpoint["jumphost"][0]
            hop_records: list[dict[str, Any]] = []
            if raw_jh:
                queue: list[tuple[str, int]] = [
                    (h.strip(), 0) for h in raw_jh.split(",") if h.strip()
                ]
                visited_hops: set[str] = set()
                while queue:
                    hop_tok, depth = queue.pop(0)
                    if depth >= 5:
                        hop_records.append({"depth_exceeded": hop_tok})
                        break
                    hop_id = _resolve_hop(hop_tok)
                    if hop_id is None:
                        hop_records.append({"unresolved_hop": hop_tok})
                        continue
                    if hop_id in visited_hops:
                        continue
                    visited_hops.add(hop_id)
                    hop_raw: Any = None
                    hop_ext: Any = None
                    if cfg is not None and callable(getattr(cfg, "getitem_unlocked", None)):
                        with contextlib.suppress(Exception):
                            hop_raw = cfg.getitem_unlocked(hop_id, extract=False)
                        with contextlib.suppress(Exception):
                            hop_ext = cfg.getitem_unlocked(hop_id, extract=True)
                    hop_secs = (
                        sorted(collect_node_known_secrets(hop_id, cfg))
                        if cfg is not None
                        else []
                    )
                    hop_records.append({
                        "hop_id": hop_id,
                        "raw": self._hmac_sanitize_tree(hop_raw),
                        "extracted": self._hmac_sanitize_tree(hop_ext),
                        "secrets": [self._hmac_digest(s) for s in hop_secs],
                    })
                    next_jh = ""
                    if isinstance(hop_ext, dict) and hop_ext.get("jumphost"):
                        next_jh = str(hop_ext.get("jumphost") or "")
                    elif isinstance(hop_raw, dict) and hop_raw.get("jumphost"):
                        next_jh = str(hop_raw.get("jumphost") or "")
                    for sub in next_jh.split(","):
                        if sub.strip():
                            queue.append((sub.strip(), depth + 1))

            fingerprint_doc = {
                "node_id": nid,
                "raw_missing": raw_missing,
                "endpoint": endpoint,
                "os": {
                    "effective": eff_os,
                    "normalized": normalize_os_alias(eff_os),
                    "family": resolve_os_family(eff_os),
                    "raw_tags_os": raw_tags_os,
                    "public_tags": sanitized_pub_tags,
                },
                "raw_entry": self._hmac_sanitize_tree(raw_entry),
                "extracted_entry": self._hmac_sanitize_tree(ext_entry),
                "profiles": profile_digests,
                "decrypted_secrets": secret_digests,
                "cfg_bindings": cfg_bindings,
                "jumphosts": hop_records,
            }
        return self._hmac_digest(fingerprint_doc)

    def _extract_device_prompt_details(
        self,
        snap: InventorySnapshot,
        nid: str,
        meta: dict[str, Any],
        cmds: list[str],
        *,
        scope_tag: str,
    ) -> tuple[dict[str, Any], set[str]]:
        """Extract WYSIWYS target display metadata and collect node secrets regardless of redaction."""
        cfg = snap.config
        ext_entry: dict[str, Any] = {}
        known_secrets: set[str] = set()
        if cfg is not None:
            with _mutation_lock_for(cfg):
                if callable(getattr(cfg, "getitem_unlocked", None)):
                    with contextlib.suppress(Exception):
                        cand = cfg.getitem_unlocked(nid, extract=True)
                        if isinstance(cand, dict):
                            ext_entry = cand
                with contextlib.suppress(Exception):
                    known_secrets = collect_node_known_secrets(nid, cfg)

        eff_os = self._resolve_meta_os_name(meta, snap)
        max_sev = -1
        max_tier_val = CommandTier.L0_READONLY.value
        has_l2 = False
        for dec in self.policy_engine.evaluate_commands(cmds, os_name=eff_os):
            t_val = dec.tier.value if dec.tier else CommandTier.UNKNOWN_CMD.value
            if dec.tier == CommandTier.L2_DESTRUCTIVE:
                has_l2 = True
            sev = _TIER_SEVERITY.get(t_val, 2)
            if sev > max_sev:
                max_sev = sev
                max_tier_val = t_val

        detail = {
            "node": nid,
            "host": str(ext_entry.get("host") or meta.get("host") or ""),
            "port": str(ext_entry.get("port") or meta.get("port") or ""),
            "protocol": str(ext_entry.get("protocol") or meta.get("protocol") or "ssh"),
            "user": str(ext_entry.get("user") or meta.get("user") or ""),
            "jumphost": str(ext_entry.get("jumphost") or meta.get("jumphost") or ""),
            "os": eff_os,
            "scope_tag": scope_tag,
            "max_tier": max_tier_val,
            "has_l2": has_l2,
        }
        return detail, {s for s in known_secrets if isinstance(s, str) and len(s) >= 4}

    def _scrub_elicitation_text(self, text: str, *, secrets_list: Sequence[str]) -> str:
        """Apply KV regex, RSA blob, and redactor scrubbing to elicitation prompt text."""
        scrubbed = self._CRUD_KV_SECRET_RE.sub(self._scrub_crud_kv_match, text)
        scrubbed = self._CRUD_RSA_BLOB_RE.sub("[REDACTED_RSA_BLOB]", scrubbed)
        scrubbed, _ = redact_output(scrubbed, known_secrets=secrets_list, enabled=True)
        return scrubbed

    @staticmethod
    def _has_verbatim_secret(text: str, secrets_list: Sequence[str]) -> bool:
        """Return True if any non-marker secret of length >= 4 appears verbatim in text."""
        for sec in secrets_list:
            if _REDACTED_MARKER_RE.match(sec):
                continue
            if sec in text:
                return True
        return False

    @staticmethod
    def _max_backtick_run(text: str) -> int:
        """Return the longest contiguous backtick run in text (0 if none)."""
        best = 0
        cur = 0
        for ch in text:
            if ch == "`":
                cur += 1
                best = max(best, cur)
            else:
                cur = 0
        return best

    @classmethod
    def _md_inline_code(cls, value: Any) -> str:
        """Wrap value in a CommonMark-safe inline code span avoiding empty-span breakout."""
        s = "" if value is None else str(value)
        if not s or not s.strip():
            return "*(vacío)*"
        ticks = "`" * (cls._max_backtick_run(s) + 1)
        if s.startswith("`") or s.endswith("`") or (s.startswith(" ") and s.endswith(" ")):
            return f"{ticks} {s} {ticks}"
        return f"{ticks}{s}{ticks}"

    @classmethod
    def _md_code_fence(cls, lines: Sequence[str], *, info: str = "") -> list[str]:
        """Wrap pre-scrubbed lines in a fenced code block longer than any inner backtick run."""
        body = "\n".join(lines)
        fence = "`" * max(3, cls._max_backtick_run(body) + 1)
        return [f"{fence}{info}", *lines, fence]

    def _build_device_elicitation_message(
        self,
        *,
        tool_name: str,
        snap: InventorySnapshot,
        task_entries: list[dict[str, Any]],
        known_secrets: Iterable[str] = (),
    ) -> str | None:
        """Build minimalist CommonMark WYSIWYS device prompt; fail closed on ctrl/BiDi/leak/cap."""
        check_values: list[Any] = [tool_name, snap.inventory_hash, self.policy_engine.config.device_mode]
        for entry in task_entries:
            check_values.append(entry.get("task_name"))
            check_values.append(entry.get("action"))
            check_values.extend(entry.get("commands") or ())
            check_values.extend(entry.get("expected") or ())
            check_values.extend(entry.get("confirm_rules") or ())
            for td in entry.get("target_details") or ():
                for fk in (
                    "node",
                    "host",
                    "port",
                    "protocol",
                    "user",
                    "jumphost",
                    "os",
                    "scope_tag",
                    "max_tier",
                ):
                    check_values.append(td.get(fk))
        for val in check_values:
            if self._has_wysiwys_ctrl_or_bidi(val):
                return None

        secrets_list = [s for s in known_secrets if isinstance(s, str) and len(s) >= 4]

        def _scrub(v: Any) -> str:
            return self._scrub_elicitation_text(str(v or ""), secrets_list=secrets_list)

        ic = self._md_inline_code

        s_tool = _scrub(tool_name)
        s_mode = _scrub(self.policy_engine.config.device_mode)
        s_inv_hash = _scrub(snap.inventory_hash)
        lines: list[str] = [
            f"### Connpy · Aprobación de ejecución ({ic(s_tool)})",
            f"- **Modo:** {ic(s_mode)} · **Inventory Hash:** {ic(s_inv_hash)}",
        ]
        show_task_hdr = (str(tool_name or "") == "run_playbook") or (len(task_entries) > 1)
        for idx, entry in enumerate(task_entries):
            s_tname = _scrub(entry.get("task_name") or tool_name)
            s_tact = _scrub(entry.get("action") or "run")
            target_details = list(entry.get("target_details") or ())
            s_cmds = [_scrub(c) for c in (entry.get("commands") or ())]
            s_exps = [_scrub(e) for e in (entry.get("expected") or ())]

            if show_task_hdr:
                lines.append(f"#### Task {idx + 1} · {ic(s_tname)} ({ic(s_tact)})")
            lines.append(f"**Destino(s) ({len(target_details)}):**")
            for td in target_details:
                s_host = _scrub(td.get("host", ""))
                s_port = _scrub(td.get("port", ""))
                endpoint = f"{s_host}:{s_port}" if (s_host and s_port) else (s_host or s_port)
                meta_parts = [
                    ic(endpoint),
                    ic(_scrub(td.get("protocol", ""))),
                    f"os={ic(_scrub(td.get('os', '')))}",
                    f"user={ic(_scrub(td.get('user', '')))}",
                ]
                s_jump = _scrub(td.get("jumphost", ""))
                if s_jump.strip():
                    meta_parts.append(f"jumphost={ic(s_jump)}")
                l2_badge = " ⚠️ **L2_DESTRUCTIVE WARNING**" if td.get("has_l2") else ""
                lines.append(
                    f"- {ic(_scrub(td.get('node', '')))} ({', '.join(meta_parts)})"
                    f" · **Tier:** {ic(_scrub(td.get('max_tier', '')))}{l2_badge}"
                    f" · **Scope:** {ic(_scrub(td.get('scope_tag', '')))}"
                )
            lines.append(f"**Comandos ({len(s_cmds)}):**")
            if s_cmds:
                lines.extend(self._md_code_fence(s_cmds, info=""))
            else:
                lines.append("*(vacío)*")
            entry_confirms = list(entry.get("command_confirms") or ())
            entry_rules = list(entry.get("confirm_rules") or ())
            confirmed_indices = [
                i for i, flag in enumerate(entry_confirms) if flag and i < len(s_cmds)
            ]
            if confirmed_indices:
                lines.append(f"**Auto-confirm habilitado ({len(confirmed_indices)}):**")
                for ci in confirmed_indices:
                    rule_label = (
                        _scrub(entry_rules[ci])
                        if ci < len(entry_rules) and entry_rules[ci]
                        else "generic_nos_confirm"
                    )
                    lines.append(
                        f"- {ic(f'#{ci + 1}')}: {ic(s_cmds[ci])} ({ic('[AUTO-CONFIRM]')} -> {ic(rule_label)})"
                    )
            if s_exps:
                lines.append(f"**Expected patterns ({len(s_exps)}):**")
                lines.extend(self._md_code_fence(s_exps, info=""))

        lines.append("*Accept = aprobar y ejecutar · Decline = rechazar · Cancel = abortar (sin SSH)*")
        final_msg = "\n".join(lines)
        if self._has_verbatim_secret(final_msg, secrets_list):
            return None
        post_check, _ = redact_output(final_msg, known_secrets=secrets_list, enabled=True)
        if post_check != final_msg:
            return None
        if len(final_msg) > MAX_ELICITATION_MESSAGE_CHARS:
            return None
        return final_msg

    def _materialize_verified_execution_snap(
        self, snap2: InventorySnapshot
    ) -> InventorySnapshot:
        """Bind verified snapshot onto an isolated cloned configfile & pristine ExecutionService.

        Branch 1 (remote mode) and Branch 3 (non-exact/mock/non-pristine objects) ALWAYS fail
        closed without falling back to live `snap2.services.execution`.
        """
        svcs2 = snap2.services
        cfg2 = snap2.config

        # Branch 1: Remote Mode -> Fail closed
        if svcs2 is not None and getattr(svcs2, "mode", "local") == "remote":
            raise PermissionError(
                "Interactive Axis B device elicitation is not supported in remote mode"
            )

        # Branch 2: Exact production local configfile & pristine ServiceProvider / ExecutionService
        is_real_cfg = (
            cfg2 is not None
            and isinstance(_CONFIGFILE_CLS, type)
            and type(cfg2) is _CONFIGFILE_CLS
        )
        is_real_svcs = (
            svcs2 is not None
            and type(svcs2) is ServiceProvider
            and "execution" not in svcs2.__dict__
        )
        if is_real_cfg and is_real_svcs:
            with _mutation_lock_for(cfg2):
                orig_exec = getattr(svcs2, "_execution", None)
                if orig_exec is not None and not (
                    type(orig_exec) is ExecutionService
                    and "run_commands" not in orig_exec.__dict__
                    and "test_commands" not in orig_exec.__dict__
                    and getattr(orig_exec, "remote_stub", None) is None
                    and getattr(orig_exec, "config", None) is cfg2
                ):
                    raise InvalidConfigurationError(
                        "Verified execution snapshot rejected non-pristine ExecutionService"
                    )
                frozen_cfg = _clone_config_in_memory(cfg2)
                frozen_cfg.file = getattr(cfg2, "file", None)
                frozen_cfg.defaultdir = getattr(cfg2, "defaultdir", "")
                frozen_cfg.key = getattr(cfg2, "key", "")
                frozen_cfg._privatekey_obj = getattr(cfg2, "_privatekey_obj", None)
                frozen_cfg._publickey_obj = getattr(cfg2, "_publickey_obj", None)

                frozen_services = ServiceProvider(
                    frozen_cfg,
                    mode="local",
                    enforce_context=bool(getattr(svcs2, "enforce_context", True)),
                )
                frozen_services.auth_tracker = getattr(
                    svcs2, "auth_tracker", frozen_services.auth_tracker
                )
                frozen_services.execution = ExecutionService(
                    config=frozen_cfg,
                    remote_stub=None,
                    attempt_tracker=frozen_services.auth_tracker,
                    enforce_context=frozen_services.enforce_context,
                )

            return InventorySnapshot(
                config=frozen_cfg,
                services=frozen_services,
                inventory_hash=snap2.inventory_hash,
                inventory_hash_source=snap2.inventory_hash_source,
                loaded_at=snap2.loaded_at,
                revision=snap2.revision,
                stale=snap2.stale,
                last_reload_error=snap2.last_reload_error,
                vault_state=getattr(snap2, "vault_state", "legacy_v1"),
            )

        # Branch 3: Anything else (mocks, subclasses, patched instances, None) -> Fail closed
        raise InvalidConfigurationError(
            "Verified execution snapshot requires real local configfile and pristine ServiceProvider/ExecutionService"
        )

    @staticmethod
    def _synthesize_device_raw_args(
        *,
        tool_name: str,
        nodes_filter: str,
        commands: list[str] | str | tuple[str, ...],
        expected: list[str] | str,
        playbook_yaml: str,
        parallel: int | bool | None,
        timeout: int,
        confirm: bool = False,
    ) -> dict[str, Any]:
        """Build canonical raw_args dict matching registered Axis B tool wrappers."""
        if tool_name == "run_playbook":
            return {"playbook_yaml": playbook_yaml, "timeout": timeout}
        if tool_name == "test_commands":
            return {
                "nodes_filter": nodes_filter,
                "commands": commands,
                "expected": expected,
                "parallel": parallel,
                "timeout": timeout,
                "confirm": confirm,
            }
        return {
            "nodes_filter": nodes_filter,
            "commands": commands,
            "parallel": parallel,
            "timeout": timeout,
            "confirm": confirm,
        }

    def _parse_device_tool_tasks(
        self,
        *,
        tool_name: str,
        nodes_filter: str,
        commands: list[str] | str | tuple[str, ...],
        expected: list[str] | str,
        playbook_yaml: str,
        confirm: bool = False,
    ) -> tuple[list[dict[str, Any]], str | None]:
        """Validate and normalize Axis B device tool inputs into task dictionaries."""
        is_playbook = tool_name == "run_playbook"
        is_test = tool_name == "test_commands"
        if is_playbook:
            ok_schema, normalized_tasks, schema_err = self._validate_playbook_schema(
                playbook_yaml
            )
            if not ok_schema:
                return [], f"Invalid playbook: {schema_err}"
            return normalized_tasks, None

        if type(confirm) is not bool:
            return [], "Parameter 'confirm' must be a strict bool"

        try:
            raw_commands = self._parse_json_list_or_lines(
                list(commands) if isinstance(commands, tuple) else commands,
                allow_empty_str=False,
            )
            parsed_commands, cmd_confirms = normalize_command_specs(
                raw_commands,
                default_confirm=confirm,
                allow_dict_items=False,
            )
            parsed_expected = (
                self._parse_json_list_or_lines(expected, allow_empty_str=True)
                if is_test
                else []
            )
        except (ValueError, TypeError) as exc:
            return [], str(exc)

        if not parsed_commands:
            return [], "Parameter 'commands' must contain at least one command"

        non_empty_expected: list[str] = []
        if is_test:
            non_empty_expected = [
                e for e in parsed_expected if isinstance(e, str) and e != ""
            ]
            if not non_empty_expected:
                return [], "Parameter 'expected' must contain at least one non-empty pattern"
            for pat in non_empty_expected:
                try:
                    validate_safe_regex(pat)
                except ValueError as exc:
                    return [], str(exc)

        return [
            {
                "name": tool_name,
                "action": "test" if is_test else "run",
                "nodes": nodes_filter,
                "commands": parsed_commands,
                "command_confirms": list(cmd_confirms),
                "expected": non_empty_expected,
            }
        ], None

    @staticmethod
    def _redact_secret_seq(
        values: Iterable[str],
        known_secrets: Iterable[str],
    ) -> tuple[str, ...]:
        """Redact known secret values from a sequence before storing pending state metadata."""
        secs = [s for s in known_secrets if isinstance(s, str) and len(s) >= 4]
        out: list[str] = []
        for item in values:
            txt = str(item)
            if secs:
                txt, _ = redact_output(txt, known_secrets=secs, enabled=True)
            out.append(txt)
        return tuple(out)

    def _verify_and_execute_locked(
        self,
        *,
        tool_name: str,
        audit_event_type: str,
        snap1: InventorySnapshot,
        snap1_bindings: list[dict[str, Any]],
        snap1_host_keys: set[tuple[str, str]],
        all_resolved: list[str],
        all_commands: list[str],
        all_known_secrets: set[str],
        clean_reason: str,
        approval_state: dict[str, Any],
        parallel: int | bool | None,
        timeout: int,
        t0: float,
        snap1_was_stale: bool | None = None,
        expected_task_pinned_filters: tuple[str, ...] | None = None,
        expected_task_resolved_targets: tuple[tuple[str, ...], ...] | None = None,
        expected_all_resolved: tuple[str, ...] | None = None,
    ) -> dict[str, Any]:
        """Atomically consume single-use approval, verify anti-TOCTOU state under host lock, and execute."""
        empty_results: Any = {} if tool_name == "run_playbook" else []
        with approval_state["lock"]:
            if approval_state["consumed"]:
                return self._execution_envelope(
                    status="denied",
                    results=empty_results,
                    snap=snap1,
                    extra={
                        "elicitation_approved": False,
                        "error": "Single-use elicitation approval has already been consumed",
                    },
                )
            approval_state["consumed"] = True

        eff_snap1_stale = snap1.stale if snap1_was_stale is None else bool(snap1_was_stale)
        wait_budget = HostExecutionLocker.compute_wait_budget(timeout)
        try:
            with self.host_locker.acquire(snap1_host_keys, timeout=wait_budget):
                try:
                    snap2 = self._ensure_fresh_inventory(
                        allow_busy_fallback=False,
                        bypass_throttle=True,
                    )
                except Exception as exc:  # noqa: BLE001
                    err_msg = (
                        "Fresh inventory verification failed before execution: "
                        + sanitize_log_message(str(exc), secrets=all_known_secrets)
                    )
                    self._safe_audit_nonfatal(
                        event_type=audit_event_type,
                        tool=tool_name,
                        decision="error",
                        reason=err_msg,
                        snap=snap1,
                        targets=all_resolved,
                        commands=all_commands,
                        status="error",
                        decided_by="mcp-elicitation",
                        known_secrets=all_known_secrets,
                    )
                    return self._execution_envelope(
                        status="error",
                        results=empty_results,
                        snap=snap1,
                        extra={"elicitation_approved": True, "error": err_msg},
                    )

                if snap2.stale and not eff_snap1_stale:
                    err_msg = (
                        "Inventory became stale before verified execution: "
                        + sanitize_log_message(
                            str(snap2.last_reload_error or "reload error"),
                            secrets=all_known_secrets,
                        )
                    )
                    self._safe_audit_nonfatal(
                        event_type=audit_event_type,
                        tool=tool_name,
                        decision="error",
                        reason=err_msg,
                        snap=snap2,
                        targets=all_resolved,
                        commands=all_commands,
                        status="error",
                        decided_by="mcp-elicitation",
                        known_secrets=all_known_secrets,
                    )
                    return self._execution_envelope(
                        status="error",
                        results=empty_results,
                        snap=snap2,
                        extra={"elicitation_approved": True, "error": err_msg},
                    )

                try:
                    verified_snap = self._materialize_verified_execution_snap(snap2)
                except PermissionError as exc:
                    err_msg = sanitize_log_message(str(exc), secrets=all_known_secrets)
                    self._safe_audit_nonfatal(
                        event_type=audit_event_type,
                        tool=tool_name,
                        decision="denied",
                        reason=err_msg,
                        snap=snap2,
                        targets=all_resolved,
                        commands=all_commands,
                        status="denied",
                        decided_by="mcp-elicitation",
                        known_secrets=all_known_secrets,
                    )
                    return self._execution_envelope(
                        status="denied",
                        results=empty_results,
                        snap=snap2,
                        extra={"elicitation_approved": True, "error": err_msg},
                    )
                except Exception as exc:  # noqa: BLE001
                    err_msg = sanitize_log_message(str(exc), secrets=all_known_secrets)
                    self._safe_audit_nonfatal(
                        event_type=audit_event_type,
                        tool=tool_name,
                        decision="error",
                        reason=err_msg,
                        snap=snap2,
                        targets=all_resolved,
                        commands=all_commands,
                        status="error",
                        decided_by="mcp-elicitation",
                        known_secrets=all_known_secrets,
                    )
                    return self._execution_envelope(
                        status="error",
                        results=empty_results,
                        snap=snap2,
                        extra={"elicitation_approved": True, "error": err_msg},
                    )

                # Strict anti-TOCTOU verification on verified_snap against pre-elicit bindings
                prepared_playbook_tasks: list[
                    tuple[str, str, str, list[str], list[str], tuple[bool, ...]]
                ] = []
                single_pinned = ""
                round2_all_resolved: list[str] = []
                toctou_err: str | None = None
                if not snap1_bindings:
                    toctou_err = "Anti-TOCTOU check failed: missing snap1 bindings"
                for idx, binding in enumerate(snap1_bindings):
                    if not isinstance(binding, dict):
                        toctou_err = "Anti-TOCTOU check failed: malformed snap1 binding"
                        break
                    stored_hmac = binding.get("binding_hmac")
                    if not isinstance(stored_hmac, str) or not stored_hmac:
                        toctou_err = "Anti-TOCTOU check failed: missing binding_hmac"
                        break
                    expected_hmac = self._compute_snap1_binding_hmac(binding)
                    if not hmac.compare_digest(expected_hmac, stored_hmac):
                        toctou_err = (
                            "Anti-TOCTOU check failed: binding_hmac verification failed"
                        )
                        break

                    raw_cmds = binding.get("commands")
                    raw_exp = binding.get("expected")
                    raw_res_bound = binding.get("resolved")
                    if (
                        not isinstance(raw_cmds, (list, tuple))
                        or not isinstance(raw_exp, (list, tuple))
                        or not isinstance(raw_res_bound, (list, tuple))
                    ):
                        toctou_err = "Anti-TOCTOU check failed: malformed binding sequences"
                        break
                    cmds_list = list(raw_cmds)
                    exp_list = list(raw_exp)
                    if "command_confirms" in binding:
                        raw_confirms = binding.get("command_confirms")
                        if (
                            not isinstance(raw_confirms, (list, tuple))
                            or len(raw_confirms) != len(cmds_list)
                            or not all(type(x) is bool for x in raw_confirms)
                        ):
                            toctou_err = "Anti-TOCTOU check failed: malformed command_confirms binding"
                            break
                        confirms_tuple = tuple(bool(x) for x in raw_confirms)
                    else:
                        confirms_tuple = (False,) * len(cmds_list)
                    dec2, res2, pinned2, meta2, err2, elicit2 = (
                        self._resolve_and_authorize_targets_detailed(
                            verified_snap,
                            binding["raw_nodes"],
                            cmds_list,
                            action=str(binding["action"]),
                            command_confirms=confirms_tuple,
                        )
                    )
                    if dec2 != binding["task_decision_status"]:
                        toctou_err = (
                            f"Anti-TOCTOU check failed: task decision changed "
                            f"({binding['task_decision_status']} -> {dec2})"
                            + (f" ({err2})" if err2 else "")
                        )
                        break
                    if tuple(res2) != tuple(raw_res_bound):
                        toctou_err = "Anti-TOCTOU check failed: resolved target set changed after approval"
                        break
                    if expected_task_resolved_targets is not None and (
                        idx >= len(expected_task_resolved_targets)
                        or tuple(res2) != expected_task_resolved_targets[idx]
                    ):
                        toctou_err = "Anti-TOCTOU check failed: resolved target set changed after approval"
                        break
                    if expected_task_pinned_filters is not None:
                        if (
                            idx >= len(expected_task_pinned_filters)
                            or pinned2 != expected_task_pinned_filters[idx]
                        ):
                            toctou_err = "Anti-TOCTOU check failed: pinned target filter changed after approval"
                            break
                        pinned_to_use = expected_task_pinned_filters[idx]
                    else:
                        pinned_to_use = pinned2
                    scope2 = {
                        nid: ("[REQUIRES ELICITATION]" if nid in elicit2 else "[DIRECT ALLOW]")
                        for nid in res2
                    }
                    if scope2 != binding["scope_tags"]:
                        toctou_err = "Anti-TOCTOU check failed: target folder authorization scope changed"
                        break
                    tier2: dict[str, list[list[str]]] = {}
                    fp_mismatch = False
                    for nid in res2:
                        eff_os2 = self._resolve_meta_os_name(meta2[nid], verified_snap)
                        decs2 = self.policy_engine.evaluate_commands(cmds_list, os_name=eff_os2)
                        tier2[nid] = [
                            [c, d.tier.value if d.tier else CommandTier.UNKNOWN_CMD.value]
                            for c, d in zip(cmds_list, decs2, strict=True)
                        ]
                        fp2 = self._compute_target_exec_fingerprint(verified_snap, nid, meta2[nid])
                        if not hmac.compare_digest(fp2, binding["fingerprints"][nid]):
                            fp_mismatch = True
                            break
                    if fp_mismatch:
                        toctou_err = "Anti-TOCTOU check failed: target endpoint, credentials, or options changed after approval"
                        break
                    if tier2 != binding.get("tiers"):
                        toctou_err = "Anti-TOCTOU check failed: command classification tier changed after approval"
                        break

                    round2_all_resolved.extend(
                        n for n in res2 if n not in round2_all_resolved
                    )
                    single_pinned = pinned_to_use
                    prepared_playbook_tasks.append(
                        (
                            binding["task_name"],
                            binding["action"],
                            pinned_to_use,
                            cmds_list,
                            exp_list,
                            confirms_tuple,
                        )
                    )

                if toctou_err is None:
                    expected_agg = tuple(
                        expected_all_resolved
                        if expected_all_resolved is not None
                        else all_resolved
                    )
                    if tuple(round2_all_resolved) != expected_agg:
                        toctou_err = (
                            "Anti-TOCTOU check failed: aggregate resolved target set changed after approval"
                        )

                if toctou_err is not None:
                    toctou_err = self._format_crud_error(
                        toctou_err, known_secrets=all_known_secrets
                    )
                    self._safe_audit_nonfatal(
                        event_type=audit_event_type,
                        tool=tool_name,
                        decision="denied",
                        reason=toctou_err,
                        snap=verified_snap,
                        targets=all_resolved,
                        commands=all_commands,
                        status="denied",
                        decided_by="mcp-elicitation",
                        known_secrets=all_known_secrets,
                    )
                    return self._execution_envelope(
                        status="denied",
                        results=empty_results,
                        snap=verified_snap,
                        extra={"elicitation_approved": True, "error": toctou_err},
                    )

                # Write-ahead audit record BEFORE any SSH connection
                try:
                    self._emit_audit(
                        event_type="device_elicitation_approved",
                        tool=tool_name,
                        decision="allowed",
                        reason=clean_reason,
                        snap=verified_snap,
                        targets=all_resolved,
                        commands=all_commands,
                        status="approved",
                        decided_by="mcp-elicitation",
                        known_secrets=all_known_secrets,
                    )
                except OSError as exc:
                    if self.policy_engine.config.audit_fail_closed:
                        return self._execution_envelope(
                            status="error",
                            results=empty_results,
                            snap=verified_snap,
                            extra={
                                "elicitation_approved": True,
                                "error": f"Audit log unavailable before execution (fail-closed): {sanitize_log_message(str(exc), secrets=all_known_secrets)}",
                            },
                        )

                approval_extra: dict[str, Any] = {
                    "elicitation_approved": True,
                    "decided_by": "mcp-elicitation",
                    "decision_reason": clean_reason,
                }
                if tool_name == "run_playbook":
                    return self._execute_playbook_inner_locked(
                        snap=verified_snap,
                        prepared_tasks=prepared_playbook_tasks,
                        all_resolved=all_resolved,
                        all_commands=all_commands,
                        timeout=timeout,
                        t0=t0,
                        decided_by="mcp-elicitation",
                        extra_envelope=approval_extra,
                        extra_known_secrets=all_known_secrets,
                    )

                first_task = snap1_bindings[0]
                first_cmds = list(first_task["commands"])
                first_confirms = (
                    tuple(bool(x) for x in first_task["command_confirms"])
                    if "command_confirms" in first_task
                    and isinstance(first_task["command_confirms"], (list, tuple))
                    else (False,) * len(first_cmds)
                )
                return self._execute_commands_inner_locked(
                    snap=verified_snap,
                    tool_name=tool_name,
                    event_type=audit_event_type,
                    pinned_filter=single_pinned,
                    resolved=list(first_task["resolved"]),
                    parsed_commands=first_cmds,
                    expected=list(first_task["expected"]) if tool_name == "test_commands" else None,
                    parallel=parallel,
                    timeout=timeout,
                    t0=t0,
                    decided_by="mcp-elicitation",
                    extra_envelope=approval_extra,
                    extra_known_secrets=all_known_secrets,
                    command_confirms=first_confirms,
                )
        except HostBusyError as exc:
            err_msg = self._format_crud_error(exc, known_secrets=all_known_secrets)
            self._safe_audit_nonfatal(
                event_type=audit_event_type,
                tool=tool_name,
                decision="error",
                reason=err_msg,
                snap=snap1,
                targets=all_resolved,
                commands=all_commands,
                status="error",
                duration_ms=int((time.monotonic() - t0) * 1000),
                decided_by="mcp-elicitation",
                known_secrets=all_known_secrets,
            )
            return self._execution_envelope(
                status="error",
                results=empty_results,
                snap=snap1,
                extra={"elicitation_approved": True, "error": err_msg},
            )

    async def _authorize_and_elicit_device_execution(
        self,
        *,
        ctx: Any,
        tool_name: str,
        nodes_filter: str = "",
        commands: list[str] | str = (),
        expected: list[str] | str = "",
        playbook_yaml: str = "",
        parallel: int | bool | None = True,
        timeout: int = 30,
        confirm: bool = False,
        raw_args: Mapping[str, Any] | None = None,
    ) -> dict[str, Any]:
        """Authorize Axis B execution, enforcing interactive Form Mode elicitation when required."""
        t0 = time.monotonic()
        is_playbook = tool_name == "run_playbook"
        is_test = tool_name == "test_commands"
        audit_event_type = "playbook" if is_playbook else ("test" if is_test else "exec")
        empty_results: Any = {} if is_playbook else []
        eff_raw_args: Mapping[str, Any] = (
            raw_args
            if raw_args is not None
            else self._synthesize_device_raw_args(
                tool_name=tool_name,
                nodes_filter=nodes_filter,
                commands=commands,
                expected=expected,
                playbook_yaml=playbook_yaml,
                parallel=parallel,
                timeout=timeout,
                confirm=confirm,
            )
        )

        # SEP-2322 (2026-07-28) Round 2 interception
        if self._has_inbound_input_required_round2(ctx):
            cur_snap = await asyncio.to_thread(
                self._ensure_fresh_inventory, bypass_throttle=True
            )
            entry, popped_entry, status_code, err_reason = (
                self._consume_pending_input_required_state(
                    ctx=ctx,
                    expected_flow_kind="axis_b_device",
                    tool_name=tool_name,
                    raw_args=eff_raw_args,
                    snap=cur_snap,
                )
            )
            secret_targets = (
                popped_entry.all_resolved if popped_entry is not None else ()
            )
            round2_known_secrets = await asyncio.to_thread(
                self._collect_round2_audit_secrets,
                cur_snap,
                secret_targets,
                eff_raw_args,
            )
            if entry is None:
                audit_ev = {
                    "tamper": "elicitation_tamper",
                    "replay": "elicitation_replay",
                    "expired": "elicitation_expired",
                }[status_code]
                clean_err = self._format_crud_error(
                    err_reason or "Invalid elicitation request_state",
                    known_secrets=round2_known_secrets,
                )
                self._safe_audit_nonfatal(
                    event_type=audit_ev,
                    tool=tool_name,
                    decision="denied",
                    reason=clean_err,
                    snap=cur_snap,
                    targets=list(secret_targets),
                    commands=(
                        list(popped_entry.all_commands)
                        if popped_entry is not None
                        else ()
                    ),
                    status="denied",
                    known_secrets=round2_known_secrets,
                )
                return self._execution_envelope(
                    status="denied",
                    results=empty_results,
                    snap=cur_snap,
                    extra={"elicitation_approved": False, "error": clean_err},
                )

            elicit_res, resp_status, resp_err = self._extract_round2_elicit_result(
                ctx, entry.request_key
            )
            if resp_status == "malformed":
                clean_resp_err = self._format_crud_error(
                    resp_err or "Malformed Round 2 input_responses",
                    known_secrets=round2_known_secrets,
                )
                self._safe_audit_nonfatal(
                    event_type=entry.audit_event_type,
                    tool=tool_name,
                    decision="denied",
                    reason=clean_resp_err,
                    snap=cur_snap,
                    targets=list(entry.all_resolved),
                    commands=list(entry.all_commands),
                    status="denied",
                    known_secrets=round2_known_secrets,
                )
                return self._execution_envelope(
                    status="denied",
                    results=empty_results,
                    snap=cur_snap,
                    extra={"elicitation_approved": False, "error": clean_resp_err},
                )

            elicit_action = getattr(elicit_res, "action", None)
            elicit_data = getattr(elicit_res, "data", None)
            validated_form = (
                self._validate_accepted_elicitation_data(elicit_data)
                if elicit_action == "accept" and resp_status == "ok"
                else None
            )
            if elicit_action == "accept" and validated_form is not None:
                rt_tasks, rt_err = self._parse_device_tool_tasks(
                    tool_name=tool_name,
                    nodes_filter=nodes_filter,
                    commands=commands,
                    expected=expected,
                    playbook_yaml=playbook_yaml,
                    confirm=confirm,
                )
                if rt_err is not None or len(rt_tasks) != len(entry.snap1_bindings):
                    tamper_msg = self._format_crud_error(
                        rt_err or "Round 2 task binding count mismatch",
                        known_secrets=round2_known_secrets,
                    )
                    self._safe_audit_nonfatal(
                        event_type="elicitation_tamper",
                        tool=tool_name,
                        decision="denied",
                        reason=tamper_msg,
                        snap=cur_snap,
                        targets=list(entry.all_resolved),
                        commands=list(entry.all_commands),
                        status="denied",
                        known_secrets=round2_known_secrets,
                    )
                    return self._execution_envelope(
                        status="denied",
                        results=empty_results,
                        snap=cur_snap,
                        extra={"elicitation_approved": False, "error": tamper_msg},
                    )
                runtime_bindings: list[dict[str, Any]] = []
                for stored_b, rt_task in zip(entry.snap1_bindings, rt_tasks, strict=True):
                    if stored_b.get("raw_nodes") != rt_task["nodes"]:
                        tamper_msg = "Round 2 target selector mismatch"
                        self._safe_audit_nonfatal(
                            event_type="elicitation_tamper",
                            tool=tool_name,
                            decision="denied",
                            reason=tamper_msg,
                            snap=cur_snap,
                            targets=list(entry.all_resolved),
                            commands=list(entry.all_commands),
                            status="denied",
                            known_secrets=round2_known_secrets,
                        )
                        return self._execution_envelope(
                            status="denied",
                            results=empty_results,
                            snap=cur_snap,
                            extra={"elicitation_approved": False, "error": tamper_msg},
                        )
                    rebuilt = dict(stored_b)
                    rt_cmds = list(rt_task["commands"])
                    rt_confirms = [bool(x) for x in rt_task.get("command_confirms", ())]
                    if len(rt_confirms) != len(rt_cmds):
                        tamper_msg = "Round 2 command_confirms length mismatch"
                        self._safe_audit_nonfatal(
                            event_type="elicitation_tamper",
                            tool=tool_name,
                            decision="denied",
                            reason=tamper_msg,
                            snap=cur_snap,
                            targets=list(entry.all_resolved),
                            commands=list(entry.all_commands),
                            status="denied",
                            known_secrets=round2_known_secrets,
                        )
                        return self._execution_envelope(
                            status="denied",
                            results=empty_results,
                            snap=cur_snap,
                            extra={"elicitation_approved": False, "error": tamper_msg},
                        )
                    rebuilt["task_name"] = rt_task["name"]
                    if isinstance(stored_b.get("resolved"), (list, tuple)):
                        rebuilt["resolved"] = list(stored_b["resolved"])
                    rebuilt["commands"] = rt_cmds
                    rebuilt["command_confirms"] = rt_confirms
                    rebuilt["expected"] = list(rt_task["expected"])
                    stored_tiers = stored_b.get("tiers")
                    if isinstance(stored_tiers, Mapping):
                        rebuilt_tiers: dict[str, list[list[str]]] = {}
                        tier_mismatch = False
                        for nid, pairs in stored_tiers.items():
                            if (
                                not isinstance(pairs, (list, tuple))
                                or len(pairs) != len(rt_cmds)
                                or not all(
                                    isinstance(p, (list, tuple)) and len(p) == 2
                                    for p in pairs
                                )
                            ):
                                tier_mismatch = True
                                break
                            rebuilt_tiers[str(nid)] = [
                                [rt_cmds[i], str(pairs[i][1])]
                                for i in range(len(rt_cmds))
                            ]
                        if tier_mismatch:
                            tamper_msg = "Round 2 command tier binding mismatch"
                            self._safe_audit_nonfatal(
                                event_type="elicitation_tamper",
                                tool=tool_name,
                                decision="denied",
                                reason=tamper_msg,
                                snap=cur_snap,
                                targets=list(entry.all_resolved),
                                commands=list(entry.all_commands),
                                status="denied",
                                known_secrets=round2_known_secrets,
                            )
                            return self._execution_envelope(
                                status="denied",
                                results=empty_results,
                                snap=cur_snap,
                                extra={"elicitation_approved": False, "error": tamper_msg},
                            )
                        rebuilt["tiers"] = rebuilt_tiers
                    if not hmac.compare_digest(
                        self._compute_snap1_binding_hmac(rebuilt),
                        str(stored_b.get("binding_hmac") or ""),
                    ):
                        tamper_msg = (
                            "Round 2 anti-TOCTOU binding mismatch (command or confirm changed)"
                        )
                        self._safe_audit_nonfatal(
                            event_type="elicitation_tamper",
                            tool=tool_name,
                            decision="denied",
                            reason=tamper_msg,
                            snap=cur_snap,
                            targets=list(entry.all_resolved),
                            commands=list(entry.all_commands),
                            status="denied",
                            known_secrets=round2_known_secrets,
                        )
                        return self._execution_envelope(
                            status="denied",
                            results=empty_results,
                            snap=cur_snap,
                            extra={"elicitation_approved": False, "error": tamper_msg},
                        )
                    runtime_bindings.append(rebuilt)

                clean_reason = self._sanitize_operator_reason(
                    validated_form.reason,
                    default="Approved via MCP elicitation",
                    known_secrets=round2_known_secrets,
                )
                approval_state: dict[str, Any] = {
                    "consumed": False,
                    "lock": threading.Lock(),
                }
                return await self._spawn_shielded_task(
                    asyncio.to_thread(
                        self._verify_and_execute_locked,
                        tool_name=tool_name,
                        audit_event_type=entry.audit_event_type,
                        snap1=cur_snap,
                        snap1_bindings=runtime_bindings,
                        snap1_host_keys=set(entry.snap1_host_keys),
                        all_resolved=list(entry.all_resolved),
                        all_commands=list(entry.all_commands),
                        all_known_secrets=round2_known_secrets,
                        clean_reason=clean_reason,
                        approval_state=approval_state,
                        parallel=parallel,
                        timeout=timeout,
                        t0=t0,
                        snap1_was_stale=entry.snap1_stale,
                        expected_task_pinned_filters=entry.task_pinned_filters,
                        expected_task_resolved_targets=entry.task_resolved_targets,
                        expected_all_resolved=entry.all_resolved,
                    ),
                    tool=tool_name,
                    target=", ".join(entry.all_resolved[:10]),
                    proposal_id=None,
                    event_type=entry.audit_event_type,
                    known_secrets=round2_known_secrets,
                )

            if elicit_action == "decline":
                raw_decline_reason: Any = None
                if isinstance(elicit_data, dict):
                    cand_reason = elicit_data.get("reason")
                    if type(cand_reason) is str:
                        raw_decline_reason = cand_reason[:500]
                elif elicit_data is not None:
                    cand_reason = getattr(elicit_data, "reason", None)
                    if type(cand_reason) is str:
                        raw_decline_reason = cand_reason[:500]
                clean_reason = self._sanitize_operator_reason(
                    raw_decline_reason,
                    default="Rejected via MCP elicitation",
                    known_secrets=round2_known_secrets,
                )
                self._safe_audit_nonfatal(
                    event_type=entry.audit_event_type,
                    tool=tool_name,
                    decision="denied",
                    reason=clean_reason,
                    snap=cur_snap,
                    targets=list(entry.all_resolved),
                    commands=list(entry.all_commands),
                    status="denied",
                    decided_by="mcp-elicitation",
                    known_secrets=round2_known_secrets,
                )
                return self._execution_envelope(
                    status="denied",
                    results=empty_results,
                    snap=cur_snap,
                    extra={
                        "elicitation_approved": False,
                        "decided_by": "mcp-elicitation",
                        "decision_reason": clean_reason,
                        "error": f"Execution declined by operator via MCP elicitation: {clean_reason}",
                    },
                )

            action_repr = (
                repr(elicit_action[:64])
                if isinstance(elicit_action, str)
                else repr(type(elicit_action).__name__ if elicit_action is not None else None)
            )
            fail_reason = (
                f"Device elicitation unresolved (action={action_repr}, "
                f"data_valid={validated_form is not None}); execution denied"
            )
            self._safe_audit_nonfatal(
                event_type=entry.audit_event_type,
                tool=tool_name,
                decision="denied",
                reason=fail_reason,
                snap=cur_snap,
                targets=list(entry.all_resolved),
                commands=list(entry.all_commands),
                status="denied",
                known_secrets=round2_known_secrets,
            )
            return self._execution_envelope(
                status="denied",
                results=empty_results,
                snap=cur_snap,
                extra={"elicitation_approved": False, "error": fail_reason},
            )

        snap1 = await asyncio.to_thread(self._ensure_fresh_inventory)
        if not snap1.services or not hasattr(snap1.services, "execution"):
            return self._execution_envelope(
                status="error",
                results=empty_results,
                snap=snap1,
                extra={"error": "Execution service unavailable."},
            )

        raw_tasks, parse_err = self._parse_device_tool_tasks(
            tool_name=tool_name,
            nodes_filter=nodes_filter,
            commands=commands,
            expected=expected,
            playbook_yaml=playbook_yaml,
            confirm=confirm,
        )
        if parse_err is not None:
            return self._execution_envelope(
                status="error",
                results=empty_results,
                snap=snap1,
                extra={"error": parse_err},
            )

        def _pre_authorize_all() -> tuple[
            list[tuple[dict[str, Any], str, list[str], str, dict[str, dict[str, Any]], str | None, frozenset[str]]],
            tuple[str, dict[str, Any], list[str], list[str]] | None,
        ]:
            evaluated: list[
                tuple[
                    dict[str, Any],
                    str,
                    list[str],
                    str,
                    dict[str, dict[str, Any]],
                    str | None,
                    frozenset[str],
                ]
            ] = []
            first_denied: tuple[str, dict[str, Any], list[str], list[str]] | None = None
            first_error: tuple[str, dict[str, Any], list[str], list[str]] | None = None
            for task in raw_tasks:
                dec_st, res, pinned, meta_map, err_msg, elicit_targets = (
                    self._resolve_and_authorize_targets_detailed(
                        snap1,
                        task["nodes"],
                        task["commands"],
                        action=task["action"],
                        command_confirms=task.get("command_confirms"),
                    )
                )
                evaluated.append((task, dec_st, res, pinned, meta_map, err_msg, elicit_targets))
                if dec_st == "denied" and first_denied is None:
                    first_denied = (
                        f"Task '{task['name']}': {err_msg}" if is_playbook else (err_msg or "Policy denied execution"),
                        {"task": task, "resolved": res},
                        res,
                        task["commands"],
                    )
                elif dec_st == "error" and first_error is None:
                    first_error = (
                        f"Task '{task['name']}': {err_msg}" if is_playbook else (err_msg or "Target resolution error"),
                        {"task": task, "resolved": res},
                        res,
                        task["commands"],
                    )
            blocker = first_denied or first_error
            if blocker is not None:
                b_status = "denied" if first_denied is not None else "error"
                blocker = (blocker[0], {"status": b_status}, blocker[2], blocker[3])
            return evaluated, blocker

        evaluated_tasks, blocker = await asyncio.to_thread(_pre_authorize_all)
        if blocker is not None:
            b_reason, b_meta, b_res, b_cmds = blocker
            b_status = b_meta["status"]
            self._safe_audit_nonfatal(
                event_type=audit_event_type,
                tool=tool_name,
                decision=b_status,
                reason=b_reason,
                snap=snap1,
                targets=b_res,
                commands=b_cmds,
                status=b_status,
                known_secrets=self._collect_targets_known_secrets(snap1, b_res),
            )
            return self._execution_envelope(
                status=b_status,
                results=empty_results,
                snap=snap1,
                extra={"error": b_reason},
            )

        needs_elicitation = any(dec_st == "elicit_required" for _, dec_st, *_ in evaluated_tasks)
        if not needs_elicitation:
            if is_playbook:
                prepared_direct: list[
                    tuple[str, str, str, list[str], list[str], tuple[bool, ...]]
                ] = []
                all_res_d: list[str] = []
                all_cmds_d: list[str] = []
                all_hkeys_d: set[tuple[str, str]] = set()
                for task, _, res, pinned, meta_map, _, _ in evaluated_tasks:
                    all_res_d.extend(n for n in res if n not in all_res_d)
                    all_cmds_d.extend(task["commands"])
                    all_hkeys_d.update(self._host_lock_keys_for_targets(res, meta_map))
                    t_conf_d = tuple(bool(x) for x in task.get("command_confirms", ()))
                    if len(t_conf_d) != len(task["commands"]):
                        t_conf_d = (False,) * len(task["commands"])
                    prepared_direct.append(
                        (
                            task["name"],
                            task["action"],
                            pinned,
                            task["commands"],
                            task["expected"],
                            t_conf_d,
                        )
                    )
                return await asyncio.to_thread(
                    self._run_playbook_with_resolved,
                    snap=snap1,
                    prepared_tasks=prepared_direct,
                    all_resolved=all_res_d,
                    all_commands=all_cmds_d,
                    all_host_keys=all_hkeys_d,
                    timeout=timeout,
                    t0=t0,
                )
            t0_task, _, res0, pinned0, meta0, _, _ = evaluated_tasks[0]
            return await asyncio.to_thread(
                self._run_or_test_with_resolved,
                snap=snap1,
                tool_name=tool_name,
                event_type=audit_event_type,
                parsed_commands=t0_task["commands"],
                expected=t0_task["expected"] if is_test else None,
                resolved=res0,
                pinned_filter=pinned0,
                node_meta_map=meta0,
                parallel=parallel,
                timeout=timeout,
                t0=t0,
                command_confirms=t0_task.get("command_confirms"),
            )

        all_resolved: list[str] = []
        all_commands: list[str] = []
        elicit_errs: list[str] = []
        for task, dec_st, res, _, _, err_msg, _ in evaluated_tasks:
            all_resolved.extend(n for n in res if n not in all_resolved)
            all_commands.extend(task["commands"])
            if dec_st == "elicit_required" and err_msg:
                elicit_errs.append(err_msg)

        # Pre-Elicit Gate 1: Remote mode fail-closed before prompting or acquiring semaphore
        if snap1.services is not None and getattr(snap1.services, "mode", "local") == "remote":
            rem_err = "Interactive Axis B device elicitation is not supported in remote mode"
            self._safe_audit_nonfatal(
                event_type=audit_event_type,
                tool=tool_name,
                decision="denied",
                reason=rem_err,
                snap=snap1,
                targets=all_resolved,
                commands=all_commands,
                status="denied",
                known_secrets=self._collect_targets_known_secrets(snap1, all_resolved),
            )
            return self._execution_envelope(
                status="denied",
                results=empty_results,
                snap=snap1,
                extra={"error": rem_err},
            )

        # Pre-Elicit Gate 2: Client Form Mode elicitation capability required
        if not self._client_supports_elicitation(ctx):
            cap_err = (
                "Permission denied: "
                + ("; ".join(dict.fromkeys(elicit_errs)) or "elicit_write_folders requires Form Mode elicitation")
                + "; MCP client does not support Form Mode elicitation"
            )
            self._safe_audit_nonfatal(
                event_type=audit_event_type,
                tool=tool_name,
                decision="denied",
                reason=cap_err,
                snap=snap1,
                targets=all_resolved,
                commands=all_commands,
                status="denied",
                known_secrets=self._collect_targets_known_secrets(snap1, all_resolved),
            )
            return self._execution_envelope(
                status="denied",
                results=empty_results,
                snap=snap1,
                extra={"error": cap_err},
            )

        # Pre-Elicit Gate 3: Audit writability under audit_fail_closed BEFORE prompting
        if self.policy_engine.config.audit_fail_closed:
            try:
                await asyncio.to_thread(self.audit_logger.verify_writable)
            except OSError as exc:
                return self._execution_envelope(
                    status="error",
                    results=empty_results,
                    snap=snap1,
                    extra={
                        "error": f"Audit log unavailable (fail-closed): {sanitize_log_message(str(exc))}"
                    },
                )

        # Pre-Elicit Gate 4: Compute snap1 bindings, fingerprints, secrets & WYSIWYS prompt
        def _prepare_snap1_state() -> tuple[
            list[dict[str, Any]],
            list[dict[str, Any]],
            set[tuple[str, str]],
            set[str],
        ]:
            bindings: list[dict[str, Any]] = []
            prompt_entries: list[dict[str, Any]] = []
            host_keys: set[tuple[str, str]] = set()
            known_secs: set[str] = set()
            for task, dec_st, res, _, meta_map, _, elicit_targets in evaluated_tasks:
                cmds_list = list(task["commands"])
                raw_t_conf = task.get("command_confirms")
                task_confirms = (
                    [bool(x) for x in raw_t_conf]
                    if isinstance(raw_t_conf, (list, tuple))
                    and len(raw_t_conf) == len(cmds_list)
                    else [False] * len(cmds_list)
                )
                exp_list = list(task["expected"])
                host_keys.update(self._host_lock_keys_for_targets(res, meta_map))
                scope_tags = {
                    nid: ("[REQUIRES ELICITATION]" if nid in elicit_targets else "[DIRECT ALLOW]")
                    for nid in res
                }
                tiers: dict[str, list[list[str]]] = {}
                fps: dict[str, str] = {}
                target_details: list[dict[str, Any]] = []
                confirm_rules: list[str] = ["generic_nos_confirm"] * len(cmds_list)
                for nid in res:
                    meta = meta_map[nid]
                    eff_os = self._resolve_meta_os_name(meta, snap1)
                    eff_fam = resolve_os_family(eff_os)
                    decs = self.policy_engine.evaluate_commands(cmds_list, os_name=eff_os)
                    tiers[nid] = [
                        [c, d.tier.value if d.tier else CommandTier.UNKNOWN_CMD.value]
                        for c, d in zip(cmds_list, decs, strict=True)
                    ]
                    for ci, (cmd_txt, dec) in enumerate(zip(cmds_list, decs, strict=True)):
                        if task_confirms[ci] and confirm_rules[ci] == "generic_nos_confirm":
                            matched_r = self.policy_engine.find_command_interactive_rule(
                                cmd_txt,
                                os_family=eff_fam,
                                tier=dec.tier,
                                only_always_prompts=False,
                            )
                            if matched_r is not None:
                                confirm_rules[ci] = matched_r.rule.id
                    fps[nid] = self._compute_target_exec_fingerprint(snap1, nid, meta)
                    td, node_secs = self._extract_device_prompt_details(
                        snap1, nid, meta, cmds_list, scope_tag=scope_tags[nid]
                    )
                    target_details.append(td)
                    known_secs.update(node_secs)
                binding_payload: dict[str, Any] = {
                    "task_name": task["name"],
                    "action": task["action"],
                    "raw_nodes": task["nodes"],
                    "task_decision_status": dec_st,
                    "resolved": list(res),
                    "scope_tags": scope_tags,
                    "commands": list(cmds_list),
                    "command_confirms": list(task_confirms),
                    "expected": list(exp_list),
                    "tiers": tiers,
                    "fingerprints": fps,
                }
                binding = dict(binding_payload)
                binding["binding_hmac"] = self._compute_snap1_binding_hmac(binding_payload)
                bindings.append(binding)
                prompt_entries.append({
                    "task_name": task["name"],
                    "action": task["action"],
                    "commands": cmds_list,
                    "command_confirms": task_confirms,
                    "confirm_rules": confirm_rules,
                    "expected": exp_list,
                    "target_details": target_details,
                })
            return bindings, prompt_entries, host_keys, known_secs

        snap1_bindings, prompt_entries, snap1_host_keys, all_known_secrets = await asyncio.to_thread(
            _prepare_snap1_state
        )
        task_pinned_filters = tuple(str(pinned) for _, _, _, pinned, *_ in evaluated_tasks)
        task_resolved_targets = tuple(tuple(res) for _, _, res, *_ in evaluated_tasks)

        message = self._build_device_elicitation_message(
            tool_name=tool_name,
            snap=snap1,
            task_entries=prompt_entries,
            known_secrets=all_known_secrets,
        )
        if message is None:
            wys_err = (
                "Permission denied: device elicitation WYSIWYS guard rejected unsafe "
                "control/BiDi characters, secret exposure, or oversized prompt"
            )
            self._safe_audit_nonfatal(
                event_type=audit_event_type,
                tool=tool_name,
                decision="denied",
                reason=wys_err,
                snap=snap1,
                targets=all_resolved,
                commands=all_commands,
                status="denied",
                known_secrets=all_known_secrets,
            )
            return self._execution_envelope(
                status="denied",
                results=empty_results,
                snap=snap1,
                extra={"error": wys_err},
            )

        # SEP-2322 (2026-07-28) Round 1: return InputRequiredResult without holding semaphores/locks
        if self._is_modern_input_required_era(ctx):
            eff_timeout = self.policy_engine.config.elicit_timeout_seconds
            eff_ttl = (
                float(eff_timeout)
                if eff_timeout > 0
                else self.MODERN_ZERO_TIMEOUT_MAX_TTL_SECONDS
            )
            sanitized_all_commands = self._redact_secret_seq(
                all_commands, all_known_secrets
            )
            sanitized_bindings: list[dict[str, Any]] = []
            for binding in snap1_bindings:
                b_copy = dict(binding)
                if all_known_secrets:
                    b_copy["task_name"] = self._redact_secret_seq(
                        (binding["task_name"],), all_known_secrets
                    )[0]
                b_copy["resolved"] = list(binding["resolved"])
                b_copy["commands"] = list(
                    self._redact_secret_seq(binding["commands"], all_known_secrets)
                )
                b_copy["command_confirms"] = [
                    bool(x) for x in binding.get("command_confirms", ())
                ]
                b_copy["expected"] = list(
                    self._redact_secret_seq(binding["expected"], all_known_secrets)
                )
                if isinstance(binding.get("tiers"), Mapping):
                    b_copy["tiers"] = {
                        str(nid): [
                            [
                                self._redact_secret_seq((c,), all_known_secrets)[0],
                                str(t_val),
                            ]
                            for c, t_val in pairs
                        ]
                        for nid, pairs in binding["tiers"].items()
                    }
                sanitized_bindings.append(b_copy)
            payload_digest = self._input_required_hmac_digest(
                {
                    "snap1_inventory_hash": snap1.inventory_hash,
                    "snap1_revision": snap1.revision,
                    "snap1_stale": snap1.stale,
                    "binding_hmacs": [b["binding_hmac"] for b in sanitized_bindings],
                    "task_pinned_filters": list(task_pinned_filters),
                    "task_resolved_targets": [list(t) for t in task_resolved_targets],
                    "all_resolved": list(all_resolved),
                    "all_commands": list(sanitized_all_commands),
                }
            )
            minted = self._mint_pending_input_required_state(
                ctx=ctx,
                flow_kind="axis_b_device",
                tool_name=tool_name,
                raw_args=eff_raw_args,
                snap=snap1,
                ttl_seconds=eff_ttl,
                payload_binding_digest=payload_digest,
                audit_event_type=audit_event_type,
                snap1_inventory_hash=snap1.inventory_hash,
                snap1_revision=snap1.revision,
                snap1_stale=snap1.stale,
                snap1_bindings=tuple(sanitized_bindings),
                task_pinned_filters=task_pinned_filters,
                task_resolved_targets=task_resolved_targets,
                snap1_host_keys=frozenset(snap1_host_keys),
                all_resolved=tuple(all_resolved),
                all_commands=sanitized_all_commands,
            )
            if minted is None:
                busy_err = (
                    "Elicitation busy: pending multi-round elicitation limit reached; "
                    "retry after active approvals complete or expire"
                )
                self._safe_audit_nonfatal(
                    event_type=audit_event_type,
                    tool=tool_name,
                    decision="denied",
                    reason=busy_err,
                    snap=snap1,
                    targets=all_resolved,
                    commands=list(sanitized_all_commands),
                    status="denied",
                    known_secrets=all_known_secrets,
                )
                return self._execution_envelope(
                    status="denied",
                    results=empty_results,
                    snap=snap1,
                    extra={"elicitation_busy": True, "error": busy_err},
                )
            entry, token_str = minted
            try:
                self._emit_audit(
                    event_type="elicitation_input_required",
                    tool=tool_name,
                    decision="elicit_required",
                    reason="Multi-round SEP-2322 elicitation requested (InputRequiredResult)",
                    snap=snap1,
                    targets=all_resolved,
                    commands=list(sanitized_all_commands),
                    status="input_required",
                    known_secrets=all_known_secrets,
                )
            except OSError as exc:
                if self.policy_engine.config.audit_fail_closed:
                    self._discard_pending_input_required_state(entry.nonce_id)
                    return self._execution_envelope(
                        status="error",
                        results=empty_results,
                        snap=snap1,
                        extra={
                            "error": (
                                "Audit log unavailable before InputRequiredResult (fail-closed): "
                                + sanitize_log_message(str(exc), secrets=all_known_secrets)
                            )
                        },
                    )
            return self._build_input_required_result(
                request_key=entry.request_key,
                message=message,
                schema=_ProposalElicitationForm,
                request_state=token_str,
            )

        # Elicit Phase: Non-blocking per-session + global slot acquisition
        slots = await self._acquire_elicit_slots(ctx)
        if slots is None:
            busy_err = (
                "Elicitation busy: another interactive elicitation is already in progress "
                "or global elicitation capacity is exhausted; retry after it completes"
            )
            self._safe_audit_nonfatal(
                event_type=audit_event_type,
                tool=tool_name,
                decision="denied",
                reason=busy_err,
                snap=snap1,
                targets=all_resolved,
                commands=all_commands,
                status="denied",
                known_secrets=all_known_secrets,
            )
            return self._execution_envelope(
                status="denied",
                results=empty_results,
                snap=snap1,
                extra={"elicitation_busy": True, "error": busy_err},
            )

        sess_sem, global_sem = slots
        eff_timeout = self.policy_engine.config.elicit_timeout_seconds
        try:
            if eff_timeout == 0:
                elicit_res = await self._send_form_elicitation(
                    ctx=ctx,
                    message=message,
                    schema=_ProposalElicitationForm,
                )
            else:
                elicit_res = await asyncio.wait_for(
                    self._send_form_elicitation(
                        ctx=ctx,
                        message=message,
                        schema=_ProposalElicitationForm,
                    ),
                    timeout=float(eff_timeout),
                )
        except Exception as exc:  # noqa: BLE001
            fail_err = (
                f"Device elicitation timed out or failed ({type(exc).__name__}); execution denied"
            )
            self._safe_audit_nonfatal(
                event_type=audit_event_type,
                tool=tool_name,
                decision="denied",
                reason=fail_err,
                snap=snap1,
                targets=all_resolved,
                commands=all_commands,
                status="denied",
                known_secrets=all_known_secrets,
            )
            return self._execution_envelope(
                status="denied",
                results=empty_results,
                snap=snap1,
                extra={"elicitation_approved": False, "error": fail_err},
            )
        finally:
            global_sem.release()
            sess_sem.release()

        # Post-Elicit Decision Handling (slot already released)
        elicit_action = getattr(elicit_res, "action", None)
        elicit_data = getattr(elicit_res, "data", None)
        validated_form = (
            self._validate_accepted_elicitation_data(elicit_data)
            if elicit_action == "accept"
            else None
        )

        if elicit_action == "accept" and validated_form is not None:
            clean_reason = self._sanitize_operator_reason(
                validated_form.reason,
                default="Approved via MCP elicitation",
                known_secrets=all_known_secrets,
            )
            approval_state: dict[str, Any] = {"consumed": False, "lock": threading.Lock()}
            return await self._spawn_shielded_task(
                asyncio.to_thread(
                    self._verify_and_execute_locked,
                    tool_name=tool_name,
                    audit_event_type=audit_event_type,
                    snap1=snap1,
                    snap1_bindings=snap1_bindings,
                    snap1_host_keys=snap1_host_keys,
                    all_resolved=all_resolved,
                    all_commands=all_commands,
                    all_known_secrets=all_known_secrets,
                    clean_reason=clean_reason,
                    approval_state=approval_state,
                    parallel=parallel,
                    timeout=timeout,
                    t0=t0,
                ),
                tool=tool_name,
                target=", ".join(all_resolved[:10]),
                proposal_id=None,
                event_type=audit_event_type,
                known_secrets=all_known_secrets,
            )

        if elicit_action == "decline":
            raw_decline_reason: Any = None
            if isinstance(elicit_data, dict):
                cand_reason = elicit_data.get("reason")
                if type(cand_reason) is str:
                    raw_decline_reason = cand_reason[:500]
            elif elicit_data is not None:
                cand_reason = getattr(elicit_data, "reason", None)
                if type(cand_reason) is str:
                    raw_decline_reason = cand_reason[:500]
            clean_reason = self._sanitize_operator_reason(
                raw_decline_reason,
                default="Rejected via MCP elicitation",
                known_secrets=all_known_secrets,
            )
            self._safe_audit_nonfatal(
                event_type=audit_event_type,
                tool=tool_name,
                decision="denied",
                reason=clean_reason,
                snap=snap1,
                targets=all_resolved,
                commands=all_commands,
                status="denied",
                decided_by="mcp-elicitation",
                known_secrets=all_known_secrets,
            )
            return self._execution_envelope(
                status="denied",
                results=empty_results,
                snap=snap1,
                extra={
                    "elicitation_approved": False,
                    "decided_by": "mcp-elicitation",
                    "decision_reason": clean_reason,
                    "error": f"Execution declined by operator via MCP elicitation: {clean_reason}",
                },
            )

        action_repr = (
            repr(elicit_action[:64])
            if isinstance(elicit_action, str)
            else repr(type(elicit_action).__name__ if elicit_action is not None else None)
        )
        fail_reason = (
            f"Device elicitation unresolved (action={action_repr}, "
            f"data_valid={validated_form is not None}); execution denied"
        )
        self._safe_audit_nonfatal(
            event_type=audit_event_type,
            tool=tool_name,
            decision="denied",
            reason=fail_reason,
            snap=snap1,
            targets=all_resolved,
            commands=all_commands,
            status="denied",
            known_secrets=all_known_secrets,
        )
        return self._execution_envelope(
            status="denied",
            results=empty_results,
            snap=snap1,
            extra={"elicitation_approved": False, "error": fail_reason},
        )

    def query_output(
        self,
        output_id: str,
        grep: str = "",
        ignore_case: bool = True,
        invert_match: bool = False,
        fixed_strings: bool = False,
        start_line: int = 1,
        max_lines: int = 200,
        max_chars: int | None = None,
    ) -> dict[str, Any]:
        """Search and paginate a previously cached command output by output_id."""
        if self.output_cache is None:
            return {"success": False, "error": "OutputCache is unavailable"}
        return self.output_cache.query_output(
            output_id=output_id,
            grep=grep or None,
            ignore_case=ignore_case,
            invert_match=invert_match,
            fixed_strings=fixed_strings,
            start_line=start_line,
            max_lines=max_lines,
            max_chars=max_chars,
        )

    def diff_outputs(
        self,
        output_id_a: str,
        output_id_b: str,
        context_lines: int = 3,
        max_lines: int = 200,
    ) -> dict[str, Any]:
        """Compute a bounded unified diff between two cached command outputs."""
        if self.output_cache is None:
            return {"success": False, "error": "OutputCache is unavailable"}
        return self.output_cache.diff_outputs(
            output_id_a=output_id_a,
            output_id_b=output_id_b,
            context_lines=context_lines,
            max_lines=max_lines,
        )

    # -------------------------------------------------------------------------
    # Level 2 SFTP Tools (Axis B: L0_READONLY | L1_CONFIGURE | L2_DESTRUCTIVE)
    # -------------------------------------------------------------------------

    _SFTP_AUDIT_EVENT_MAP: ClassVar[dict[str, str]] = {
        "sftp_list_dir": "sftp_read",
        "sftp_stat": "sftp_read",
        "sftp_search": "sftp_read",
        "sftp_read_file": "sftp_read",
        "sftp_download": "sftp_read",
        "sftp_write_file": "sftp_write",
        "sftp_upload": "sftp_write",
        "sftp_mkdir": "sftp_write",
        "sftp_rename": "sftp_write",
        "sftp_remove": "sftp_delete",
    }

    @staticmethod
    def _parse_sftp_explain_tool(cmd: str) -> str | None:
        """Recognize standalone MCP SFTP tool previews while rejecting shell metacharacters."""
        if not isinstance(cmd, str):
            return None
        if ConnpyMCPServer._has_wysiwys_ctrl_or_bidi(cmd):
            return None
        if any(
            tok in cmd
            for tok in ("\n", "\r", "\x00", ";", "|", "&", "`", "$(", "$", ">", "<")
        ):
            return None
        tokens = cmd.strip().split()
        if not tokens:
            return None
        head = tokens[0].removeprefix("mcp:")
        if head in SFTP_MCP_TOOL_TIERS:
            return head
        return None

    def _classify_explain_command_tier(self, cmd: str, os_name: str = "unknown") -> str:
        """Classify command or SFTP tool preview for explain summaries."""
        sftp_tool = self._parse_sftp_explain_tool(cmd)
        if sftp_tool is not None:
            return SFTP_MCP_TOOL_TIERS[sftp_tool].value
        return self.policy_engine.evaluate_command(cmd, os_name=os_name).tier.value

    def _evaluate_explain_items_for_node(
        self,
        *,
        nid: str,
        meta: dict[str, Any],
        commands: Sequence[str],
        actual_os: str,
        os_override: str,
        known_secrets: Iterable[str],
        case_sensitive: bool,
        target_decision_status: str,
        target_err_msg: str | None,
        proto: str | None = None,
        command_confirms: Sequence[bool] | None = None,
    ) -> list[dict[str, Any]]:
        redact_on = bool(self.output_config.redact_secrets)
        actual_normalized_os = normalize_os_alias(actual_os)
        actual_os_family = resolve_os_family(actual_os)
        eff_os = os_override or actual_os
        norm_eff_os = normalize_os_alias(eff_os)
        eff_os_fam = resolve_os_family(eff_os)
        eff_proto = (
            str(proto).strip().lower()
            if isinstance(proto, str) and proto.strip()
            else (str(meta.get("protocol") or "ssh").strip().lower() or "ssh")
        )
        results: list[dict[str, Any]] = []
        pending_shell_cmds: list[str] = []
        pending_shell_confirms: list[bool] = []

        def _flush_shell_batch() -> None:
            if not pending_shell_cmds:
                return
            batch_evs = self._evaluate_commands_for_node(
                nid=nid,
                commands=list(pending_shell_cmds),
                actual_os=actual_os,
                os_override=os_override,
                known_secrets=known_secrets,
                case_sensitive=case_sensitive,
                target_decision_status=target_decision_status,
                target_err_msg=target_err_msg,
                action="run",
                command_confirms=list(pending_shell_confirms),
            )
            if eff_proto == "sftp":
                sftp_shell_deny_reason = (
                    f"Protocol 'sftp' on target '{nid}' does not support shell command execution; "
                    "only structured sftp_* MCP tools are permitted"
                )
                red_sftp_reason, _ = redact_output(
                    sftp_shell_deny_reason, known_secrets=known_secrets, enabled=redact_on
                )
                for ev in batch_evs:
                    ev["allowed"] = False
                    ev["decision"] = "denied"
                    ev["requires_elicitation"] = False
                    ev["reason"] = red_sftp_reason
                    ev["warnings"] = []
            results.extend(batch_evs)
            pending_shell_cmds.clear()
            pending_shell_confirms.clear()

        for idx, cmd in enumerate(commands):
            sftp_tool = self._parse_sftp_explain_tool(cmd)
            if sftp_tool is None:
                pending_shell_cmds.append(cmd)
                pending_shell_confirms.append(
                    bool(command_confirms[idx]) if command_confirms is not None else False
                )
                continue
            _flush_shell_batch()

            sftp_dec = self.policy_engine.evaluate_sftp_operation(
                sftp_tool,
                nid,
                case_sensitive=case_sensitive,
            )
            allowed = sftp_dec.allowed
            decision_str = sftp_dec.decision
            requires_elicit = decision_str == "elicit_required"
            reason = sftp_dec.reason
            if target_decision_status != "allowed":
                allowed = False
                requires_elicit = False
                decision_str = "denied"
                reason = target_err_msg or reason
            elif eff_proto not in SFTP_CAPABLE_PROTOCOLS:
                allowed = False
                requires_elicit = False
                decision_str = "denied"
                reason = (
                    f"Protocol '{eff_proto}' does not support SFTP "
                    f"(supported: {sorted(SFTP_CAPABLE_PROTOCOLS)})"
                )
            elif sftp_tool in ("sftp_download", "sftp_upload") and not self._sftp_staging.enabled:
                allowed = False
                requires_elicit = False
                decision_str = "denied"
                reason = (
                    "SFTP staging directory is disabled (opt-in required via --sftp-staging-dir)"
                )

            red_cmd, _ = redact_output(str(cmd), known_secrets=known_secrets, enabled=redact_on)
            red_reason, _ = redact_output(reason, known_secrets=known_secrets, enabled=redact_on)
            results.append(
                {
                    "node": nid,
                    "normalized_os": norm_eff_os,
                    "actual_normalized_os": actual_normalized_os,
                    "os_family": eff_os_fam,
                    "actual_os_family": actual_os_family,
                    "os_override_used": bool(os_override),
                    "command": red_cmd,
                    "tier": sftp_dec.tier.value if sftp_dec.tier else None,
                    "allowed": allowed,
                    "decision": decision_str,
                    "requires_elicitation": requires_elicit,
                    "confirm": False,
                    "interactive_rule": None,
                    "requires_confirm": False,
                    "reason": red_reason,
                    "warnings": [],
                }
            )
        _flush_shell_batch()
        return results

    @staticmethod
    def _sanitize_sftp_entry_for_output(entry: Mapping[str, Any]) -> dict[str, Any]:
        out = dict(entry)
        for fld in ("name", "path"):
            val = out.get(fld)
            if isinstance(val, str) and ConnpyMCPServer._has_wysiwys_ctrl_or_bidi(val):
                out[fld] = _sanitize_wysiwys_text(val, single_line=True)
        return out

    def _resolve_and_authorize_sftp_node(
        self,
        snap: InventorySnapshot,
        node_arg: Any,
        tool_name: str,
    ) -> tuple[str, str, dict[str, Any], str | None, PolicyDecision | None]:
        """Resolve a concrete SFTP node target and enforce all Axis B transversal guards."""
        if not isinstance(node_arg, str) or not node_arg.strip():
            return (
                "error",
                "",
                {},
                "SFTP tools require a concrete target node identifier",
                None,
            )
        if self._has_wysiwys_ctrl_or_bidi(node_arg):
            return (
                "error",
                "",
                {},
                "Target node identifier contains disallowed control characters",
                None,
            )
        query = node_arg.strip()
        if query.startswith("@") or any(ch in _WILDCARD_META_CHARS for ch in query):
            return (
                "error",
                "",
                {},
                "SFTP tools require a single explicit node identifier (wildcards and @folder targets are not permitted)",
                None,
            )

        pol = self.policy_engine.config
        svcs = snap.services
        nodes_svc = getattr(svcs, "nodes", None) if svcs is not None else None
        if nodes_svc is None:
            return "error", "", {}, "Node service unavailable.", None

        cfg_dict = getattr(snap.config, "config", None)
        case_sens = bool(cfg_dict.get("case", False)) if isinstance(cfg_dict, dict) else False

        try:
            all_candidates = self._list_scoped_node_ids(snap, filter_str=None)
        except Exception as exc:  # noqa: BLE001
            return "error", "", {}, sanitize_log_message(str(exc)), None

        if case_sens:
            exact = [c for c in all_candidates if c == query]
        else:
            q_low = query.lower()
            exact = [c for c in all_candidates if c.lower() == q_low]

        if len(exact) == 1:
            resolved_nid = exact[0]
        elif len(exact) > 1:
            sample = ", ".join(sorted(exact)[:5])
            return (
                "error",
                "",
                {},
                f"Ambiguous node '{query}' matches multiple inventory entries: {sample}; specify full node@folder",
                None,
            )
        elif "@" not in query:
            if case_sens:
                short_m = [c for c in all_candidates if c.split("@", 1)[0] == query]
            else:
                q_low = query.lower()
                short_m = [c for c in all_candidates if c.split("@", 1)[0].lower() == q_low]
            if len(short_m) == 1:
                resolved_nid = short_m[0]
            elif len(short_m) > 1:
                sample = ", ".join(sorted(short_m)[:5])
                return (
                    "error",
                    "",
                    {},
                    f"Ambiguous node '{query}' matches multiple inventory entries: {sample}; specify full node@folder",
                    None,
                )
            else:
                return (
                    "error",
                    "",
                    {},
                    f"Node '{query}' not found in active inventory context",
                    None,
                )
        else:
            return (
                "error",
                "",
                {},
                f"Node '{query}' not found in active inventory context",
                None,
            )

        if pol.max_target_nodes > 0 and 1 > pol.max_target_nodes:
            return (
                "denied",
                resolved_nid,
                {},
                f"Permission denied: target exceeds max_target_nodes={pol.max_target_nodes}",
                None,
            )

        short_id = resolved_nid.split("@", 1)[0]
        deny_pat = self.policy_engine.check_target_pattern_denylist(
            resolved_nid
        ) or self.policy_engine.check_target_pattern_denylist(short_id)
        if deny_pat is not None:
            return (
                "denied",
                resolved_nid,
                {},
                f"Permission denied: target '{resolved_nid}' matches deny_target_patterns ({deny_pat!r})",
                None,
            )

        mode = getattr(svcs, "mode", "local") if svcs is not None else "local"
        if mode == "remote" and pol.block_jumphosts and not pol.legacy_trust_effective:
            return (
                "error",
                resolved_nid,
                {},
                "Remote mode cannot verify jumphost membership across inventory; set block_jumphosts=False explicitly or use local mode",
                None,
            )

        meta, meta_err = self._fetch_target_metadata(snap, resolved_nid)
        if meta_err is not None or meta is None:
            return (
                "error",
                resolved_nid,
                {},
                meta_err or f"Metadata unavailable for target '{resolved_nid}'",
                None,
            )

        if mode == "local" and pol.block_jumphosts:
            jh_set = self.deduce_jumphost_set(snap.config)
            nid_norm = resolved_nid if case_sens else resolved_nid.lower()
            short_norm = short_id if case_sens else short_id.lower()
            if nid_norm in jh_set or short_norm in jh_set:
                return (
                    "denied",
                    resolved_nid,
                    meta,
                    f"Permission denied: target '{resolved_nid}' acts as a jumphost (block_jumphosts=True)",
                    None,
                )

        proto = str(meta.get("protocol") or "ssh").strip().lower() or "ssh"
        ok_proto, proto_err = self.policy_engine.check_protocol_allowed(proto)
        if not ok_proto:
            return (
                "denied",
                resolved_nid,
                meta,
                f"Permission denied for target '{resolved_nid}': {proto_err}",
                None,
            )
        if proto not in SFTP_CAPABLE_PROTOCOLS:
            return (
                "error",
                resolved_nid,
                meta,
                f"Protocol '{proto}' does not support SFTP (supported: {sorted(SFTP_CAPABLE_PROTOCOLS)})",
                None,
            )

        jh_val = str(meta.get("jumphost") or "").strip()
        ok_jh, jh_status, jh_err = self._authorize_jumphost_chain(
            snap,
            resolved_nid,
            jh_val,
            mode=mode,
            legacy_trust_effective=pol.legacy_trust_effective,
        )
        if not ok_jh:
            return jh_status, resolved_nid, meta, jh_err, None

        if tool_name in ("sftp_download", "sftp_upload") and not self._sftp_staging.enabled:
            return (
                "denied",
                resolved_nid,
                meta,
                "SFTP staging directory is disabled (opt-in required via --sftp-staging-dir / CONNPY_MCP_SFTP_STAGING_DIR / mcp.policy.sftp_staging_dir)",
                None,
            )

        sftp_dec = self.policy_engine.evaluate_sftp_operation(
            tool_name,
            resolved_nid,
            case_sensitive=case_sens,
        )
        if sftp_dec.decision == "denied":
            return "denied", resolved_nid, meta, sftp_dec.reason, sftp_dec
        if sftp_dec.decision == "elicit_required":
            return "elicit_required", resolved_nid, meta, sftp_dec.reason, sftp_dec
        return "allowed", resolved_nid, meta, None, sftp_dec

    def _collect_single_target_secrets(
        self,
        snap: InventorySnapshot,
        resolved_nid: str,
    ) -> set[str]:
        if (
            not resolved_nid
            or snap.config is None
            or (snap.services is not None and getattr(snap.services, "mode", "local") == "remote")
        ):
            return set()
        out: set[str] = set()
        with _mutation_lock_for(snap.config), contextlib.suppress(Exception):
            out.update(
                collect_node_known_secrets(
                    resolved_nid,
                    snap.config,
                    decrypt_secrets=True,
                )
            )
        return out

    def _emit_sftp_audit_checked(
        self,
        *,
        tool_name: str,
        decision: str,
        reason: str,
        snap: InventorySnapshot,
        targets: list[str] | tuple[str, ...],
        commands: list[str] | tuple[str, ...],
        status: str,
        duration_ms: int = 0,
        output_ids: list[str] | tuple[str, ...] = (),
        decided_by: str | None = None,
        known_secrets: Iterable[str] = (),
    ) -> str | None:
        """Emit SFTP JSONL audit event, returning an error string if audit_fail_closed trips."""
        event_type = self._SFTP_AUDIT_EVENT_MAP.get(tool_name, "sftp_read")
        try:
            self._emit_audit(
                event_type=event_type,
                tool=tool_name,
                decision=decision,
                reason=reason,
                snap=snap,
                targets=targets,
                commands=commands,
                status=status,
                duration_ms=duration_ms,
                output_ids=output_ids,
                decided_by=decided_by,
                known_secrets=known_secrets,
            )
        except OSError as exc:
            if self.policy_engine.config.audit_fail_closed:
                return f"Audit log unavailable (fail-closed): {sanitize_log_message(str(exc))}"
        return None

    def _build_sftp_elicitation_message(
        self,
        *,
        tool_name: str,
        snap: InventorySnapshot,
        resolved_nid: str,
        meta: dict[str, Any],
        tier: CommandTier,
        details: Mapping[str, Any],
        known_secrets: Iterable[str],
    ) -> str | None:
        """Build sanitized CommonMark WYSIWYS approval prompt for Axis B SFTP mutations."""
        check_values: list[Any] = [
            tool_name,
            snap.inventory_hash,
            self.policy_engine.config.device_mode,
            resolved_nid,
            meta.get("host"),
            meta.get("port"),
            meta.get("protocol"),
            meta.get("user"),
            meta.get("jumphost"),
            self._resolve_meta_os_name(meta, snap),
            tier.value,
        ]
        check_values.extend(details.values())
        for val in check_values:
            if self._has_wysiwys_ctrl_or_bidi(val):
                return None

        secrets_list = [s for s in known_secrets if isinstance(s, str) and len(s) >= 4]

        def _scrub(v: Any) -> str:
            return self._scrub_elicitation_text(str(v or ""), secrets_list=secrets_list)

        ic = self._md_inline_code
        s_tool = _scrub(tool_name)
        s_mode = _scrub(self.policy_engine.config.device_mode)
        s_inv = _scrub(snap.inventory_hash)
        s_host = _scrub(meta.get("host", ""))
        s_port = _scrub(meta.get("port", ""))
        endpoint = f"{s_host}:{s_port}" if (s_host and s_port) else (s_host or s_port)
        s_proto = _scrub(meta.get("protocol") or "ssh")
        s_os = _scrub(self._resolve_meta_os_name(meta, snap))
        s_user = _scrub(meta.get("user", ""))
        s_jump = _scrub(meta.get("jumphost", ""))
        l2_badge = (
            " ⚠️ **L2_DESTRUCTIVE WARNING**"
            if tier == CommandTier.L2_DESTRUCTIVE
            else ""
        )

        meta_parts = [
            ic(endpoint),
            ic(s_proto),
            f"os={ic(s_os)}",
            f"user={ic(s_user)}",
        ]
        if s_jump.strip():
            meta_parts.append(f"jumphost={ic(s_jump)}")

        lines: list[str] = [
            f"### Connpy · SFTP Approval ({ic(s_tool)})",
            f"- **Mode:** {ic(s_mode)} · **Inventory Hash:** {ic(s_inv)}",
            f"- **Target:** {ic(_scrub(resolved_nid))} ({', '.join(meta_parts)}) · **Tier:** {ic(tier.value)}{l2_badge}",
        ]
        if details.get("remote_path"):
            lines.append(f"- **Remote Path:** {ic(_scrub(details['remote_path']))}")
        if details.get("old_path"):
            lines.append(f"- **Source Path:** {ic(_scrub(details['old_path']))}")
        if details.get("new_path"):
            lines.append(f"- **Destination Path:** {ic(_scrub(details['new_path']))}")
        if details.get("staging_relative_path"):
            lines.append(
                f"- **Staged File:** {ic(_scrub(details['staging_relative_path']))}"
            )
        if details.get("size_bytes") is not None:
            lines.append(f"- **Payload Size:** {ic(str(details['size_bytes']))} bytes")
        if details.get("sha256"):
            lines.append(f"- **SHA-256:** {ic(_scrub(details['sha256']))}")

        flags_parts: list[str] = []
        for key in ("collision_mode", "parents", "recursive", "overwrite", "mode"):
            if key in details and details[key] not in (None, ""):
                flags_parts.append(f"{key}={ic(_scrub(details[key]))}")
        if flags_parts:
            lines.append(f"- **Options:** {', '.join(flags_parts)}")

        lines.append(
            "*Accept = approve and execute · Decline = reject · Cancel = abort (no SFTP transfer)*"
        )
        final_msg = "\n".join(lines)
        if self._has_verbatim_secret(final_msg, secrets_list):
            return None
        if len(final_msg) > MAX_ELICITATION_MESSAGE_CHARS:
            return None
        return final_msg

    def _compute_sftp_binding_hmac(self, binding: Mapping[str, Any]) -> str:
        """Compute keyed HMAC-SHA256 digest binding SFTP approval to target & payload."""
        fields = (
            "tool_name",
            "node",
            "policy_hash",
            "target_fingerprint",
            "tier",
            "remote_path",
            "old_path",
            "new_path",
            "collision_mode",
            "mode",
            "parents",
            "recursive",
            "overwrite",
            "size_bytes",
            "sha256",
            "staging_relative_path",
            "trusted_user",
        )
        payload = {k: binding.get(k) for k in fields}
        return self._hmac_digest(payload)

    @staticmethod
    def _effective_sftp_max_bytes(sftp_svc: Any) -> int:
        pol_obj = getattr(sftp_svc, "policy", None)
        val = getattr(pol_obj, "max_file_size_bytes", None)
        if isinstance(val, int) and not isinstance(val, bool) and val > 0:
            return val
        return resolve_sftp_policy_config().max_file_size_bytes

    async def _run_sftp_tool(
        self,
        *,
        tool_name: str,
        node: str,
        summary_cmds: list[str],
        ctx: Any,
        elicit_details: Mapping[str, Any],
        timeout_seconds: int = DEFAULT_MCP_SFTP_TIMEOUT_SECONDS,
        prepare_staging: Any = None,
        raw_args: Mapping[str, Any] | None = None,
        execute_fn: Any,
    ) -> dict[str, Any]:
        """Authorize, optionally elicit & verify anti-TOCTOU, acquire host lock, and execute."""
        t0 = time.monotonic()
        eff_raw_args: Mapping[str, Any] = (
            raw_args
            if raw_args is not None
            else {"node": node, "timeout_seconds": timeout_seconds, **dict(elicit_details)}
        )

        def _pre_authorize() -> tuple[
            str,
            InventorySnapshot,
            str,
            dict[str, Any],
            str | None,
            PolicyDecision | None,
            set[str],
            list[tuple[str, str]],
            str,
            str,
            Any,
        ]:
            snap1 = self._ensure_fresh_inventory()
            status1, resolved_nid, meta1, err1, sftp_dec = self._resolve_and_authorize_sftp_node(
                snap1, node, tool_name
            )
            trusted_user = resolve_trusted_staging_user(ctx, snap1.config, snap1.services)
            known_secrets = self._collect_single_target_secrets(snap1, resolved_nid)
            if status1 in ("denied", "error"):
                return (
                    status1,
                    snap1,
                    resolved_nid,
                    meta1,
                    err1,
                    sftp_dec,
                    known_secrets,
                    [],
                    "",
                    trusted_user,
                    None,
                )

            fp1 = self._compute_target_exec_fingerprint(snap1, resolved_nid, meta1)
            host_keys = self._host_lock_keys_for_targets([resolved_nid], {resolved_nid: meta1})
            staged_ctx = None
            if prepare_staging is not None:
                staged_ctx = prepare_staging(snap1, resolved_nid, meta1, trusted_user)
            return (
                status1,
                snap1,
                resolved_nid,
                meta1,
                err1,
                sftp_dec,
                known_secrets,
                host_keys,
                fp1,
                trusted_user,
                staged_ctx,
            )

        staged_ctx: Any = None
        close_staged_in_outer = True
        try:
            # SEP-2322 (2026-07-28) Round 2 interception
            if self._has_inbound_input_required_round2(ctx):
                cur_snap = await asyncio.to_thread(
                    self._ensure_fresh_inventory, bypass_throttle=True
                )
                entry, popped_entry, status_code, err_reason = (
                    self._consume_pending_input_required_state(
                        ctx=ctx,
                        expected_flow_kind="axis_b_sftp",
                        tool_name=tool_name,
                        raw_args=eff_raw_args,
                        snap=cur_snap,
                    )
                )
                secret_targets = (
                    (popped_entry.resolved_nid,)
                    if popped_entry is not None
                    else ((node,) if isinstance(node, str) and node else ())
                )
                round2_known_secrets = await asyncio.to_thread(
                    self._collect_round2_audit_secrets,
                    cur_snap,
                    secret_targets,
                    eff_raw_args,
                )
                if entry is None:
                    audit_ev = {
                        "tamper": "elicitation_tamper",
                        "replay": "elicitation_replay",
                        "expired": "elicitation_expired",
                    }[status_code]
                    clean_err = self._format_crud_error(
                        err_reason or "Invalid elicitation request_state",
                        known_secrets=round2_known_secrets,
                    )
                    self._safe_audit_nonfatal(
                        event_type=audit_ev,
                        tool=tool_name,
                        decision="denied",
                        reason=clean_err,
                        snap=cur_snap,
                        targets=list(secret_targets),
                        commands=(
                            list(popped_entry.summary_cmds)
                            if popped_entry is not None
                            else list(
                                self._redact_secret_seq(summary_cmds, round2_known_secrets)
                            )
                        ),
                        status="denied",
                        known_secrets=round2_known_secrets,
                    )
                    return self._execution_envelope(
                        status="denied",
                        snap=cur_snap,
                        extra={"elicitation_approved": False, "error": clean_err},
                    )

                elicit_res, resp_status, resp_err = self._extract_round2_elicit_result(
                    ctx, entry.request_key
                )
                if resp_status == "malformed":
                    clean_resp_err = self._format_crud_error(
                        resp_err or "Malformed Round 2 input_responses",
                        known_secrets=round2_known_secrets,
                    )
                    audit_err = await asyncio.to_thread(
                        self._emit_sftp_audit_checked,
                        tool_name=tool_name,
                        decision="denied",
                        reason=clean_resp_err,
                        snap=cur_snap,
                        targets=[entry.resolved_nid],
                        commands=list(entry.summary_cmds),
                        status="denied",
                        known_secrets=round2_known_secrets,
                    )
                    if audit_err:
                        return self._execution_envelope(
                            status="error", snap=cur_snap, extra={"error": audit_err}
                        )
                    return self._execution_envelope(
                        status="denied",
                        snap=cur_snap,
                        extra={"elicitation_approved": False, "error": clean_resp_err},
                    )

                elicit_action = getattr(elicit_res, "action", None)
                elicit_data = getattr(elicit_res, "data", None)
                validated_form = (
                    self._validate_accepted_elicitation_data(elicit_data)
                    if elicit_action == "accept" and resp_status == "ok"
                    else None
                )
                if elicit_action == "decline":
                    raw_decline = (
                        elicit_data.get("reason")
                        if isinstance(elicit_data, dict)
                        else getattr(elicit_data, "reason", None)
                    )
                    clean_reason = self._sanitize_operator_reason(
                        raw_decline[:500] if isinstance(raw_decline, str) else None,
                        default="Rejected via MCP elicitation",
                        known_secrets=round2_known_secrets,
                    )
                    audit_err = await asyncio.to_thread(
                        self._emit_sftp_audit_checked,
                        tool_name=tool_name,
                        decision="denied",
                        reason=clean_reason,
                        snap=cur_snap,
                        targets=[entry.resolved_nid],
                        commands=list(entry.summary_cmds),
                        status="denied",
                        decided_by="mcp-elicitation",
                        known_secrets=round2_known_secrets,
                    )
                    if audit_err:
                        return self._execution_envelope(
                            status="error", snap=cur_snap, extra={"error": audit_err}
                        )
                    return self._execution_envelope(
                        status="denied",
                        snap=cur_snap,
                        extra={
                            "elicitation_approved": False,
                            "decided_by": "mcp-elicitation",
                            "decision_reason": clean_reason,
                            "error": f"SFTP operation declined via MCP elicitation: {clean_reason}",
                        },
                    )

                if elicit_action != "accept" or validated_form is None:
                    cancel_err = "SFTP elicitation cancelled or invalid; execution denied"
                    audit_err = await asyncio.to_thread(
                        self._emit_sftp_audit_checked,
                        tool_name=tool_name,
                        decision="denied",
                        reason=cancel_err,
                        snap=cur_snap,
                        targets=[entry.resolved_nid],
                        commands=list(entry.summary_cmds),
                        status="denied",
                        known_secrets=round2_known_secrets,
                    )
                    if audit_err:
                        return self._execution_envelope(
                            status="error", snap=cur_snap, extra={"error": audit_err}
                        )
                    return self._execution_envelope(
                        status="denied",
                        snap=cur_snap,
                        extra={"elicitation_approved": False, "error": cancel_err},
                    )

                # Round 2 accept: re-run _pre_authorize() (re-opens PinnedUploadSource safely)
                try:
                    (
                        status1,
                        snap1,
                        resolved_nid,
                        meta1,
                        err1,
                        sftp_dec,
                        known_secrets,
                        host_keys,
                        fp1,
                        trusted_user,
                        staged_ctx,
                    ) = await asyncio.to_thread(_pre_authorize)
                except (
                    StagingSandboxError,
                    SftpError,
                    ValueError,
                    InvalidConfigurationError,
                ) as exc:
                    snap_err = await asyncio.to_thread(
                        self._ensure_fresh_inventory, bypass_throttle=True
                    )
                    err_msg = self._format_crud_error(
                        exc, known_secrets=round2_known_secrets
                    )
                    audit_err = await asyncio.to_thread(
                        self._emit_sftp_audit_checked,
                        tool_name=tool_name,
                        decision="error",
                        reason=err_msg,
                        snap=snap_err,
                        targets=[entry.resolved_nid],
                        commands=list(entry.summary_cmds),
                        status="error",
                        decided_by="mcp-elicitation",
                        known_secrets=round2_known_secrets,
                    )
                    return self._execution_envelope(
                        status="error",
                        snap=snap_err,
                        extra={"elicitation_approved": False, "error": audit_err or err_msg},
                    )

                known_secrets.update(round2_known_secrets)
                if (
                    status1 not in ("allowed", "elicit_required")
                    or resolved_nid != entry.resolved_nid
                    or trusted_user != entry.trusted_user
                ):
                    mismatch_err = self._format_crud_error(
                        err1 or "Anti-TOCTOU check failed: SFTP target or caller changed after approval",
                        known_secrets=known_secrets,
                    )
                    audit_err = await asyncio.to_thread(
                        self._emit_sftp_audit_checked,
                        tool_name=tool_name,
                        decision="denied",
                        reason=mismatch_err,
                        snap=snap1,
                        targets=[entry.resolved_nid],
                        commands=list(entry.summary_cmds),
                        status="denied",
                        decided_by="mcp-elicitation",
                        known_secrets=known_secrets,
                    )
                    if audit_err:
                        return self._execution_envelope(
                            status="error", snap=snap1, extra={"error": audit_err}
                        )
                    return self._execution_envelope(
                        status="denied",
                        snap=snap1,
                        extra={"elicitation_approved": False, "error": mismatch_err},
                    )

                merged_details = dict(elicit_details)
                if isinstance(staged_ctx, PinnedUploadSource):
                    merged_details["size_bytes"] = staged_ctx.size_bytes
                    merged_details["sha256"] = staged_ctx.sha256
                    merged_details["staging_relative_path"] = staged_ctx.rel_path

                r2_expected_hmac = entry.binding1_hmac
                r2_snap1_stale = entry.snap1_stale

                def _execute_r2_locked_sync() -> dict[str, Any]:
                    try:
                        if self.policy_engine.config.audit_fail_closed:
                            try:
                                self.audit_logger.verify_writable()
                            except OSError as exc:
                                return self._execution_envelope(
                                    status="error",
                                    snap=snap1,
                                    extra={
                                        "error": f"Audit log unavailable (fail-closed): {sanitize_log_message(str(exc), secrets=known_secrets)}"
                                    },
                                )
                        wait_budget = HostExecutionLocker.compute_wait_budget(timeout_seconds)
                        try:
                            with self.host_locker.acquire(host_keys, timeout=wait_budget):
                                try:
                                    snap2 = self._ensure_fresh_inventory(
                                        allow_busy_fallback=False,
                                        bypass_throttle=True,
                                    )
                                except Exception as exc:  # noqa: BLE001
                                    err_msg = (
                                        "Fresh inventory verification failed before SFTP execution: "
                                        + sanitize_log_message(str(exc), secrets=known_secrets)
                                    )
                                    self._emit_sftp_audit_checked(
                                        tool_name=tool_name,
                                        decision="error",
                                        reason=err_msg,
                                        snap=snap1,
                                        targets=[resolved_nid],
                                        commands=list(entry.summary_cmds),
                                        status="error",
                                        decided_by="mcp-elicitation",
                                        known_secrets=known_secrets,
                                    )
                                    return self._execution_envelope(
                                        status="error",
                                        snap=snap1,
                                        extra={"elicitation_approved": True, "error": err_msg},
                                    )
                                if snap2.stale and not r2_snap1_stale:
                                    err_msg = "Inventory became stale before verified SFTP execution"
                                    self._emit_sftp_audit_checked(
                                        tool_name=tool_name,
                                        decision="error",
                                        reason=err_msg,
                                        snap=snap2,
                                        targets=[resolved_nid],
                                        commands=list(entry.summary_cmds),
                                        status="error",
                                        decided_by="mcp-elicitation",
                                        known_secrets=known_secrets,
                                    )
                                    return self._execution_envelope(
                                        status="error",
                                        snap=snap2,
                                        extra={"elicitation_approved": True, "error": err_msg},
                                    )
                                st2, nid2, meta2, err2, dec2 = self._resolve_and_authorize_sftp_node(
                                    snap2, resolved_nid, tool_name
                                )
                                toctou_err: str | None = None
                                if st2 not in ("allowed", "elicit_required") or nid2 != resolved_nid or dec2 is None:
                                    toctou_err = err2 or "Target authorization changed after approval"
                                else:
                                    fp2 = self._compute_target_exec_fingerprint(snap2, nid2, meta2)
                                    try:
                                        if isinstance(staged_ctx, PinnedUploadSource):
                                            self._sftp_staging.verify_pinned_unchanged(staged_ctx)
                                    except StagingSandboxError as stg_exc:
                                        toctou_err = self._format_crud_error(
                                            stg_exc, known_secrets=known_secrets
                                        )
                                    if toctou_err is None:
                                        bind2 = self._compute_sftp_binding_hmac(
                                            {
                                                "tool_name": tool_name,
                                                "node": nid2,
                                                "policy_hash": self.policy_engine.policy_hash,
                                                "target_fingerprint": fp2,
                                                "tier": dec2.tier.value if dec2.tier else "",
                                                **merged_details,
                                                "trusted_user": trusted_user,
                                            }
                                        )
                                        if not hmac.compare_digest(r2_expected_hmac, bind2):
                                            toctou_err = (
                                                "Anti-TOCTOU verification failed: target inventory, policy, or staged file changed after approval"
                                            )
                                if toctou_err is not None:
                                    self._emit_sftp_audit_checked(
                                        tool_name=tool_name,
                                        decision="denied",
                                        reason=toctou_err,
                                        snap=snap2,
                                        targets=[resolved_nid],
                                        commands=list(entry.summary_cmds),
                                        status="denied",
                                        decided_by="mcp-elicitation",
                                        known_secrets=known_secrets,
                                    )
                                    return self._execution_envelope(
                                        status="denied",
                                        snap=snap2,
                                        extra={"elicitation_approved": False, "error": toctou_err},
                                    )
                                backend = self._get_sftp_backend(
                                    snap2,
                                    auth_scope=("mcp", trusted_user) if trusted_user else ("local", ""),
                                )
                                try:
                                    out_data, out_ids, extra_cmds = execute_fn(
                                        snap2,
                                        resolved_nid,
                                        meta2,
                                        backend,
                                        trusted_user,
                                        staged_ctx,
                                    )
                                except (
                                    SftpError,
                                    StagingSandboxError,
                                    ConnpyError,
                                    OSError,
                                    ValueError,
                                ) as exc:
                                    err_msg = self._format_crud_error(
                                        exc, known_secrets=known_secrets
                                    )
                                    dur = int((time.monotonic() - t0) * 1000)
                                    audit_err = self._emit_sftp_audit_checked(
                                        tool_name=tool_name,
                                        decision="allowed",
                                        reason=err_msg,
                                        snap=snap2,
                                        targets=[resolved_nid],
                                        commands=list(entry.summary_cmds),
                                        status="error",
                                        duration_ms=dur,
                                        decided_by="mcp-elicitation",
                                        known_secrets=known_secrets,
                                    )
                                    return self._execution_envelope(
                                        status="error",
                                        snap=snap2,
                                        extra={"error": audit_err or err_msg},
                                    )
                                dur = int((time.monotonic() - t0) * 1000)
                                scrubbed_extra_cmds = (
                                    list(self._redact_secret_seq(extra_cmds, known_secrets))
                                    if extra_cmds
                                    else list(entry.summary_cmds)
                                )
                                audit_err = self._emit_sftp_audit_checked(
                                    tool_name=tool_name,
                                    decision="allowed",
                                    reason=f"{tool_name} executed successfully",
                                    snap=snap2,
                                    targets=[resolved_nid],
                                    commands=scrubbed_extra_cmds,
                                    status="success",
                                    duration_ms=dur,
                                    output_ids=out_ids,
                                    decided_by="mcp-elicitation",
                                    known_secrets=known_secrets,
                                )
                                if audit_err:
                                    return self._execution_envelope(
                                        status="error",
                                        snap=snap2,
                                        extra={"error": audit_err},
                                    )
                                extra_payload = dict(out_data)
                                extra_payload["elicitation_approved"] = True
                                extra_payload["decided_by"] = "mcp-elicitation"
                                return self._execution_envelope(
                                    status="success",
                                    snap=snap2,
                                    extra=extra_payload,
                                )
                        except HostBusyError as exc:
                            err_msg = self._format_crud_error(
                                exc, known_secrets=known_secrets
                            )
                            self._emit_sftp_audit_checked(
                                tool_name=tool_name,
                                decision="error",
                                reason=err_msg,
                                snap=snap1,
                                targets=[resolved_nid],
                                commands=list(entry.summary_cmds),
                                status="error",
                                decided_by="mcp-elicitation",
                                known_secrets=known_secrets,
                            )
                            return self._execution_envelope(
                                status="error",
                                snap=snap1,
                                extra={"error": err_msg},
                            )
                    finally:
                        if isinstance(staged_ctx, PinnedUploadSource):
                            staged_ctx.close()

                close_staged_in_outer = False
                return await self._spawn_shielded_task(
                    asyncio.to_thread(_execute_r2_locked_sync),
                    tool=tool_name,
                    target=resolved_nid,
                    proposal_id=None,
                    event_type=self._SFTP_AUDIT_EVENT_MAP.get(tool_name, "sftp_write"),
                    known_secrets=known_secrets,
                )

            try:
                (
                    status1,
                    snap1,
                    resolved_nid,
                    meta1,
                    err1,
                    sftp_dec,
                    known_secrets,
                    host_keys,
                    fp1,
                    trusted_user,
                    staged_ctx,
                ) = await asyncio.to_thread(_pre_authorize)
            except (StagingSandboxError, SftpError, ValueError, InvalidConfigurationError) as exc:
                snap_err = await asyncio.to_thread(self._ensure_fresh_inventory)
                err_msg = self._format_crud_error(exc)
                audit_err = await asyncio.to_thread(
                    self._emit_sftp_audit_checked,
                    tool_name=tool_name,
                    decision="error",
                    reason=err_msg,
                    snap=snap_err,
                    targets=[node] if isinstance(node, str) and node else (),
                    commands=summary_cmds,
                    status="error",
                )
                return self._execution_envelope(
                    status="error",
                    snap=snap_err,
                    extra={"error": audit_err or err_msg},
                )

            if status1 in ("denied", "error"):
                clean_err = self._format_crud_error(err1 or "Access denied", known_secrets=known_secrets)
                targets = [resolved_nid] if resolved_nid else ([node] if isinstance(node, str) and node else ())
                audit_err = await asyncio.to_thread(
                    self._emit_sftp_audit_checked,
                    tool_name=tool_name,
                    decision=status1,
                    reason=clean_err,
                    snap=snap1,
                    targets=targets,
                    commands=summary_cmds,
                    status=status1,
                    known_secrets=known_secrets,
                )
                if audit_err:
                    return self._execution_envelope(status="error", snap=snap1, extra={"error": audit_err})
                return self._execution_envelope(
                    status=status1,
                    snap=snap1,
                    extra={"error": clean_err},
                )

            merged_details = dict(elicit_details)
            if isinstance(staged_ctx, PinnedUploadSource):
                merged_details["size_bytes"] = staged_ctx.size_bytes
                merged_details["sha256"] = staged_ctx.sha256
                merged_details["staging_relative_path"] = staged_ctx.rel_path

            def _execute_locked_sync(
                *,
                expected_binding_hmac: str | None = None,
                decided_by: str | None = None,
            ) -> dict[str, Any]:
                if self.policy_engine.config.audit_fail_closed:
                    try:
                        self.audit_logger.verify_writable()
                    except OSError as exc:
                        return self._execution_envelope(
                            status="error",
                            snap=snap1,
                            extra={
                                "error": f"Audit log unavailable (fail-closed): {sanitize_log_message(str(exc))}"
                            },
                        )

                wait_budget = HostExecutionLocker.compute_wait_budget(timeout_seconds)
                try:
                    with self.host_locker.acquire(host_keys, timeout=wait_budget):
                        eff_snap = snap1
                        eff_meta = meta1
                        if expected_binding_hmac is not None:
                            try:
                                snap2 = self._ensure_fresh_inventory(allow_busy_fallback=False)
                            except Exception as exc:  # noqa: BLE001
                                err_msg = (
                                    "Fresh inventory verification failed before SFTP execution: "
                                    + sanitize_log_message(str(exc))
                                )
                                self._emit_sftp_audit_checked(
                                    tool_name=tool_name,
                                    decision="error",
                                    reason=err_msg,
                                    snap=snap1,
                                    targets=[resolved_nid],
                                    commands=summary_cmds,
                                    status="error",
                                    decided_by=decided_by,
                                    known_secrets=known_secrets,
                                )
                                return self._execution_envelope(
                                    status="error",
                                    snap=snap1,
                                    extra={"elicitation_approved": True, "error": err_msg},
                                )

                            if snap2.stale and not snap1.stale:
                                err_msg = "Inventory became stale before verified SFTP execution"
                                self._emit_sftp_audit_checked(
                                    tool_name=tool_name,
                                    decision="error",
                                    reason=err_msg,
                                    snap=snap2,
                                    targets=[resolved_nid],
                                    commands=summary_cmds,
                                    status="error",
                                    decided_by=decided_by,
                                    known_secrets=known_secrets,
                                )
                                return self._execution_envelope(
                                    status="error",
                                    snap=snap2,
                                    extra={"elicitation_approved": True, "error": err_msg},
                                )

                            st2, nid2, meta2, err2, dec2 = self._resolve_and_authorize_sftp_node(
                                snap2, resolved_nid, tool_name
                            )
                            toctou_err: str | None = None
                            if st2 not in ("allowed", "elicit_required") or nid2 != resolved_nid or dec2 is None:
                                toctou_err = err2 or "Target authorization changed after approval"
                            else:
                                fp2 = self._compute_target_exec_fingerprint(snap2, nid2, meta2)
                                try:
                                    if isinstance(staged_ctx, PinnedUploadSource):
                                        self._sftp_staging.verify_pinned_unchanged(staged_ctx)
                                except StagingSandboxError as stg_exc:
                                    toctou_err = self._format_crud_error(stg_exc, known_secrets=known_secrets)
                                if toctou_err is None:
                                    bind2 = self._compute_sftp_binding_hmac(
                                        {
                                            "tool_name": tool_name,
                                            "node": nid2,
                                            "policy_hash": self.policy_engine.policy_hash,
                                            "target_fingerprint": fp2,
                                            "tier": dec2.tier.value if dec2.tier else "",
                                            **merged_details,
                                            "trusted_user": trusted_user,
                                        }
                                    )
                                    if not hmac.compare_digest(expected_binding_hmac, bind2):
                                        toctou_err = (
                                            "Anti-TOCTOU verification failed: target inventory, policy, or staged file changed after approval"
                                        )

                            if toctou_err is not None:
                                self._emit_sftp_audit_checked(
                                    tool_name=tool_name,
                                    decision="denied",
                                    reason=toctou_err,
                                    snap=snap2,
                                    targets=[resolved_nid],
                                    commands=summary_cmds,
                                    status="denied",
                                    decided_by=decided_by,
                                    known_secrets=known_secrets,
                                )
                                return self._execution_envelope(
                                    status="denied",
                                    snap=snap2,
                                    extra={"elicitation_approved": False, "error": toctou_err},
                                )
                            eff_snap = snap2
                            eff_meta = meta2

                        backend = self._get_sftp_backend(
                            eff_snap,
                            auth_scope=("mcp", trusted_user) if trusted_user else ("local", ""),
                        )
                        try:
                            out_data, out_ids, extra_cmds = execute_fn(
                                eff_snap,
                                resolved_nid,
                                eff_meta,
                                backend,
                                trusted_user,
                                staged_ctx,
                            )
                        except (SftpError, StagingSandboxError, ConnpyError, OSError, ValueError) as exc:
                            err_msg = self._format_crud_error(exc, known_secrets=known_secrets)
                            dur = int((time.monotonic() - t0) * 1000)
                            audit_err = self._emit_sftp_audit_checked(
                                tool_name=tool_name,
                                decision="allowed" if decided_by else status1,
                                reason=err_msg,
                                snap=eff_snap,
                                targets=[resolved_nid],
                                commands=summary_cmds,
                                status="error",
                                duration_ms=dur,
                                decided_by=decided_by,
                                known_secrets=known_secrets,
                            )
                            return self._execution_envelope(
                                status="error",
                                snap=eff_snap,
                                extra={"error": audit_err or err_msg},
                            )

                        dur = int((time.monotonic() - t0) * 1000)
                        audit_err = self._emit_sftp_audit_checked(
                            tool_name=tool_name,
                            decision="allowed",
                            reason=f"{tool_name} executed successfully",
                            snap=eff_snap,
                            targets=[resolved_nid],
                            commands=extra_cmds if extra_cmds else summary_cmds,
                            status="success",
                            duration_ms=dur,
                            output_ids=out_ids,
                            decided_by=decided_by,
                            known_secrets=known_secrets,
                        )
                        if audit_err:
                            return self._execution_envelope(
                                status="error",
                                snap=eff_snap,
                                extra={"error": audit_err},
                            )
                        extra_payload = dict(out_data)
                        if decided_by is not None:
                            extra_payload["elicitation_approved"] = True
                            extra_payload["decided_by"] = decided_by
                        return self._execution_envelope(
                            status="success",
                            snap=eff_snap,
                            extra=extra_payload,
                        )
                except HostBusyError as exc:
                    err_msg = self._format_crud_error(exc, known_secrets=known_secrets)
                    self._emit_sftp_audit_checked(
                        tool_name=tool_name,
                        decision="error",
                        reason=err_msg,
                        snap=snap1,
                        targets=[resolved_nid],
                        commands=summary_cmds,
                        status="error",
                        decided_by=decided_by,
                        known_secrets=known_secrets,
                    )
                    return self._execution_envelope(
                        status="error",
                        snap=snap1,
                        extra={"error": err_msg},
                    )

            if status1 == "allowed":
                return await asyncio.to_thread(_execute_locked_sync)

            # status1 == "elicit_required"
            assert sftp_dec is not None and sftp_dec.tier is not None

            async def _deny_elicit(
                reason_msg: str,
                *,
                extra_fields: dict[str, Any] | None = None,
                decided_by: str | None = None,
            ) -> dict[str, Any]:
                audit_err = await asyncio.to_thread(
                    self._emit_sftp_audit_checked,
                    tool_name=tool_name,
                    decision="denied",
                    reason=reason_msg,
                    snap=snap1,
                    targets=[resolved_nid],
                    commands=summary_cmds,
                    status="denied",
                    decided_by=decided_by,
                    known_secrets=known_secrets,
                )
                if audit_err:
                    return self._execution_envelope(
                        status="error",
                        snap=snap1,
                        extra={"error": audit_err},
                    )
                extra = dict(extra_fields or {})
                extra.setdefault("error", reason_msg)
                return self._execution_envelope(status="denied", snap=snap1, extra=extra)

            if not self._client_supports_elicitation(ctx):
                return await _deny_elicit(
                    "Permission denied: elicit_write_folders requires Form Mode elicitation; "
                    "MCP client does not support Form Mode elicitation"
                )

            if self.policy_engine.config.audit_fail_closed:
                try:
                    await asyncio.to_thread(self.audit_logger.verify_writable)
                except OSError as exc:
                    return self._execution_envelope(
                        status="error",
                        snap=snap1,
                        extra={
                            "error": f"Audit log unavailable (fail-closed): {sanitize_log_message(str(exc))}"
                        },
                    )

            message = self._build_sftp_elicitation_message(
                tool_name=tool_name,
                snap=snap1,
                resolved_nid=resolved_nid,
                meta=meta1,
                tier=sftp_dec.tier,
                details=merged_details,
                known_secrets=known_secrets,
            )
            if message is None:
                return await _deny_elicit(
                    "Permission denied: SFTP elicitation WYSIWYS guard rejected unsafe control/BiDi characters, "
                    "secret exposure, or oversized prompt"
                )

            binding1_hmac = self._compute_sftp_binding_hmac(
                {
                    "tool_name": tool_name,
                    "node": resolved_nid,
                    "policy_hash": self.policy_engine.policy_hash,
                    "target_fingerprint": fp1,
                    "tier": sftp_dec.tier.value,
                    **merged_details,
                    "trusted_user": trusted_user,
                }
            )

            # SEP-2322 (2026-07-28) Round 1: return InputRequiredResult; outer finally closes PinnedUploadSource
            if self._is_modern_input_required_era(ctx):
                elicit_timeout = self.policy_engine.config.elicit_timeout_seconds
                eff_ttl = (
                    float(elicit_timeout)
                    if elicit_timeout > 0
                    else self.MODERN_ZERO_TIMEOUT_MAX_TTL_SECONDS
                )
                sanitized_summary_cmds = self._redact_secret_seq(
                    summary_cmds, known_secrets
                )
                payload_digest = self._input_required_hmac_digest(
                    {
                        "resolved_nid": resolved_nid,
                        "summary_cmds": list(sanitized_summary_cmds),
                        "binding1_hmac": binding1_hmac,
                        "snap1_stale": snap1.stale,
                        "trusted_user": trusted_user,
                    }
                )
                minted = self._mint_pending_input_required_state(
                    ctx=ctx,
                    flow_kind="axis_b_sftp",
                    tool_name=tool_name,
                    raw_args=eff_raw_args,
                    snap=snap1,
                    ttl_seconds=eff_ttl,
                    payload_binding_digest=payload_digest,
                    resolved_nid=resolved_nid,
                    summary_cmds=sanitized_summary_cmds,
                    binding1_hmac=binding1_hmac,
                    snap1_stale=snap1.stale,
                    trusted_user=trusted_user,
                )
                if minted is None:
                    return await _deny_elicit(
                        "Elicitation busy: pending multi-round elicitation limit reached",
                        extra_fields={"elicitation_busy": True},
                    )
                entry, token_str = minted
                try:
                    self._emit_audit(
                        event_type="elicitation_input_required",
                        tool=tool_name,
                        decision="elicit_required",
                        reason="Multi-round SEP-2322 SFTP elicitation requested (InputRequiredResult)",
                        snap=snap1,
                        targets=[resolved_nid],
                        commands=list(sanitized_summary_cmds),
                        status="input_required",
                        known_secrets=known_secrets,
                    )
                except OSError as exc:
                    if self.policy_engine.config.audit_fail_closed:
                        self._discard_pending_input_required_state(entry.nonce_id)
                        return self._execution_envelope(
                            status="error",
                            snap=snap1,
                            extra={
                                "error": (
                                    "Audit log unavailable before InputRequiredResult (fail-closed): "
                                    + sanitize_log_message(str(exc), secrets=known_secrets)
                                )
                            },
                        )
                return self._build_input_required_result(
                    request_key=entry.request_key,
                    message=message,
                    schema=_ProposalElicitationForm,
                    request_state=token_str,
                )

            slots = await self._acquire_elicit_slots(ctx)
            if slots is None:
                return await _deny_elicit(
                    "Elicitation busy: another interactive elicitation is already in progress "
                    "or global elicitation capacity is exhausted",
                    extra_fields={"elicitation_busy": True},
                )

            sess_sem, global_sem = slots
            elicit_timeout = self.policy_engine.config.elicit_timeout_seconds
            try:
                if elicit_timeout == 0:
                    elicit_res = await self._send_form_elicitation(
                        ctx=ctx,
                        message=message,
                        schema=_ProposalElicitationForm,
                    )
                else:
                    elicit_res = await asyncio.wait_for(
                        self._send_form_elicitation(
                            ctx=ctx,
                            message=message,
                            schema=_ProposalElicitationForm,
                        ),
                        timeout=float(elicit_timeout),
                    )
            except Exception as exc:  # noqa: BLE001
                return await _deny_elicit(
                    f"SFTP elicitation timed out or failed ({type(exc).__name__}); execution denied",
                    extra_fields={"elicitation_approved": False},
                )
            finally:
                global_sem.release()
                sess_sem.release()

            elicit_action = getattr(elicit_res, "action", None)
            elicit_data = getattr(elicit_res, "data", None)
            validated_form = (
                self._validate_accepted_elicitation_data(elicit_data)
                if elicit_action == "accept"
                else None
            )
            if elicit_action == "accept" and validated_form is not None:
                def _run_shielded_sync() -> dict[str, Any]:
                    try:
                        return _execute_locked_sync(
                            expected_binding_hmac=binding1_hmac,
                            decided_by="mcp-elicitation",
                        )
                    finally:
                        if isinstance(staged_ctx, PinnedUploadSource):
                            staged_ctx.close()

                close_staged_in_outer = False
                return await self._spawn_shielded_task(
                    asyncio.to_thread(_run_shielded_sync),
                    tool=tool_name,
                    target=resolved_nid,
                    proposal_id=None,
                    event_type=self._SFTP_AUDIT_EVENT_MAP.get(tool_name, "sftp_write"),
                    known_secrets=known_secrets,
                )

            if elicit_action == "decline":
                raw_decline = (
                    elicit_data.get("reason")
                    if isinstance(elicit_data, dict)
                    else getattr(elicit_data, "reason", None)
                )
                clean_reason = self._sanitize_operator_reason(
                    raw_decline[:500] if isinstance(raw_decline, str) else None,
                    default="Rejected via MCP elicitation",
                    known_secrets=known_secrets,
                )
                return await _deny_elicit(
                    clean_reason,
                    decided_by="mcp-elicitation",
                    extra_fields={
                        "elicitation_approved": False,
                        "decided_by": "mcp-elicitation",
                        "decision_reason": clean_reason,
                        "error": f"SFTP operation declined via MCP elicitation: {clean_reason}",
                    },
                )

            return await _deny_elicit(
                "SFTP elicitation cancelled or invalid; execution denied",
                extra_fields={"elicitation_approved": False},
            )
        finally:
            if close_staged_in_outer and isinstance(staged_ctx, PinnedUploadSource):
                staged_ctx.close()

    async def sftp_list_dir(
        self,
        node: str,
        path: str = "",
        include_hidden: bool = False,
    ) -> dict[str, Any]:
        """List remote directory entries via SFTP (L0_READONLY)."""
        try:
            validate_sftp_path_syntax(path, allow_empty=True, forbid_root_or_dot=False)
        except SftpError as exc:
            snap = await asyncio.to_thread(self._ensure_fresh_inventory)
            return self._execution_envelope(status="error", snap=snap, extra={"error": str(exc)})

        def _exec(
            _snap: InventorySnapshot,
            resolved_nid: str,
            _meta: dict[str, Any],
            backend: Any,
            _user: str,
            _staged: Any,
        ) -> tuple[dict[str, Any], tuple[str, ...], list[str]]:
            res = backend.list_dir(
                resolved_nid,
                path=path,
                include_hidden=bool(include_hidden),
            )
            entries = [
                self._sanitize_sftp_entry_for_output(e)
                for e in (res.get("entries") or ())
                if isinstance(e, Mapping)
            ]
            canon_path = str(res.get("canonical_path") or path)
            return (
                {
                    "node": resolved_nid,
                    "canonical_path": canon_path,
                    "count": len(entries),
                    "entries": entries,
                },
                (),
                [f"sftp_list_dir {canon_path} count={len(entries)}"],
            )

        return await self._run_sftp_tool(
            tool_name="sftp_list_dir",
            node=node,
            summary_cmds=[f"sftp_list_dir {path}"],
            ctx=None,
            elicit_details={},
            execute_fn=_exec,
        )

    async def sftp_stat(
        self,
        node: str,
        path: str = "",
        follow_symlinks: bool = True,
    ) -> dict[str, Any]:
        """Fetch remote path metadata via SFTP (L0_READONLY)."""
        try:
            validate_sftp_path_syntax(path, allow_empty=True, forbid_root_or_dot=False)
        except SftpError as exc:
            snap = await asyncio.to_thread(self._ensure_fresh_inventory)
            return self._execution_envelope(status="error", snap=snap, extra={"error": str(exc)})

        def _exec(
            _snap: InventorySnapshot,
            resolved_nid: str,
            _meta: dict[str, Any],
            backend: Any,
            _user: str,
            _staged: Any,
        ) -> tuple[dict[str, Any], tuple[str, ...], list[str]]:
            res = backend.stat(
                resolved_nid,
                path=path,
                follow_symlinks=bool(follow_symlinks),
            )
            canon_path = str(res.get("canonical_path") or path)
            raw_entry = res.get("entry") or {}
            entry = (
                self._sanitize_sftp_entry_for_output(raw_entry)
                if isinstance(raw_entry, Mapping)
                else {}
            )
            return (
                {
                    "node": resolved_nid,
                    "canonical_path": canon_path,
                    "entry": entry,
                },
                (),
                [f"sftp_stat {canon_path}"],
            )

        return await self._run_sftp_tool(
            tool_name="sftp_stat",
            node=node,
            summary_cmds=[f"sftp_stat {path}"],
            ctx=None,
            elicit_details={},
            execute_fn=_exec,
        )

    async def sftp_search(
        self,
        node: str,
        query: str,
        root_path: str = "",
        max_depth: StrictInt = DEFAULT_SEARCH_MAX_DEPTH,
        max_results: StrictInt = 100,
        timeout_seconds: StrictInt = DEFAULT_SEARCH_TIMEOUT_SECONDS,
        include_hidden: bool = False,
    ) -> dict[str, Any]:
        """Search a remote directory tree without following symlinks (L0_READONLY)."""
        err: str | None = None
        if not isinstance(query, str) or not query or "\x00" in query or "/" in query or self._has_wysiwys_ctrl_or_bidi(query):
            err = "Search query must be a non-empty filename pattern without '/' or control characters"
        elif len(query.encode("utf-8")) > MAX_SEARCH_QUERY_BYTES:
            err = f"Search query exceeds {MAX_SEARCH_QUERY_BYTES} bytes"
        elif type(max_depth) is not int or not (1 <= max_depth <= MAX_SEARCH_MAX_DEPTH):
            err = f"max_depth must be an integer between 1 and {MAX_SEARCH_MAX_DEPTH}"
        elif type(max_results) is not int or not (1 <= max_results <= MAX_SEARCH_MAX_RESULTS):
            err = f"max_results must be an integer between 1 and {MAX_SEARCH_MAX_RESULTS}"
        elif type(timeout_seconds) is not int or not (1 <= timeout_seconds <= MAX_MCP_SFTP_SEARCH_TIMEOUT_SECONDS):
            err = f"timeout_seconds must be an integer between 1 and {MAX_MCP_SFTP_SEARCH_TIMEOUT_SECONDS}"
        else:
            try:
                validate_sftp_path_syntax(root_path, allow_empty=True, forbid_root_or_dot=False)
            except SftpError as exc:
                err = str(exc)

        if err is not None:
            snap = await asyncio.to_thread(self._ensure_fresh_inventory)
            return self._execution_envelope(status="error", snap=snap, extra={"error": err})

        def _exec(
            _snap: InventorySnapshot,
            resolved_nid: str,
            _meta: dict[str, Any],
            backend: Any,
            _user: str,
            _staged: Any,
        ) -> tuple[dict[str, Any], tuple[str, ...], list[str]]:
            res = backend.search(
                resolved_nid,
                root_path=root_path,
                query=query,
                max_depth=max_depth,
                max_results=max_results,
                timeout_seconds=timeout_seconds,
                include_hidden=bool(include_hidden),
            )
            entries = [
                self._sanitize_sftp_entry_for_output(e)
                for e in (res.get("entries") or ())
                if isinstance(e, Mapping)
            ]
            canon_root = str(res.get("canonical_root") or root_path)
            truncated = bool(res.get("truncated", False))
            return (
                {
                    "node": resolved_nid,
                    "canonical_root": canon_root,
                    "query": query,
                    "count": len(entries),
                    "truncated": truncated,
                    "entries": entries,
                },
                (),
                [f"sftp_search root={canon_root} count={len(entries)}"],
            )

        return await self._run_sftp_tool(
            tool_name="sftp_search",
            node=node,
            summary_cmds=[f"sftp_search {root_path} query={query}"],
            ctx=None,
            elicit_details={},
            timeout_seconds=max(DEFAULT_MCP_SFTP_TIMEOUT_SECONDS, timeout_seconds),
            execute_fn=_exec,
        )

    async def sftp_read_file(
        self,
        node: str,
        path: str,
        max_bytes: StrictInt = 262_144,
    ) -> dict[str, Any]:
        """Read and unconditionally redact a bounded UTF-8 remote file (L0_READONLY)."""
        err: str | None = None
        if type(max_bytes) is not int or not (1 <= max_bytes <= MAX_MCP_SFTP_TEXT_READ_BYTES):
            err = f"max_bytes must be an integer between 1 and {MAX_MCP_SFTP_TEXT_READ_BYTES}"
        else:
            try:
                validate_sftp_path_syntax(path, allow_empty=False, forbid_root_or_dot=True)
            except SftpError as exc:
                err = str(exc)

        if err is not None:
            snap = await asyncio.to_thread(self._ensure_fresh_inventory)
            return self._execution_envelope(status="error", snap=snap, extra={"error": err})

        def _exec(
            snap: InventorySnapshot,
            resolved_nid: str,
            _meta: dict[str, Any],
            backend: Any,
            _user: str,
            _staged: Any,
        ) -> tuple[dict[str, Any], tuple[str, ...], list[str]]:
            iter_stream = iter(backend.download(resolved_nid, path=path))
            first_chunk = next(iter_stream, None)
            if first_chunk is None:
                raise ValueError("Empty SFTP download stream")

            meta = first_chunk.get("metadata") or {}
            decl_size = meta.get("size") if isinstance(meta, Mapping) else None
            if (
                isinstance(decl_size, int)
                and not isinstance(decl_size, bool)
                and decl_size > max_bytes
            ):
                raise ValueError(
                    f"Remote file size ({decl_size} bytes) exceeds max_bytes ({max_bytes}); use sftp_download for large files"
                )

            raw_canon = str(
                (meta.get("path") if isinstance(meta, Mapping) else None) or path
            )
            buf = bytearray()
            seen_eof = bool(first_chunk.get("eof", False))
            first_data = bytes(first_chunk.get("data") or b"")
            if first_data:
                if len(first_data) > max_bytes:
                    raise ValueError(
                        f"Remote file exceeded max_bytes ({max_bytes}); use sftp_download instead"
                    )
                buf.extend(first_data)

            for chunk in iter_stream:
                data = bytes(chunk.get("data") or b"")
                if data:
                    if len(buf) + len(data) > max_bytes:
                        raise ValueError(
                            f"Remote file exceeded max_bytes ({max_bytes}); use sftp_download instead"
                        )
                    buf.extend(data)
                if chunk.get("eof"):
                    seen_eof = True

            if not seen_eof:
                raise ValueError("Truncated SFTP download stream (missing EOF)")

            raw_bytes = bytes(buf)
            if b"\x00" in raw_bytes:
                raise ValueError(
                    "Remote file contains NUL bytes (binary payload); use sftp_download for binary files"
                )
            try:
                decoded_text = raw_bytes.decode("utf-8")
            except UnicodeDecodeError as exc:
                raise ValueError(
                    "Remote file is not valid UTF-8 text; use sftp_download for binary files"
                ) from exc

            with ScopedSessionRedactor(
                config_obj=snap.config,
                targets=[resolved_nid],
                enabled=True,
                decrypt_secrets=True,
            ) as redactor:
                redacted_text, redaction_count = redactor.redact(decoded_text)

            redacted_bytes = redacted_text.encode("utf-8")
            redacted_sha256 = hashlib.sha256(redacted_bytes).hexdigest()
            raw_size_omitted = redaction_count > 0
            raw_sha256 = None if raw_size_omitted else hashlib.sha256(raw_bytes).hexdigest()
            reported_size = len(redacted_bytes) if raw_size_omitted else len(raw_bytes)

            if self.output_cache is not None:
                cached = self.output_cache.store_and_format(
                    redacted_text,
                    max_inline_chars=self.output_config.max_inline_chars,
                    node_name=resolved_nid,
                    context_name=self._safe_context_name(snap),
                )
            else:
                inline_val = redacted_text
                trunc_flag = False
                if len(inline_val) > self.output_config.max_inline_chars:
                    half = max(0, self.output_config.max_inline_chars // 2 - 40)
                    omitted = max(0, len(inline_val) - 2 * half)
                    inline_val = (
                        inline_val[:half]
                        + f"\n... [TRUNCATED: {omitted} chars omitted | cache_unavailable] ...\n"
                        + (inline_val[-half:] if half else "")
                    )
                    trunc_flag = True
                cached = {
                    "output_id": None,
                    "inline_text": inline_val,
                    "total_lines": len(redacted_text.splitlines()),
                    "truncated": trunc_flag,
                    "cached_truncated": False,
                }

            is_truncated = bool(cached.get("truncated") or cached.get("cached_truncated"))
            roundtrip_safe = bool(redaction_count == 0 and not is_truncated)
            warnings: list[str] = []
            if redaction_count > 0:
                warnings.append(
                    f"Sensitive values were redacted ({redaction_count}); raw sha256 and raw size omitted. "
                    "Do NOT blindly pass this content to sftp_write_file."
                )
            if is_truncated:
                warnings.append(
                    "Inline output was truncated; use query_output(output_id) to inspect omitted content "
                    "and do NOT pass truncated text to sftp_write_file."
                )
            out_ids = (cached["output_id"],) if cached.get("output_id") else ()
            return (
                {
                    "node": resolved_nid,
                    "canonical_path": raw_canon,
                    "size_bytes": reported_size,
                    "raw_size_omitted": raw_size_omitted,
                    "sha256": raw_sha256,
                    "redacted_sha256": redacted_sha256,
                    "content": cached["inline_text"],
                    "truncated": is_truncated,
                    "output_id": cached.get("output_id"),
                    "total_lines": cached.get("total_lines", 0),
                    "redacted": bool(redaction_count > 0),
                    "redaction_count": int(redaction_count),
                    "roundtrip_safe": roundtrip_safe,
                    "reupload_warning": " ".join(warnings),
                },
                out_ids,
                [f"sftp_read_file {raw_canon} bytes={reported_size} redacted={redaction_count}"],
            )

        return await self._run_sftp_tool(
            tool_name="sftp_read_file",
            node=node,
            summary_cmds=[f"sftp_read_file {path}"],
            ctx=None,
            elicit_details={},
            execute_fn=_exec,
        )

    async def sftp_download(
        self,
        node: str,
        remote_path: str,
        staging_relative_path: str = "",
        overwrite: bool = False,
        ctx: Any = None,
    ) -> dict[str, Any]:
        """Download a remote file bit-exactly into the opt-in staging sandbox (L0_READONLY)."""
        try:
            validate_sftp_path_syntax(remote_path, allow_empty=False, forbid_root_or_dot=True)
        except SftpError as exc:
            snap = await asyncio.to_thread(self._ensure_fresh_inventory)
            return self._execution_envelope(status="error", snap=snap, extra={"error": str(exc)})

        target_rel = (
            staging_relative_path.strip()
            if isinstance(staging_relative_path, str) and staging_relative_path.strip()
            else posixpath.basename(remote_path.rstrip("/"))
        )

        def _exec(
            _snap: InventorySnapshot,
            resolved_nid: str,
            _meta: dict[str, Any],
            backend: Any,
            trusted_user: str,
            _staged: Any,
        ) -> tuple[dict[str, Any], tuple[str, ...], list[str]]:
            norm_rel = self._sftp_staging.prepare_download(
                target_rel,
                overwrite=bool(overwrite),
                user=trusted_user,
            )
            iter_stream = iter(backend.download(resolved_nid, path=remote_path))
            first_chunk = next(iter_stream, None)
            if first_chunk is None:
                raise ValueError("Empty SFTP download stream")

            meta = first_chunk.get("metadata") or {}
            canon_remote = str(
                (meta.get("path") if isinstance(meta, Mapping) else None) or remote_path
            )
            stg_res = self._sftp_staging.write_stream_atomic(
                norm_rel,
                first_chunk,
                iter_stream,
                overwrite=bool(overwrite),
                user=trusted_user,
            )
            return (
                {
                    "node": resolved_nid,
                    "remote_path": canon_remote,
                    "staging_relative_path": stg_res["staging_relative_path"],
                    "size_bytes": stg_res["size_bytes"],
                    "sha256": stg_res["sha256"],
                },
                (),
                [
                    f"sftp_download {canon_remote} -> staging:{stg_res['staging_relative_path']} bytes={stg_res['size_bytes']} sha256={stg_res['sha256']}"
                ],
            )

        return await self._run_sftp_tool(
            tool_name="sftp_download",
            node=node,
            summary_cmds=[f"sftp_download {remote_path}"],
            ctx=ctx,
            elicit_details={},
            raw_args={
                "node": node,
                "remote_path": remote_path,
                "staging_relative_path": staging_relative_path,
                "overwrite": bool(overwrite),
                "timeout_seconds": DEFAULT_MCP_SFTP_TIMEOUT_SECONDS,
            },
            execute_fn=_exec,
        )

    async def sftp_write_file(
        self,
        node: str,
        path: str,
        content: str,
        collision_mode: str = "FAIL_IF_EXISTS",
        mode: str = "",
        allow_redacted_placeholders: bool = False,
        ctx: Any = None,
    ) -> dict[str, Any]:
        """Write UTF-8 text content to a remote file via SFTP (L1_CONFIGURE)."""
        err: str | None = None
        mode_int = 0
        col_code = SFTP_COLLISION_FAIL_IF_EXISTS
        payload_bytes = b""

        if not isinstance(content, str):
            err = "content must be a UTF-8 string"
        elif not isinstance(collision_mode, str) or collision_mode not in _SFTP_COLLISION_STR_TO_INT:
            err = (
                f"Invalid collision_mode {collision_mode!r}: expected FAIL_IF_EXISTS, OVERWRITE, or CREATE_COPY"
            )
        else:
            col_code = _SFTP_COLLISION_STR_TO_INT[collision_mode]
            try:
                validate_sftp_path_syntax(path, allow_empty=False, forbid_root_or_dot=True)
                mode_int = parse_octal_mode(mode)
            except SftpError as exc:
                err = str(exc)

        if err is None:
            payload_bytes = content.encode("utf-8")
            max_limit = min(MAX_MCP_SFTP_TEXT_READ_BYTES, resolve_sftp_policy_config().max_file_size_bytes)
            if len(payload_bytes) > max_limit:
                err = (
                    f"content byte size ({len(payload_bytes)}) exceeds maximum write ceiling ({max_limit})"
                )
            elif (
                allow_redacted_placeholders is not True
                and _UNSAFE_ROUNDTRIP_MARKER_RE.search(content) is not None
            ):
                err = (
                    "Refusing to write content containing [REDACTED...] or [TRUNCATED: ...] placeholder markers "
                    "unless allow_redacted_placeholders=True"
                )

        if err is not None:
            snap = await asyncio.to_thread(self._ensure_fresh_inventory)
            return self._execution_envelope(status="error", snap=snap, extra={"error": err})

        sha_hex = hashlib.sha256(payload_bytes).hexdigest()
        size_bytes = len(payload_bytes)

        def _exec(
            _snap: InventorySnapshot,
            resolved_nid: str,
            _meta: dict[str, Any],
            backend: Any,
            _user: str,
            _staged: Any,
        ) -> tuple[dict[str, Any], tuple[str, ...], list[str]]:
            max_backend = min(MAX_MCP_SFTP_TEXT_READ_BYTES, self._effective_sftp_max_bytes(backend))
            if size_bytes > max_backend:
                raise ValueError(
                    f"content byte size ({size_bytes}) exceeds SFTP policy ceiling ({max_backend})"
                )
            mv = memoryview(payload_bytes)
            chunks_iter = (
                bytes(mv[pos : pos + SFTP_CHUNK_SIZE])
                for pos in range(0, len(mv), SFTP_CHUNK_SIZE)
            )
            res = backend.upload(
                resolved_nid,
                path,
                chunks_iter,
                collision_mode=col_code,
                expected_size=size_bytes,
                mode=mode_int,
            )
            final_path = str(res.get("final_path") or path)
            written = int(res.get("bytes_written", size_bytes))
            overwritten = bool(res.get("overwritten", False))
            return (
                {
                    "node": resolved_nid,
                    "final_path": final_path,
                    "bytes_written": written,
                    "overwritten": overwritten,
                    "sha256": sha_hex,
                    "collision_mode": collision_mode,
                },
                (),
                [
                    f"sftp_write_file {final_path} mode={collision_mode} bytes={written} sha256={sha_hex}"
                ],
            )

        return await self._run_sftp_tool(
            tool_name="sftp_write_file",
            node=node,
            summary_cmds=[
                f"sftp_write_file {path} mode={collision_mode} bytes={size_bytes} sha256={sha_hex}"
            ],
            ctx=ctx,
            elicit_details={
                "remote_path": path,
                "collision_mode": collision_mode,
                "mode": mode,
                "size_bytes": size_bytes,
                "sha256": sha_hex,
            },
            raw_args={
                "node": node,
                "path": path,
                "content_size_bytes": size_bytes,
                "content_sha256": sha_hex,
                "collision_mode": collision_mode,
                "mode": mode,
                "allow_redacted_placeholders": bool(allow_redacted_placeholders),
                "timeout_seconds": DEFAULT_MCP_SFTP_TIMEOUT_SECONDS,
            },
            execute_fn=_exec,
        )

    async def sftp_upload(
        self,
        node: str,
        staging_relative_path: str,
        remote_path: str,
        collision_mode: str = "FAIL_IF_EXISTS",
        mode: str = "",
        ctx: Any = None,
    ) -> dict[str, Any]:
        """Upload a file bit-exactly from the opt-in staging sandbox to a remote node (L1_CONFIGURE)."""
        err: str | None = None
        mode_int = 0
        col_code = SFTP_COLLISION_FAIL_IF_EXISTS

        if not isinstance(staging_relative_path, str) or not staging_relative_path.strip():
            err = "staging_relative_path must be a non-empty relative path inside staging"
        elif not isinstance(collision_mode, str) or collision_mode not in _SFTP_COLLISION_STR_TO_INT:
            err = (
                f"Invalid collision_mode {collision_mode!r}: expected FAIL_IF_EXISTS, OVERWRITE, or CREATE_COPY"
            )
        else:
            col_code = _SFTP_COLLISION_STR_TO_INT[collision_mode]
            try:
                validate_sftp_path_syntax(remote_path, allow_empty=False, forbid_root_or_dot=True)
                mode_int = parse_octal_mode(mode)
            except SftpError as exc:
                err = str(exc)

        if err is not None:
            snap = await asyncio.to_thread(self._ensure_fresh_inventory)
            return self._execution_envelope(status="error", snap=snap, extra={"error": err})

        def _prepare_upload_pin(
            _snap: InventorySnapshot,
            _resolved_nid: str,
            _meta: dict[str, Any],
            trusted_user: str,
        ) -> PinnedUploadSource:
            max_limit = resolve_sftp_policy_config().max_file_size_bytes
            return self._sftp_staging.open_verified_upload_source(
                staging_relative_path,
                user=trusted_user,
                max_bytes=max_limit,
            )

        def _exec(
            _snap: InventorySnapshot,
            resolved_nid: str,
            _meta: dict[str, Any],
            backend: Any,
            _user: str,
            staged_ctx: PinnedUploadSource,
        ) -> tuple[dict[str, Any], tuple[str, ...], list[str]]:
            max_backend = self._effective_sftp_max_bytes(backend)
            if staged_ctx.size_bytes > max_backend:
                raise ValueError(
                    f"Staged file size ({staged_ctx.size_bytes}) exceeds SFTP policy ceiling ({max_backend})"
                )
            abort_holder: list[BaseException] = []
            chunks_iter = self._sftp_staging.iter_verified_upload_chunks(
                staged_ctx,
                chunk_size=SFTP_CHUNK_SIZE,
                abort_holder=abort_holder,
            )
            try:
                first_chunk = next(chunks_iter, None)

                def _stream_chunks():
                    if first_chunk is not None:
                        yield first_chunk
                    yield from chunks_iter

                res = backend.upload(
                    resolved_nid,
                    remote_path,
                    _stream_chunks(),
                    collision_mode=col_code,
                    expected_size=staged_ctx.size_bytes,
                    mode=mode_int,
                )
            except Exception as exc:
                if abort_holder:
                    abort_exc = abort_holder[0]
                    if isinstance(abort_exc, BaseException):
                        raise abort_exc from exc
                raise
            finally:
                with contextlib.suppress(Exception):
                    chunks_iter.close()

            final_path = str(res.get("final_path") or remote_path)
            written = int(res.get("bytes_written", staged_ctx.size_bytes))
            overwritten = bool(res.get("overwritten", False))
            return (
                {
                    "node": resolved_nid,
                    "staging_relative_path": staged_ctx.rel_path,
                    "final_path": final_path,
                    "bytes_written": written,
                    "overwritten": overwritten,
                    "sha256": staged_ctx.sha256,
                    "collision_mode": collision_mode,
                },
                (),
                [
                    f"sftp_upload staging:{staged_ctx.rel_path} -> {final_path} mode={collision_mode} bytes={written} sha256={staged_ctx.sha256}"
                ],
            )

        return await self._run_sftp_tool(
            tool_name="sftp_upload",
            node=node,
            summary_cmds=[
                f"sftp_upload {staging_relative_path} -> {remote_path} mode={collision_mode}"
            ],
            ctx=ctx,
            elicit_details={
                "remote_path": remote_path,
                "staging_relative_path": staging_relative_path,
                "collision_mode": collision_mode,
                "mode": mode,
            },
            raw_args={
                "node": node,
                "staging_relative_path": staging_relative_path,
                "remote_path": remote_path,
                "collision_mode": collision_mode,
                "mode": mode,
                "timeout_seconds": DEFAULT_MCP_SFTP_TIMEOUT_SECONDS,
            },
            prepare_staging=_prepare_upload_pin,
            execute_fn=_exec,
        )

    async def sftp_mkdir(
        self,
        node: str,
        path: str,
        parents: bool = False,
        mode: str = "",
        ctx: Any = None,
    ) -> dict[str, Any]:
        """Create a remote directory via SFTP (L1_CONFIGURE)."""
        try:
            validate_sftp_path_syntax(path, allow_empty=False, forbid_root_or_dot=True)
            mode_int = parse_octal_mode(mode)
        except SftpError as exc:
            snap = await asyncio.to_thread(self._ensure_fresh_inventory)
            return self._execution_envelope(status="error", snap=snap, extra={"error": str(exc)})

        def _exec(
            _snap: InventorySnapshot,
            resolved_nid: str,
            _meta: dict[str, Any],
            backend: Any,
            _user: str,
            _staged: Any,
        ) -> tuple[dict[str, Any], tuple[str, ...], list[str]]:
            res = backend.mkdir(
                resolved_nid,
                path=path,
                parents=bool(parents),
                mode=mode_int,
            )
            canon_path = str(res.get("canonical_path") or path)
            return (
                {
                    "node": resolved_nid,
                    "canonical_path": canon_path,
                    "parents": bool(parents),
                    "mode": mode_int,
                },
                (),
                [f"sftp_mkdir {canon_path} parents={bool(parents)} mode={mode_int}"],
            )

        return await self._run_sftp_tool(
            tool_name="sftp_mkdir",
            node=node,
            summary_cmds=[f"sftp_mkdir {path} parents={bool(parents)}"],
            ctx=ctx,
            elicit_details={
                "remote_path": path,
                "parents": bool(parents),
                "mode": mode,
            },
            raw_args={
                "node": node,
                "path": path,
                "parents": bool(parents),
                "mode": mode,
                "timeout_seconds": DEFAULT_MCP_SFTP_TIMEOUT_SECONDS,
            },
            execute_fn=_exec,
        )

    async def sftp_rename(
        self,
        node: str,
        old_path: str,
        new_path: str,
        overwrite: bool = False,
        ctx: Any = None,
    ) -> dict[str, Any]:
        """Rename or move a remote file or directory via SFTP (L1_CONFIGURE)."""
        try:
            validate_sftp_path_syntax(
                old_path,
                allow_empty=False,
                forbid_root_or_dot=True,
                forbid_home=True,
            )
            validate_sftp_path_syntax(new_path, allow_empty=False, forbid_root_or_dot=True)
        except SftpError as exc:
            snap = await asyncio.to_thread(self._ensure_fresh_inventory)
            return self._execution_envelope(status="error", snap=snap, extra={"error": str(exc)})

        def _exec(
            _snap: InventorySnapshot,
            resolved_nid: str,
            _meta: dict[str, Any],
            backend: Any,
            _user: str,
            _staged: Any,
        ) -> tuple[dict[str, Any], tuple[str, ...], list[str]]:
            res = backend.rename(
                resolved_nid,
                old_path=old_path,
                new_path=new_path,
                overwrite=bool(overwrite),
            )
            final_path = str(res.get("final_path") or new_path)
            overwritten = bool(res.get("overwritten", False))
            return (
                {
                    "node": resolved_nid,
                    "old_path": old_path,
                    "final_path": final_path,
                    "overwritten": overwritten,
                },
                (),
                [f"sftp_rename {old_path} -> {final_path} overwrite={bool(overwrite)}"],
            )

        return await self._run_sftp_tool(
            tool_name="sftp_rename",
            node=node,
            summary_cmds=[f"sftp_rename {old_path} -> {new_path}"],
            ctx=ctx,
            elicit_details={
                "old_path": old_path,
                "new_path": new_path,
                "overwrite": bool(overwrite),
            },
            raw_args={
                "node": node,
                "old_path": old_path,
                "new_path": new_path,
                "overwrite": bool(overwrite),
                "timeout_seconds": DEFAULT_MCP_SFTP_TIMEOUT_SECONDS,
            },
            execute_fn=_exec,
        )

    async def sftp_remove(
        self,
        node: str,
        path: str,
        recursive: bool = False,
        ctx: Any = None,
    ) -> dict[str, Any]:
        """Remove a remote file, symlink, or directory tree via SFTP (L2_DESTRUCTIVE)."""
        try:
            validate_sftp_path_syntax(
                path,
                allow_empty=False,
                forbid_root_or_dot=True,
                forbid_home=True,
            )
        except SftpError as exc:
            snap = await asyncio.to_thread(self._ensure_fresh_inventory)
            return self._execution_envelope(status="error", snap=snap, extra={"error": str(exc)})

        def _exec(
            _snap: InventorySnapshot,
            resolved_nid: str,
            _meta: dict[str, Any],
            backend: Any,
            _user: str,
            _staged: Any,
        ) -> tuple[dict[str, Any], tuple[str, ...], list[str]]:
            res = backend.remove(
                resolved_nid,
                path=path,
                recursive=bool(recursive),
            )
            removed_path = str(res.get("removed_path") or path)
            removed_count = int(res.get("removed_count", 1))
            return (
                {
                    "node": resolved_nid,
                    "removed_path": removed_path,
                    "removed_count": removed_count,
                    "recursive": bool(recursive),
                },
                (),
                [f"sftp_remove {removed_path} recursive={bool(recursive)} count={removed_count}"],
            )

        return await self._run_sftp_tool(
            tool_name="sftp_remove",
            node=node,
            summary_cmds=[f"sftp_remove {path} recursive={bool(recursive)}"],
            ctx=ctx,
            elicit_details={
                "remote_path": path,
                "recursive": bool(recursive),
            },
            raw_args={
                "node": node,
                "path": path,
                "recursive": bool(recursive),
                "timeout_seconds": DEFAULT_MCP_SFTP_TIMEOUT_SECONDS,
            },
            execute_fn=_exec,
        )

    # -------------------------------------------------------------------------
    # Level 3: Inventory Mutation Tools (Axis A: readonly | approval | readwrite)
    # -------------------------------------------------------------------------

    def list_proposals(self, status: str = "") -> dict[str, Any]:
        """List durable offline approval proposals (read-only; approval mode only)."""
        snap = self._ensure_fresh_inventory()
        if self.policy_engine.config.inventory_mode != "approval" or self.proposal_store is None:
            return self._crud_envelope(
                status="denied",
                snap=snap,
                extra={
                    "error": "Proposal listing is available only when inventory_mode == 'approval'."
                },
            )
        if not isinstance(status, str):
            return self._crud_envelope(
                status="error",
                snap=snap,
                extra={"error": "status filter must be a string."},
            )
        eff_status = status.strip().lower() or None
        v2_active = bool(
            snap.config is not None
            and not hasattr(snap.config, "assert_called")
            and callable(getattr(snap.config, "_is_v2_security_active", None))
            and snap.config._is_v2_security_active()
        )
        try:
            res = self.proposal_store.list_proposals(status=eff_status, v2_active=v2_active)
        except (ProposalError, ValueError, OSError) as exc:
            return self._crud_envelope(
                status="error",
                snap=snap,
                extra={
                    "error": self._format_crud_error(exc),
                    "error_type": type(exc).__name__,
                },
            )
        sanitized_items: list[dict[str, Any]] = []
        has_scope = self.policy_engine.config.has_folder_scope
        case_sens = self._snapshot_case_sensitive(snap)
        pending_in_scope = 0
        for item in res.get("proposals", []):
            if has_scope:
                item_mut = item.get("mutation") if isinstance(item.get("mutation"), dict) else {}
                item_target = str(item.get("target") or "")
                item_is_folder = bool(item_mut.get("is_folder", False))
                if not item_target or not self.policy_engine.is_in_folder_scope(
                    item_target, is_folder=item_is_folder, case_sensitive=case_sens
                ):
                    continue
                src_node = item_mut.get("source_node")
                if isinstance(src_node, str) and src_node and not self.policy_engine.is_in_folder_scope(
                    src_node, is_folder=False, case_sensitive=case_sens
                ):
                    continue
            item_copy = deepcopy(item)
            item_copy.pop("nonce", None)
            if "extra_meta" in item_copy:
                item_copy["extra_meta"] = mask_node_secrets(item_copy["extra_meta"])
            if has_scope and str(item_copy.get("effective_status") or item_copy.get("status") or "") in (
                ProposalStatus.PENDING.value,
                ProposalStatus.PENDING_UNLOCK.value,
            ):
                pending_in_scope += 1
            sanitized_items.append(item_copy)
        return self._crud_envelope(
            status="success",
            snap=snap,
            extra={
                "proposals": sanitized_items,
                "integrity_failures": list(res.get("integrity_failures", [])),
                "integrity_failure_details": dict(res.get("integrity_failure_details", {})),
                "store_initialized": bool(res.get("store_initialized", False)),
                "pending_count": (
                    pending_in_scope if has_scope else int(res.get("pending_count", 0))
                ),
            },
        )

    def get_proposal(self, proposal_id: str) -> dict[str, Any]:
        """Get full details and YAML diff for a single proposal without leaking its nonce."""
        snap = self._ensure_fresh_inventory()
        if self.policy_engine.config.inventory_mode != "approval" or self.proposal_store is None:
            return self._crud_envelope(
                status="denied",
                snap=snap,
                extra={
                    "error": "Proposal inspection is available only when inventory_mode == 'approval'."
                },
            )
        v2_active = bool(
            snap.config is not None
            and not hasattr(snap.config, "assert_called")
            and callable(getattr(snap.config, "_is_v2_security_active", None))
            and snap.config._is_v2_security_active()
        )
        try:
            rec = self.proposal_store.get_proposal(proposal_id, v2_active=v2_active)
        except (ProposalError, ValueError, OSError) as exc:
            return self._crud_envelope(
                status="error",
                snap=snap,
                extra={
                    "error": self._format_crud_error(exc),
                    "error_type": type(exc).__name__,
                },
            )
        if self.policy_engine.config.has_folder_scope:
            case_sens = self._snapshot_case_sensitive(snap)
            mut_map = rec.mutation if isinstance(rec.mutation, dict) else {}
            rec_is_folder = bool(mut_map.get("is_folder", False))
            src_node = mut_map.get("source_node")
            target_ok = bool(rec.target) and self.policy_engine.is_in_folder_scope(
                rec.target, is_folder=rec_is_folder, case_sensitive=case_sens
            )
            source_ok = not (isinstance(src_node, str) and src_node) or (
                self.policy_engine.is_in_folder_scope(
                    src_node, is_folder=False, case_sensitive=case_sens
                )
            )
            if not target_ok or not source_ok:
                return self._crud_envelope(
                    status="error",
                    snap=snap,
                    extra={
                        "error": f"Proposal '{proposal_id}' not found.",
                        "error_type": "ProposalNotFoundError",
                    },
                )
        eff_status = rec.effective_status or rec.status
        view = rec.to_dict()
        view.pop("nonce", None)
        view["status"] = eff_status
        view["raw_status"] = rec.status
        view["effective_status"] = eff_status
        view["obsolete_v1"] = bool(rec.obsolete_v1)
        view["mutation"] = mask_node_secrets(view.get("mutation", {}))
        view["extra_meta"] = mask_node_secrets(view.get("extra_meta", {}))
        return self._crud_envelope(
            status="success",
            snap=snap,
            extra={
                "proposal": view,
                "proposal_id": rec.proposal_id,
                "action": rec.action,
                "target": rec.target,
                "proposal_status": eff_status,
                "diff": rec.diff,
                "diff_sha256": rec.diff_sha256,
                "warnings": list(rec.warnings),
            },
        )

    @staticmethod
    def _validate_and_normalize_node_payload(node_data: dict[str, Any]) -> dict[str, Any]:
        return validate_and_normalize_node_payload(node_data)

    @classmethod
    def _payload_has_plaintext_secrets(cls, payload: dict[str, Any]) -> bool:
        return payload_has_plaintext_secrets(payload)

    @classmethod
    def _encrypt_payload_plaintext_secrets(
        cls,
        payload: dict[str, Any],
        cfg: Any,
        *,
        owner_scope: str | None = None,
    ) -> dict[str, Any]:
        return encrypt_payload_plaintext_secrets(payload, cfg, owner_scope=owner_scope)

    @staticmethod
    def _merge_mcp_node_fields(
        base_payload: dict[str, Any] | None,
        *,
        payload_label: str,
        host: str | None = None,
        port: StrictInt | StrictStr | None = None,
        protocol: str | None = None,
        user: str | None = None,
        password: str | list[str] | None = None,
        jumphost: str | None = None,
        options: str | None = None,
        logs: str | None = None,
        tags: dict[str, Any] | str | None = None,
        fallback: Any = None,
    ) -> dict[str, Any]:
        """Validate base payload dict type and merge non-None explicit MCP tool arguments."""
        if base_payload is None:
            merged: dict[str, Any] = {}
        elif not isinstance(base_payload, dict):
            raise TypeError(f"Node {payload_label} must be a dict")
        else:
            merged = deepcopy(base_payload)

        flat_overrides: dict[str, Any] = {
            "host": host,
            "port": port,
            "protocol": protocol,
            "user": user,
            "password": password,
            "jumphost": jumphost,
            "options": options,
            "logs": logs,
            "tags": tags,
            "fallback": fallback,
        }
        for field_name, field_val in flat_overrides.items():
            if field_val is not None:
                merged[field_name] = deepcopy(field_val)
        return merged

    def _enforce_node_protocol_policy_raw(
        self,
        candidate_raw: dict[str, Any],
        profiles: dict[str, Any],
        *,
        targets: list[str] | tuple[str, ...] = (),
    ) -> None:
        """Resolve effective node protocol fail-closed and enforce Axis A protocol rules."""
        try:
            eff_proto = resolve_effective_protocol_from_raw(candidate_raw, profiles)
        except ProtocolResolutionError as exc:
            raise _CrudPolicyDeniedError(
                sanitize_log_message(str(exc)),
                targets=targets,
            ) from None
        ok_proto, proto_err = self.policy_engine.check_protocol_allowed(eff_proto)
        if not ok_proto:
            raise _CrudPolicyDeniedError(proto_err, targets=targets)

    def _evaluate_update_node_policies(
        self,
        *,
        unique_id: str,
        node_updates: dict[str, Any],
        existing_raw: Any,
        profiles: dict[str, Any],
        pol: PolicyConfig,
    ) -> tuple[bool, bool, str, str]:
        """Evaluate protocol, credential-redirection, and OS-retag Axis A rules for update_node."""
        candidate_raw = deepcopy(existing_raw) if isinstance(existing_raw, dict) else {}
        candidate_raw.update(deepcopy(node_updates))
        self._enforce_node_protocol_policy_raw(
            candidate_raw, profiles, targets=[unique_id]
        )

        cred_redirect_detected = False
        cred_reason = ""
        if isinstance(existing_raw, dict):
            has_sec = has_stored_secrets(existing_raw, profiles)
            endpoint_changed = any(
                k in node_updates
                and _norm_field_str(node_updates[k]) != _norm_field_str(existing_raw.get(k, ""))
                for k in ENDPOINT_IDENTITY_FIELDS
            )
            if has_sec and endpoint_changed and not _is_literal_secret_replacement(
                node_updates, existing=existing_raw, profiles=profiles
            ):
                cred_redirect_detected = True
                cred_reason = (
                    "Credential redirection blocked: modifying endpoint/identity fields on a node "
                    "with stored secrets requires re-supplying literal credentials or approval mode"
                )

            if not cred_redirect_detected and extract_secret_profile_refs(
                node_updates, profiles
            ):
                ok_bind, bind_err = check_profile_endpoint_binding(
                    candidate_raw, profiles
                )
                if not ok_bind:
                    cred_redirect_detected = True
                    cred_reason = bind_err

        cred_warn = False
        reason_ok = f"Updated node '{unique_id}'"
        if cred_redirect_detected:
            if pol.inventory_mode == "approval":
                cred_warn = True
            elif pol.legacy_trust_effective:
                reason_ok = f"Updated node '{unique_id}' (legacy_trust_update_exemption=True)"
            else:
                raise _CrudPolicyDeniedError(cred_reason, targets=[unique_id])

        os_retag_changed = False
        os_retag_detail = ""
        if isinstance(existing_raw, dict) and "tags" in node_updates:
            resulting_os_node = deepcopy(existing_raw)
            resulting_os_node["tags"] = deepcopy(node_updates["tags"])
            os_retag_changed, before_fam, after_fam = self._detect_os_retag(
                existing_raw, resulting_os_node, profiles
            )
            if os_retag_changed:
                if pol.inventory_mode == "readwrite" and not pol.allow_os_retag:
                    os_err = (
                        f"Cross-plane OS retag blocked ({before_fam} -> {after_fam}): "
                        "modifying tags.os across OS families requires allow_os_retag=True or approval mode"
                    )
                    raise _CrudPolicyDeniedError(os_err, targets=[unique_id])
                os_retag_detail = (
                    f"Cross-plane OS family change detected ({before_fam} -> {after_fam})"
                )

        return cred_warn, os_retag_changed, os_retag_detail, reason_ok

    def _evaluate_clone_node_policies(
        self,
        *,
        source_node: str,
        new_unique_id: str,
        source_raw: Any,
        overrides: dict[str, Any],
        profiles: dict[str, Any],
        copy_secrets: bool,
        pol: PolicyConfig,
    ) -> tuple[bool, bool, bool, str, Any, Any]:
        """Evaluate protocol, credential-redirection, and OS-retag Axis A rules for clone_node."""
        candidate_proto_raw = deepcopy(source_raw) if isinstance(source_raw, dict) else {}
        if overrides.get("protocol") not in ("", None):
            candidate_proto_raw["protocol"] = overrides["protocol"]
        self._enforce_node_protocol_policy_raw(
            candidate_proto_raw, profiles, targets=[source_node, new_unique_id]
        )

        had_secrets = has_stored_secrets(source_raw, profiles)
        endpoint_changed = any(
            k in overrides
            and _norm_field_str(overrides[k]) != _norm_field_str(source_raw.get(k, ""))
            for k in ENDPOINT_IDENTITY_FIELDS
        )

        cred_warn = False
        if had_secrets and endpoint_changed and copy_secrets:
            if pol.inventory_mode == "approval":
                cred_warn = True
            elif not pol.allow_clone_endpoint_override:
                msg = (
                    "Credential redirection blocked: cloning stored secrets to a different "
                    "host/port/protocol/jumphost/user requires approval mode, "
                    "copy_secrets=False, or allow_clone_endpoint_override=True"
                )
                raise _CrudPolicyDeniedError(
                    msg, targets=[source_node, new_unique_id]
                )

        override_tags = overrides.get("tags") if "tags" in overrides else None
        orig_tags = source_raw.get("tags") if isinstance(source_raw, dict) else None
        os_retag_changed = False
        os_retag_detail = ""
        merged_tags: Any = None
        if isinstance(source_raw, dict) and (
            "tags" in source_raw or override_tags not in ("", None)
        ):
            merged_tags = _merge_cloned_tags(
                orig_tags,
                override_tags,
                profiles,
                copy_secrets=bool(copy_secrets),
            )
            candidate_raw = deepcopy(source_raw)
            candidate_raw["tags"] = merged_tags
            os_retag_changed, before_fam, after_fam = self._detect_os_retag(
                source_raw, candidate_raw, profiles
            )
            if os_retag_changed:
                if pol.inventory_mode == "readwrite" and not pol.allow_os_retag:
                    os_err = (
                        f"Cross-plane OS retag blocked on clone ({before_fam} -> {after_fam}): "
                        "modifying tags.os across OS families requires allow_os_retag=True or approval mode"
                    )
                    raise _CrudPolicyDeniedError(
                        os_err, targets=[source_node, new_unique_id]
                    )
                os_retag_detail = (
                    f"Cross-plane OS family change detected ({before_fam} -> {after_fam})"
                )

        return (
            had_secrets,
            cred_warn,
            os_retag_changed,
            os_retag_detail,
            orig_tags,
            merged_tags,
        )

    def _collect_proposal_known_secrets(
        self,
        snap: InventorySnapshot,
        *,
        action: str,
        target: str,
        payload: dict[str, Any] | None = None,
        is_folder: bool = False,
        source_node: str = "",
        raw_args: dict[str, Any] | None = None,
    ) -> set[str]:
        """Collect known secret strings (`len >= 4`) from args, @profiles, and target/descendant nodes."""
        secrets_out: set[str] = set()
        if raw_args:
            secrets_out.update(self._collect_arg_secret_strings(raw_args))
        if isinstance(payload, dict):
            secrets_out.update(self._collect_arg_secret_strings(payload))

        if (
            not self.output_config.redact_secrets
            or snap.config is None
            or (
                snap.services is not None
                and getattr(snap.services, "mode", "local") == "remote"
            )
        ):
            return {s for s in secrets_out if isinstance(s, str) and len(s) >= 4}

        with _mutation_lock_for(snap.config):
            target_nodes: list[str] = []
            if (
                action in ("update_node", "delete_node")
                and not is_folder
                and isinstance(target, str)
                and target
            ):
                target_nodes.append(target)
            elif action == "clone_node" and isinstance(source_node, str) and source_node:
                target_nodes.append(source_node)
            elif action == "delete_node" and is_folder and isinstance(target, str) and target:
                with contextlib.suppress(Exception):
                    if callable(
                        getattr(snap.config, "_explode_unique_unlocked", None)
                    ) and callable(getattr(snap.config, "_getallnodes_unlocked", None)):
                        uniques = snap.config._explode_unique_unlocked(target)
                        t_folder = (
                            str(uniques.get("folder") or "")
                            if isinstance(uniques, dict)
                            else ""
                        )
                        t_sub = (
                            str(uniques.get("subfolder") or "")
                            if isinstance(uniques, dict)
                            else ""
                        )
                        cfg_dict = getattr(snap.config, "config", None)
                        case_sens = (
                            bool(cfg_dict.get("case", False))
                            if isinstance(cfg_dict, dict)
                            else False
                        )
                        t_folder_cmp = t_folder if case_sens else t_folder.lower()
                        t_sub_cmp = t_sub if case_sens else t_sub.lower()
                        if t_folder:
                            for nid in snap.config._getallnodes_unlocked():
                                nu = snap.config._explode_unique_unlocked(nid)
                                if not isinstance(nu, dict):
                                    continue
                                n_folder = str(nu.get("folder") or "")
                                n_sub = str(nu.get("subfolder") or "")
                                n_folder_cmp = (
                                    n_folder if case_sens else n_folder.lower()
                                )
                                n_sub_cmp = n_sub if case_sens else n_sub.lower()
                                if n_folder_cmp != t_folder_cmp:
                                    continue
                                if t_sub and n_sub_cmp != t_sub_cmp:
                                    continue
                                target_nodes.append(str(nid))

            for nid in target_nodes:
                secrets_out.update(collect_node_known_secrets(nid, snap.config))

            if isinstance(payload, dict) and payload:
                profiles_raw = getattr(snap.config, "profiles", None)
                profiles_map = profiles_raw if isinstance(profiles_raw, dict) else {}
                priv_key: Any = None
                cipher: Any = None
                decrypt_fn = None
                store = getattr(snap.config, "secret_store", None)
                try:
                    with contextlib.suppress(Exception):
                        from Crypto.Cipher import PKCS1_OAEP
                        from Crypto.PublicKey import RSA

                        priv_key = getattr(snap.config, "_privatekey_obj", None)
                        if priv_key is None:
                            key_path = getattr(snap.config, "key", None)
                            if (
                                isinstance(key_path, str)
                                and key_path
                                and os.path.exists(key_path)
                            ):
                                with open(key_path, encoding="utf-8") as kf:
                                    priv_key = RSA.import_key(kf.read())
                        if priv_key is not None:
                            cipher = PKCS1_OAEP.new(priv_key)

                    existing_target_uid = None
                    if action != "add_node" and target and hasattr(snap.config, "getitem"):
                        with contextlib.suppress(KeyError, TypeError, LookupError):
                            existing_obj = snap.config.getitem(target, extract=False)
                            if isinstance(existing_obj, dict):
                                existing_target_uid = existing_obj.get("unique_id")
                    payload_uid = payload.get("unique_id") or existing_target_uid
                    p_scope = f"node:{payload_uid}" if isinstance(payload_uid, str) and payload_uid else f"node:{target}"

                    def _decrypt_blob(blob_str: str) -> str:
                        raw_blob, scoped_owner, scoped_ft = unwrap_scoped_secret(blob_str)
                        eff_scope = scoped_owner or p_scope
                        eff_ft = scoped_ft or "node.password"
                        if is_enc_v2_blob(raw_blob) and store is not None:
                            return store.decrypt(
                                raw_blob,
                                owner_scope=eff_scope,
                                field_type=eff_ft,
                            )
                        if cipher is not None:
                            raw_bytes = decode_legacy_rsa_bytes_literal(raw_blob)
                            if raw_bytes is not None:
                                return cipher.decrypt(raw_bytes).decode("utf-8")
                        raise ValueError("Unable to decrypt blob")

                    decrypt_fn = _decrypt_blob

                    _collect_password_spec(
                        payload.get("password"),
                        profiles_map,
                        decrypt_fn,
                        secrets_out,
                        owner_scope=p_scope,
                        field_type="node.password",
                    )
                    _collect_fallback_spec(
                        payload.get("fallback"),
                        profiles_map,
                        decrypt_fn,
                        secrets_out,
                        owner_scope=p_scope,
                        field_type="node.fallback",
                    )
                    tags_val = payload.get("tags")
                    if isinstance(tags_val, dict):
                        _collect_fallback_spec(
                            tags_val.get("fallback"),
                            profiles_map,
                            decrypt_fn,
                            secrets_out,
                            owner_scope=p_scope,
                            field_type="node.fallback",
                        )
                        _collect_fallback_spec(
                            tags_val.get("_fallback"),
                            profiles_map,
                            decrypt_fn,
                            secrets_out,
                            owner_scope=p_scope,
                            field_type="node.fallback",
                        )
                    if "custom_secrets" in payload:

                        def _walk_custom_secrets(val: Any) -> None:
                            if isinstance(val, dict):
                                for v in val.values():
                                    _walk_custom_secrets(v)
                            elif isinstance(val, (list, tuple)):
                                for it in val:
                                    _walk_custom_secrets(it)
                            elif isinstance(val, str) and val:
                                _collect_password_spec(
                                    val,
                                    profiles_map,
                                    decrypt_fn,
                                    secrets_out,
                                    owner_scope=p_scope,
                                    field_type="node.password",
                                )

                        _walk_custom_secrets(payload.get("custom_secrets"))
                    user_val = payload.get("user")
                    if (
                        isinstance(user_val, str)
                        and user_val.startswith("@")
                        and user_val[1:] in profiles_map
                    ):
                        user_prof = profiles_map.get(user_val[1:])
                        if isinstance(user_prof, dict):
                            user_scope = f"profile:{user_val[1:]}"
                            _collect_password_spec(
                                user_prof.get("password"),
                                profiles_map,
                                decrypt_fn,
                                secrets_out,
                                visited=frozenset({user_val[1:]}),
                                depth=1,
                                owner_scope=user_scope,
                                field_type="node.password",
                            )
                            _collect_fallback_spec(
                                user_prof.get("fallback"),
                                profiles_map,
                                decrypt_fn,
                                secrets_out,
                                visited=frozenset({user_val[1:]}),
                                depth=1,
                                owner_scope=user_scope,
                                field_type="node.fallback",
                            )
                    for ref_name in extract_secret_profile_refs(payload, profiles_map):
                        prof_dict = profiles_map.get(ref_name)
                        if isinstance(prof_dict, dict):
                            ref_scope = f"profile:{ref_name}"
                            _collect_password_spec(
                                prof_dict.get("password"),
                                profiles_map,
                                decrypt_fn,
                                secrets_out,
                                visited=frozenset({ref_name}),
                                depth=1,
                                owner_scope=ref_scope,
                                field_type="node.password",
                            )
                            _collect_fallback_spec(
                                prof_dict.get("fallback"),
                                profiles_map,
                                decrypt_fn,
                                secrets_out,
                                visited=frozenset({ref_name}),
                                depth=1,
                                owner_scope=ref_scope,
                                field_type="node.fallback",
                            )
                finally:
                    decrypt_fn = None
                    cipher = None
                    priv_key = None

        return {s for s in secrets_out if isinstance(s, str) and len(s) >= 4}

    async def _request_state_audit_middleware(
        self, req_ctx: Any, call_next: Any
    ) -> Any:
        """Outer middleware auditing RequestStateBoundary rejections on tools/call."""
        if getattr(req_ctx, "method", None) != "tools/call":
            return await call_next(req_ctx)
        params = getattr(req_ctx, "params", None)
        if params is None or _is_mock_obj(params):
            return await call_next(req_ctx)
        if isinstance(params, Mapping):
            req_state_val = params.get("requestState")
            if req_state_val is None:
                req_state_val = params.get("request_state")
            raw_tool_val = params.get("name")
            raw_args_val = params.get("arguments")
        else:
            req_state_val = getattr(params, "request_state", None)
            if req_state_val is None:
                req_state_val = getattr(params, "requestState", None)
            raw_tool_val = getattr(params, "name", None)
            raw_args_val = getattr(params, "arguments", None)
        if req_state_val is None:
            return await call_next(req_ctx)
        try:
            return await call_next(req_ctx)
        except Exception as exc:
            err_obj = getattr(exc, "error", exc)
            err_code = getattr(err_obj, "code", None)
            err_data = getattr(err_obj, "data", None)
            is_rs_reject = (
                (MCPError is not None and isinstance(exc, MCPError))
                or hasattr(exc, "error")
            ) and (
                err_code == -32602
                or (
                    isinstance(err_data, Mapping)
                    and err_data.get("reason") == "invalid_request_state"
                )
            )
            if is_rs_reject:
                raw_tool = str(raw_tool_val or "unknown")[:128]
                args_map = (
                    dict(raw_args_val) if isinstance(raw_args_val, Mapping) else None
                )
                arg_secrets = self._collect_arg_secret_strings(args_map)
                self._safe_audit_nonfatal(
                    event_type="elicitation_tamper",
                    tool=sanitize_log_message(raw_tool, secrets=arg_secrets),
                    decision="denied",
                    reason=(
                        "MCP requestState rejected at boundary "
                        "(tampered arguments, tool mismatch, or invalid state)"
                    ),
                    snap=self.reloader.current_snapshot,
                    status="denied",
                    known_secrets=arg_secrets,
                )
            raise

    @classmethod
    def _extract_protocol_version(cls, ctx: Any) -> str | None:
        """Safely extract negotiated MCP protocol_version from ctx/request_context/session."""
        if ctx is None or _is_mock_obj(ctx):
            return None
        req_ctx: Any = None
        with contextlib.suppress(AttributeError, ValueError, LookupError, TypeError):
            req_ctx = getattr(ctx, "request_context", None)
        session = cls._extract_session_from_ctx(ctx)
        for src in (ctx, req_ctx, session):
            if src is None or _is_mock_obj(src):
                continue
            try:
                ver = getattr(src, "protocol_version", None)
            except (AttributeError, ValueError, LookupError, TypeError):
                continue
            if isinstance(ver, str) and ver.strip():
                return ver.strip()
        return None

    def _is_modern_input_required_era(self, ctx: Any) -> bool:
        """Return True iff SDK and negotiated protocol support SEP-2322 InputRequiredResult."""
        if InputRequiredResult is None:
            return False
        try:
            import mcp.types as _mcp_types
        except ImportError:
            return False
        if (
            getattr(_mcp_types, "ElicitRequest", None) is None
            or getattr(_mcp_types, "ElicitRequestFormParams", None) is None
        ):
            return False
        ver = self._extract_protocol_version(ctx)
        if ver is None:
            return False
        if ver in MODERN_PROTOCOL_VERSIONS:
            return True
        if callable(is_version_at_least):
            try:
                return bool(is_version_at_least(ver, "2026-07-28"))
            except ValueError:
                return False
        return False

    @staticmethod
    def _capabilities_support_form_elicitation(caps: Any) -> bool:
        """Evaluate Form Mode elicitation support strictly, rejecting URL-only clients."""
        if caps is None or _is_mock_obj(caps):
            return False
        elicit_cap = (
            caps.get("elicitation")
            if isinstance(caps, Mapping)
            else getattr(caps, "elicitation", None)
        )
        if elicit_cap is None or elicit_cap is False or _is_mock_obj(elicit_cap):
            return False
        if elicit_cap is True:
            return True
        if isinstance(elicit_cap, Mapping):
            form_cap = elicit_cap.get("form")
            url_cap = elicit_cap.get("url")
        else:
            form_cap = getattr(elicit_cap, "form", None)
            url_cap = getattr(elicit_cap, "url", None)
        if form_cap is not None and form_cap is not False:
            return True
        return url_cap is None or url_cap is False

    def _client_supports_elicitation(self, ctx: Any) -> bool:
        """Fail-closed dual-era detection of active MCP client Form Mode elicitation support."""
        if ctx is None:
            return False
        session = self._extract_session_from_ctx(ctx)
        if session is None:
            return False

        try:
            is_modern = self._is_modern_input_required_era(ctx)
            # Legacy back-channel guard (server-initiated requests prohibited on 2026-07-28)
            if not is_modern and getattr(session, "can_send_request", True) is False:
                return False

            # Direct capability inspection avoids Connection.check_capability's URL-only blind spot
            sess_caps = getattr(session, "client_capabilities", None)
            if sess_caps is not None and not _is_mock_obj(sess_caps):
                return self._capabilities_support_form_elicitation(sess_caps)

            ctx_caps = getattr(ctx, "client_capabilities", None)
            if ctx_caps is not None and not _is_mock_obj(ctx_caps):
                return self._capabilities_support_form_elicitation(ctx_caps)

            client_params = getattr(session, "client_params", None)
            if client_params is not None and not _is_mock_obj(client_params):
                return self._capabilities_support_form_elicitation(
                    getattr(client_params, "capabilities", None)
                )

            checker = getattr(session, "check_client_capability", None)
            if callable(checker):
                import mcp.types as _mcp_types

                caps_cls = getattr(_mcp_types, "ClientCapabilities", None)
                elicit_cls = getattr(_mcp_types, "ElicitationCapability", None)
                form_cls = getattr(_mcp_types, "FormElicitationCapability", None)
                if caps_cls is None or elicit_cls is None:
                    return False
                if form_cls is not None:
                    return bool(checker(caps_cls(elicitation=elicit_cls(form=form_cls()))))
                return bool(checker(caps_cls(elicitation=elicit_cls())))
        except Exception:  # noqa: BLE001
            return False
        return False

    def _input_required_hmac_digest(self, val: Any) -> str:
        """Compute per-server keyed HMAC-SHA256 hex digest for SEP-2322 state binding."""
        encoded = json.dumps(
            val,
            sort_keys=True,
            separators=(",", ":"),
            default=str,
        ).encode("utf-8", errors="replace")
        return hmac.new(
            self._input_required_hmac_key, encoded, hashlib.sha256
        ).hexdigest()

    def _compute_input_required_args_hmac(
        self, tool_name: str, raw_args: Mapping[str, Any]
    ) -> str:
        """Compute canonical HMAC-SHA256 over tool_name and raw_args."""
        return self._input_required_hmac_digest(
            {"tool_name": tool_name, "args": dict(raw_args)}
        )

    def _extract_active_context_name(
        self, snap: InventorySnapshot | None = None
    ) -> str:
        """Safely read active inventory context name under snapshot config lock."""
        if self.policy_engine.config.has_folder_scope:
            return "folder_scoped"
        eff_snap = snap if snap is not None else self.reloader.current_snapshot
        svcs = getattr(eff_snap, "services", None)
        ctx_svc = getattr(svcs, "context", None) if svcs is not None else None
        if ctx_svc is not None and not _is_mock_obj(ctx_svc):
            with _mutation_lock_for(eff_snap.config), contextlib.suppress(Exception):
                cur = getattr(ctx_svc, "current_context", None)
                if isinstance(cur, str) and cur:
                    return cur
        return "all"

    def _compute_caller_binding_hmac(
        self, ctx: Any, snap: InventorySnapshot | None = None
    ) -> str:
        """Bind pending SEP-2322 state to OAuth principal, stateful session_id, user, and context."""
        eff_snap = snap if snap is not None else self.reloader.current_snapshot
        oauth_tuple: tuple[str, str, tuple[str, ...]] = ("", "", ())
        if callable(get_access_token):
            with contextlib.suppress(Exception):
                tok = get_access_token()
                if tok is not None and not _is_mock_obj(tok):
                    cid = getattr(tok, "client_id", None)
                    sub = getattr(tok, "subject", None)
                    res = getattr(tok, "resource", None)
                    scopes_raw = getattr(tok, "scopes", None)
                    scopes = (
                        tuple(sorted(str(s) for s in scopes_raw))
                        if isinstance(scopes_raw, Iterable)
                        and not isinstance(scopes_raw, (str, bytes))
                        else ()
                    )
                    oauth_tuple = (
                        cid if isinstance(cid, str) else "",
                        sub
                        if isinstance(sub, str) and sub
                        else (res if isinstance(res, str) else ""),
                        scopes,
                    )

        session_id = ""
        session = self._extract_session_from_ctx(ctx)
        if session is not None and not _is_mock_obj(session):
            conn = getattr(session, "_connection", None)
            if conn is not None and not _is_mock_obj(conn):
                sid = getattr(conn, "session_id", None)
                if isinstance(sid, str) and sid:
                    session_id = sid

        trusted_user = ""
        try:
            tu = resolve_trusted_staging_user(ctx, eff_snap.config, eff_snap.services)
            if isinstance(tu, str):
                trusted_user = tu
        except Exception:  # noqa: BLE001
            trusted_user = ""

        active_ctx = self._extract_active_context_name(eff_snap)
        return self._input_required_hmac_digest(
            {
                "oauth": list(oauth_tuple),
                "session_id": session_id,
                "trusted_user": trusted_user,
                "active_context_name": active_ctx,
            }
        )

    def _collect_round2_audit_secrets(
        self,
        snap: InventorySnapshot,
        targets: Iterable[str],
        raw_args: Mapping[str, Any] | None = None,
    ) -> set[str]:
        """Unconditionally collect argument and node secrets for Round 2 redaction."""
        out: set[str] = set(
            self._collect_arg_secret_strings(
                dict(raw_args) if isinstance(raw_args, Mapping) else None
            )
        )
        if snap.config is not None and not (
            snap.services is not None
            and getattr(snap.services, "mode", "local") == "remote"
        ):
            with _mutation_lock_for(snap.config):
                for nid in targets:
                    if isinstance(nid, str) and nid:
                        with contextlib.suppress(Exception):
                            out.update(
                                s
                                for s in collect_node_known_secrets(
                                    nid, snap.config, decrypt_secrets=True
                                )
                                if isinstance(s, str) and len(s) >= 4
                            )
        return out

    @classmethod
    def _has_inbound_input_required_round2(cls, ctx: Any) -> bool:
        """Detect an inbound SEP-2322 Round 2 continuation without false positives on default {}."""
        if ctx is None or _is_mock_obj(ctx):
            return False
        try:
            req_state = getattr(ctx, "request_state", None)
        except Exception:  # noqa: BLE001
            req_state = None
        if req_state is not None and not _is_mock_obj(req_state):
            return True
        try:
            in_resp = getattr(ctx, "input_responses", None)
        except Exception:  # noqa: BLE001
            in_resp = None
        if in_resp is None or _is_mock_obj(in_resp):
            return False
        if isinstance(in_resp, Mapping) and len(in_resp) == 0:
            try:
                req_ctx = getattr(ctx, "request_context", None)
                raw_params = (
                    getattr(req_ctx, "params", None)
                    if req_ctx is not None and not _is_mock_obj(req_ctx)
                    else None
                )
            except Exception:  # noqa: BLE001
                raw_params = None
            if raw_params is None or _is_mock_obj(raw_params):
                return False
            return isinstance(raw_params, Mapping) and (
                "inputResponses" in raw_params or "input_responses" in raw_params
            )
        return True

    def _purge_expired_pending_states_unlocked(self, now_mono: float) -> None:
        """Evict expired pending states and consumed nonces (caller must hold lock)."""
        for k in [
            k
            for k, entry in self._pending_input_required.items()
            if entry.expires_mono <= now_mono
        ]:
            self._pending_input_required.pop(k, None)
        for k in [
            k
            for k, exp_m in self._consumed_input_required_nonces.items()
            if exp_m <= now_mono
        ]:
            self._consumed_input_required_nonces.pop(k, None)

    def _mint_pending_input_required_state(
        self,
        *,
        ctx: Any,
        flow_kind: str,
        tool_name: str,
        raw_args: Mapping[str, Any],
        snap: InventorySnapshot,
        ttl_seconds: float,
        payload_binding_digest: str,
        **payload_fields: Any,
    ) -> tuple[_PendingElicitationState, str] | None:
        """Atomically mint and bound a single-use pending SEP-2322 elicitation state."""
        nonce_id = base64.urlsafe_b64encode(os.urandom(16)).rstrip(b"=").decode("ascii")
        request_key = f"elicit_{nonce_id[:12]}"
        now_mono = time.monotonic()
        clamped_ttl = min(
            self.MODERN_ZERO_TIMEOUT_MAX_TTL_SECONDS,
            max(0.05, float(ttl_seconds)),
        )
        expires_mono = now_mono + clamped_ttl
        args_hmac = self._compute_input_required_args_hmac(tool_name, raw_args)
        caller_binding_hmac = self._compute_caller_binding_hmac(ctx, snap=snap)
        active_context_name = self._extract_active_context_name(snap)
        policy_hash = self.policy_engine.policy_hash
        token_hmac = self._input_required_hmac_digest(
            {
                "nonce_id": nonce_id,
                "request_key": request_key,
                "flow_kind": flow_kind,
                "tool_name": tool_name,
                "args_hmac": args_hmac,
                "caller_binding_hmac": caller_binding_hmac,
                "active_context_name": active_context_name,
                "policy_hash": policy_hash,
                "payload_binding_digest": payload_binding_digest,
            }
        )
        entry = _PendingElicitationState(
            nonce_id=nonce_id,
            request_key=request_key,
            flow_kind=flow_kind,
            tool_name=tool_name,
            args_hmac=args_hmac,
            caller_binding_hmac=caller_binding_hmac,
            active_context_name=active_context_name,
            policy_hash=policy_hash,
            created_mono=now_mono,
            expires_mono=expires_mono,
            token_hmac=token_hmac,
            **payload_fields,
        )
        with self._pending_input_required_lock:
            self._purge_expired_pending_states_unlocked(now_mono)
            if len(self._pending_input_required) >= self.MAX_PENDING_INPUT_REQUIRED_STATES:
                return None
            self._pending_input_required[nonce_id] = entry
        return entry, f"connpy-mrtr-v1.{nonce_id}.{token_hmac}"

    def _discard_pending_input_required_state(self, nonce_id: str) -> None:
        """Roll back an unemitted Round 1 pending state entry under lock."""
        with self._pending_input_required_lock:
            self._pending_input_required.pop(nonce_id, None)

    def _consume_pending_input_required_state(
        self,
        *,
        ctx: Any,
        expected_flow_kind: str,
        tool_name: str,
        raw_args: Mapping[str, Any],
        snap: InventorySnapshot,
    ) -> tuple[_PendingElicitationState | None, _PendingElicitationState | None, str, str | None]:
        """Atomically pop, verify TTL/HMAC/bindings, and record single-use nonce consumption."""
        raw_state = getattr(ctx, "request_state", None)
        if not isinstance(raw_state, str):
            return None, None, "tamper", "Invalid or missing elicitation request_state"
        parts = raw_state.split(".")
        if len(parts) != 3 or parts[0] != "connpy-mrtr-v1" or not parts[1] or not parts[2]:
            return None, None, "tamper", "Invalid or missing elicitation request_state"
        nonce_id, provided_hmac = parts[1], parts[2]

        with self._pending_input_required_lock:
            now_mono = time.monotonic()
            for k in [
                k
                for k, exp_m in self._consumed_input_required_nonces.items()
                if exp_m <= now_mono
            ]:
                self._consumed_input_required_nonces.pop(k, None)
            entry = self._pending_input_required.pop(nonce_id, None)
            for k in [
                k
                for k, pending in self._pending_input_required.items()
                if pending.expires_mono <= now_mono
            ]:
                self._pending_input_required.pop(k, None)

            if entry is None:
                if nonce_id in self._consumed_input_required_nonces:
                    return (
                        None,
                        None,
                        "replay",
                        "Single-use elicitation request_state has already been consumed",
                    )
                return (
                    None,
                    None,
                    "tamper",
                    "Unknown or evicted elicitation request_state",
                )

            if now_mono >= entry.expires_mono:
                return (
                    None,
                    entry,
                    "expired",
                    "Elicitation request_state expired before Round 2 response",
                )

            current_args_hmac = self._compute_input_required_args_hmac(
                tool_name, raw_args
            )
            current_caller_hmac = self._compute_caller_binding_hmac(ctx, snap=snap)
            current_ctx_name = self._extract_active_context_name(snap)

            binding_ok = (
                hmac.compare_digest(entry.token_hmac, provided_hmac)
                and entry.flow_kind == expected_flow_kind
                and entry.tool_name == tool_name
                and hmac.compare_digest(entry.args_hmac, current_args_hmac)
                and hmac.compare_digest(entry.caller_binding_hmac, current_caller_hmac)
                and entry.active_context_name == current_ctx_name
                and hmac.compare_digest(entry.policy_hash, self.policy_engine.policy_hash)
            )
            if not binding_ok:
                return (
                    None,
                    entry,
                    "tamper",
                    "Elicitation request_state binding verification failed",
                )

            self._consumed_input_required_nonces[nonce_id] = entry.expires_mono
            while (
                len(self._consumed_input_required_nonces)
                > self.MAX_CONSUMED_INPUT_REQUIRED_NONCES
            ):
                self._consumed_input_required_nonces.popitem(last=False)
            return entry, entry, "ok", None

    def _build_input_required_result(
        self,
        *,
        request_key: str,
        message: str,
        schema: type[BaseModel],
        request_state: str,
    ) -> Any:
        """Construct an SEP-2322 InputRequiredResult wrapping an ElicitRequest form prompt."""
        import mcp.types as _mcp_types

        json_schema = self._render_and_validate_elicitation_schema(schema)
        params_cls = _mcp_types.ElicitRequestFormParams
        try:
            params = params_cls(message=message, requested_schema=json_schema)
        except (TypeError, ValueError):
            params = params_cls(message=message, requestedSchema=json_schema)
        elicit_req = _mcp_types.ElicitRequest(params=params)
        return InputRequiredResult(
            input_requests={request_key: elicit_req},
            request_state=request_state,
        )

    def _extract_round2_elicit_result(
        self, ctx: Any, request_key: str
    ) -> tuple[Any, str, str | None]:
        """Strictly extract and validate Round 2 ElicitResult from ctx.input_responses."""
        responses = getattr(ctx, "input_responses", None)
        if (
            not isinstance(responses, Mapping)
            or len(responses) != 1
            or request_key not in responses
        ):
            return (
                None,
                "malformed",
                "Malformed or missing Round 2 input_responses for pending elicitation key",
            )
        raw_item = responses[request_key]
        if raw_item is None or _is_mock_obj(raw_item):
            return None, "malformed", "Malformed Round 2 elicitation response object"
        if any(hasattr(raw_item, bad_attr) for bad_attr in ("roots", "model", "role")):
            return (
                None,
                "malformed",
                "Unexpected non-elicitation response type in Round 2 input_responses",
            )
        action = getattr(raw_item, "action", None)
        if action not in ("accept", "decline", "cancel"):
            return (
                None,
                "malformed",
                "Invalid elicitation action in Round 2 input_responses",
            )
        try:
            norm = self._normalize_elicit_result(raw_item, _ProposalElicitationForm)
        except (ValueError, ValidationError, TypeError):
            return (
                SimpleNamespace(action="accept", data=None),
                "invalid_form",
                "Accepted elicitation content failed strict form schema validation",
            )
        return norm, "ok", None

    def _sanitize_operator_reason(
        self,
        raw_reason: Any,
        *,
        default: str,
        known_secrets: Iterable[str] = (),
    ) -> str:
        """Sanitize operator-supplied elicitation reason to single line <= 500 chars."""
        if not isinstance(raw_reason, str):
            return default
        trimmed = raw_reason.strip()[:500]
        if not trimmed:
            return default
        pre_scrubbed = self._CRUD_KV_SECRET_RE.sub(self._scrub_crud_kv_match, trimmed)
        pre_scrubbed = self._CRUD_RSA_BLOB_RE.sub("[REDACTED_RSA_BLOB]", pre_scrubbed)
        pre_scrubbed, _ = redact_output(
            pre_scrubbed, known_secrets=known_secrets, enabled=True
        )
        single = _sanitize_wysiwys_text(pre_scrubbed, single_line=True)
        scrubbed = self._format_crud_error(single, known_secrets=known_secrets).strip()
        if len(scrubbed) > 500:
            scrubbed = scrubbed[:500].rstrip()
        return scrubbed or default

    @staticmethod
    def _extract_request_progress_token(ctx: Any) -> str | int | None:
        """Extract and validate inbound `_meta.progressToken` from MCP request context.

        Propagating a validated inbound `_meta.progressToken` onto outbound
        ``elicitation/create`` requests fixes immediate auto-cancellation (~26 ms) on
        clients such as Antigravity (``agy 1.5.18``, ``go-sdk/mcp``) that correlate
        elicitation callbacks via `_meta.progressToken`, while rejecting malformed or
        hostile tokens safely to ``None``.
        """
        if ctx is None:
            return None
        try:
            req_ctx = getattr(ctx, "request_context", None)
            if req_ctx is None:
                return None
            meta = getattr(req_ctx, "meta", None)
        except (AttributeError, ValueError, LookupError, TypeError):
            return None
        if meta is None:
            return None

        raw: Any = None
        if isinstance(meta, Mapping):
            if "progressToken" in meta and meta["progressToken"] is not None:
                raw = meta["progressToken"]
            elif "progress_token" in meta and meta["progress_token"] is not None:
                raw = meta["progress_token"]
        else:
            tok_camel = getattr(meta, "progressToken", None)
            if tok_camel is not None:
                raw = tok_camel
            else:
                tok_snake = getattr(meta, "progress_token", None)
                if tok_snake is not None:
                    raw = tok_snake
                else:
                    extra = getattr(meta, "model_extra", None)
                    if isinstance(extra, Mapping):
                        if "progressToken" in extra and extra["progressToken"] is not None:
                            raw = extra["progressToken"]
                        elif "progress_token" in extra and extra["progress_token"] is not None:
                            raw = extra["progress_token"]

        if isinstance(raw, bool):
            return None
        if isinstance(raw, int):
            return raw if -_MAX_JSON_SAFE_INT <= raw <= _MAX_JSON_SAFE_INT else None
        if isinstance(raw, str):
            if (
                raw.strip()
                and len(raw) <= _MAX_PROGRESS_TOKEN_CHARS
                and all(ord(ch) >= 0x20 and ord(ch) != 0x7F for ch in raw)
            ):
                return raw
            return None
        return None

    @staticmethod
    def _render_and_validate_elicitation_schema(schema: type[BaseModel]) -> dict[str, Any]:
        """Render and validate a flat primitive JSON Schema for MCP Form Mode elicitation."""
        try:
            from mcp.server.elicitation import render_elicitation_schema

            rendered = render_elicitation_schema(schema)
            if isinstance(rendered, dict):
                return rendered
        except ImportError:
            pass

        try:
            from mcp.server.elicitation import _validate_elicitation_schema

            _validate_elicitation_schema(schema)
            return schema.model_json_schema()
        except ImportError:
            pass

        js = schema.model_json_schema()
        if not isinstance(js, dict) or js.get("type") != "object":
            raise TypeError("Elicitation schema must be a JSON object")
        props = js.get("properties")
        if not isinstance(props, dict):
            raise TypeError("Elicitation schema must define object properties")
        disallowed = {"$ref", "anyOf", "oneOf", "allOf", "properties", "items"}
        for root_key in ("$ref", "anyOf", "oneOf", "allOf", "items"):
            if root_key in js:
                raise TypeError(f"Unsupported elicitation schema keyword: {root_key}")
        for prop_name, prop_def in props.items():
            if not isinstance(prop_def, dict):
                raise TypeError(f"Invalid elicitation property definition for {prop_name!r}")
            if any(k in prop_def for k in disallowed):
                raise TypeError(
                    f"Nested/composite elicitation property is not allowed: {prop_name!r}"
                )
            if prop_def.get("type") not in ("string", "number", "integer", "boolean"):
                raise TypeError(
                    f"Elicitation property {prop_name!r} must have primitive type"
                )
        return js

    @staticmethod
    def _has_valid_wire_progress_token(params_obj: Any, expected: str | int) -> bool:
        """Verify that serialized form params preserve `_meta.progressToken` with exact type/value."""
        meta_val: Any = None
        if hasattr(params_obj, "model_dump"):
            dumped = params_obj.model_dump(by_alias=True, exclude_none=True)
            if isinstance(dumped, Mapping):
                meta_val = dumped.get("_meta")
        else:
            cand_meta = getattr(params_obj, "_meta", None)
            if isinstance(cand_meta, Mapping):
                meta_val = cand_meta
            else:
                meta_val = getattr(params_obj, "meta", None)
        if not isinstance(meta_val, Mapping):
            return False
        tok = meta_val.get("progressToken")
        return type(tok) is type(expected) and tok == expected

    @classmethod
    def _build_elicit_form_params(
        cls,
        mcp_types: Any,
        *,
        message: str,
        json_schema: dict[str, Any],
        progress_token: str | int,
    ) -> Any:
        """Construct dual `mcp` v1/v2 `ElicitRequestFormParams` carrying `_meta.progressToken`."""
        params_cls = getattr(mcp_types, "ElicitRequestFormParams", None)
        if params_cls is None:
            raise RuntimeError("mcp.types.ElicitRequestFormParams unavailable")

        constructors = (
            lambda: params_cls(
                message=message,
                requestedSchema=json_schema,
                _meta={"progressToken": progress_token},
            ),
            lambda: params_cls(
                message=message,
                requested_schema=json_schema,
                meta={"progressToken": progress_token},
            ),
        )
        for make_params in constructors:
            try:
                params = make_params()
            except (TypeError, ValueError):
                continue
            if cls._has_valid_wire_progress_token(params, progress_token):
                return params
        raise RuntimeError("Failed to serialize _meta.progressToken on ElicitRequestFormParams")

    @staticmethod
    def _validate_accepted_elicitation_data(elicit_data: Any) -> _ProposalElicitationForm | None:
        """Strictly validate accepted elicitation payload without coercion or extra keys."""
        try:
            if isinstance(elicit_data, _ProposalElicitationForm):
                if getattr(elicit_data, "model_extra", None):
                    return None
                if not set(vars(elicit_data).keys()).issubset({"reason"}):
                    return None
                fields_set = getattr(elicit_data, "model_fields_set", None)
                if fields_set is not None and not set(fields_set).issubset({"reason"}):
                    return None
                reason = elicit_data.reason
                if type(reason) is str and len(reason) <= 500:
                    return elicit_data
                return None
            if isinstance(elicit_data, dict):
                return _ProposalElicitationForm.model_validate(elicit_data)
            return None
        except Exception:  # noqa: BLE001
            return None

    @staticmethod
    def _normalize_elicit_result(raw_res: Any, schema: type[BaseModel]) -> Any:
        """Normalize raw `ElicitResult` while preserving decline content dict if present."""
        action = getattr(raw_res, "action", None)
        raw_content = getattr(raw_res, "content", None)
        if action == "accept":
            if not isinstance(raw_content, dict):
                raise ValueError("Received an accepted elicitation with no content")
            validated_data = schema.model_validate(raw_content)
            if AcceptedElicitation is not None:
                return AcceptedElicitation(data=validated_data)
            return SimpleNamespace(action="accept", data=validated_data)
        if action == "decline":
            if isinstance(raw_content, dict) and raw_content:
                return SimpleNamespace(action="decline", data=raw_content)
            if DeclinedElicitation is not None:
                return DeclinedElicitation()
            return SimpleNamespace(action="decline", data=None)
        if action == "cancel":
            if CancelledElicitation is not None:
                return CancelledElicitation()
            return SimpleNamespace(action="cancel", data=None)
        return SimpleNamespace(action=action, data=None)

    @staticmethod
    async def _invoke_session_elicit_compat(
        elicit_compat_fn: Any,
        *,
        message: str,
        json_schema: dict[str, Any],
        related_request_id: str | int | None,
    ) -> Any:
        """Invoke `session.elicit_form` / `session.elicit` across mcp 1.x and 2.x.

        Resolves the schema keyword (`requestedSchema` on mcp 1.x, `requested_schema` on
        mcp 2.x) and `related_request_id` support before awaiting once, preventing duplicate
        operator prompts if the call fails mid-flight.
        """
        try:
            sig = inspect.signature(elicit_compat_fn)
        except (TypeError, ValueError):
            sig = None

        if sig is None:
            return await elicit_compat_fn(
                message,
                json_schema,
                related_request_id=related_request_id,
            )

        params = sig.parameters
        has_var_kw = any(
            p.kind == inspect.Parameter.VAR_KEYWORD for p in params.values()
        )
        has_var_pos = any(
            p.kind == inspect.Parameter.VAR_POSITIONAL for p in params.values()
        )
        positional_params = [
            p
            for p in params.values()
            if p.kind
            in (
                inspect.Parameter.POSITIONAL_ONLY,
                inspect.Parameter.POSITIONAL_OR_KEYWORD,
            )
        ]
        accepts_related = "related_request_id" in params or has_var_kw
        extra_kw: dict[str, Any] = (
            {"related_request_id": related_request_id} if accepts_related else {}
        )

        if (
            "requestedSchema" in params
            and params["requestedSchema"].kind != inspect.Parameter.POSITIONAL_ONLY
        ):
            return await elicit_compat_fn(
                message=message,
                requestedSchema=json_schema,
                **extra_kw,
            )
        if (
            "requested_schema" in params
            and params["requested_schema"].kind != inspect.Parameter.POSITIONAL_ONLY
        ):
            return await elicit_compat_fn(
                message=message,
                requested_schema=json_schema,
                **extra_kw,
            )
        if has_var_pos or len(positional_params) >= 2:
            return await elicit_compat_fn(message, json_schema, **extra_kw)

        default_schema_kw = (
            "requestedSchema"
            if getattr(MCPServer, "__name__", "") == "FastMCP"
            else "requested_schema"
        )
        call_kw: dict[str, Any] = {
            "message": message,
            default_schema_kw: json_schema,
            **extra_kw,
        }
        return await elicit_compat_fn(**call_kw)

    async def _send_form_elicitation(
        self,
        *,
        ctx: Any,
        message: str,
        schema: type[BaseModel],
    ) -> Any:
        """Dispatch Form Mode elicitation, echoing inbound `_meta.progressToken` when present.

        Compatibility note: Antigravity (`agy 1.5.18`, `go-sdk/mcp`) indexes
        ``McpManager.elicitationCallbacks`` by the inbound request's `_meta.progressToken`.
        Echoing the active request's validated token on ``elicitation/create`` reuses that
        per-request correlation token; standard clients ignore unknown server `_meta`, any
        inbound ``notifications/progress`` carrying the echoed token is ignored without
        affecting proposal or execution state, and `progress_token` is never stored on ``self``.
        """
        progress_token = self._extract_request_progress_token(ctx)

        try:
            req_ctx = getattr(ctx, "request_context", None)
        except (AttributeError, ValueError, LookupError, TypeError):
            req_ctx = None
        session = getattr(req_ctx, "session", None) if req_ctx is not None else None
        if session is None:
            with contextlib.suppress(AttributeError, ValueError, LookupError, TypeError):
                session = getattr(ctx, "session", None)

        related_request_id: str | int | None = None
        for src in (ctx, req_ctx):
            if src is None:
                continue
            try:
                cand_rid = getattr(src, "request_id", None)
            except (AttributeError, ValueError, LookupError, TypeError):
                cand_rid = None
            if isinstance(cand_rid, (str, int)) and not isinstance(cand_rid, bool):
                related_request_id = cand_rid
                break

        if progress_token is None:
            is_unmocked_sdk_ctx = (
                Context is not Any
                and _ORIG_SDK_CONTEXT_ELICIT is not None
                and isinstance(ctx, Context)
                and "elicit" not in getattr(ctx, "__dict__", ())
                and getattr(type(ctx), "elicit", None) is _ORIG_SDK_CONTEXT_ELICIT
            )
            if is_unmocked_sdk_ctx and session is not None:
                elicit_form_fn = getattr(session, "elicit_form", None)
                elicit_compat_fn = (
                    elicit_form_fn
                    if callable(elicit_form_fn)
                    else getattr(session, "elicit", None)
                )
                if callable(elicit_compat_fn):
                    if getattr(session, "can_send_request", True) is False:
                        raise RuntimeError("MCP session cannot send server-to-client requests")
                    if (
                        getattr(session, "client_params", None) is not None
                        and not self._client_supports_elicitation(ctx)
                    ):
                        raise RuntimeError(
                            "Connected MCP client does not support Form Mode elicitation"
                        )
                    json_schema = self._render_and_validate_elicitation_schema(schema)
                    raw_res = await self._invoke_session_elicit_compat(
                        elicit_compat_fn,
                        message=message,
                        json_schema=json_schema,
                        related_request_id=related_request_id,
                    )
                    return self._normalize_elicit_result(raw_res, schema)
            ctx_elicit = getattr(ctx, "elicit", None)
            if not callable(ctx_elicit):
                raise RuntimeError("MCP SDK Context does not support Form Mode elicitation")
            return await ctx_elicit(message=message, schema=schema)

        send_request = getattr(session, "send_request", None) if session is not None else None
        try:
            import mcp.types as mcp_types
        except ImportError:
            mcp_types = None  # type: ignore[assignment]

        has_elicit_types = (
            mcp_types is not None
            and getattr(mcp_types, "ElicitRequest", None) is not None
            and getattr(mcp_types, "ElicitRequestFormParams", None) is not None
            and getattr(mcp_types, "ElicitResult", None) is not None
        )
        if not callable(send_request) or not has_elicit_types:
            ctx_elicit = getattr(ctx, "elicit", None)
            if not callable(ctx_elicit):
                raise RuntimeError("MCP SDK Context does not support Form Mode elicitation")
            return await ctx_elicit(message=message, schema=schema)

        if getattr(session, "can_send_request", True) is False:
            raise RuntimeError("MCP session cannot send server-to-client requests")
        client_params = getattr(session, "client_params", None)
        if client_params is not None and not self._client_supports_elicitation(ctx):
            raise RuntimeError("Connected MCP client does not support Form Mode elicitation")

        json_schema = self._render_and_validate_elicitation_schema(schema)
        params = self._build_elicit_form_params(
            mcp_types,
            message=message,
            json_schema=json_schema,
            progress_token=progress_token,
        )
        elicit_req = mcp_types.ElicitRequest(params=params)
        server_req_cls = getattr(mcp_types, "ServerRequest", None)
        if isinstance(server_req_cls, type) and issubclass(server_req_cls, BaseModel):
            wire_req: Any = server_req_cls(elicit_req)
        else:
            wire_req = elicit_req

        if related_request_id is not None and ServerMessageMetadata is None:
            raise RuntimeError(
                "ServerMessageMetadata unavailable while related_request_id is set"
            )
        metadata = (
            ServerMessageMetadata(related_request_id=related_request_id)
            if ServerMessageMetadata is not None
            else None
        )
        if metadata is not None:
            raw_res = await send_request(wire_req, mcp_types.ElicitResult, metadata=metadata)
        else:
            raw_res = await send_request(wire_req, mcp_types.ElicitResult)

        return self._normalize_elicit_result(raw_res, schema)

    @staticmethod
    def _neutralize_wysiwys_delimiters(text: str) -> str:
        """Escape WYSIWYS structural delimiters in Axis A unquoted fields.

        Literal backslashes are intentionally not doubled to preserve
        single-escape parity with existing SPEC-11 control/BiDi assertions.
        Consequently, literal ``\\u005d`` renders identically to an escaped ``]``
        (non-injective), while closing ``]``, ``•``, ``│``, ``|``, and ``;``
        cannot forge ``[SECTION]``, ``•``, ``│``, `` | ``, or ``;`` boundaries
        across multiline or collapsed views.
        """
        return text.translate(_AXIS_A_DELIM_TRANS)

    def _build_elicitation_message(
        self,
        staged: dict[str, Any],
        *,
        known_secrets: Iterable[str] = (),
    ) -> str | None:
        """Build minimalist CommonMark WYSIWYS approval prompt; return None (fail-closed) on overflow or leak."""
        diff_text = str(staged.get("diff") or "")
        if len(diff_text) > MAX_PROPOSAL_DIFF_CHARS:
            return None

        raw_action = str(staged.get("action") or "")
        secrets_list = [s for s in known_secrets if isinstance(s, str) and len(s) >= 4]
        def _scrub(v: Any, *, sl: bool = True) -> str:
            return self._scrub_elicitation_text(
                _sanitize_wysiwys_text(v, single_line=sl),
                secrets_list=secrets_list,
            )

        proposal_id = _scrub(staged.get("proposal_id", ""))
        action = _scrub(raw_action)
        target = _scrub(staged.get("target", ""))
        before_hash = _scrub(staged.get("inventory_hash", ""))
        expires_at = _scrub(staged.get("expires_at", ""))
        secret_fields = [
            _scrub(f) for f in (staged.get("secret_fields_changed") or []) if f
        ]
        warnings = [_scrub(w) for w in (staged.get("warnings") or []) if w]
        sanitized_diff = _scrub(diff_text, sl=False)

        ic = self._md_inline_code
        lines: list[str] = [
            f"### Connpy · Aprobación de inventario ({ic(action)})",
            f"- **Proposal ID:** {ic(proposal_id)} · **Target:** {ic(target)}",
            f"- **Inventory Hash:** {ic(before_hash)} · **Expires At:** {ic(expires_at)}",
        ]
        if secret_fields:
            lines.append("- **Secret Fields Changed:** " + ", ".join(ic(f) for f in secret_fields))
        if warnings:
            lines.append(f"**Warnings ({len(warnings)}):**")
            lines.extend(f"- {ic(w)}" for w in warnings)
        lines.append("**Diff:**")
        diff_lines = sanitized_diff.splitlines() or ["(empty)"]
        lines.extend(self._md_code_fence(diff_lines, info="diff"))
        lines.append("*Accept = aprobar y aplicar · Decline = rechazar · Cancel = dejar pendiente (CLI)*")

        final_msg = "\n".join(lines)
        if self._has_verbatim_secret(final_msg, secrets_list):
            return None
        neu = self._neutralize_wysiwys_delimiters
        for sec in secrets_list:
            if _REDACTED_MARKER_RE.match(sec):
                continue
            if neu(sec) in final_msg:
                return None

        post_check, _ = redact_output(final_msg, known_secrets=secrets_list, enabled=True)
        if post_check != final_msg:
            return None
        if len(final_msg) > MAX_ELICITATION_MESSAGE_CHARS:
            return None
        return final_msg

    @staticmethod
    def _extract_session_from_ctx(ctx: Any) -> Any:
        """Safely resolve the MCP session from ctx.request_context.session or ctx.session."""
        if ctx is None:
            return None
        session: Any = None
        with contextlib.suppress(AttributeError, ValueError, LookupError, TypeError):
            req_ctx = getattr(ctx, "request_context", None)
            if req_ctx is not None:
                session = getattr(req_ctx, "session", None)
        if session is None:
            with contextlib.suppress(AttributeError, ValueError, LookupError, TypeError):
                session = getattr(ctx, "session", None)
        return session

    def _get_elicit_semaphore(self, ctx: Any = None) -> asyncio.Semaphore:
        """Return per-session (or per-loop fallback) bounded elicitation semaphore."""
        loop = asyncio.get_running_loop()
        session = self._extract_session_from_ctx(ctx)
        with self._elicit_sem_lock:
            if session is not None:
                sid = id(session)
                sess_map = self._elicit_session_semaphores.get(loop)
                if sess_map is None:
                    sess_map = {}
                    self._elicit_session_semaphores[loop] = sess_map
                existing = sess_map.get(sid)
                if existing is not None and existing[0]() is session:
                    return existing[1]

                def _cleanup(
                    dead_ref: weakref.ref[Any],
                    _m: dict[int, tuple[weakref.ref[Any], asyncio.Semaphore]] = sess_map,
                    _sid: int = sid,
                    _lk: threading.RLock = self._elicit_sem_lock,
                ) -> None:
                    with _lk:
                        cur = _m.get(_sid)
                        if cur is not None and cur[0] is dead_ref:
                            _m.pop(_sid, None)

                try:
                    ref: weakref.ref[Any] | None = weakref.ref(session, _cleanup)
                except TypeError:
                    ref = None
                if ref is not None:
                    sem = asyncio.Semaphore(self.MAX_CONCURRENT_ELICITATIONS)
                    sess_map[sid] = (ref, sem)
                    return sem

            sem = self._elicit_semaphores.get(loop)
            if sem is None:
                sem = asyncio.Semaphore(self.MAX_CONCURRENT_ELICITATIONS)
                self._elicit_semaphores[loop] = sem
            return sem

    def _get_global_elicit_semaphore(self) -> asyncio.Semaphore:
        """Return per-server per-running-loop global bounded elicitation semaphore."""
        loop = asyncio.get_running_loop()
        with self._elicit_sem_lock:
            sem = self._elicit_global_semaphores.get(loop)
            if sem is None:
                sem = asyncio.Semaphore(self.MAX_GLOBAL_CONCURRENT_ELICITATIONS)
                self._elicit_global_semaphores[loop] = sem
            return sem

    async def _acquire_elicit_slots(
        self, ctx: Any
    ) -> tuple[asyncio.Semaphore, asyncio.Semaphore] | None:
        """Non-blockingly acquire both per-session and global elicitation slots, or return None."""
        sess_sem = self._get_elicit_semaphore(ctx)
        global_sem = self._get_global_elicit_semaphore()
        if sess_sem.locked() or global_sem.locked():
            return None
        await sess_sem.acquire()
        try:
            # Defense-in-depth if global_sem becomes locked between acquires (or in tests).
            if global_sem.locked():
                sess_sem.release()
                return None
            await global_sem.acquire()
        except BaseException:
            sess_sem.release()
            raise
        return sess_sem, global_sem

    def _make_proposal_executor(
        self, snap: InventorySnapshot, *, decided_by: str
    ) -> ProposalExecutor:
        """Construct a ProposalExecutor pinned to snap config, anchor, and server policy/audit."""
        cfg = snap.config
        raw_conf = getattr(cfg, "file", None) if cfg is not None else None
        conf_path = (
            os.path.abspath(raw_conf)
            if isinstance(raw_conf, str) and raw_conf
            else ""
        )
        raw_key = getattr(cfg, "key", None) if cfg is not None else None
        key_path = os.path.abspath(raw_key) if isinstance(raw_key, str) and raw_key else None
        shared_cfg = getattr(cfg, "_shared_config", None) if cfg is not None else None
        raw_anchor = (
            (getattr(cfg, "anchor_path", None) if cfg is not None else None)
            or getattr(self.reloader, "_anchor_dir", None)
        )
        anchor_path = (
            os.path.abspath(raw_anchor)
            if isinstance(raw_anchor, str) and raw_anchor
            else None
        )
        remote_mode = (
            snap.services is not None
            and getattr(snap.services, "mode", "local") == "remote"
        )
        assert self.proposal_store is not None
        return ProposalExecutor(
            self.proposal_store,
            config_path=conf_path,
            key_path=key_path,
            shared_config=shared_cfg,
            anchor_path=anchor_path,
            backup_dir=self.policy_engine.config.backup_dir,
            backup_keep=self.policy_engine.config.backup_keep,
            policy_engine=self.policy_engine,
            audit_logger=self.audit_logger,
            remote_mode=remote_mode,
            decided_by=decided_by,
            secret_store=getattr(cfg, "secret_store", None),
        )

    @staticmethod
    def _probe_disk_inventory_hash(conf_path: str | None) -> str | None:
        """Probe current on-disk config SHA-256 without raising on read/symlink errors."""
        if not isinstance(conf_path, str) or not conf_path:
            return None
        try:
            fp, _ = _read_trusted_file_bytes(conf_path)
            return f"file:sha256:{fp.sha256_hex}"
        except Exception:  # noqa: BLE001
            return None

    async def _spawn_shielded_task(
        self,
        coro: Any,
        *,
        tool: str,
        target: str,
        proposal_id: str | None = None,
        event_type: str = "inventory",
        known_secrets: Iterable[str] = (),
    ) -> dict[str, Any]:
        """Run decision commit/reject or execution in a tracked shielded Task so cancel cannot abort midway."""
        secrets_tuple = tuple(known_secrets)
        task = asyncio.create_task(coro)
        with self._background_tasks_lock:
            self._background_tasks.add(task)

        def _on_done(t: asyncio.Task[Any]) -> None:
            with self._background_tasks_lock:
                self._background_tasks.discard(t)
            if t.cancelled():
                return
            exc = t.exception()
            if exc is not None:
                with contextlib.suppress(Exception):
                    san_err = self._format_crud_error(exc, known_secrets=secrets_tuple)
                    logger.warning(
                        "Shielded elicitation task failed (%s, proposal=%s): %s",
                        tool,
                        proposal_id,
                        san_err,
                    )
                    self._safe_audit_nonfatal(
                        event_type=event_type,
                        tool=tool,
                        decision="error",
                        reason=san_err,
                        snap=self.reloader.current_snapshot,
                        targets=[target] if target else (),
                        status="error",
                        proposal_id=proposal_id,
                        decided_by="mcp-elicitation",
                        known_secrets=secrets_tuple,
                    )

        task.add_done_callback(_on_done)
        return await asyncio.shield(task)

    async def _maybe_resolve_hybrid_elicitation(
        self,
        *,
        ctx: Any,
        tool_name: str,
        staged_response: dict[str, Any],
        target: str,
        payload: dict[str, Any] | None = None,
        is_folder: bool = False,
        source_node: str = "",
        raw_args: dict[str, Any] | None = None,
        known_secrets: Iterable[str] = (),
    ) -> dict[str, Any]:
        """Optionally prompt connected MCP client via Form Mode elicitation, falling back fail-closed."""
        pol = self.policy_engine.config
        proposal_id = staged_response.get("proposal_id") if isinstance(staged_response, dict) else None
        if (
            pol.inventory_mode != "approval"
            or pol.approval_mode != "hybrid"
            or not isinstance(staged_response, dict)
            or staged_response.get("status") != "approval_required"
            or staged_response.get("proposal_status") == ProposalStatus.PENDING_UNLOCK.value
            or not isinstance(proposal_id, str)
            or not proposal_id
            or self.proposal_store is None
        ):
            return staged_response

        if not self._client_supports_elicitation(ctx):
            return staged_response

        cur_snap = self.reloader.current_snapshot
        eff_secrets = set(known_secrets)
        eff_secrets.update(
            self._collect_proposal_known_secrets(
                cur_snap,
                action=tool_name,
                target=target,
                payload=payload,
                is_folder=is_folder,
                source_node=source_node,
                raw_args=raw_args,
            )
        )
        if self._is_modern_input_required_era(ctx):
            axis_a_targets = self._collect_axis_a_secret_targets(
                cur_snap,
                tool_name=tool_name,
                target=target,
                is_folder=is_folder,
                source_node=source_node,
            )
            eff_secrets.update(
                self._collect_round2_audit_secrets(cur_snap, axis_a_targets, raw_args)
            )

        # Step 3: Authoritative record load, WYSIWYS digest check, and TTL check before slot acquire
        try:
            rec = await asyncio.to_thread(self.proposal_store.get_proposal, proposal_id)
        except (ProposalError, OSError) as exc:
            self._emit_fallback_audit_nonfatal(
                tool=tool_name,
                target=target,
                proposal_id=proposal_id,
                reason=f"Failed to verify proposal before elicitation: {exc}",
                known_secrets=eff_secrets,
            )
            return staged_response

        staged_digest = staged_response.get("proposal_digest")
        if rec.status == ProposalStatus.PENDING_UNLOCK.value:
            return staged_response
        if (
            not isinstance(staged_digest, str)
            or not staged_digest.strip()
            or not isinstance(rec.proposal_digest, str)
            or not rec.proposal_digest.strip()
            or not hmac.compare_digest(rec.proposal_digest, staged_digest)
        ):
            self._emit_fallback_audit_nonfatal(
                tool=tool_name,
                target=target,
                proposal_id=proposal_id,
                reason="Missing or mismatched proposal_digest before elicitation; falling back to cli-signed",
                known_secrets=eff_secrets,
            )
            return staged_response

        remaining_ttl = float(rec.expires_epoch) - time.time()
        if remaining_ttl <= 0.1:
            self._emit_fallback_audit_nonfatal(
                tool=tool_name,
                target=target,
                proposal_id=proposal_id,
                reason="Proposal TTL exhausted before elicitation; falling back to cli-signed",
                known_secrets=eff_secrets,
            )
            return staged_response

        margin = _ELICIT_TTL_MARGIN_SECONDS if remaining_ttl > 3.0 else 0.0
        elicit_timeout = max(
            0.05,
            min(float(pol.proposal_ttl_seconds), remaining_ttl - margin),
        )

        # Step 4: Build sanitized WYSIWYS prompt strictly before acquiring elicitation slot
        message = self._build_elicitation_message(
            staged_response, known_secrets=eff_secrets
        )
        if message is None:
            self._emit_fallback_audit_nonfatal(
                tool=tool_name,
                target=target,
                proposal_id=proposal_id,
                reason="Elicitation WYSIWYS message guard fallback to cli-signed",
                known_secrets=eff_secrets,
            )
            return staged_response

        # SEP-2322 (2026-07-28) Round 1: return InputRequiredResult without holding semaphores
        if self._is_modern_input_required_era(ctx):
            eff_ttl = min(
                self.MODERN_ZERO_TIMEOUT_MAX_TTL_SECONDS,
                max(0.05, float(elicit_timeout)),
            )
            before_inv_hash = str(
                staged_response.get("inventory_hash") or rec.before_inventory_hash or ""
            )
            payload_digest = self._input_required_hmac_digest(
                {
                    "proposal_id": proposal_id,
                    "proposal_digest": staged_digest,
                    "before_inventory_hash": before_inv_hash,
                    "target": target,
                }
            )
            minted = self._mint_pending_input_required_state(
                ctx=ctx,
                flow_kind="axis_a_hybrid",
                tool_name=tool_name,
                raw_args=raw_args or {},
                snap=cur_snap,
                ttl_seconds=eff_ttl,
                payload_binding_digest=payload_digest,
                proposal_id=proposal_id,
                proposal_digest=staged_digest,
                before_inventory_hash=before_inv_hash,
                target=target,
                staged_response=deepcopy(staged_response),
            )
            if minted is None:
                self._emit_fallback_audit_nonfatal(
                    tool=tool_name,
                    target=target,
                    proposal_id=proposal_id,
                    reason="Pending multi-round elicitation limit reached; falling back to cli-signed",
                    known_secrets=eff_secrets,
                )
                return staged_response
            entry, token_str = minted
            try:
                self._emit_audit(
                    event_type="elicitation_input_required",
                    tool=tool_name,
                    decision="approval_required",
                    reason="Multi-round SEP-2322 approval elicitation requested (InputRequiredResult)",
                    snap=cur_snap,
                    targets=[target] if target else (),
                    status="input_required",
                    proposal_id=proposal_id,
                    known_secrets=eff_secrets,
                )
            except OSError:
                self._discard_pending_input_required_state(entry.nonce_id)
                self._emit_fallback_audit_nonfatal(
                    tool=tool_name,
                    target=target,
                    proposal_id=proposal_id,
                    reason="Audit log unavailable before InputRequiredResult; falling back to cli-signed",
                    known_secrets=eff_secrets,
                )
                return staged_response
            return self._build_input_required_result(
                request_key=entry.request_key,
                message=message,
                schema=_ProposalElicitationForm,
                request_state=token_str,
            )

        # Step 5: Acquire per-session and global concurrency slots around Form Mode elicitation only
        slots = await self._acquire_elicit_slots(ctx)
        if slots is None:
            self._emit_fallback_audit_nonfatal(
                tool=tool_name,
                target=target,
                proposal_id=proposal_id,
                reason="Concurrent elicitation limit reached; falling back to cli-signed",
                known_secrets=eff_secrets,
            )
            return staged_response

        sess_sem, global_sem = slots
        try:
            elicit_res = await asyncio.wait_for(
                self._send_form_elicitation(
                    ctx=ctx,
                    message=message,
                    schema=_ProposalElicitationForm,
                ),
                timeout=elicit_timeout,
            )
        except Exception as exc:  # noqa: BLE001
            self._emit_fallback_audit_nonfatal(
                tool=tool_name,
                target=target,
                proposal_id=proposal_id,
                reason=(
                    f"Elicitation timed out or failed ({type(exc).__name__}); "
                    "falling back to cli-signed"
                ),
                known_secrets=eff_secrets,
            )
            return staged_response
        finally:
            global_sem.release()
            sess_sem.release()

        # Step 6: Mutually exclusive tri-state decision handling (slot already released)
        elicit_action = getattr(elicit_res, "action", None)
        elicit_data = getattr(elicit_res, "data", None)
        validated_form = (
            self._validate_accepted_elicitation_data(elicit_data)
            if elicit_action == "accept"
            else None
        )
        staged_before_hash = (
            staged_response.get("inventory_hash") or rec.before_inventory_hash
        )
        return await self._apply_hybrid_elicitation_decision(
            tool_name=tool_name,
            target=target,
            proposal_id=proposal_id,
            staged_digest=staged_digest,
            staged_before_hash=staged_before_hash,
            staged_response=staged_response,
            eff_secrets=eff_secrets,
            elicit_action=elicit_action,
            elicit_data=elicit_data,
            validated_form=validated_form,
        )

    def _collect_axis_a_secret_targets(
        self,
        snap: InventorySnapshot,
        *,
        tool_name: str,
        target: str,
        is_folder: bool,
        source_node: str,
    ) -> list[str]:
        """Collect target/source/descendant node IDs for unconditional Round 2 secret scrubbing."""
        targets: list[str] = []
        if tool_name in ("update_node", "delete_node") and not is_folder and target:
            targets.append(target)
        elif tool_name == "clone_node" and source_node:
            targets.append(source_node)
        elif (
            tool_name == "delete_node"
            and is_folder
            and target
            and snap.config is not None
        ):
            with _mutation_lock_for(snap.config), contextlib.suppress(Exception):
                if callable(
                    getattr(snap.config, "_explode_unique_unlocked", None)
                ) and callable(getattr(snap.config, "_getallnodes_unlocked", None)):
                    uniques = snap.config._explode_unique_unlocked(target)
                    t_folder = (
                        str(uniques.get("folder") or "")
                        if isinstance(uniques, dict)
                        else ""
                    )
                    t_sub = (
                        str(uniques.get("subfolder") or "")
                        if isinstance(uniques, dict)
                        else ""
                    )
                    cfg_dict = getattr(snap.config, "config", None)
                    case_sens = (
                        bool(cfg_dict.get("case", False))
                        if isinstance(cfg_dict, dict)
                        else False
                    )
                    t_f_cmp = t_folder if case_sens else t_folder.lower()
                    t_s_cmp = t_sub if case_sens else t_sub.lower()
                    if t_folder:
                        for nid in snap.config._getallnodes_unlocked():
                            nu = snap.config._explode_unique_unlocked(nid)
                            if not isinstance(nu, dict):
                                continue
                            n_f = str(nu.get("folder") or "")
                            n_s = str(nu.get("subfolder") or "")
                            if (n_f if case_sens else n_f.lower()) != t_f_cmp:
                                continue
                            if t_sub and (n_s if case_sens else n_s.lower()) != t_s_cmp:
                                continue
                            targets.append(str(nid))
        return targets

    async def _resume_hybrid_elicitation_round2(
        self,
        *,
        ctx: Any,
        tool_name: str,
        target: str,
        payload: dict[str, Any] | None = None,
        is_folder: bool = False,
        source_node: str = "",
        raw_args: Mapping[str, Any] | None = None,
    ) -> dict[str, Any]:
        """Resume an Axis A hybrid inventory proposal on SEP-2322 Round 2 without re-staging."""
        cur_snap = self.reloader.current_snapshot
        args_dict = dict(raw_args) if isinstance(raw_args, Mapping) else {}
        eff_secrets = set(self._collect_arg_secret_strings(args_dict))
        eff_secrets.update(
            self._collect_proposal_known_secrets(
                cur_snap,
                action=tool_name,
                target=target,
                payload=payload,
                is_folder=is_folder,
                source_node=source_node,
                raw_args=args_dict,
            )
        )
        axis_a_targets = self._collect_axis_a_secret_targets(
            cur_snap,
            tool_name=tool_name,
            target=target,
            is_folder=is_folder,
            source_node=source_node,
        )
        eff_secrets.update(
            self._collect_round2_audit_secrets(cur_snap, axis_a_targets, args_dict)
        )

        entry, popped_entry, status_code, err_reason = (
            self._consume_pending_input_required_state(
                ctx=ctx,
                expected_flow_kind="axis_a_hybrid",
                tool_name=tool_name,
                raw_args=args_dict,
                snap=cur_snap,
            )
        )
        if entry is None:
            audit_ev = {
                "tamper": "elicitation_tamper",
                "replay": "elicitation_replay",
                "expired": "elicitation_expired",
            }[status_code]
            clean_err = self._format_crud_error(
                err_reason or "Invalid elicitation request_state",
                known_secrets=eff_secrets,
            )
            pop_pid = popped_entry.proposal_id if popped_entry is not None else None
            self._safe_audit_nonfatal(
                event_type=audit_ev,
                tool=tool_name,
                decision="denied",
                reason=clean_err,
                snap=cur_snap,
                targets=[target] if target else (),
                status="denied",
                proposal_id=pop_pid,
                known_secrets=eff_secrets,
            )
            extra_fail: dict[str, Any] = {
                "committed": False,
                "action": tool_name,
                "target": target,
                "error": clean_err,
            }
            if pop_pid is not None:
                extra_fail["proposal_id"] = pop_pid
            return self._crud_envelope(status="denied", snap=cur_snap, extra=extra_fail)

        # Authoritative proposal reload & pending/expiry/digest fail-closed verification
        rec: Any = None
        load_failed = False
        if self.proposal_store is None:
            load_failed = True
        else:
            try:
                rec = await asyncio.to_thread(
                    self.proposal_store.get_proposal, entry.proposal_id
                )
            except (ProposalError, OSError):
                load_failed = True

        digest_ok = (
            rec is not None
            and isinstance(getattr(rec, "proposal_digest", None), str)
            and hmac.compare_digest(rec.proposal_digest, entry.proposal_digest)
        )
        is_pending = (
            rec is not None
            and getattr(rec, "status", None) == ProposalStatus.PENDING.value
        )
        not_expired = rec is not None and float(rec.expires_epoch) > time.time()
        if load_failed or rec is None or not is_pending or not not_expired or not digest_ok:
            is_exp = rec is not None and (
                getattr(rec, "status", None) == ProposalStatus.EXPIRED.value
                or float(rec.expires_epoch) <= time.time()
            )
            ev_type = "elicitation_expired" if is_exp else "elicitation_tamper"
            fail_msg = (
                "Proposal expired or is no longer pending before Round 2 completion"
                if is_exp
                else "Proposal state or proposal_digest verification failed on Round 2"
            )
            self._safe_audit_nonfatal(
                event_type=ev_type,
                tool=tool_name,
                decision="denied",
                reason=fail_msg,
                snap=cur_snap,
                targets=[target] if target else (),
                status="denied",
                proposal_id=entry.proposal_id,
                known_secrets=eff_secrets,
            )
            return self._crud_envelope(
                status="denied",
                snap=cur_snap,
                extra={
                    "committed": False,
                    "proposal_id": entry.proposal_id,
                    "action": tool_name,
                    "target": target,
                    "error": fail_msg,
                },
            )

        elicit_res, resp_status, resp_err = self._extract_round2_elicit_result(
            ctx, entry.request_key
        )
        if resp_status == "malformed":
            clean_resp_err = self._format_crud_error(
                resp_err or "Malformed Round 2 input_responses",
                known_secrets=eff_secrets,
            )
            self._safe_audit_nonfatal(
                event_type="elicitation_tamper",
                tool=tool_name,
                decision="denied",
                reason=clean_resp_err,
                snap=cur_snap,
                targets=[target] if target else (),
                status="denied",
                proposal_id=entry.proposal_id,
                known_secrets=eff_secrets,
            )
            return self._crud_envelope(
                status="denied",
                snap=cur_snap,
                extra={
                    "committed": False,
                    "proposal_id": entry.proposal_id,
                    "action": tool_name,
                    "target": target,
                    "error": clean_resp_err,
                },
            )

        elicit_action = getattr(elicit_res, "action", None)
        elicit_data = getattr(elicit_res, "data", None)
        validated_form = (
            self._validate_accepted_elicitation_data(elicit_data)
            if elicit_action == "accept" and resp_status == "ok"
            else None
        )
        staged_response = (
            deepcopy(entry.staged_response)
            if isinstance(entry.staged_response, dict)
            else self._crud_envelope(
                status="approval_required",
                snap=cur_snap,
                extra={
                    "committed": False,
                    "proposal_id": entry.proposal_id,
                    "proposal_status": ProposalStatus.PENDING.value,
                    "action": tool_name,
                    "target": target,
                },
            )
        )
        return await self._apply_hybrid_elicitation_decision(
            tool_name=tool_name,
            target=target,
            proposal_id=entry.proposal_id,
            staged_digest=entry.proposal_digest,
            staged_before_hash=entry.before_inventory_hash,
            staged_response=staged_response,
            eff_secrets=eff_secrets,
            elicit_action=elicit_action,
            elicit_data=elicit_data,
            validated_form=validated_form,
        )

    async def _apply_hybrid_elicitation_decision(
        self,
        *,
        tool_name: str,
        target: str,
        proposal_id: str,
        staged_digest: str,
        staged_before_hash: str,
        staged_response: dict[str, Any],
        eff_secrets: set[str],
        elicit_action: Any,
        elicit_data: Any,
        validated_form: _ProposalElicitationForm | None,
    ) -> dict[str, Any]:
        """Shared tri-state commit/reject/fallback handler for Axis A hybrid elicitation."""

        # Case A: Accept with strictly validated form data (allows binary empty {} / {"reason": ""})
        if elicit_action == "accept" and validated_form is not None:
            clean_reason = self._sanitize_operator_reason(
                validated_form.reason,
                default="Approved via MCP elicitation",
                known_secrets=eff_secrets,
            )

            async def _commit_and_converge() -> dict[str, Any]:
                snap_live = self.reloader.current_snapshot
                cfg_live = snap_live.config
                conf_path = (
                    os.path.abspath(cfg_live.file)
                    if cfg_live is not None
                    and isinstance(getattr(cfg_live, "file", None), str)
                    and cfg_live.file
                    else ""
                )
                if not conf_path:
                    return self._crud_envelope(
                        status="error",
                        snap=snap_live,
                        extra={
                            "committed": False,
                            "proposal_id": proposal_id,
                            "action": tool_name,
                            "target": target,
                            "decided_by": "mcp-elicitation",
                            "error_type": "ProposalValidationError",
                            "error": "No file-backed inventory config available for proposal commit.",
                        },
                    )
                executor = self._make_proposal_executor(
                    snap_live, decided_by="mcp-elicitation"
                )
                committed: bool | str = False
                exec_res: dict[str, Any] | None = None
                caught_exc: Exception | None = None
                reload_warning: str | None = None
                try:
                    exec_res = await asyncio.to_thread(
                        executor.approve_proposal,
                        proposal_id,
                        reason=clean_reason,
                        decided_by="mcp-elicitation",
                        expected_proposal_digest=staged_digest,
                    )
                    if isinstance(exec_res, dict) and exec_res.get("status") == "success":
                        committed = True
                    elif isinstance(exec_res, dict):
                        raw_committed = exec_res.get("committed", False)
                        committed = (
                            raw_committed
                            if raw_committed in (True, False, "unknown")
                            else "unknown"
                        )
                    else:
                        committed = "unknown"
                except Exception as exc:  # noqa: BLE001
                    caught_exc = exc
                    disk_hash = self._probe_disk_inventory_hash(conf_path)
                    if (
                        disk_hash is not None
                        and isinstance(staged_before_hash, str)
                        and staged_before_hash
                        and hmac.compare_digest(disk_hash, staged_before_hash)
                    ):
                        committed = False
                    else:
                        committed = "unknown"
                finally:
                    if committed is not False:
                        try:
                            await asyncio.to_thread(
                                self.reloader.reload_inventory, force=True
                            )
                        except Exception as r_exc:  # noqa: BLE001
                            reload_warning = self._format_crud_error(
                                r_exc, known_secrets=eff_secrets
                            )
                            logger.warning(
                                "Post-commit inventory reload failed after hybrid approval (%s): %s",
                                proposal_id,
                                reload_warning,
                            )

                post_snap = self.reloader.current_snapshot
                if (
                    caught_exc is None
                    and isinstance(exec_res, dict)
                    and exec_res.get("status") == "success"
                ):
                    ok_extra: dict[str, Any] = {
                        "committed": True,
                        "proposal_id": exec_res.get("proposal_id", proposal_id),
                        "proposal_status": exec_res.get("proposal_status", "approved"),
                        "action": exec_res.get("action", tool_name),
                        "target": exec_res.get("target", target),
                        "before_inventory_hash": exec_res.get(
                            "before_inventory_hash", staged_before_hash
                        ),
                        "applied_inventory_hash": exec_res.get(
                            "applied_inventory_hash", post_snap.inventory_hash
                        ),
                        "backup_path": exec_res.get("backup_path"),
                        "decided_at": exec_res.get("decided_at"),
                        "decided_by": "mcp-elicitation",
                        "decision_reason": self._format_crud_error(
                            str(exec_res.get("decision_reason") or clean_reason),
                            known_secrets=eff_secrets,
                        ),
                        "policy_changed_since_proposal": bool(
                            exec_res.get("policy_changed_since_proposal", False)
                        ),
                        "warnings": [
                            self._format_crud_error(str(w), known_secrets=eff_secrets)
                            for w in (staged_response.get("warnings") or ())
                        ],
                        "secret_fields_changed": list(
                            staged_response.get("secret_fields_changed") or ()
                        ),
                    }
                    if reload_warning:
                        ok_extra["reload_warning"] = reload_warning
                    return self._crud_envelope(
                        status="success", snap=post_snap, extra=ok_extra
                    )

                if caught_exc is None and isinstance(exec_res, dict):
                    err_extra: dict[str, Any] = {}
                    for k in _ELICITATION_SAFE_ERROR_KEYS:
                        if k in exec_res and exec_res[k] is not None:
                            err_extra[k] = exec_res[k]
                    err_extra["committed"] = committed
                    err_extra.setdefault("proposal_id", proposal_id)
                    err_extra.setdefault("action", tool_name)
                    err_extra.setdefault("target", target)
                    err_extra["decided_by"] = "mcp-elicitation"
                    err_extra["error_type"] = str(
                        exec_res.get("error_type")
                        or (
                            "AuditLogError"
                            if "audit_error" in exec_res
                            else "ProposalExecutionError"
                        )
                    )
                    err_extra["error"] = self._format_crud_error(
                        str(exec_res.get("error") or "Proposal approval failed."),
                        known_secrets=eff_secrets,
                    )
                    if exec_res.get("audit_error") is not None:
                        err_extra["audit_error"] = self._format_crud_error(
                            str(exec_res["audit_error"]),
                            known_secrets=eff_secrets,
                        )
                    if reload_warning:
                        err_extra["reload_warning"] = reload_warning
                    elif "reload_warning" in err_extra:
                        err_extra["reload_warning"] = self._format_crud_error(
                            str(err_extra["reload_warning"]),
                            known_secrets=eff_secrets,
                        )
                    return self._crud_envelope(
                        status="error", snap=post_snap, extra=err_extra
                    )

                assert caught_exc is not None
                err_msg = self._format_crud_error(caught_exc, known_secrets=eff_secrets)
                exc_extra: dict[str, Any] = {
                    "committed": committed,
                    "proposal_id": proposal_id,
                    "action": tool_name,
                    "target": target,
                    "decided_by": "mcp-elicitation",
                    "error_type": type(caught_exc).__name__,
                    "error": err_msg,
                }
                if isinstance(staged_before_hash, str) and staged_before_hash:
                    exc_extra["before_inventory_hash"] = staged_before_hash
                if committed is not False and post_snap.inventory_hash:
                    exc_extra["inventory_hash"] = post_snap.inventory_hash
                if reload_warning:
                    exc_extra["reload_warning"] = reload_warning
                if not isinstance(caught_exc, ProposalError):
                    self._safe_audit_nonfatal(
                        event_type="proposal_approve",
                        tool=tool_name,
                        decision="error",
                        reason=err_msg,
                        snap=post_snap,
                        targets=[target],
                        status="error",
                        proposal_id=proposal_id,
                        decided_by="mcp-elicitation",
                        known_secrets=eff_secrets,
                    )
                return self._crud_envelope(
                    status="error", snap=post_snap, extra=exc_extra
                )

            return await self._spawn_shielded_task(
                _commit_and_converge(),
                tool=tool_name,
                target=target,
                proposal_id=proposal_id,
                known_secrets=eff_secrets,
            )

        # Case B: Protocol-native decline permanently rejects (binary clients may send None/{})
        elif elicit_action == "decline":
            raw_decline_reason: Any = None
            if isinstance(elicit_data, dict):
                cand_reason = elicit_data.get("reason")
                if type(cand_reason) is str:
                    raw_decline_reason = cand_reason[:500]
            elif elicit_data is not None:
                cand_reason = getattr(elicit_data, "reason", None)
                if type(cand_reason) is str:
                    raw_decline_reason = cand_reason[:500]
            clean_reason = self._sanitize_operator_reason(
                raw_decline_reason,
                default="Rejected via MCP elicitation",
                known_secrets=eff_secrets,
            )

            async def _reject_and_converge() -> dict[str, Any]:
                snap_live = self.reloader.current_snapshot
                cfg_live = snap_live.config
                conf_path = (
                    os.path.abspath(cfg_live.file)
                    if cfg_live is not None
                    and isinstance(getattr(cfg_live, "file", None), str)
                    and cfg_live.file
                    else ""
                )
                if not conf_path:
                    return self._crud_envelope(
                        status="error",
                        snap=snap_live,
                        extra={
                            "committed": False,
                            "rejection_recorded": False,
                            "proposal_id": proposal_id,
                            "action": tool_name,
                            "target": target,
                            "decided_by": "mcp-elicitation",
                            "error_type": "ProposalValidationError",
                            "error": "No file-backed inventory config available for proposal rejection.",
                        },
                    )
                executor = self._make_proposal_executor(
                    snap_live, decided_by="mcp-elicitation"
                )
                try:
                    exec_res = await asyncio.to_thread(
                        executor.reject_proposal,
                        proposal_id,
                        reason=clean_reason,
                        decided_by="mcp-elicitation",
                    )
                except (ProposalError, OSError) as exc:
                    return self._crud_envelope(
                        status="error",
                        snap=self.reloader.current_snapshot,
                        extra={
                            "committed": False,
                            "rejection_recorded": False,
                            "proposal_id": proposal_id,
                            "action": tool_name,
                            "target": target,
                            "decided_by": "mcp-elicitation",
                            "error_type": type(exc).__name__,
                            "error": self._format_crud_error(
                                exc, known_secrets=eff_secrets
                            ),
                        },
                    )
                except Exception as exc:  # noqa: BLE001
                    err_msg = self._format_crud_error(exc, known_secrets=eff_secrets)
                    cur_snap = self.reloader.current_snapshot
                    self._safe_audit_nonfatal(
                        event_type="proposal_reject",
                        tool=tool_name,
                        decision="error",
                        reason=err_msg,
                        snap=cur_snap,
                        targets=[target],
                        status="error",
                        proposal_id=proposal_id,
                        decided_by="mcp-elicitation",
                        known_secrets=eff_secrets,
                    )
                    return self._crud_envelope(
                        status="error",
                        snap=cur_snap,
                        extra={
                            "committed": False,
                            "rejection_recorded": "unknown",
                            "proposal_id": proposal_id,
                            "action": tool_name,
                            "target": target,
                            "decided_by": "mcp-elicitation",
                            "error_type": type(exc).__name__,
                            "error": err_msg,
                        },
                    )

                cur_snap = self.reloader.current_snapshot
                if isinstance(exec_res, dict) and exec_res.get("status") == "success":
                    return self._crud_envelope(
                        status="rejected",
                        snap=cur_snap,
                        extra={
                            "committed": False,
                            "proposal_id": exec_res.get("proposal_id", proposal_id),
                            "proposal_status": exec_res.get(
                                "proposal_status", "rejected"
                            ),
                            "action": exec_res.get("action", tool_name),
                            "target": exec_res.get("target", target),
                            "decided_at": exec_res.get("decided_at"),
                            "decided_by": "mcp-elicitation",
                            "decision_reason": self._format_crud_error(
                                str(exec_res.get("decision_reason") or clean_reason),
                                known_secrets=eff_secrets,
                            ),
                        },
                    )

                err_extra: dict[str, Any] = {}
                if isinstance(exec_res, dict):
                    for k in _ELICITATION_SAFE_ERROR_KEYS:
                        if k in exec_res and exec_res[k] is not None:
                            err_extra[k] = exec_res[k]
                err_extra["committed"] = False
                rec_ok = (
                    isinstance(exec_res, dict)
                    and exec_res.get("proposal_status") == "rejected"
                )
                err_extra["rejection_recorded"] = True if rec_ok else "unknown"
                err_extra.setdefault("proposal_id", proposal_id)
                err_extra.setdefault("action", tool_name)
                err_extra.setdefault("target", target)
                err_extra["decided_by"] = "mcp-elicitation"
                err_extra["error_type"] = (
                    str(exec_res.get("error_type"))
                    if isinstance(exec_res, dict) and exec_res.get("error_type")
                    else (
                        "AuditLogError"
                        if isinstance(exec_res, dict) and "audit_error" in exec_res
                        else "ProposalRejectionError"
                    )
                )
                err_extra["error"] = self._format_crud_error(
                    str(exec_res.get("error"))
                    if isinstance(exec_res, dict) and exec_res.get("error")
                    else "Proposal rejection failed.",
                    known_secrets=eff_secrets,
                )
                if isinstance(exec_res, dict) and exec_res.get("audit_error") is not None:
                    err_extra["audit_error"] = self._format_crud_error(
                        str(exec_res["audit_error"]),
                        known_secrets=eff_secrets,
                    )
                return self._crud_envelope(status="error", snap=cur_snap, extra=err_extra)

            return await self._spawn_shielded_task(
                _reject_and_converge(),
                tool=tool_name,
                target=target,
                proposal_id=proposal_id,
                known_secrets=eff_secrets,
            )

        # Case C: Fail-closed pending fallback (cancel, unknown action, invalid accepted data)
        else:
            action_repr = (
                repr(elicit_action[:64])
                if isinstance(elicit_action, str)
                else repr(type(elicit_action).__name__ if elicit_action is not None else None)
            )
            self._emit_fallback_audit_nonfatal(
                tool=tool_name,
                target=target,
                proposal_id=proposal_id,
                reason=(
                    f"Elicitation unresolved (action={action_repr}, "
                    f"data_valid={validated_form is not None}); left pending for cli-signed"
                ),
                known_secrets=eff_secrets,
            )
            return staged_response

    def _build_approval_proposal(
        self,
        *,
        snap: InventorySnapshot,
        action: str,
        target: str,
        raw_canonical_mutation: dict[str, Any],
        credential_redirection_warning: bool = False,
        os_family_change_warning: bool = False,
        os_family_change_detail: str = "",
        extra_fields: dict[str, Any] | None = None,
        known_secrets: Iterable[str] = (),
    ) -> dict[str, Any]:
        if self.proposal_store is None:
            return self._crud_envelope(
                status="error",
                snap=snap,
                extra={"error": "Proposal store is unavailable."},
            )
        if not str(snap.inventory_hash or "").startswith("file:sha256:"):
            return self._crud_envelope(
                status="error",
                snap=snap,
                extra={
                    "error": (
                        "Durable proposals require a file-backed inventory config "
                        "(mem: inventory cannot be bound to CAS approval)."
                    )
                },
            )
        if self.policy_engine.config.audit_fail_closed:
            try:
                self.audit_logger.verify_writable()
            except OSError as exc:
                return self._crud_envelope(
                    status="error",
                    snap=snap,
                    extra={
                        "error": f"Audit log unavailable (fail-closed): {sanitize_log_message(str(exc))}"
                    },
                )

        try:
            osk_bytes: bytes | None = None
            before_osk_hash: str | None = None
            osk_path = getattr(snap.config, "key", None) if snap.config is not None else None
            if isinstance(osk_path, str) and osk_path and os.path.lexists(osk_path):
                fp_osk, osk_bytes = _read_trusted_file_bytes(osk_path)
                before_osk_hash = f"sha256:{fp_osk.sha256_hex}"

            v2_active = bool(
                snap.config is not None
                and not hasattr(snap.config, "assert_called")
                and callable(getattr(snap.config, "_is_v2_security_active", None))
                and snap.config._is_v2_security_active()
            )
            store = getattr(snap.config, "secret_store", None) if v2_active else None
            before_keyset_public_id = store.keyset_public_id if store is not None else None
            before_active_kid = store.active_kid if store is not None else None

            working_raw_mutation = deepcopy(raw_canonical_mutation)
            eff_owner_scope: str | None = None
            if v2_active:
                if action == "add_node" and not bool(working_raw_mutation.get("is_folder", False)):
                    assigned_uid = working_raw_mutation.get("assigned_crypto_uid")
                    if not isinstance(assigned_uid, str) or not assigned_uid.strip():
                        data_sec = working_raw_mutation.get("data")
                        existing_uid = data_sec.get("unique_id") if isinstance(data_sec, dict) else None
                        assigned_uid = (
                            existing_uid.strip()
                            if isinstance(existing_uid, str) and existing_uid.strip()
                            else generate_node_unique_id()
                        )
                    working_raw_mutation["assigned_crypto_uid"] = assigned_uid
                    if isinstance(working_raw_mutation.get("data"), dict):
                        working_raw_mutation["data"].pop("unique_id", None)
                    eff_owner_scope = f"node:{assigned_uid}"
                elif action == "update_node" and snap.config is not None:
                    with _mutation_lock_for(snap.config):
                        existing = (
                            snap.config.getitem_unlocked(target, extract=False)
                            if callable(getattr(snap.config, "getitem_unlocked", None))
                            else snap.config.getitem(target, extract=False)
                        )
                    existing_uid = existing.get("unique_id") if isinstance(existing, dict) else None
                    if isinstance(existing_uid, str) and existing_uid.strip():
                        eff_owner_scope = f"node:{existing_uid.strip()}"

            mutation_fingerprint = compute_mutation_fingerprint(
                self._proposal_hmac_key,
                {"action": action, "target": target, "mutation": working_raw_mutation},
            )

            encrypted_mutation = deepcopy(working_raw_mutation)
            if action == "add_node" and isinstance(encrypted_mutation.get("data"), dict):
                encrypted_mutation["data"] = encrypt_payload_plaintext_secrets_with_key_bytes(
                    encrypted_mutation["data"],
                    osk_bytes,
                    store=store,
                    owner_scope=eff_owner_scope,
                )
            elif action == "update_node" and isinstance(encrypted_mutation.get("updates"), dict):
                encrypted_mutation["updates"] = encrypt_payload_plaintext_secrets_with_key_bytes(
                    encrypted_mutation["updates"],
                    osk_bytes,
                    store=store,
                    owner_scope=eff_owner_scope,
                )

            initial_status = ProposalStatus.PENDING.value
            if (
                v2_active
                and store is not None
                and not store.is_unlocked()
                and action == "clone_node"
                and bool(working_raw_mutation.get("copy_secrets", True))
            ):
                initial_status = ProposalStatus.PENDING_UNLOCK.value

            enforce_ctx = getattr(snap.services, "enforce_context", True)
            sim = build_simulated_proposal_diff(
                snap.config,
                action,
                target,
                encrypted_mutation,
                enforce_context=enforce_ctx,
            )

            secret_fields_changed = list(sim.get("secret_fields_changed", ()))
            warnings: list[str] = []
            if credential_redirection_warning:
                warnings.append(
                    "Credential redirection detected: endpoint or identity modified on node "
                    "with stored credentials or @profile secret binding."
                )
            if os_family_change_warning:
                warnings.append(
                    os_family_change_detail
                    or f"Cross-plane OS family change detected on '{target}'."
                )
            if secret_fields_changed:
                warnings.append(
                    f"Credentials modified/cleared on fields: {', '.join(secret_fields_changed)}"
                )

            extra_meta: dict[str, Any] = {
                "secret_fields_changed": secret_fields_changed,
                "credential_redirection_warning": bool(credential_redirection_warning),
                "os_family_change_warning": bool(os_family_change_warning),
                "server_policy_snapshot": self.policy_engine.config.semantic_policy_dict(),
            }
            if extra_fields:
                extra_meta.update(extra_fields)

            rec = self.proposal_store.create_proposal(
                action=action,
                target=target,
                before_inventory_hash=snap.inventory_hash,
                before_osk_hash=before_osk_hash,
                before_keyset_public_id=before_keyset_public_id,
                before_active_kid=before_active_kid,
                initial_status=initial_status,
                version=2 if v2_active else 1,
                policy_hash=self.policy_engine.policy_hash,
                semantic_policy_hash=self.policy_engine.config.semantic_proposal_policy_hash(),
                enforce_context=enforce_ctx,
                mutation_fingerprint=mutation_fingerprint,
                mutation=encrypted_mutation,
                diff=str(sim["diff"]),
                warnings=warnings,
                extra_meta=extra_meta,
            )
        except (
            ProposalError,
            FileNotFoundError,
            OSError,
            ValueError,
            TypeError,
            SanitizedAuthError,
            InvalidConfigurationError,
            NodeNotFoundError,
            KeybagLockedError,
            AADOwnerMismatchError,
            SecretKeyMismatchError,
        ) as exc:
            err_extra: dict[str, Any] = {
                "error": self._format_crud_error(exc, known_secrets=known_secrets),
            }
            if isinstance(exc, KeybagLockedError):
                err_extra["error_code"] = "VAULT_LOCKED"
                err_extra["error_type"] = type(exc).__name__
            elif isinstance(exc, ProposalError):
                err_extra["error_type"] = type(exc).__name__
            return self._crud_envelope(status="error", snap=snap, extra=err_extra)

        eff_status = rec.effective_status or rec.status
        extra: dict[str, Any] = {
            "committed": False,
            "proposal_id": rec.proposal_id,
            "proposal_digest": rec.proposal_digest,
            "proposal_status": eff_status,
            "expires_at": rec.expires_at,
            "ttl_seconds": rec.ttl_seconds,
            "deduplicated": bool(rec.deduplicated),
            "action": action,
            "target": target,
            "diff": rec.diff,
            "diff_sha256": rec.diff_sha256,
            "warnings": list(rec.warnings),
            "secret_fields_changed": secret_fields_changed,
            "requires_phase3_cli_approval": True,
            "requires_offline_cli_approval": True,
            "approval_command": f"connpy ai --mcp proposals approve {rec.proposal_id}",
            "proposal_version": int(rec.version),
            "before_keyset_public_id": rec.before_keyset_public_id,
            "state_digest": rec.state_digest,
        }
        if credential_redirection_warning:
            extra["credential_redirection_warning"] = True
        if os_family_change_warning:
            extra["os_family_change_warning"] = True
        if extra_fields:
            extra.update(extra_fields)

        try:
            self._emit_audit(
                event_type="inventory",
                tool=action,
                decision="approval_required",
                reason=f"Approval proposal {rec.proposal_id} generated for {action} '{target}'",
                snap=snap,
                targets=[target],
                status="approval_required",
                proposal_id=rec.proposal_id,
                known_secrets=known_secrets,
            )
        except OSError as exc:
            if self.policy_engine.config.audit_fail_closed:
                return self._crud_envelope(
                    status="error",
                    snap=snap,
                    extra={
                        "error": f"Audit logging failed (fail-closed): {sanitize_log_message(str(exc))}"
                    },
                )

        return self._crud_envelope(status="approval_required", snap=snap, extra=extra)

    def _execute_cow_inventory_write(
        self,
        *,
        snap: InventorySnapshot,
        tool_name: str,
        target: str,
        reason_ok: str,
        mutator_fn,
        known_secrets: set[str] | tuple[str, ...] = (),
    ) -> dict[str, Any]:
        pol = self.policy_engine.config
        if pol.audit_fail_closed:
            try:
                self.audit_logger.verify_writable()
            except OSError as exc:
                return self._crud_envelope(
                    status="error",
                    snap=snap,
                    extra={
                        "error": f"Audit log unavailable (fail-closed): {sanitize_log_message(str(exc))}"
                    },
                )

        # In-memory / mocked config fallback (non-file-backed)
        if not self.reloader._is_file_backed(snap):
            denied_exc: _CrudPolicyDeniedError | None = None
            new_snap = snap
            out_meta: dict[str, Any] = {}
            try:
                with _mutation_lock_for(snap.config):
                    out_meta = mutator_fn(snap.config, is_cow=False)
                with self._inv_hash_lock:
                    self._inv_hash_cache = None
                mem_hash, mem_src = self._compute_memory_inventory_hash(snap.config)
                new_snap = InventorySnapshot(
                    config=snap.config,
                    services=snap.services,
                    inventory_hash=mem_hash,
                    inventory_hash_source=mem_src,
                    loaded_at=datetime.datetime.now(_UTC).strftime("%Y-%m-%dT%H:%M:%SZ"),
                    revision=snap.revision + 1,
                    stale=False,
                    last_reload_error=None,
                    vault_state=getattr(snap, "vault_state", "legacy_v1"),
                )
                new_snap = self.reloader.publish_in_memory_snapshot(new_snap)
            except _CrudPolicyDeniedError as exc:
                denied_exc = exc
            except (
                ValueError,
                TypeError,
                SanitizedAuthError,
                NodeNotFoundError,
                NodeAlreadyExistsError,
                InvalidConfigurationError,
                ConnpyError,
                OSError,
            ) as exc:
                return self._crud_envelope(
                    status="error",
                    snap=snap,
                    extra={"error": self._format_crud_error(exc, known_secrets=known_secrets)},
                )
            except Exception as exc:  # noqa: BLE001
                return self._crud_envelope(
                    status="error",
                    snap=snap,
                    extra={"error": self._format_crud_error(exc, known_secrets=known_secrets)},
                )

            if denied_exc is not None:
                self._safe_audit_nonfatal(
                    event_type="inventory",
                    tool=tool_name,
                    decision="denied",
                    reason=denied_exc.reason,
                    snap=snap,
                    targets=denied_exc.targets or [target],
                    status="denied",
                    known_secrets=known_secrets,
                )
                return self._crud_envelope(
                    status="denied",
                    snap=snap,
                    extra={"error": denied_exc.reason},
                )

            try:
                self._emit_audit(
                    event_type="inventory",
                    tool=tool_name,
                    decision="allowed",
                    reason=reason_ok,
                    snap=new_snap,
                    targets=[target],
                    status="success",
                    known_secrets=known_secrets,
                )
            except OSError as exc:
                if pol.audit_fail_closed:
                    return self._crud_envelope(
                        status="error",
                        snap=new_snap,
                        extra={
                            "committed": True,
                            "audit_error": sanitize_log_message(str(exc)),
                            "error": f"Audit logging failed (fail-closed): {sanitize_log_message(str(exc))}",
                        },
                    )
            return self._crud_envelope(
                status="success",
                snap=new_snap,
                extra=out_meta if isinstance(out_meta, dict) else {},
            )

        # File-backed CoW write inside reloader._lock -> backup -> CAS -> publish -> post-hooks outside lock
        conf_path = os.path.abspath(snap.config.file)
        if not self.reloader._lock.acquire(timeout=30.0):
            return self._crud_envelope(
                status="error",
                snap=snap,
                extra={"error": "Inventory mutation lock busy (timeout)"},
            )

        working_cfg = None
        new_snap = snap
        out_meta = {}
        denied_exc = None
        err_envelope: dict[str, Any] | None = None
        try:
            if os.path.islink(conf_path):
                raise OSError(f"Refusing symlink config file in readwrite mode: {conf_path}")

            fp_conf, raw_bytes = _read_trusted_file_bytes(conf_path)
            osk_path = snap.config.key
            osk_bytes: bytes | None = None
            if osk_path and os.path.exists(osk_path):
                _, osk_bytes = _read_trusted_file_bytes(osk_path)

            working_cfg = configfile.load_validated_snapshot(
                conf_path,
                raw_bytes=raw_bytes,
                key_path=osk_path,
                key_bytes=osk_bytes,
                shared_config=getattr(snap.config, "_shared_config", None),
                anchor_path=getattr(snap.config, "anchor_path", None),
            )
            src_store = getattr(snap.config, "secret_store", None)
            wk_store = getattr(working_cfg, "secret_store", None)
            if (
                src_store is not None
                and wk_store is not None
                and src_store is not wk_store
                and not hasattr(snap.config, "assert_called")
            ):
                wk_store.copy_session_unlock_from(src_store)
            out_meta = mutator_fn(
                working_cfg,
                is_cow=True,
                expected_fingerprint=fp_conf.as_cas_tuple(),
                raw_bytes=raw_bytes,
                conf_path=conf_path,
            )
            new_snap = self.reloader.publish_after_local_mutation(
                working_cfg,
                conf_path=conf_path,
                prev_snap=self.reloader.current_snapshot,
            )
        except _CrudPolicyDeniedError as exc:
            denied_exc = exc
        except ConcurrentModificationError as exc:
            err_extra: dict[str, Any] = {
                "error": self._format_crud_error(exc, known_secrets=known_secrets),
            }
            if isinstance(exc, KeybagLockedError):
                err_extra["error_code"] = "VAULT_LOCKED"
                err_extra["error_type"] = type(exc).__name__
            err_envelope = self._crud_envelope(
                status="error",
                snap=snap,
                extra=err_extra,
            )
        except (
            FileNotFoundError,
            OSError,
            ValueError,
            TypeError,
            SanitizedAuthError,
            NodeNotFoundError,
            NodeAlreadyExistsError,
            InvalidConfigurationError,
            ConnpyError,
        ) as exc:
            err_extra: dict[str, Any] = {
                "error": self._format_crud_error(exc, known_secrets=known_secrets),
            }
            if isinstance(exc, KeybagLockedError):
                err_extra["error_code"] = "VAULT_LOCKED"
                err_extra["error_type"] = type(exc).__name__
            err_envelope = self._crud_envelope(
                status="error",
                snap=snap,
                extra=err_extra,
            )
        except Exception as exc:  # noqa: BLE001
            err_extra: dict[str, Any] = {
                "error": self._format_crud_error(exc, known_secrets=known_secrets),
            }
            if isinstance(exc, KeybagLockedError):
                err_extra["error_code"] = "VAULT_LOCKED"
                err_extra["error_type"] = type(exc).__name__
            err_envelope = self._crud_envelope(
                status="error",
                snap=snap,
                extra=err_extra,
            )
        finally:
            self.reloader._lock.release()

        if denied_exc is not None:
            self._safe_audit_nonfatal(
                event_type="inventory",
                tool=tool_name,
                decision="denied",
                reason=denied_exc.reason,
                snap=snap,
                targets=denied_exc.targets or [target],
                status="denied",
                known_secrets=known_secrets,
            )
            return self._crud_envelope(
                status="denied",
                snap=snap,
                extra={"error": denied_exc.reason},
            )
        if err_envelope is not None:
            return err_envelope

        # Run @MethodHook post-hooks strictly OUTSIDE reloader._lock!
        if working_cfg is not None:
            with contextlib.suppress(Exception):
                working_cfg._run_saveconfig_post_hooks(conf_path, 0)

        try:
            self._emit_audit(
                event_type="inventory",
                tool=tool_name,
                decision="allowed",
                reason=reason_ok,
                snap=new_snap,
                targets=[target],
                status="success",
                known_secrets=known_secrets,
            )
        except OSError as exc:
            if pol.audit_fail_closed:
                return self._crud_envelope(
                    status="error",
                    snap=new_snap,
                    extra={
                        "committed": True,
                        "audit_error": sanitize_log_message(str(exc)),
                        "error": f"Audit logging failed (fail-closed): {sanitize_log_message(str(exc))}",
                    },
                )

        return self._crud_envelope(
            status="success",
            snap=new_snap,
            extra=out_meta if isinstance(out_meta, dict) else {},
        )

    def add_node(
        self,
        unique_id: str,
        data: dict[str, Any] | None = None,
        is_folder: bool = False,
        host: str | None = None,
        port: StrictInt | StrictStr | None = None,
        protocol: str | None = None,
        user: str | None = None,
        password: str | list[str] | None = None,
        jumphost: str | None = None,
        options: str | None = None,
        logs: str | None = None,
        tags: dict[str, Any] | str | None = None,
        fallback: Any = None,
    ) -> dict[str, Any]:
        """Add a new node or folder to the inventory under Axis A policy."""
        snap = self._ensure_fresh_inventory()
        pol = self.policy_engine.config
        if pol.inventory_mode == "readonly":
            msg = "Permission denied: inventory_mode is 'readonly'."
            self._safe_audit_nonfatal(
                event_type="inventory",
                tool="add_node",
                decision="denied",
                reason=msg,
                snap=snap,
                targets=[unique_id],
                status="denied",
            )
            return self._crud_envelope(status="denied", snap=snap, extra={"error": msg})

        if not snap.services or not hasattr(snap.services, "nodes"):
            return self._crud_envelope(
                status="error", snap=snap, extra={"error": "Node service unavailable."}
            )
        if getattr(snap.services, "mode", "local") == "remote":
            return self._crud_envelope(
                status="error",
                snap=snap,
                extra={"error": "Inventory mutations and proposals require local inventory mode"},
            )

        try:
            node_data = self._merge_mcp_node_fields(
                data,
                payload_label="data",
                host=host,
                port=port,
                protocol=protocol,
                user=user,
                password=password,
                jumphost=jumphost,
                options=options,
                logs=logs,
                tags=tags,
                fallback=fallback,
            )
            node_data = self._validate_and_normalize_node_payload(node_data)
            if is_folder and node_data:
                return self._crud_envelope(
                    status="error",
                    snap=snap,
                    extra={
                        "error": "Folder creation (is_folder=True) does not accept node fields."
                    },
                )
            if not is_folder:
                validate_mcp_node_fields(node_data)
        except (ValueError, TypeError, SanitizedAuthError) as exc:
            return self._crud_envelope(
                status="error", snap=snap, extra={"error": self._format_crud_error(exc)}
            )

        cfg_dict = getattr(snap.config, "config", None)
        case_sens = bool(cfg_dict.get("case", False)) if isinstance(cfg_dict, dict) else False
        ok_wf, wf_err = self.policy_engine.check_write_folder_allowed(
            unique_id, is_folder=is_folder, case_sensitive=case_sens
        )
        if not ok_wf:
            self._safe_audit_nonfatal(
                event_type="inventory",
                tool="add_node",
                decision="denied",
                reason=wf_err,
                snap=snap,
                targets=[unique_id],
                status="denied",
            )
            return self._crud_envelope(status="denied", snap=snap, extra={"error": wf_err})

        with _mutation_lock_for(snap.config):
            profiles_raw = getattr(snap.config, "profiles", None)
            profiles = deepcopy(profiles_raw) if isinstance(profiles_raw, dict) else {}

        cred_warn = False
        if not is_folder:
            try:
                self._enforce_node_protocol_policy_raw(
                    node_data, profiles, targets=[unique_id]
                )
                if pol.has_folder_scope:
                    eff_jh = self._extract_raw_node_jumphost_from_dict(node_data, profiles)
                    if eff_jh and not self._jumphost_chain_is_in_scope(snap.config, eff_jh):
                        raise _CrudPolicyDeniedError(
                            f"Permission denied for target '{unique_id}': jumphost chain crosses outside allowed folder scope",
                            targets=[unique_id],
                        )
            except _CrudPolicyDeniedError as exc:
                self._safe_audit_nonfatal(
                    event_type="inventory",
                    tool="add_node",
                    decision="denied",
                    reason=exc.reason,
                    snap=snap,
                    targets=exc.targets,
                    status="denied",
                )
                return self._crud_envelope(
                    status="denied", snap=snap, extra={"error": exc.reason}
                )

            ok_bind, bind_err = check_profile_endpoint_binding(node_data, profiles)
            if not ok_bind:
                if pol.inventory_mode == "approval":
                    cred_warn = True
                else:
                    msg = (
                        "Credential redirection blocked: binding @profile secrets to an arbitrary "
                        "endpoint requires approval mode"
                    )
                    self._safe_audit_nonfatal(
                        event_type="inventory",
                        tool="add_node",
                        decision="denied",
                        reason=bind_err or msg,
                        snap=snap,
                        targets=[unique_id],
                        status="denied",
                    )
                    return self._crud_envelope(status="denied", snap=snap, extra={"error": msg})

        if pol.inventory_mode == "approval":
            return self._build_approval_proposal(
                snap=snap,
                action="add_node",
                target=unique_id,
                raw_canonical_mutation={
                    "unique_id": unique_id,
                    "is_folder": is_folder,
                    "data": node_data,
                },
                credential_redirection_warning=cred_warn,
                known_secrets=self._collect_proposal_known_secrets(
                    snap,
                    action="add_node",
                    target=unique_id,
                    payload=node_data,
                    is_folder=is_folder,
                ),
            )

        # readwrite mode
        enforce_ctx = getattr(snap.services, "enforce_context", True)

        def _mutator(
            cfg,
            *,
            is_cow: bool,
            expected_fingerprint=None,
            raw_bytes: bytes | None = None,
            conf_path: str | None = None,
        ) -> dict[str, Any]:
            live_cfg_dict = getattr(cfg, "config", None)
            live_case = (
                bool(live_cfg_dict.get("case", False))
                if isinstance(live_cfg_dict, dict)
                else False
            )
            ok_wf_live, wf_err_live = self.policy_engine.check_write_folder_allowed(
                unique_id, is_folder=is_folder, case_sensitive=live_case
            )
            if not ok_wf_live:
                raise _CrudPolicyDeniedError(wf_err_live, targets=[unique_id])

            svc = NodeService(cfg, enforce_context=enforce_ctx)
            # Run policy, secret, validation & structural checks strictly BEFORE backup!
            if not is_folder:
                live_prof_raw = getattr(cfg, "profiles", None)
                live_profiles = live_prof_raw if isinstance(live_prof_raw, dict) else {}
                self._enforce_node_protocol_policy_raw(
                    node_data, live_profiles, targets=[unique_id]
                )
                if pol.has_folder_scope:
                    eff_jh_live = self._extract_raw_node_jumphost_from_dict(
                        node_data, live_profiles
                    )
                    if eff_jh_live and not self._jumphost_chain_is_in_scope(
                        cfg, eff_jh_live
                    ):
                        raise _CrudPolicyDeniedError(
                            f"Permission denied for target '{unique_id}': jumphost chain crosses outside allowed folder scope",
                            targets=[unique_id],
                        )
                ok_bind_live, bind_err_live = check_profile_endpoint_binding(
                    node_data, live_profiles
                )
                if not ok_bind_live:
                    msg_live = (
                        bind_err_live
                        or "Credential redirection blocked: binding @profile secrets to an arbitrary endpoint requires approval mode"
                    )
                    raise _CrudPolicyDeniedError(msg_live, targets=[unique_id])
                work_node_data = deepcopy(node_data)
                if (
                    callable(getattr(cfg, "_is_v2_security_active", None))
                    and not hasattr(cfg, "assert_called")
                    and cfg._is_v2_security_active()
                    and (
                        not isinstance(work_node_data.get("unique_id"), str)
                        or not work_node_data["unique_id"].strip()
                    )
                ):
                    work_node_data["unique_id"] = generate_node_unique_id()
                prepared = self._encrypt_payload_plaintext_secrets(
                    work_node_data,
                    cfg,
                    owner_scope=(
                        f"node:{work_node_data['unique_id']}"
                        if isinstance(work_node_data.get("unique_id"), str)
                        and work_node_data["unique_id"].strip()
                        else None
                    ),
                )
                svc._validate_node_name(unique_id)
                svc._validate_node_payload(prepared)
                svc.validate_parent_folder(unique_id, is_folder=False)
                if svc._id_exists(unique_id, cfg._getallnodes_unlocked(), cfg):
                    raise NodeAlreadyExistsError(f"Node '{unique_id}' already exists.")
                svc._prepare_add_node_payload(cfg, unique_id, prepared)
            else:
                prepared = node_data
                svc.validate_parent_folder(unique_id, is_folder=True)
                if svc._id_exists(unique_id, cfg._getallfolders_unlocked(), cfg):
                    raise NodeAlreadyExistsError(f"Folder '{unique_id}' already exists.")
                uniques = cfg._explode_unique_unlocked(unique_id)
                if not uniques:
                    raise InvalidConfigurationError(f"Invalid folder name '{unique_id}'.")
                if "subfolder" in uniques:
                    svc._resolve_target_container(cfg, uniques["folder"])

            if is_cow and raw_bytes is not None and conf_path is not None:
                _create_mandatory_backup(
                    conf_path,
                    raw_bytes,
                    str(pol.backup_dir),
                    pol.backup_keep,
                )
            svc.add_node(
                unique_id,
                prepared,
                is_folder=is_folder,
                expected_fingerprint=expected_fingerprint,
                _run_post_hooks=False,
            )
            return {
                "message": f"{'Folder' if is_folder else 'Node'} '{unique_id}' created successfully."
            }

        return self._execute_cow_inventory_write(
            snap=snap,
            tool_name="add_node",
            target=unique_id,
            reason_ok=f"Added {'folder' if is_folder else 'node'} '{unique_id}'",
            mutator_fn=_mutator,
            known_secrets=self._collect_proposal_known_secrets(
                snap,
                action="add_node",
                target=unique_id,
                payload=node_data,
                is_folder=is_folder,
            ),
        )

    def update_node(
        self,
        unique_id: str,
        updates: dict[str, Any] | None = None,
        host: str | None = None,
        port: StrictInt | StrictStr | None = None,
        protocol: str | None = None,
        user: str | None = None,
        password: str | list[str] | None = None,
        jumphost: str | None = None,
        options: str | None = None,
        logs: str | None = None,
        tags: dict[str, Any] | str | None = None,
        fallback: Any = None,
    ) -> dict[str, Any]:
        """Update an existing node configuration under Axis A policy."""
        snap = self._ensure_fresh_inventory()
        pol = self.policy_engine.config
        if pol.inventory_mode == "readonly":
            msg = "Permission denied: inventory_mode is 'readonly'."
            self._safe_audit_nonfatal(
                event_type="inventory",
                tool="update_node",
                decision="denied",
                reason=msg,
                snap=snap,
                targets=[unique_id],
                status="denied",
            )
            return self._crud_envelope(status="denied", snap=snap, extra={"error": msg})

        if not snap.services or not hasattr(snap.services, "nodes"):
            return self._crud_envelope(
                status="error", snap=snap, extra={"error": "Node service unavailable."}
            )
        if getattr(snap.services, "mode", "local") == "remote":
            return self._crud_envelope(
                status="error",
                snap=snap,
                extra={"error": "Inventory mutations and proposals require local inventory mode"},
            )

        try:
            node_updates = self._merge_mcp_node_fields(
                updates,
                payload_label="updates",
                host=host,
                port=port,
                protocol=protocol,
                user=user,
                password=password,
                jumphost=jumphost,
                options=options,
                logs=logs,
                tags=tags,
                fallback=fallback,
            )
            node_updates = self._validate_and_normalize_node_payload(node_updates)
            validate_mcp_node_fields(node_updates, partial=True)
        except (ValueError, TypeError, SanitizedAuthError) as exc:
            return self._crud_envelope(
                status="error", snap=snap, extra={"error": self._format_crud_error(exc)}
            )

        cfg_dict = getattr(snap.config, "config", None)
        case_sens = bool(cfg_dict.get("case", False)) if isinstance(cfg_dict, dict) else False
        ok_wf, wf_err = self.policy_engine.check_write_folder_allowed(
            unique_id, is_folder=False, case_sensitive=case_sens
        )
        if not ok_wf:
            self._safe_audit_nonfatal(
                event_type="inventory",
                tool="update_node",
                decision="denied",
                reason=wf_err,
                snap=snap,
                targets=[unique_id],
                status="denied",
            )
            return self._crud_envelope(status="denied", snap=snap, extra={"error": wf_err})

        with _mutation_lock_for(snap.config):
            all_nodes = (
                snap.config._getallnodes_unlocked()
                if callable(getattr(snap.config, "_getallnodes_unlocked", None))
                else snap.config._getallnodes()
            )
            if unique_id not in all_nodes:
                return self._crud_envelope(
                    status="error",
                    snap=snap,
                    extra={"error": f"Node '{unique_id}' not found."},
                )
            existing_raw = (
                snap.config.getitem_unlocked(unique_id, extract=False)
                if callable(getattr(snap.config, "getitem_unlocked", None))
                else snap.config.getitem(unique_id, extract=False)
            )
            profiles_raw = getattr(snap.config, "profiles", None)
            profiles = deepcopy(profiles_raw) if isinstance(profiles_raw, dict) else {}

        try:
            cred_warn, os_retag_changed, os_retag_detail, reason_ok = (
                self._evaluate_update_node_policies(
                    unique_id=unique_id,
                    node_updates=node_updates,
                    existing_raw=existing_raw,
                    profiles=profiles,
                    pol=pol,
                )
            )
            if pol.has_folder_scope:
                cand_jh_raw = deepcopy(existing_raw) if isinstance(existing_raw, dict) else {}
                cand_jh_raw.update(deepcopy(node_updates))
                eff_jh = self._extract_raw_node_jumphost_from_dict(cand_jh_raw, profiles)
                if eff_jh and not self._jumphost_chain_is_in_scope(snap.config, eff_jh):
                    raise _CrudPolicyDeniedError(
                        f"Permission denied for target '{unique_id}': jumphost chain crosses outside allowed folder scope",
                        targets=[unique_id],
                    )
        except _CrudPolicyDeniedError as exc:
            self._safe_audit_nonfatal(
                event_type="inventory",
                tool="update_node",
                decision="denied",
                reason=exc.reason,
                snap=snap,
                targets=exc.targets,
                status="denied",
            )
            return self._crud_envelope(
                status="denied", snap=snap, extra={"error": exc.reason}
            )

        if pol.inventory_mode == "approval":
            return self._build_approval_proposal(
                snap=snap,
                action="update_node",
                target=unique_id,
                raw_canonical_mutation={"unique_id": unique_id, "updates": node_updates},
                credential_redirection_warning=cred_warn,
                os_family_change_warning=os_retag_changed,
                os_family_change_detail=os_retag_detail,
                known_secrets=self._collect_proposal_known_secrets(
                    snap,
                    action="update_node",
                    target=unique_id,
                    payload=node_updates,
                ),
            )

        enforce_ctx = getattr(snap.services, "enforce_context", True)

        def _mutator(
            cfg,
            *,
            is_cow: bool,
            expected_fingerprint=None,
            raw_bytes: bytes | None = None,
            conf_path: str | None = None,
        ) -> dict[str, Any]:
            live_cfg_dict = getattr(cfg, "config", None)
            live_case = (
                bool(live_cfg_dict.get("case", False))
                if isinstance(live_cfg_dict, dict)
                else False
            )
            ok_wf_live, wf_err_live = self.policy_engine.check_write_folder_allowed(
                unique_id, is_folder=False, case_sensitive=live_case
            )
            if not ok_wf_live:
                raise _CrudPolicyDeniedError(wf_err_live, targets=[unique_id])

            svc = NodeService(cfg, enforce_context=enforce_ctx)
            svc._ensure_in_active_context(unique_id, is_folder=False)
            if unique_id not in cfg._getallnodes_unlocked():
                raise NodeNotFoundError(f"Node '{unique_id}' not found.")

            live_existing = cfg.getitem_unlocked(unique_id, extract=False)
            live_prof_raw = getattr(cfg, "profiles", None)
            live_profiles = live_prof_raw if isinstance(live_prof_raw, dict) else {}
            self._evaluate_update_node_policies(
                unique_id=unique_id,
                node_updates=node_updates,
                existing_raw=live_existing,
                profiles=live_profiles,
                pol=pol,
            )
            if pol.has_folder_scope:
                cand_jh_live = (
                    deepcopy(live_existing) if isinstance(live_existing, dict) else {}
                )
                cand_jh_live.update(deepcopy(node_updates))
                eff_jh_live = self._extract_raw_node_jumphost_from_dict(
                    cand_jh_live, live_profiles
                )
                if eff_jh_live and not self._jumphost_chain_is_in_scope(
                    cfg, eff_jh_live
                ):
                    raise _CrudPolicyDeniedError(
                        f"Permission denied for target '{unique_id}': jumphost chain crosses outside allowed folder scope",
                        targets=[unique_id],
                    )

            live_uid = live_existing.get("unique_id") if isinstance(live_existing, dict) else None
            prepared = self._encrypt_payload_plaintext_secrets(
                node_updates,
                cfg,
                owner_scope=(
                    f"node:{live_uid}"
                    if isinstance(live_uid, str) and live_uid.strip()
                    else None
                ),
            )
            live_uniques = cfg._explode_unique_unlocked(unique_id)
            svc._build_update_payload(unique_id, prepared, live_existing, live_uniques)

            if is_cow and raw_bytes is not None and conf_path is not None:
                _create_mandatory_backup(
                    conf_path,
                    raw_bytes,
                    str(pol.backup_dir),
                    pol.backup_keep,
                )
            svc.update_node(
                unique_id,
                prepared,
                expected_fingerprint=expected_fingerprint,
                _run_post_hooks=False,
            )
            return {"message": f"Node '{unique_id}' updated successfully."}

        return self._execute_cow_inventory_write(
            snap=snap,
            tool_name="update_node",
            target=unique_id,
            reason_ok=reason_ok,
            mutator_fn=_mutator,
            known_secrets=self._collect_proposal_known_secrets(
                snap,
                action="update_node",
                target=unique_id,
                payload=node_updates,
            ),
        )

    def clone_node(
        self,
        source_node: str,
        new_unique_id: str,
        host: str = "",
        port: str = "",
        protocol: str = "",
        jumphost: str = "",
        options: str = "",
        logs: str = "",
        tags: dict[str, Any] | str | None = None,
        copy_secrets: bool = True,
    ) -> dict[str, Any]:
        """Secret-blind clone of an existing node under Axis A credential-redirection & protocol rules."""
        snap = self._ensure_fresh_inventory()
        pol = self.policy_engine.config
        if pol.inventory_mode == "readonly":
            msg = "Permission denied: inventory_mode is 'readonly'."
            self._safe_audit_nonfatal(
                event_type="inventory",
                tool="clone_node",
                decision="denied",
                reason=msg,
                snap=snap,
                targets=[source_node, new_unique_id],
                status="denied",
            )
            return self._crud_envelope(status="denied", snap=snap, extra={"error": msg})

        if not snap.services or not hasattr(snap.services, "nodes"):
            return self._crud_envelope(
                status="error", snap=snap, extra={"error": "Node service unavailable."}
            )
        if getattr(snap.services, "mode", "local") == "remote":
            return self._crud_envelope(
                status="error",
                snap=snap,
                extra={"error": "Inventory mutations and proposals require local inventory mode"},
            )

        overrides: dict[str, Any] = {}
        for k, v in (
            ("host", host),
            ("port", port),
            ("protocol", protocol),
            ("jumphost", jumphost),
            ("options", options),
            ("logs", logs),
        ):
            if v not in ("", None):
                overrides[k] = v
        if tags not in ("", None):
            overrides["tags"] = tags

        try:
            overrides = self._validate_and_normalize_node_payload(overrides)
            validate_mcp_node_fields(overrides, partial=True)
        except (ValueError, TypeError, SanitizedAuthError) as exc:
            return self._crud_envelope(
                status="error", snap=snap, extra={"error": self._format_crud_error(exc)}
            )

        cfg_dict = getattr(snap.config, "config", None)
        case_sens = bool(cfg_dict.get("case", False)) if isinstance(cfg_dict, dict) else False
        ok_wf, wf_err = self.policy_engine.check_write_folder_allowed(
            new_unique_id, is_folder=False, case_sensitive=case_sens
        )
        if not ok_wf:
            self._safe_audit_nonfatal(
                event_type="inventory",
                tool="clone_node",
                decision="denied",
                reason=wf_err,
                snap=snap,
                targets=[source_node, new_unique_id],
                status="denied",
            )
            return self._crud_envelope(status="denied", snap=snap, extra={"error": wf_err})

        # Step A: Check explicit non-empty protocol override BEFORE checking source_node existence.
        if overrides.get("protocol") not in ("", None):
            with _mutation_lock_for(snap.config):
                step_a_prof_raw = getattr(snap.config, "profiles", None)
                step_a_profiles = (
                    deepcopy(step_a_prof_raw) if isinstance(step_a_prof_raw, dict) else {}
                )
            try:
                self._enforce_node_protocol_policy_raw(
                    {"protocol": overrides["protocol"]},
                    step_a_profiles,
                    targets=[source_node, new_unique_id],
                )
            except _CrudPolicyDeniedError as exc:
                self._safe_audit_nonfatal(
                    event_type="inventory",
                    tool="clone_node",
                    decision="denied",
                    reason=exc.reason,
                    snap=snap,
                    targets=exc.targets,
                    status="denied",
                )
                return self._crud_envelope(
                    status="denied", snap=snap, extra={"error": exc.reason}
                )

        with _mutation_lock_for(snap.config):
            if pol.has_folder_scope and not self._is_node_in_scope(
                source_node, snap=snap
            ):
                return self._crud_envelope(
                    status="error",
                    snap=snap,
                    extra={"error": f"Source node '{source_node}' not found."},
                )
            all_nodes = (
                snap.config._getallnodes_unlocked()
                if callable(getattr(snap.config, "_getallnodes_unlocked", None))
                else snap.config._getallnodes()
            )
            if source_node not in all_nodes:
                return self._crud_envelope(
                    status="error",
                    snap=snap,
                    extra={"error": f"Source node '{source_node}' not found."},
                )
            if (
                new_unique_id in all_nodes
                if case_sens
                else any(str(n).lower() == new_unique_id.lower() for n in all_nodes)
            ):
                return self._crud_envelope(
                    status="error",
                    snap=snap,
                    extra={"error": f"Destination node '{new_unique_id}' already exists."},
                )
            source_raw = (
                snap.config.getitem_unlocked(source_node, extract=False)
                if callable(getattr(snap.config, "getitem_unlocked", None))
                else snap.config.getitem(source_node, extract=False)
            )
            profiles_raw = getattr(snap.config, "profiles", None)
            profiles = deepcopy(profiles_raw) if isinstance(profiles_raw, dict) else {}

        # Step B: Effective cloned protocol BEFORE credential-redirection and OS-retag checks.
        try:
            (
                had_secrets,
                cred_warn,
                os_retag_changed,
                os_retag_detail,
                orig_tags,
                merged_tags,
            ) = self._evaluate_clone_node_policies(
                source_node=source_node,
                new_unique_id=new_unique_id,
                source_raw=source_raw,
                overrides=overrides,
                profiles=profiles,
                copy_secrets=bool(copy_secrets),
                pol=pol,
            )
            if pol.has_folder_scope:
                cand_clone_raw = (
                    deepcopy(source_raw) if isinstance(source_raw, dict) else {}
                )
                cand_clone_raw.update(deepcopy(overrides))
                eff_jh = self._extract_raw_node_jumphost_from_dict(
                    cand_clone_raw, profiles
                )
                if eff_jh and not self._jumphost_chain_is_in_scope(snap.config, eff_jh):
                    raise _CrudPolicyDeniedError(
                        f"Permission denied for target '{new_unique_id}': jumphost chain crosses outside allowed folder scope",
                        targets=[source_node, new_unique_id],
                    )
        except _CrudPolicyDeniedError as exc:
            self._safe_audit_nonfatal(
                event_type="inventory",
                tool="clone_node",
                decision="denied",
                reason=exc.reason,
                snap=snap,
                targets=exc.targets,
                status="denied",
            )
            return self._crud_envelope(
                status="denied", snap=snap, extra={"error": exc.reason}
            )
        except (ValueError, TypeError, InvalidConfigurationError) as exc:
            return self._crud_envelope(
                status="error",
                snap=snap,
                extra={"error": self._format_crud_error(exc)},
            )

        if pol.inventory_mode == "approval":
            if not copy_secrets:
                clone_meta = {"secrets_copied": False, "secrets_stripped": had_secrets}
                if (
                    isinstance(orig_tags, str)
                    and orig_tags.startswith("@")
                    and isinstance(merged_tags, dict)
                ):
                    clone_meta["secrets_stripped"] = True
            else:
                clone_meta = {"secrets_copied": had_secrets, "secrets_stripped": False}

            return self._build_approval_proposal(
                snap=snap,
                action="clone_node",
                target=new_unique_id,
                raw_canonical_mutation={
                    "source_node": source_node,
                    "new_unique_id": new_unique_id,
                    "overrides": overrides,
                    "copy_secrets": bool(copy_secrets),
                },
                credential_redirection_warning=cred_warn,
                os_family_change_warning=os_retag_changed,
                os_family_change_detail=os_retag_detail,
                extra_fields=clone_meta,
                known_secrets=self._collect_proposal_known_secrets(
                    snap,
                    action="clone_node",
                    target=new_unique_id,
                    payload=overrides,
                    source_node=source_node,
                ),
            )

        enforce_ctx = getattr(snap.services, "enforce_context", True)

        def _mutator(
            cfg,
            *,
            is_cow: bool,
            expected_fingerprint=None,
            raw_bytes: bytes | None = None,
            conf_path: str | None = None,
        ) -> dict[str, Any]:
            live_cfg_dict = getattr(cfg, "config", None)
            live_case = (
                bool(live_cfg_dict.get("case", False))
                if isinstance(live_cfg_dict, dict)
                else False
            )
            ok_wf_live, wf_err_live = self.policy_engine.check_write_folder_allowed(
                new_unique_id, is_folder=False, case_sensitive=live_case
            )
            if not ok_wf_live:
                raise _CrudPolicyDeniedError(
                    wf_err_live, targets=[source_node, new_unique_id]
                )

            svc = NodeService(cfg, enforce_context=enforce_ctx)
            if pol.has_folder_scope and not self.policy_engine.is_in_folder_scope(
                source_node, is_folder=False, case_sensitive=live_case
            ):
                raise NodeNotFoundError(f"Source node '{source_node}' not found.")
            svc._ensure_in_active_context(
                source_node, is_folder=False, not_found_msg=f"Source node '{source_node}' not found."
            )
            svc._validate_node_name(new_unique_id)
            svc.validate_parent_folder(new_unique_id, is_folder=False)
            live_all_nodes = cfg._getallnodes_unlocked()
            if source_node not in live_all_nodes:
                raise NodeNotFoundError(f"Source node '{source_node}' not found.")
            if svc._id_exists(new_unique_id, live_all_nodes, cfg):
                raise NodeAlreadyExistsError(
                    f"Destination node '{new_unique_id}' already exists."
                )

            live_source_raw = cfg.getitem_unlocked(source_node, extract=False)
            live_prof_raw = getattr(cfg, "profiles", None)
            live_profiles = live_prof_raw if isinstance(live_prof_raw, dict) else {}
            self._evaluate_clone_node_policies(
                source_node=source_node,
                new_unique_id=new_unique_id,
                source_raw=live_source_raw,
                overrides=overrides,
                profiles=live_profiles,
                copy_secrets=bool(copy_secrets),
                pol=pol,
            )
            if pol.has_folder_scope:
                cand_clone_live = (
                    deepcopy(live_source_raw)
                    if isinstance(live_source_raw, dict)
                    else {}
                )
                cand_clone_live.update(deepcopy(overrides))
                eff_jh_live = self._extract_raw_node_jumphost_from_dict(
                    cand_clone_live, live_profiles
                )
                if eff_jh_live and not self._jumphost_chain_is_in_scope(
                    cfg, eff_jh_live
                ):
                    raise _CrudPolicyDeniedError(
                        f"Permission denied for target '{new_unique_id}': jumphost chain crosses outside allowed folder scope",
                        targets=[source_node, new_unique_id],
                    )

            live_new_uniques = cfg._explode_unique_unlocked(new_unique_id)
            if not live_new_uniques or not live_new_uniques.get("id"):
                raise InvalidConfigurationError(
                    f"Invalid destination format '{new_unique_id}'."
                )
            svc._resolve_target_container(
                cfg,
                live_new_uniques.get("folder", ""),
                live_new_uniques.get("subfolder", ""),
            )

            if is_cow and raw_bytes is not None and conf_path is not None:
                _create_mandatory_backup(
                    conf_path,
                    raw_bytes,
                    str(pol.backup_dir),
                    pol.backup_keep,
                )
            meta = svc.clone_node(
                source_node,
                new_unique_id,
                overrides=overrides,
                copy_secrets=bool(copy_secrets),
                expected_fingerprint=expected_fingerprint,
                _run_post_hooks=False,
            )
            return {
                "message": f"Node '{source_node}' cloned to '{new_unique_id}' successfully.",
                **meta,
            }

        return self._execute_cow_inventory_write(
            snap=snap,
            tool_name="clone_node",
            target=new_unique_id,
            reason_ok=f"Cloned '{source_node}' to '{new_unique_id}' (copy_secrets={bool(copy_secrets)})",
            mutator_fn=_mutator,
            known_secrets=self._collect_proposal_known_secrets(
                snap,
                action="clone_node",
                target=new_unique_id,
                payload=overrides,
                source_node=source_node,
            ),
        )

    def delete_node(self, unique_id: str, is_folder: bool = False) -> dict:
        """Delete a node or folder from the inventory under Axis A policy."""
        snap = self._ensure_fresh_inventory()
        pol = self.policy_engine.config
        if pol.inventory_mode == "readonly":
            msg = "Permission denied: inventory_mode is 'readonly'."
            self._safe_audit_nonfatal(
                event_type="inventory",
                tool="delete_node",
                decision="denied",
                reason=msg,
                snap=snap,
                targets=[unique_id],
                status="denied",
            )
            return self._crud_envelope(status="denied", snap=snap, extra={"error": msg})

        if not pol.allow_inventory_delete:
            msg = "Permission denied: allow_inventory_delete is False."
            self._safe_audit_nonfatal(
                event_type="inventory",
                tool="delete_node",
                decision="denied",
                reason=msg,
                snap=snap,
                targets=[unique_id],
                status="denied",
            )
            return self._crud_envelope(status="denied", snap=snap, extra={"error": msg})

        if not snap.services or not hasattr(snap.services, "nodes"):
            return self._crud_envelope(
                status="error", snap=snap, extra={"error": "Node service unavailable."}
            )
        if getattr(snap.services, "mode", "local") == "remote":
            return self._crud_envelope(
                status="error",
                snap=snap,
                extra={"error": "Inventory mutations and proposals require local inventory mode"},
            )

        cfg_dict = getattr(snap.config, "config", None)
        case_sens = bool(cfg_dict.get("case", False)) if isinstance(cfg_dict, dict) else False
        ok_wf, wf_err = self.policy_engine.check_write_folder_allowed(
            unique_id, is_folder=is_folder, case_sensitive=case_sens
        )
        if not ok_wf:
            self._safe_audit_nonfatal(
                event_type="inventory",
                tool="delete_node",
                decision="denied",
                reason=wf_err,
                snap=snap,
                targets=[unique_id],
                status="denied",
            )
            return self._crud_envelope(status="denied", snap=snap, extra={"error": wf_err})

        if pol.inventory_mode == "approval":
            return self._build_approval_proposal(
                snap=snap,
                action="delete_node",
                target=unique_id,
                raw_canonical_mutation={"unique_id": unique_id, "is_folder": is_folder},
                known_secrets=self._collect_proposal_known_secrets(
                    snap,
                    action="delete_node",
                    target=unique_id,
                    is_folder=is_folder,
                ),
            )

        enforce_ctx = getattr(snap.services, "enforce_context", True)

        def _mutator(
            cfg,
            *,
            is_cow: bool,
            expected_fingerprint=None,
            raw_bytes: bytes | None = None,
            conf_path: str | None = None,
        ) -> dict[str, Any]:
            live_cfg_dict = getattr(cfg, "config", None)
            live_case = (
                bool(live_cfg_dict.get("case", False))
                if isinstance(live_cfg_dict, dict)
                else False
            )
            ok_wf_live, wf_err_live = self.policy_engine.check_write_folder_allowed(
                unique_id, is_folder=is_folder, case_sensitive=live_case
            )
            if not ok_wf_live:
                raise _CrudPolicyDeniedError(wf_err_live, targets=[unique_id])
            svc = NodeService(cfg, enforce_context=enforce_ctx)
            svc._ensure_in_active_context(unique_id, is_folder=is_folder)
            if is_folder and unique_id not in cfg._getallfolders_unlocked():
                raise NodeNotFoundError(f"Folder '{unique_id}' not found.")
            if not is_folder and unique_id not in cfg._getallnodes_unlocked():
                raise NodeNotFoundError(f"Node '{unique_id}' not found.")
            if is_cow and raw_bytes is not None and conf_path is not None:
                _create_mandatory_backup(
                    conf_path,
                    raw_bytes,
                    str(pol.backup_dir),
                    pol.backup_keep,
                )
            svc.delete_node(
                unique_id,
                is_folder=is_folder,
                expected_fingerprint=expected_fingerprint,
                _run_post_hooks=False,
            )
            return {
                "message": f"{'Folder' if is_folder else 'Node'} '{unique_id}' deleted successfully."
            }

        return self._execute_cow_inventory_write(
            snap=snap,
            tool_name="delete_node",
            target=unique_id,
            reason_ok=f"Deleted {'folder' if is_folder else 'node'} '{unique_id}'",
            mutator_fn=_mutator,
            known_secrets=self._collect_proposal_known_secrets(
                snap,
                action="delete_node",
                target=unique_id,
                is_folder=is_folder,
            ),
        )

    # -------------------------------------------------------------------------
    # Server Execution and Async Helper
    # -------------------------------------------------------------------------

    @staticmethod
    def _collect_arg_secret_strings(arguments: dict[str, Any] | None) -> set[str]:
        """Collect sensitive leaf strings from raw tool arguments for error redaction."""
        if not isinstance(arguments, dict):
            return set()
        out: set[str] = set()

        def _walk(val: Any, *, sensitive: bool) -> None:
            if isinstance(val, dict):
                for k, v in val.items():
                    ks = str(k).strip().lower()
                    _walk(
                        v,
                        sensitive=sensitive
                        or ks in ("password", "fallback", "_fallback")
                        or is_sensitive_key(str(k)),
                    )
            elif isinstance(val, (list, tuple)):
                for item in val:
                    _walk(item, sensitive=sensitive)
            elif sensitive and isinstance(val, str) and len(val) >= 4:
                out.add(val)

        _walk(arguments, sensitive=False)
        return out

    @staticmethod
    def _normalize_call_tool_result(raw: Any) -> Any:
        """Normalize raw `FastMCP`/`MCPServer.call_tool` outputs into a dual-SDK `CallToolResult`."""
        if (
            InputRequiredResult is not None and isinstance(raw, InputRequiredResult)
        ) or getattr(raw, "result_type", None) == "input_required":
            return raw
        if all(
            hasattr(raw, attr)
            for attr in (
                "content",
                "is_error",
                "isError",
                "structured_content",
                "structuredContent",
            )
        ):
            return raw

        try:
            import mcp.types as mcp_types
        except ImportError:
            mcp_types = None  # type: ignore[assignment]

        def _make_text_block(text: str) -> Any:
            text_content_cls = (
                getattr(mcp_types, "TextContent", None) if mcp_types is not None else None
            )
            if callable(text_content_cls):
                try:
                    return text_content_cls(type="text", text=text)
                except (TypeError, ValueError):
                    pass
            return SimpleNamespace(type="text", text=text)

        if hasattr(raw, "content"):
            raw_content = getattr(raw, "content", ())
            if isinstance(raw_content, Iterable) and not isinstance(
                raw_content, (str, bytes, bytearray, Mapping)
            ):
                unstructured = list(raw_content)
            elif raw_content is not None:
                unstructured = [raw_content]
            else:
                unstructured = []
            raw_is_err = getattr(raw, "is_error", None)
            if raw_is_err is None:
                raw_is_err = getattr(raw, "isError", False)
            is_err = bool(raw_is_err)
            maybe_structured_raw = getattr(raw, "structured_content", None)
            if maybe_structured_raw is None:
                maybe_structured_raw = getattr(raw, "structuredContent", None)
            maybe_structured = (
                dict(maybe_structured_raw)
                if isinstance(maybe_structured_raw, Mapping)
                else None
            )
            meta_val = getattr(raw, "meta", None)
            if meta_val is None:
                meta_val = getattr(raw, "_meta", None)
        elif (
            isinstance(raw, tuple)
            and len(raw) == 2
            and isinstance(raw[0], Sequence)
            and not isinstance(raw[0], (str, bytes, bytearray))
            and (raw[1] is None or isinstance(raw[1], Mapping))
        ):
            unstructured = list(raw[0])
            maybe_structured = dict(raw[1]) if isinstance(raw[1], Mapping) else None
            is_err = False
            meta_val = None
        elif isinstance(raw, Mapping):
            maybe_structured = dict(raw)
            unstructured = [_make_text_block(json.dumps(maybe_structured, indent=2))]
            is_err = False
            meta_val = None
        elif isinstance(raw, Iterable) and not isinstance(raw, (str, bytes, bytearray)):
            unstructured = list(raw)
            maybe_structured = None
            is_err = False
            meta_val = None
        else:
            unstructured = [_make_text_block(str(raw))]
            maybe_structured = None
            is_err = False
            meta_val = None

        base_cls = (
            getattr(mcp_types, "CallToolResult", None) if mcp_types is not None else None
        )
        if (
            BaseModel is not object
            and isinstance(base_cls, type)
            and issubclass(base_cls, BaseModel)
        ):
            compat_cls = _get_compat_call_tool_result_cls(base_cls)
            fields = getattr(base_cls, "model_fields", None) or {}
            init_kw: dict[str, Any] = {"content": unstructured}
            if "is_error" in fields:
                init_kw["is_error"] = is_err
            elif "isError" in fields:
                init_kw["isError"] = is_err
            else:
                init_kw["isError"] = is_err

            extra_is_error_pending = "is_error" not in fields and "isError" not in fields
            extra_structured_pending = False
            if maybe_structured is not None:
                if "structured_content" in fields:
                    init_kw["structured_content"] = maybe_structured
                elif "structuredContent" in fields:
                    init_kw["structuredContent"] = maybe_structured
                else:
                    init_kw["structuredContent"] = maybe_structured
                    extra_structured_pending = True

            if meta_val is not None:
                if "_meta" in fields:
                    init_kw["_meta"] = meta_val
                elif "meta" in fields:
                    meta_field = fields["meta"]
                    meta_alias = getattr(meta_field, "alias", None)
                    meta_key = (
                        meta_alias
                        if isinstance(meta_alias, str) and meta_alias
                        else "meta"
                    )
                    init_kw[meta_key] = meta_val

            try:
                res = compat_cls(**init_kw)
            except (TypeError, ValueError):
                if extra_structured_pending or extra_is_error_pending:
                    retry_kw = {
                        k: v
                        for k, v in init_kw.items()
                        if not (extra_structured_pending and k == "structuredContent")
                        and not (extra_is_error_pending and k == "isError")
                    }
                    try:
                        res = compat_cls(**retry_kw)
                    except (TypeError, ValueError):
                        return _FallbackCallToolResult(
                            content=unstructured,
                            is_error=is_err,
                            structured_content=maybe_structured,
                            meta=meta_val,
                        )
                else:
                    return _FallbackCallToolResult(
                        content=unstructured,
                        is_error=is_err,
                        structured_content=maybe_structured,
                        meta=meta_val,
                    )

            if extra_structured_pending and res.structuredContent is None:
                try:
                    object.__setattr__(
                        res, "_compat_structured_content", maybe_structured
                    )
                except (AttributeError, TypeError):
                    return _FallbackCallToolResult(
                        content=unstructured,
                        is_error=is_err,
                        structured_content=maybe_structured,
                        meta=meta_val,
                    )
            if extra_is_error_pending and res.isError != is_err:
                try:
                    object.__setattr__(res, "_compat_is_error", is_err)
                except (AttributeError, TypeError):
                    return _FallbackCallToolResult(
                        content=unstructured,
                        is_error=is_err,
                        structured_content=maybe_structured,
                        meta=meta_val,
                    )
            return res

        return _FallbackCallToolResult(
            content=unstructured,
            is_error=is_err,
            structured_content=maybe_structured,
            meta=meta_val,
        )

    async def call_tool(
        self,
        name: str,
        arguments: dict | None = None,
        context: Any = None,
    ) -> Any:
        """Call an MCP tool asynchronously via the underlying MCP server."""
        if not self.server:
            raise RuntimeError("MCP SDK is not initialized.")
        try:
            if context is None:
                raw_res = await self.server.call_tool(name, arguments or {})
            else:
                raw_res = await self.server.call_tool(name, arguments or {}, context)
        except Exception as exc:
            if ToolError is not None and isinstance(exc, ToolError):
                arg_secrets = self._collect_arg_secret_strings(arguments)
                raw_msg = str(exc)
                scrubbed = self._CRUD_KV_SECRET_RE.sub(self._scrub_crud_kv_match, raw_msg)
                scrubbed = self._CRUD_RSA_BLOB_RE.sub("[REDACTED_RSA_BLOB]", scrubbed)
                scrubbed, _ = redact_output(
                    scrubbed, known_secrets=arg_secrets, enabled=True
                )
                if scrubbed != raw_msg:
                    raise ToolError(scrubbed) from None
            raise
        return self._normalize_call_tool_result(raw_res)

    def run(self, transport: str = "stdio", host: str = "127.0.0.1", port: int = 8000, **kwargs):
        """Run the MCP server using stdio, sse, or streamable-http transport."""
        if getattr(self, "_dry_run", False):
            raise RuntimeError("Cannot call run() on a dry-run ConnpyMCPServer instance")
        if not self.server:
            raise RuntimeError("MCP server cannot start: 'mcp' package is not installed.")

        prev_active = os.environ.get("CONNPY_MCP_SERVER_ACTIVE")
        os.environ["CONNPY_MCP_SERVER_ACTIVE"] = "1"
        try:
            if transport == "stdio":
                orig_stdout = printer.get_original_stdout()
                for handler in logging.root.handlers:
                    if hasattr(handler, "stream") and handler.stream in (sys.stdout, orig_stdout):
                        handler.stream = sys.stderr
                logging.basicConfig(stream=sys.stderr, level=logging.INFO)

                printer.set_thread_stream(sys.stderr)
                try:
                    with printer.redirect_stdout_to_stderr():
                        return self.server.run(transport="stdio", **kwargs)
                finally:
                    printer.set_thread_stream(None)

            if transport in ("sse", "streamable-http", "http"):
                effective_transport = (
                    "streamable-http" if transport in ("streamable-http", "http") else "sse"
                )
                settings = getattr(self.server, "settings", None)
                if settings is not None:
                    for attr, val in (("host", host), ("port", port)):
                        if hasattr(settings, attr):
                            setattr(settings, attr, val)
                        else:
                            with contextlib.suppress(AttributeError, ValueError, TypeError):
                                object.__setattr__(settings, attr, val)
                try:
                    return self.server.run(
                        transport=effective_transport, host=host, port=port, **kwargs
                    )
                except TypeError:
                    return self.server.run(transport=effective_transport, **kwargs)

            msg = (
                f"Unknown transport: {transport}. "
                "Supported transports: 'stdio', 'sse', 'streamable-http'"
            )
            raise ValueError(msg)
        finally:
            self.close()
            if prev_active is None:
                os.environ.pop("CONNPY_MCP_SERVER_ACTIVE", None)
            else:
                os.environ["CONNPY_MCP_SERVER_ACTIVE"] = prev_active
