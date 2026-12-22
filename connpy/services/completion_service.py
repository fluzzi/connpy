"""Backend & Core Completion Engine (pure stdlib + connpy domain modules, zero grpc imports)."""

from __future__ import annotations

import atexit
import datetime
import errno
import hashlib
import json
import logging
import math
import os
import re
import sqlite3
import stat
import threading
import time
import uuid
from collections import deque
from collections.abc import Callable, Iterable
from contextlib import suppress
from typing import Any, ClassVar

from ..auth_token_store import _is_mock_obj
from ..mcp_core.policy import (
    CommandTier,
    classify_command,
    normalize_os_alias,
    normalize_os_raw,
    resolve_os_family,
)
from ..mcp_core.redactor import collect_node_known_secrets, redact_output
from ..secret_store import (
    COMMAND_HISTORY_DB_FILENAME,
    COMMAND_HISTORY_JOURNAL_FILENAME,
    COMMAND_HISTORY_SHM_FILENAME,
    COMMAND_HISTORY_WAL_FILENAME,
)
from ..utils import (
    ALT_SCREEN_CSI_RE,
    KEEPALIVE_BLOCKED_TAIL_RE,
    TRAILING_INCOMPLETE_ALT_RE,
    clean_cisco_scrolling,
)
from .exceptions import InvalidConfigurationError
from .node_service import NodeService, _resolve_tags_profile_chain

_UTC = datetime.timezone.utc  # noqa: UP017
_LOGGER = logging.getLogger(__name__)

COMPLETION_SYNC_FILENAME = "completion_sync.json"
COMPLETION_SYNC_SCHEMA_VERSION = 1
SERVER_VERSION = "6.6"

MAX_NODE_SCOPE_HISTORY = 500
MAX_USER_HISTORY = 5000
MAX_INGEST_EVENTS = 1024
INGEST_EVENT_TTL_MS = 7 * 86_400 * 1000
MAX_RECORD_BATCH_SIZE = 100

MAX_SNIPPETS = 500
MAX_SNIPPETS_JSON_BYTES = 192 * 1024
MAX_COMPLETION_SYNC_BYTES = 256 * 1024
SYNC_CAP_PER_NODE_SCOPE = 25
SYNC_CAP_PER_OS_FAMILY = 40
SYNC_CAP_TOTAL_HISTORY = 250

MAX_USE_COUNT = 1_000_000_000
MAX_TIMESTAMP_PAST_SKEW_MS = 365 * 86_400 * 1000
MAX_TIMESTAMP_FUTURE_SKEW_MS = 5 * 60 * 1000
MAX_EPOCH_MS_CEILING = 9_999_999_999_999

DEFAULT_BOOTSTRAP_MAX_CANDIDATES = 250
HARD_CAP_BOOTSTRAP_MAX_CANDIDATES = 500
DEFAULT_SUGGEST_LIMIT = 15
HARD_CAP_SUGGEST_LIMIT = 50
DEFAULT_LIST_HISTORY_LIMIT = 50
HARD_CAP_LIST_HISTORY_LIMIT = 500

DEFAULT_DRAIN_TIMEOUT_SECONDS = 0.25
PENDING_ENTER_TTL_SECONDS = 5.0
_MAX_PENDING_BATCHES = 256
_WORKER_DRAIN_CHUNK = 32
_DEFAULT_PROMPT_REGEX = r">$|#$|\$$|>.$|#.$|\$.$"
_DEFAULT_FALLBACK_PROMPT_RE = re.compile(r"\$[ \t]|#[ \t]|>[ \t]|\$|#|>")

_CTRL_CHAR_RE = re.compile(r"[\x00-\x1f\x7f]")
_DESC_CTRL_CHAR_RE = re.compile(r"[\x00-\x08\x0b-\x1f\x7f]")
_PROTOCOL_RE = re.compile(r"\A[A-Za-z0-9_.-]{0,64}\Z")
_SNIPPET_ID_RE = re.compile(r"\A[A-Za-z0-9_.-]{1,64}\Z")
_CLIENT_EVENT_ID_RE = re.compile(r"\A[\x21-\x7e]{1,128}\Z")
_SHA256_HEX_RE = re.compile(r"\A[0-9a-f]{64}\Z")
_TEMPLATE_VAR_RE = re.compile(r"\{[A-Za-z0-9_.-]+\}")
_COMPOUND_SPLIT_RE = re.compile(r"(?:&&|\|\||[;&|])+")
_TRAILING_UNESCAPED_DOLLAR_RE = re.compile(r"(?<!\\)\$")
_OSC_RE = re.compile(r"\x1b\][^\x07\x1b]*(?:\x07|\x1b\\)")
_ANSI_SCROLL_HINT_RE = re.compile(
    r"(\x08|\x1b\[[0-?]*[ -/]*[@-~]|\x1b[ -/]+[0-~]|\x1b[0-Z\\^_\x60a-~]|\x1b\[[0-?]*[ -/]*\Z|\x1b[ -/]*\Z|\r)"
)
_TRAILING_WS_BEFORE_SGR_RE = re.compile(
    r"([ \t])(?:\x08|\x1b\[1?D)?(?:\x1b\[[0-?]*[ -/]*[mhl]|\x1b[ -/]+[0-~]|\x1b[0-Z\\^_\x60a-~])*(?:\x1b\[[0-?]*[ -/]*|\x1b[ -/]*)?\Z"
)
_TRAILING_CURSOR_LEFT_RE = re.compile(r"(?:\x08|\x7f|\x1b\[\d*D)\Z")
_CR_OR_CHA_RESET_RE = re.compile(r"\r(?=.)|\x1b\[\d*G")
_MAX_WRAPPED_SEGMENTS = 16
_MAX_WRAPPED_CHARS = 4096
_CANONICAL_OS_FAMILIES: frozenset[str] = frozenset({
    "nos_6wind",
    "nos_cisco",
    "nos_junos",
    "nos_arista",
    "linux",
    "unknown",
})

CISCO_SUB_PLATFORMS: frozenset[str] = frozenset({"ios", "iosxr", "nxos"})
ALL_CISCO_COMPLETION_SCOPES: frozenset[str] = frozenset({"ios", "iosxr", "nxos", "nos_cisco"})

_CISCO_IOSXR_TOKENS: frozenset[str] = frozenset({
    "iosxr",
    "ios-xr",
    "ios xr",
    "cisco_xr",
    "cisco-xr",
    "cisco ios xr",
    "cisco ios-xr",
    "cisco_ios_xr",
    "cisco-ios-xr",
})

_CISCO_NXOS_TOKENS: frozenset[str] = frozenset({
    "nxos",
    "nx-os",
    "nx os",
    "cisco_nxos",
    "cisco-nxos",
    "cisco nxos",
    "cisco nx-os",
    "cisco-nx-os",
    "cisco_nx_os",
})

_CISCO_IOS_ONLY_TOKENS: frozenset[str] = frozenset({
    "ios",
    "cisco_ios",
    "cisco-ios",
    "cisco ios",
})

_CISCO_IOSXE_TOKENS: frozenset[str] = frozenset({
    "iosxe",
    "ios-xe",
    "ios xe",
    "cisco_xe",
    "cisco-xe",
    "cisco ios xe",
    "cisco ios-xe",
    "cisco_ios_xe",
    "cisco-ios-xe",
})

_CISCO_IOS_PLATFORM_TOKENS: frozenset[str] = (
    _CISCO_IOS_ONLY_TOKENS | _CISCO_IOSXE_TOKENS | frozenset({"cisco"})
)

_TRIVIAL_NOISE_COMMANDS = frozenset({
    "y",
    "n",
    "yes",
    "no",
    "exit",
    "quit",
    "logout",
})

_SECRET_DENYLIST_RES: tuple[re.Pattern[str], ...] = (
    # Env assignments (intentionally fail-closed on substrings like MONKEY=1 / export TURNKEY=x)
    re.compile(
        r"(?i)(?:^|\s|\bexport\s+)(?=[A-Za-z_])[A-Za-z0-9_]*"
        r"(?:PASS|PWD|TOKEN|SECRET|KEY|AUTH|CREDENTIAL)[A-Za-z0-9_]*\s*="
    ),
    # CLI secret flags
    re.compile(
        r"(?i)(?:^|\s)--[A-Za-z0-9-]*(?:password|passwd|passphrase|token|secret|api-?key)(?:=|\s|$)"
    ),
    # URL userinfo
    re.compile(r"\b[a-zA-Z][a-zA-Z0-9+.-]*://[^/\s:@]+:[^/\s@]+@"),
    # Tool / DB / Directory vectors
    re.compile(r"(?i)\b(?:mysql|mariadb|mysqldump)\b.*(?:^|\s)(?-i:-p)(?!=ort\b)"),
    re.compile(r"(?i)\bredis-cli\b.*\s(?:-a\b|--pass(?:word)?\b|-a\S)"),
    re.compile(r"(?i)\bsshpass\b"),
    re.compile(r"(?i)\bcurl\b.*\s(?:-u(?:\S|\s|$)|--user(?:=|\s|$))"),
    re.compile(r"(?i)\b(?:docker|podman|helm)\b.*\blogin\b.*\s-p(?:\S|\s|$)"),
    re.compile(r"(?i)\bvault\s+login\b"),
    re.compile(r"(?i)\bopenssl\b.*\s-(?:pass|passin|passout|k)\b"),
    re.compile(r"(?i)\bgpg2?\b.*\s--passphrase(?:-[a-z]+)?(?:=|\s|$)"),
    re.compile(r"(?i)(?:^|[;&|]\s*|\bsudo\s+|\b/usr/(?:s?bin)/|\b/(?:s?bin)/)(?:passwd|chpasswd)(?:\s|$)"),
    re.compile(r"(?i)\bkubectl\b.*\bcreate\s+secret\b.*--from-literal(?:=|\s|$)"),
    re.compile(r"(?i)\bIDENTIFIED\s+(?:BY|WITH)\b"),
    re.compile(r"(?i)\bPASSWORD\s*[=('\"\[]"),
    re.compile(r"(?i)\bSET\s+PASSWORD\b"),
    re.compile(r"(?i)\\password\b"),
    re.compile(r"(?i)\bldap\w*\b.*\s-w(?:\S|\s|$)"),
    re.compile(r"-U\s*\S+%\S+"),
    re.compile(r"(?i)\bhtpasswd\b.*\s-[A-Za-z0-9]*b"),
    re.compile(r"(?i)\bsqlcmd\b.*\s-P(?:\S|\s|$)"),
    re.compile(r"(?i)\bmongosh?\b.*\s-p(?:\S|\s|$)"),
    re.compile(r"(?i)\bssh-keygen\b.*\s-[NP](?:\S|\s|$)"),
    re.compile(r"(?i)\bnet\s+user\s+\S+\s+\S+"),
)

_HISTORY_TRUE_STRINGS = frozenset({"true", "1", "yes", "on"})
_HISTORY_FALSE_STRINGS = frozenset({"false", "0", "no", "off", ""})

_SYNC_TOP_KEYS = frozenset({"schema_version", "top_history", "snippets"})
_SYNC_HISTORY_KEYS = frozenset({
    "node_scope",
    "last_node_id",
    "os_family",
    "os_alias",
    "protocol",
    "cli_mode",
    "command",
    "cmd_hash",
    "use_count",
    "first_seen_ms",
    "last_used_ms",
})
_SYNC_SNIPPET_KEYS = frozenset({
    "snippet_id",
    "title",
    "command_template",
    "description",
    "os_family",
    "protocol",
    "folder_scope",
    "pinned",
    "use_count",
    "last_used_ms",
    "updated_ms",
})

# Generic open-source vendor/OS catalog (no personal/environment hardcoding).
_OS_CATALOG: dict[str, tuple[tuple[str, str, str], ...]] = {
    "linux": (
        ("ip addr show", "Display network interfaces and IP addresses", "exec"),
        ("ip route show", "Display routing table", "exec"),
        ("ss -tulpn", "List listening TCP/UDP sockets", "exec"),
        ("systemctl status", "Show systemd service status", "exec"),
        ("journalctl -xe", "Inspect recent system logs", "exec"),
        ("df -h", "Show filesystem disk usage", "exec"),
        ("free -m", "Show memory usage in MiB", "exec"),
        ("uptime", "Show system uptime and load", "exec"),
        ("uname -a", "Show kernel and architecture info", "exec"),
        ("ps aux", "List running processes", "exec"),
        ("ls -la", "List directory contents", "exec"),
        ("cat /etc/os-release", "Show OS distribution metadata", "exec"),
        ("docker ps", "List running containers", "exec"),
        ("kubectl get pods -A", "List Kubernetes pods across namespaces", "exec"),
    ),
    "ios": (
        ("show version", "Display OS version and hardware uptime", "exec"),
        ("show ip interface brief", "Summary of IPv4 interfaces", "exec"),
        ("show interfaces status", "Summary of interface link states", "exec"),
        ("show ip route", "Display IPv4 routing table", "exec"),
        ("show ip bgp summary", "Display BGP peer summary", "exec"),
        ("show ip ospf neighbor", "Display OSPF neighbor adjacencies", "exec"),
        ("show running-config", "Display active configuration", "exec"),
        ("show vlan brief", "Display VLAN summary", "exec"),
        ("show mac address-table", "Display MAC address table", "exec"),
        ("show cdp neighbors", "Display CDP neighbor discovery table", "exec"),
        ("show lldp neighbors", "Display LLDP neighbor discovery table", "exec"),
        ("show logging", "Display buffered system logs", "exec"),
        ("show inventory", "Display hardware inventory", "exec"),
        ("show arp", "Display ARP cache", "exec"),
        ("configure terminal", "Enter global configuration mode", "exec"),
        ("write memory", "Save running configuration", "exec"),
        ("end", "Exit configuration mode to privileged EXEC", "config"),
    ),
    "iosxr": (
        ("show version", "Display IOS-XR software version and uptime", "exec"),
        ("show ipv4 interface brief", "Summary of IPv4 interfaces and states", "exec"),
        ("show interfaces brief", "Compact summary of interface states", "exec"),
        ("show interfaces description", "Display interface descriptions and states", "exec"),
        ("show route", "Display IPv4 unicast routing table", "exec"),
        ("show route summary", "Display routing table prefix summary", "exec"),
        ("show bgp ipv4 unicast summary", "Display IPv4 unicast BGP neighbor summary", "exec"),
        ("show bgp summary", "Display BGP neighbor summary", "exec"),
        ("show isis neighbors", "Display IS-IS neighbor adjacencies", "exec"),
        ("show ospf neighbor", "Display OSPF neighbor adjacencies", "exec"),
        ("show running-config", "Display active running configuration", "exec"),
        ("show lldp neighbors", "Display LLDP neighbor discovery table", "exec"),
        ("show arp", "Display ARP cache entries", "exec"),
        ("show logging", "Display system log buffer", "exec"),
        ("show platform", "Display node and card operational state", "exec"),
        ("configure", "Enter XR target configuration mode", "exec"),
        ("show configuration", "Display uncommitted target configuration changes", "config"),
        ("show configuration failed", "Display failed configuration statements", "config"),
        ("commit", "Commit target configuration to running-config", "config"),
        ("commit check", "Validate target configuration without applying", "config"),
        ("commit confirmed 60", "Commit with automatic rollback unless confirmed", "config"),
        ("abort", "Discard uncommitted changes and exit config mode", "config"),
    ),
    "nxos": (
        ("show version", "Display NX-OS version and chassis uptime", "exec"),
        ("show interface status", "Summary of interface link and VLAN states", "exec"),
        ("show interface brief", "Compact summary of all interfaces", "exec"),
        ("show ip interface brief", "Summary of IPv4 routed interfaces", "exec"),
        ("show ip route", "Display IPv4 unicast routing table", "exec"),
        ("show bgp ipv4 unicast summary", "Display BGP IPv4 unicast neighbor summary", "exec"),
        ("show ip ospf neighbors", "Display OSPF neighbor adjacencies", "exec"),
        ("show vpc", "Display vPC domain and peer-link status", "exec"),
        ("show port-channel summary", "Display port-channel bundle summary", "exec"),
        ("show vlan brief", "Display VLAN summary table", "exec"),
        ("show mac address-table", "Display MAC address forwarding table", "exec"),
        ("show cdp neighbors", "Display CDP neighbor discovery table", "exec"),
        ("show lldp neighbors", "Display LLDP neighbor discovery table", "exec"),
        ("show running-config", "Display active configuration", "exec"),
        ("show inventory", "Display chassis hardware inventory", "exec"),
        ("show environment", "Display power, fan, and temperature status", "exec"),
        ("show logging last 50", "Display last 50 system log entries", "exec"),
        ("configure terminal", "Enter global configuration mode", "exec"),
        ("copy running-config startup-config", "Save running configuration to startup", "exec"),
        ("show running-config diff", "Show differences against startup configuration", "config"),
        ("end", "Exit configuration mode to EXEC", "config"),
    ),
    "nos_6wind": (
        ("show state", "Display operational state tree", "exec"),
        ("show interface", "Display interface operational state", "exec"),
        ("show ip route", "Display IPv4 routing table", "exec"),
        ("show bgp summary", "Display BGP neighbor summary", "exec"),
        ("show ospf neighbor", "Display OSPF neighbor table", "exec"),
        ("show vrf", "Display VRF instances", "exec"),
        ("show system status", "Display system health status", "exec"),
        ("show version", "Display software version", "exec"),
        ("show config running", "Display running configuration", "exec"),
        ("show config candidate", "Display candidate configuration", "exec"),
        ("show log", "Display system log entries", "exec"),
        ("edit running", "Edit running configuration", "exec"),
        ("commit", "Commit candidate configuration", "config"),
        ("copy running startup", "Save running configuration to startup", "exec"),
    ),
    "nos_junos": (
        ("show version", "Display Junos version and model", "exec"),
        ("show interfaces terse", "Compact interface status summary", "exec"),
        ("show route summary", "Display routing table summary", "exec"),
        ("show bgp summary", "Display BGP peer summary", "exec"),
        ("show ospf neighbor", "Display OSPF neighbor adjacencies", "exec"),
        ("show configuration", "Display active configuration", "exec"),
        ("show chassis hardware", "Display hardware inventory", "exec"),
        ("show system uptime", "Display uptime and boot info", "exec"),
        ("show lldp neighbors", "Display LLDP neighbors", "exec"),
        ("show arp", "Display ARP table", "exec"),
        ("show log messages", "Display recent system messages", "exec"),
        ("configure", "Enter configuration mode", "exec"),
        ("show | compare", "Show pending configuration diff", "config"),
        ("commit check", "Validate candidate configuration", "config"),
    ),
    "nos_arista": (
        ("show version", "Display EOS version and uptime", "exec"),
        ("show ip interface brief", "Summary of IPv4 interfaces", "exec"),
        ("show interfaces status", "Summary of interface link states", "exec"),
        ("show ip route", "Display IPv4 routing table", "exec"),
        ("show ip bgp summary", "Display BGP peer summary", "exec"),
        ("show ip ospf neighbor", "Display OSPF neighbor adjacencies", "exec"),
        ("show running-config", "Display active configuration", "exec"),
        ("show vlan", "Display VLAN table", "exec"),
        ("show mac address-table", "Display MAC address table", "exec"),
        ("show lldp neighbors", "Display LLDP neighbors", "exec"),
        ("show logging", "Display buffered logs", "exec"),
        ("show inventory", "Display hardware inventory", "exec"),
        ("show mlag", "Display MLAG status", "exec"),
        ("configure terminal", "Enter global configuration mode", "exec"),
    ),
}

_SCHEMA_SQL = """
CREATE TABLE IF NOT EXISTS command_history (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    node_scope TEXT NOT NULL,
    last_node_id TEXT NOT NULL DEFAULT '',
    os_family TEXT NOT NULL DEFAULT 'unknown',
    os_alias TEXT NOT NULL DEFAULT '',
    protocol TEXT NOT NULL DEFAULT '',
    cli_mode TEXT NOT NULL DEFAULT 'exec',
    command TEXT NOT NULL,
    cmd_hash TEXT NOT NULL,
    use_count INTEGER NOT NULL DEFAULT 1,
    first_seen_ms INTEGER NOT NULL,
    last_used_ms INTEGER NOT NULL,
    UNIQUE(node_scope, cli_mode, cmd_hash)
);
CREATE INDEX IF NOT EXISTS idx_cmd_hist_scope_used
    ON command_history (node_scope, last_used_ms DESC, id DESC);
CREATE INDEX IF NOT EXISTS idx_cmd_hist_os_mode
    ON command_history (os_family, cli_mode, last_used_ms DESC);
CREATE INDEX IF NOT EXISTS idx_cmd_hist_os_alias_mode
    ON command_history (os_family, os_alias, cli_mode, last_used_ms DESC);
CREATE INDEX IF NOT EXISTS idx_cmd_hist_last_used
    ON command_history (last_used_ms ASC, id ASC);

CREATE TABLE IF NOT EXISTS user_snippets (
    snippet_id TEXT PRIMARY KEY,
    title TEXT NOT NULL,
    command_template TEXT NOT NULL,
    description TEXT NOT NULL DEFAULT '',
    os_family TEXT NOT NULL DEFAULT '',
    protocol TEXT NOT NULL DEFAULT '',
    folder_scope TEXT NOT NULL DEFAULT '',
    pinned INTEGER NOT NULL DEFAULT 0,
    use_count INTEGER NOT NULL DEFAULT 0,
    last_used_ms INTEGER NOT NULL DEFAULT 0,
    updated_ms INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_snippets_updated
    ON user_snippets (pinned DESC, updated_ms DESC);

CREATE TABLE IF NOT EXISTS completion_ingest_events (
    client_event_id TEXT PRIMARY KEY,
    recorded_count INTEGER NOT NULL DEFAULT 0,
    dropped_count INTEGER NOT NULL DEFAULT 0,
    created_ms INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_ingest_created
    ON completion_ingest_events (created_ms ASC);
"""


class _StoreClosedError(RuntimeError):
    """Raised internally when a CompletionStore has been closed or evicted."""


def _now_ms() -> int:
    return int(time.time() * 1000)


def _compute_cmd_hash(command: str) -> str:
    return hashlib.sha256(command.encode("utf-8")).hexdigest()


def _hub_key(config: Any) -> str:
    """Single canonical CompletionStoreHub key resolver (no filesystem syscalls for abspath defaultdir)."""
    defaultdir = getattr(config, "defaultdir", None)
    if not isinstance(defaultdir, str) or not defaultdir.strip() or _is_mock_obj(config):
        raise InvalidConfigurationError("Valid configuration directory required for CompletionStore")
    return os.path.normpath(os.path.abspath(os.path.join(defaultdir, COMMAND_HISTORY_DB_FILENAME)))


def _clamp_timestamp_ms(ts: int, now_ms: int) -> int:
    lo = max(1, now_ms - MAX_TIMESTAMP_PAST_SKEW_MS)
    hi = now_ms + MAX_TIMESTAMP_FUTURE_SKEW_MS
    if ts < lo:
        return lo
    if ts > hi:
        return hi
    return ts


def _validate_str_field(value: Any, name: str, *, max_len: int, ctrl_re: re.Pattern[str] = _CTRL_CHAR_RE) -> str:
    if not isinstance(value, str):
        raise InvalidConfigurationError(f"{name} must be a string")
    if len(value) > max_len:
        raise InvalidConfigurationError(f"{name} exceeds maximum length of {max_len}")
    if ctrl_re.search(value):
        raise InvalidConfigurationError(f"{name} contains disallowed control characters")
    return value


def _validate_node_id(node_id: Any) -> str:
    return _validate_str_field(node_id, "node_id", max_len=256)


def _validate_node_scope(scope: Any) -> str:
    val = _validate_str_field(scope, "node_scope", max_len=256)
    if not val:
        raise InvalidConfigurationError("node_scope must not be empty")
    if val == "global":
        return val
    if val.startswith("node:") and len(val) > 5:
        return val
    if val.startswith("name:") and len(val) > 5:
        return val
    raise InvalidConfigurationError(
        "node_scope must be 'global' or start with 'node:' / 'name:'"
    )


def _validate_os_token(val: Any, name: str = "os_hint") -> str:
    return _validate_str_field(val, name, max_len=64)


def _validate_protocol(protocol: Any) -> str:
    if not isinstance(protocol, str):
        raise InvalidConfigurationError("protocol must be a string")
    if not _PROTOCOL_RE.fullmatch(protocol):
        raise InvalidConfigurationError("protocol contains invalid characters or exceeds 64 chars")
    return protocol


def _validate_query(query: Any) -> str:
    return _validate_str_field(query, "query", max_len=256)


def _validate_folder_scope(folder_scope: Any) -> str:
    return _validate_str_field(folder_scope, "folder_scope", max_len=128)


def _validate_cli_mode(cli_mode: Any, *, allow_empty: bool = True) -> str:
    if not isinstance(cli_mode, str):
        raise InvalidConfigurationError("cli_mode must be a string")
    norm = cli_mode.strip().lower()
    if allow_empty and norm == "":
        return "exec"
    if norm not in ("exec", "config"):
        raise InvalidConfigurationError("cli_mode must be 'exec' or 'config'")
    return norm


def _validate_snippet_id(snippet_id: Any, *, allow_empty: bool = False) -> str:
    if not isinstance(snippet_id, str):
        raise InvalidConfigurationError("snippet_id must be a string")
    if allow_empty and snippet_id == "":
        return str(uuid.uuid4())
    if not _SNIPPET_ID_RE.fullmatch(snippet_id):
        raise InvalidConfigurationError(
            "snippet_id must match [A-Za-z0-9_.-]{1,64}"
        )
    return snippet_id


def _validate_title(title: Any) -> str:
    if not isinstance(title, str):
        raise InvalidConfigurationError("title must be a string")
    if _CTRL_CHAR_RE.search(title):
        raise InvalidConfigurationError("title contains disallowed control characters")
    stripped = title.strip()
    if not (1 <= len(stripped) <= 128):
        raise InvalidConfigurationError("title length must be between 1 and 128 characters")
    return stripped


def _validate_command_template(cmd: Any) -> str:
    if not isinstance(cmd, str):
        raise InvalidConfigurationError("command_template must be a string")
    if _CTRL_CHAR_RE.search(cmd):
        raise InvalidConfigurationError("command_template contains disallowed control characters")
    stripped = cmd.strip()
    if not (1 <= len(stripped) <= 1024):
        raise InvalidConfigurationError(
            "command_template length must be between 1 and 1024 characters"
        )
    return stripped


def _validate_description(desc: Any) -> str:
    return _validate_str_field(desc, "description", max_len=512, ctrl_re=_DESC_CTRL_CHAR_RE)


def _validate_client_event_id(cid: Any) -> str:
    if not isinstance(cid, str):
        raise InvalidConfigurationError("client_event_id must be a string")
    if cid == "":
        return ""
    if not _CLIENT_EVENT_ID_RE.fullmatch(cid):
        raise InvalidConfigurationError(
            "client_event_id must contain 1..128 printable ASCII non-whitespace characters"
        )
    return cid


def _validate_record_timestamp_ms(ts: Any, now_ms: int) -> int:
    if type(ts) is not int:
        raise InvalidConfigurationError("timestamp_ms must be a strict integer")
    if ts <= 0:
        return now_ms
    return _clamp_timestamp_ms(ts, now_ms)


def _validate_sync_timestamp_ms(ts: Any, now_ms: int, *, field_name: str, allow_zero: bool = False) -> int:
    if type(ts) is not int:
        raise InvalidConfigurationError(f"{field_name} must be a strict integer")
    if allow_zero and ts == 0:
        return 0
    if ts < 1 or ts > MAX_EPOCH_MS_CEILING:
        raise InvalidConfigurationError(
            f"{field_name} out of allowed bounds [1, {MAX_EPOCH_MS_CEILING}]"
        )
    return _clamp_timestamp_ms(ts, now_ms)


def _validate_use_count(val: Any, *, field_name: str = "use_count", minimum: int = 1) -> int:
    if type(val) is not int:
        raise InvalidConfigurationError(f"{field_name} must be a strict integer")
    if val < minimum or val > MAX_USE_COUNT:
        raise InvalidConfigurationError(
            f"{field_name} must be between {minimum} and {MAX_USE_COUNT}"
        )
    return val


def is_node_history_enabled(tags: Any, *, config: Any = None) -> bool:
    """Return True iff history capture is enabled for tags (resolving @profile fail-closed)."""
    cur = tags
    if isinstance(cur, str) and cur.startswith("@"):
        if config is None or _is_mock_obj(config):
            return False
        profiles = getattr(config, "profiles", None)
        if not isinstance(profiles, dict):
            return False
        try:
            cur = _resolve_tags_profile_chain(cur, profiles)
        except Exception:  # noqa: BLE001
            return False

    if cur is None or cur == "":
        return True
    if cur is False:
        return False
    if isinstance(cur, str):
        return True
    if not isinstance(cur, dict):
        return False

    matched_values = [v for k, v in cur.items() if isinstance(k, str) and k.lower() == "history"]
    if not matched_values:
        return True

    for val in matched_values:
        if val is None or val is True:
            continue
        if val is False:
            return False
        if type(val) is int:
            if val == 1:
                continue
            return False
        if isinstance(val, str):
            low = val.strip().lower()
            if low in _HISTORY_TRUE_STRINGS:
                continue
            return False
        return False
    return True


def should_drop_command(
    raw_cmd: str,
    *,
    incognito: bool = False,
    history_enabled: bool = True,
    known_secrets: Iterable[str] = (),
) -> bool:
    """Fail-closed DROP sanitizer: returns True if the command must never be persisted."""
    if incognito or not history_enabled:
        return True
    if not isinstance(raw_cmd, str):
        return True
    if raw_cmd.startswith((" ", "\t")):
        return True
    cmd = raw_cmd.strip()
    if len(cmd) < 2 or len(cmd) > 1024:
        return True
    if _CTRL_CHAR_RE.search(cmd):
        return True
    if "[REDACTED" in cmd:
        return True
    if cmd.lower() in _TRIVIAL_NOISE_COMMANDS:
        return True

    try:
        _, redact_count = redact_output(cmd, known_secrets=known_secrets, enabled=True)
    except Exception:  # noqa: BLE001
        return True
    if redact_count > 0:
        return True

    for pat in _SECRET_DENYLIST_RES:
        if pat.search(cmd):
            return True
    return False


def classify_completion_risk_tier(command: str, *, os_family: str = "unknown") -> str:
    """Classify a completion command/template into a secret-free risk_tier string."""
    if not isinstance(command, str) or not command.strip():
        return CommandTier.UNKNOWN_CMD.value

    eff_fam = resolve_completion_os_family(os_family)
    substituted = _TEMPLATE_VAR_RE.sub("placeholder", command)
    tier, _reason = classify_command(substituted, os_family=eff_fam)
    if tier != CommandTier.BLOCKED_INJECTION:
        return tier.value

    parts = [p.strip() for p in _COMPOUND_SPLIT_RE.split(substituted) if p.strip()]
    if len(parts) > 1:
        for seg in parts:
            seg_tier, _ = classify_command(seg, os_family=eff_fam)
            if seg_tier == CommandTier.L2_DESTRUCTIVE:
                return CommandTier.L2_DESTRUCTIVE.value
    return CommandTier.UNKNOWN_CMD.value


def _resolve_os_pair(raw_os: Any) -> tuple[str, str]:
    """Single source of truth mapping raw OS tokens to (os_family, os_alias) without collapsing Cisco."""
    if not isinstance(raw_os, str) or not raw_os.strip():
        return ("unknown", "")
    collapsed = normalize_os_raw(raw_os)
    if collapsed == "nos_cisco":
        return ("nos_cisco", "nos_cisco")
    if collapsed in _CISCO_IOSXR_TOKENS:
        return ("nos_cisco", "iosxr")
    if collapsed in _CISCO_NXOS_TOKENS:
        return ("nos_cisco", "nxos")
    if collapsed in _CISCO_IOS_ONLY_TOKENS:
        return ("nos_cisco", "ios")
    if collapsed in _CISCO_IOSXE_TOKENS:
        return ("nos_cisco", "iosxe")
    if collapsed == "cisco":
        return ("nos_cisco", "cisco")
    alias = normalize_os_alias(raw_os)
    fam = resolve_os_family(raw_os)
    if alias == "unknown":
        alias = raw_os.strip().lower()
    return (fam, alias)


def resolve_completion_os_family(raw_os: Any) -> str:
    """Resolve an OS token to its completion family (mapping extra Cisco underscore/hyphen tokens)."""
    if not isinstance(raw_os, str) or not raw_os.strip():
        return "unknown"
    return _resolve_os_pair(raw_os)[0]


def normalize_completion_os_alias(raw_os: Any) -> str:
    """Wire-safe alias normalizer for InteractSessionMeta.os_alias ('' on empty/unknown/invalid)."""
    if not isinstance(raw_os, str) or not raw_os.strip():
        return ""
    collapsed = normalize_os_raw(raw_os)
    if collapsed == "unknown":
        return ""
    return _resolve_os_pair(collapsed)[1]


def resolve_completion_os_scope(raw_os: Any) -> str:
    """Map any OS token to its canonical completion scope ('ios', 'iosxr', 'nxos', 'nos_cisco', etc.)."""
    if not isinstance(raw_os, str) or not raw_os.strip():
        return ""
    stripped_low = raw_os.strip().lower()
    collapsed = normalize_os_raw(raw_os)
    if collapsed == "unknown" and re.sub(r" +", " ", stripped_low) != "unknown":
        return stripped_low
    if collapsed == "unknown":
        return "unknown"
    if collapsed == "nos_cisco":
        return "nos_cisco"
    if collapsed in _CISCO_IOSXR_TOKENS:
        return "iosxr"
    if collapsed in _CISCO_NXOS_TOKENS:
        return "nxos"
    if collapsed in _CISCO_IOS_PLATFORM_TOKENS:
        return "ios"
    fam = resolve_os_family(collapsed)
    return fam if fam != "unknown" else collapsed


def _row_completion_scope(row_os_family: str, row_os_alias: str) -> str:
    alias_scope = resolve_completion_os_scope(row_os_alias)
    if alias_scope not in ("", "unknown"):
        return alias_scope
    fam_scope = resolve_completion_os_scope(row_os_family)
    if fam_scope != "":
        return fam_scope
    return "unknown"


def _matches_snippet_target_scope(snippet_os: str, target_scope: str) -> bool:
    s_scope = resolve_completion_os_scope(snippet_os)
    if not s_scope or target_scope in ("", "unknown") or s_scope == target_scope:
        return True
    return (
        (s_scope == "nos_cisco" and target_scope in ALL_CISCO_COMPLETION_SCOPES)
        or (target_scope == "nos_cisco" and s_scope in ALL_CISCO_COMPLETION_SCOPES)
    )


def _matches_snippet_filter_scope(snippet_os: str, filter_scope: str) -> bool:
    if not filter_scope:
        return True
    s_scope = resolve_completion_os_scope(snippet_os)
    if not s_scope:
        return False
    if filter_scope == "nos_cisco":
        return s_scope in ALL_CISCO_COMPLETION_SCOPES
    return s_scope == filter_scope


def _matches_history_os_filter(row_os_family: str, row_os_alias: str, filter_scope: str) -> bool:
    if not filter_scope:
        return True
    r_scope = _row_completion_scope(row_os_family, row_os_alias)
    if filter_scope == "nos_cisco":
        return r_scope in ALL_CISCO_COMPLETION_SCOPES
    return r_scope == filter_scope


def _get_catalog_entries_for_scope(target_scope: str) -> tuple[tuple[str, str, str], ...]:
    if target_scope == "nos_cisco":
        return _OS_CATALOG["ios"] + _OS_CATALOG["iosxr"] + _OS_CATALOG["nxos"]
    return _OS_CATALOG.get(target_scope, ())


def _resolve_public_target_meta(
    config: Any,
    node_id: str,
    *,
    os_hint: str = "",
    protocol: str = "",
) -> dict[str, Any]:
    """Resolve node_scope, OS, protocol, prompt_regex, and history_enabled with 0 secret decryptions."""
    node_scope = "global"
    resolved_os_raw = os_hint
    resolved_protocol = protocol
    prompt_regex = _DEFAULT_PROMPT_REGEX
    history_enabled = True
    tags: Any = None
    unique_id = ""

    if node_id and config is not None and not _is_mock_obj(config):
        raw_entry: Any = None
        if callable(getattr(config, "getitem", None)):
            with suppress(Exception):
                raw_entry = config.getitem(node_id, extract=False)
        if isinstance(raw_entry, dict):
            raw_uid = raw_entry.get("unique_id")
            if isinstance(raw_uid, str) and raw_uid.strip():
                unique_id = raw_uid.strip()
        try:
            pub_meta = NodeService(config).resolve_public_node_metadata(node_id)
        except Exception:  # noqa: BLE001
            pub_meta = None

        if isinstance(pub_meta, dict):
            pub_tags = pub_meta.get("tags")
            raw_tags = raw_entry.get("tags") if isinstance(raw_entry, dict) else pub_tags
            tags = raw_tags if isinstance(raw_tags, (str, bool)) else pub_tags
            if not resolved_os_raw:
                meta_os = str(pub_meta.get("os") or "")
                if meta_os and meta_os != "unknown":
                    resolved_os_raw = meta_os
            if not resolved_protocol:
                resolved_protocol = str(pub_meta.get("protocol") or "ssh")
            if isinstance(pub_tags, dict):
                raw_prompt = pub_tags.get("prompt")
                if isinstance(raw_prompt, str) and raw_prompt.strip():
                    prompt_regex = raw_prompt
            history_enabled = is_node_history_enabled(tags, config=config)
        elif isinstance(raw_entry, dict):
            raw_tags = raw_entry.get("tags")
            history_enabled = is_node_history_enabled(raw_tags, config=config)
            if not resolved_protocol:
                resolved_protocol = str(raw_entry.get("protocol") or "ssh")

        node_scope = f"node:{unique_id}" if unique_id else f"name:{node_id}"
    elif node_id:
        node_scope = f"name:{node_id}"

    os_family, os_alias = _resolve_os_pair(resolved_os_raw)
    if not resolved_protocol:
        resolved_protocol = "ssh"
    return {
        "node_scope": node_scope,
        "os_family": os_family,
        "os_alias": os_alias,
        "protocol": resolved_protocol,
        "prompt_regex": prompt_regex,
        "history_enabled": bool(history_enabled),
        "server_version": SERVER_VERSION,
    }


def _frecency_score(use_count: int, last_used_ms: int, anchor_ms: int) -> float:
    safe_count = min(MAX_USE_COUNT, max(0, int(use_count)))
    age_days = max(0.0, (anchor_ms - int(last_used_ms)) / 86_400_000.0)
    recency = math.exp(-age_days / 14.0)
    return math.log1p(safe_count) * (1.0 + 3.0 * recency)


def _match_bonus(query_low: str, text_low: str) -> float:
    if not query_low:
        return 0.0
    if text_low == query_low:
        return 30.0
    if text_low.startswith(query_low):
        return 20.0
    if query_low in text_low:
        return 5.0
    return -1.0


def _validate_sqlite_sidecar_pre_open(path: str, uid: int) -> None:
    try:
        st = os.lstat(path)
    except FileNotFoundError:
        return
    except OSError as exc:
        raise InvalidConfigurationError(f"Unable to stat {os.path.basename(path)}: {exc}") from None
    if stat.S_ISLNK(st.st_mode):
        raise InvalidConfigurationError(f"Refusing symlink SQLite artifact: {os.path.basename(path)}")
    if not stat.S_ISREG(st.st_mode):
        raise InvalidConfigurationError(f"Refusing non-regular SQLite artifact: {os.path.basename(path)}")
    if st.st_uid != uid:
        raise InvalidConfigurationError(f"Refusing SQLite artifact owned by unexpected UID: {os.path.basename(path)}")


def _tighten_sidecar_mode_0600(path: str, uid: int) -> None:
    try:
        st = os.lstat(path)
    except FileNotFoundError:
        return
    except OSError as exc:
        raise InvalidConfigurationError(
            f"Unable to verify SQLite sidecar {os.path.basename(path)}: {exc}"
        ) from None
    if stat.S_ISLNK(st.st_mode):
        raise InvalidConfigurationError(
            f"Refusing symlink SQLite sidecar: {os.path.basename(path)}"
        )
    if not stat.S_ISREG(st.st_mode):
        raise InvalidConfigurationError(
            f"Refusing non-regular SQLite sidecar: {os.path.basename(path)}"
        )
    if st.st_uid != uid:
        raise InvalidConfigurationError(
            f"Refusing SQLite sidecar owned by unexpected UID: {os.path.basename(path)}"
        )
    # Avoid opening/closing -shm when already 0600 (closing any fd drops POSIX fcntl locks on Linux)
    if stat.S_IMODE(st.st_mode) == 0o600:
        return

    open_flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_CLOEXEC", 0)
    try:
        fd = os.open(path, open_flags)
    except FileNotFoundError:
        return
    except OSError as exc:
        if exc.errno == errno.ELOOP:
            raise InvalidConfigurationError(
                f"Refusing symlink SQLite sidecar: {os.path.basename(path)}"
            ) from None
        raise InvalidConfigurationError(
            f"Unable to verify SQLite sidecar {os.path.basename(path)}: {exc}"
        ) from None
    try:
        fst = os.fstat(fd)
        if not stat.S_ISREG(fst.st_mode):
            raise InvalidConfigurationError(
                f"Refusing non-regular SQLite sidecar: {os.path.basename(path)}"
            )
        if fst.st_uid != uid:
            raise InvalidConfigurationError(
                f"Refusing SQLite sidecar owned by unexpected UID: {os.path.basename(path)}"
            )
        os.fchmod(fd, 0o600)
    finally:
        os.close(fd)


def _open_validated_sqlite_connection(db_path: str) -> tuple[sqlite3.Connection, str, tuple[int, int]]:
    """Open command_history.db fail-closed with O_NOFOLLOW, UID check, 0600 mode, and WAL schema."""
    uid = os.getuid()
    parent_dir = os.path.dirname(db_path)
    try:
        pst = os.lstat(parent_dir)
    except OSError as exc:
        raise InvalidConfigurationError(f"Completion store directory unavailable: {exc}") from None
    if stat.S_ISLNK(pst.st_mode) or not stat.S_ISDIR(pst.st_mode):
        raise InvalidConfigurationError("Refusing symlink or non-directory completion store parent")
    if pst.st_uid != uid:
        raise InvalidConfigurationError("Completion store parent directory owned by unexpected UID")

    sidecars = (
        db_path,
        os.path.join(parent_dir, COMMAND_HISTORY_WAL_FILENAME),
        os.path.join(parent_dir, COMMAND_HISTORY_SHM_FILENAME),
        os.path.join(parent_dir, COMMAND_HISTORY_JOURNAL_FILENAME),
    )
    for sc in sidecars:
        _validate_sqlite_sidecar_pre_open(sc, uid)

    open_flags = (
        os.O_RDWR
        | os.O_CREAT
        | getattr(os, "O_NOFOLLOW", 0)
        | getattr(os, "O_CLOEXEC", 0)
    )
    try:
        fd = os.open(db_path, open_flags, 0o600)
    except OSError as exc:
        if exc.errno == errno.ELOOP:
            raise InvalidConfigurationError("Refusing symlink command_history.db") from None
        raise InvalidConfigurationError(f"Failed to open command_history.db: {exc}") from None

    try:
        fst = os.fstat(fd)
        if not stat.S_ISREG(fst.st_mode):
            raise InvalidConfigurationError("Refusing non-regular command_history.db")
        if fst.st_uid != uid:
            raise InvalidConfigurationError("command_history.db owned by unexpected UID")
        os.fchmod(fd, 0o600)
        dev_ino = (int(fst.st_dev), int(fst.st_ino))
    finally:
        os.close(fd)

    real_db_path = os.path.realpath(db_path)
    conn = sqlite3.connect(db_path, timeout=2.0, isolation_level=None, check_same_thread=False)
    try:
        after_st = os.lstat(db_path)
        if (
            stat.S_ISLNK(after_st.st_mode)
            or not stat.S_ISREG(after_st.st_mode)
            or after_st.st_uid != uid
            or (int(after_st.st_dev), int(after_st.st_ino)) != dev_ino
        ):
            raise InvalidConfigurationError("command_history.db changed concurrently during open")

        conn.execute("PRAGMA journal_mode=WAL;")
        conn.execute("PRAGMA synchronous=NORMAL;")
        conn.execute("PRAGMA busy_timeout=2000;")
        conn.execute("PRAGMA temp_store=MEMORY;")
        conn.executescript(_SCHEMA_SQL)
        for sc in sidecars[1:]:
            _tighten_sidecar_mode_0600(sc, uid)
        return conn, real_db_path, dev_ino
    except BaseException:
        with suppress(Exception):
            conn.close()
        raise


def _reject_json_constant(token: str) -> Any:
    raise InvalidConfigurationError(f"Invalid JSON constant in completion snapshot: {token}")


def parse_and_validate_sync_snapshot(raw_data: bytes | str) -> dict[str, Any]:
    """Strictly parse and validate completion_sync.json fail-closed."""
    if isinstance(raw_data, bytes):
        raw_bytes = raw_data
        try:
            text = raw_data.decode("utf-8")
        except UnicodeDecodeError as exc:
            raise InvalidConfigurationError(f"Invalid UTF-8 in {COMPLETION_SYNC_FILENAME}: {exc}") from None
    elif isinstance(raw_data, str):
        text = raw_data
        raw_bytes = raw_data.encode("utf-8")
    else:
        raise InvalidConfigurationError(f"{COMPLETION_SYNC_FILENAME} payload must be bytes or str")

    if len(raw_bytes) > MAX_COMPLETION_SYNC_BYTES:
        raise InvalidConfigurationError(
            f"{COMPLETION_SYNC_FILENAME} exceeds maximum size of {MAX_COMPLETION_SYNC_BYTES} bytes"
        )

    try:
        doc = json.loads(text, parse_constant=_reject_json_constant)
    except InvalidConfigurationError:
        raise
    except ValueError as exc:
        raise InvalidConfigurationError(f"Corrupt {COMPLETION_SYNC_FILENAME}: {exc}") from None

    if not isinstance(doc, dict):
        raise InvalidConfigurationError(f"{COMPLETION_SYNC_FILENAME} must be a JSON object")
    extra_top = set(doc.keys()) - _SYNC_TOP_KEYS
    if extra_top:
        raise InvalidConfigurationError(
            f"Unexpected keys in {COMPLETION_SYNC_FILENAME}: {sorted(extra_top)}"
        )

    schema_ver = doc.get("schema_version")
    if type(schema_ver) is not int or schema_ver != COMPLETION_SYNC_SCHEMA_VERSION:
        raise InvalidConfigurationError(
            f"Unsupported {COMPLETION_SYNC_FILENAME} schema_version: {schema_ver!r}"
        )

    raw_history = doc.get("top_history", [])
    raw_snippets = doc.get("snippets", [])
    if not isinstance(raw_history, list):
        raise InvalidConfigurationError("top_history must be a JSON array")
    if not isinstance(raw_snippets, list):
        raise InvalidConfigurationError("snippets must be a JSON array")
    if len(raw_history) > SYNC_CAP_TOTAL_HISTORY:
        raise InvalidConfigurationError(
            f"top_history exceeds maximum count of {SYNC_CAP_TOTAL_HISTORY}"
        )
    if len(raw_snippets) > MAX_SNIPPETS:
        raise InvalidConfigurationError(f"snippets exceeds maximum count of {MAX_SNIPPETS}")

    snippets_json_bytes = len(
        json.dumps(raw_snippets, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    )
    if snippets_json_bytes > MAX_SNIPPETS_JSON_BYTES:
        raise InvalidConfigurationError(
            f"snippets JSON exceeds maximum size of {MAX_SNIPPETS_JSON_BYTES} bytes"
        )

    now_ms = _now_ms()
    validated_history: list[dict[str, Any]] = []
    for item in raw_history:
        if not isinstance(item, dict):
            raise InvalidConfigurationError("top_history entries must be JSON objects")
        extra_h = set(item.keys()) - _SYNC_HISTORY_KEYS
        if extra_h:
            raise InvalidConfigurationError(
                f"Unexpected keys in top_history entry: {sorted(extra_h)}"
            )
        node_scope = _validate_node_scope(item.get("node_scope"))
        last_node_id = _validate_node_id(item.get("last_node_id", ""))
        os_family = _validate_os_token(item.get("os_family", "unknown"), "os_family").strip()
        os_alias = _validate_os_token(item.get("os_alias", ""), "os_alias").strip()
        if os_family in ("", "unknown") and os_alias:
            inferred_fam = resolve_completion_os_family(os_alias)
            if inferred_fam != "unknown":
                os_family = inferred_fam
        protocol = _validate_protocol(item.get("protocol", ""))
        cli_mode = _validate_cli_mode(item.get("cli_mode"), allow_empty=False)
        raw_cmd = item.get("command")
        if not isinstance(raw_cmd, str):
            raise InvalidConfigurationError("top_history command must be a string")
        cmd = raw_cmd.strip()
        if should_drop_command(raw_cmd, incognito=False, history_enabled=True):
            raise InvalidConfigurationError("top_history contains disallowed or secret command")
        expected_hash = _compute_cmd_hash(cmd)
        supplied_hash = item.get("cmd_hash")
        if not isinstance(supplied_hash, str) or not _SHA256_HEX_RE.fullmatch(supplied_hash):
            raise InvalidConfigurationError("top_history cmd_hash must be a lowercase 64-hex SHA-256")
        if supplied_hash != expected_hash:
            raise InvalidConfigurationError("top_history cmd_hash does not match command")
        use_count = _validate_use_count(item.get("use_count"), field_name="use_count", minimum=1)
        last_used_ms = _validate_sync_timestamp_ms(
            item.get("last_used_ms"), now_ms, field_name="last_used_ms", allow_zero=False
        )
        first_seen_ms = _validate_sync_timestamp_ms(
            item.get("first_seen_ms"), now_ms, field_name="first_seen_ms", allow_zero=False
        )
        first_seen_ms = min(first_seen_ms, last_used_ms)
        validated_history.append({
            "node_scope": node_scope,
            "last_node_id": last_node_id,
            "os_family": os_family or "unknown",
            "os_alias": os_alias,
            "protocol": protocol,
            "cli_mode": cli_mode,
            "command": cmd,
            "cmd_hash": expected_hash,
            "use_count": use_count,
            "first_seen_ms": first_seen_ms,
            "last_used_ms": last_used_ms,
        })

    validated_snippets: list[dict[str, Any]] = []
    for item in raw_snippets:
        if not isinstance(item, dict):
            raise InvalidConfigurationError("snippets entries must be JSON objects")
        extra_s = set(item.keys()) - _SYNC_SNIPPET_KEYS
        if extra_s:
            raise InvalidConfigurationError(
                f"Unexpected keys in snippets entry: {sorted(extra_s)}"
            )
        snippet_id = _validate_snippet_id(item.get("snippet_id"), allow_empty=False)
        title = _validate_title(item.get("title"))
        command_template = _validate_command_template(item.get("command_template"))
        description = _validate_description(item.get("description", ""))
        os_family = _validate_os_token(item.get("os_family", ""), "os_family").strip()
        protocol = _validate_protocol(item.get("protocol", ""))
        folder_scope = _validate_folder_scope(item.get("folder_scope", ""))
        pinned = item.get("pinned", False)
        if type(pinned) is not bool:
            raise InvalidConfigurationError("snippet pinned must be a strict boolean")
        use_count = _validate_use_count(item.get("use_count", 0), field_name="snippet.use_count", minimum=0)
        last_used_ms = _validate_sync_timestamp_ms(
            item.get("last_used_ms", 0), now_ms, field_name="snippet.last_used_ms", allow_zero=True
        )
        updated_ms = _validate_sync_timestamp_ms(
            item.get("updated_ms"), now_ms, field_name="snippet.updated_ms", allow_zero=False
        )
        validated_snippets.append({
            "snippet_id": snippet_id,
            "title": title,
            "command_template": command_template,
            "description": description,
            "os_family": os_family,
            "protocol": protocol,
            "folder_scope": folder_scope,
            "pinned": pinned,
            "use_count": use_count,
            "last_used_ms": last_used_ms,
            "updated_ms": updated_ms,
        })

    return {
        "schema_version": COMPLETION_SYNC_SCHEMA_VERSION,
        "top_history": validated_history,
        "snippets": validated_snippets,
    }


def _row_to_snippet_dict(row: tuple[Any, ...], *, os_family_hint: str = "") -> dict[str, Any]:
    snippet_id, title, cmd_tpl, desc, os_fam, proto, folder_scope, pinned, use_cnt, last_ms, upd_ms = row
    raw_os = str(os_fam or os_family_hint)
    eff_fam = resolve_completion_os_family(raw_os) if raw_os else "unknown"
    return {
        "snippet_id": str(snippet_id),
        "title": str(title),
        "command_template": str(cmd_tpl),
        "description": str(desc),
        "os_family": str(os_fam),
        "protocol": str(proto),
        "folder_scope": str(folder_scope),
        "pinned": bool(pinned),
        "use_count": int(use_cnt),
        "last_used_ms": int(last_ms),
        "updated_ms": int(upd_ms),
        "risk_tier": classify_completion_risk_tier(str(cmd_tpl), os_family=eff_fam),
    }


class CompletionStore:
    """Thread-safe, O_NOFOLLOW 0600 SQLite WAL store with separated admission/DB close gates."""

    def __init__(self, db_path: str) -> None:
        self.db_path = os.path.normpath(os.path.abspath(db_path))
        self.real_db_path: str = ""
        self._dev_ino: tuple[int, int] | None = None
        self.owner_username: str = ""
        self.workspace_dir: str = ""

        self._db_lock = threading.RLock()
        self._conn: sqlite3.Connection | None = None
        self._counts_dirty = False

        self._queue_lock = threading.Lock()
        self._queue_cond = threading.Condition(self._queue_lock)
        self._pending_batches: deque[dict[str, Any]] = deque(maxlen=_MAX_PENDING_BATCHES)
        self._worker_running = False
        self._worker_thread: threading.Thread | None = None
        self._closed = False
        self._db_closed = False
        self._drain_on_close = False
        self._test_before_finally_hook: Callable[[], None] | None = None

    def bind_owner(self, username: str, workspace_dir: str = "") -> str:
        """Sticky first-seen owner and workspace directory latch."""
        with self._queue_lock:
            if isinstance(username, str) and username.strip() and not self.owner_username:
                self.owner_username = username.strip()
            if isinstance(workspace_dir, str) and workspace_dir.strip() and not self.workspace_dir:
                self.workspace_dir = os.path.normpath(os.path.abspath(workspace_dir))
            return self.owner_username

    def _ensure_conn_locked(self, *, create: bool) -> sqlite3.Connection | None:
        if self._conn is not None:
            return self._conn
        if not create and not os.path.lexists(self.db_path):
            return None
        conn, real_path, dev_ino = _open_validated_sqlite_connection(self.db_path)
        self._conn = conn
        self.real_db_path = real_path
        self._dev_ino = dev_ino
        return conn

    def _assert_open_public_locked(self) -> None:
        if self._closed or self._db_closed:
            raise _StoreClosedError("CompletionStore is closed")

    def enqueue_nowait(self, batch: dict[str, Any]) -> bool:
        """Enqueue a captured command batch with zero disk I/O and spawn worker if idle."""
        with self._queue_lock:
            if self._closed:
                return False
            self._pending_batches.append(batch)
            if not self._worker_running:
                self._worker_running = True
                worker = threading.Thread(
                    target=self._capture_worker_loop,
                    name="connpy-completion-capture",
                    daemon=True,
                )
                self._worker_thread = worker
                try:
                    worker.start()
                except RuntimeError:
                    self._worker_running = False
                    self._worker_thread = None
                    return False
            else:
                self._queue_cond.notify()
        return True

    def _capture_worker_loop(self) -> None:
        try:
            while True:
                with self._queue_lock:
                    if not self._pending_batches and not self._closed:
                        self._queue_cond.wait(timeout=1.0)
                    if self._closed and not self._drain_on_close:
                        self._pending_batches.clear()
                        self._worker_running = False
                        self._worker_thread = None
                        return
                    if not self._pending_batches:
                        # Reset idle flags atomically in the exact lock acquisition that returns
                        self._worker_running = False
                        self._worker_thread = None
                        return
                    batches: list[dict[str, Any]] = []
                    while self._pending_batches and len(batches) < _WORKER_DRAIN_CHUNK:
                        batches.append(self._pending_batches.popleft())
                try:
                    self._write_captured_batches_from_worker(batches)
                except (_StoreClosedError, sqlite3.ProgrammingError):
                    return
                except Exception as exc:  # noqa: BLE001
                    _LOGGER.debug("Background completion capture batch skipped: %s", exc)
        finally:
            if self._test_before_finally_hook is not None:
                self._test_before_finally_hook()
            with self._queue_lock:
                # Thread-identity guard prevents W1's delayed finally from clobbering W2
                if self._worker_thread is threading.current_thread():
                    self._worker_running = False
                    self._worker_thread = None

    def _write_captured_batches_from_worker(self, batches: list[dict[str, Any]]) -> None:
        """Persist queued capture batches on worker or inline drain thread using _db_closed gate."""
        prepared: list[dict[str, Any]] = []
        now_ms = _now_ms()
        for batch in batches:
            if not isinstance(batch, dict):
                continue
            if batch.get("incognito"):
                continue
            cfg = batch.get("config")
            node_id = str(batch.get("node_id") or "")
            raw_tags = batch.get("tags")
            if raw_tags is not None and not is_node_history_enabled(raw_tags, config=cfg):
                continue
            os_hint = str(batch.get("os_hint") or "")
            protocol = str(batch.get("protocol") or "")
            meta = _resolve_public_target_meta(cfg, node_id, os_hint=os_hint, protocol=protocol)
            if not meta["history_enabled"]:
                continue
            raw_uid = batch.get("node_unique_id")
            if isinstance(raw_uid, str) and raw_uid.strip() and meta["node_scope"].startswith("name:"):
                meta["node_scope"] = f"node:{raw_uid.strip()}"
            known_secrets = collect_node_known_secrets(node_id, cfg, decrypt_secrets=False)
            entries_out: list[tuple[str, str, int]] = []
            for item in batch.get("entries") or ():
                if isinstance(item, tuple) and len(item) >= 2:
                    raw_cmd, raw_mode = item[0], item[1]
                    raw_ts = item[2] if len(item) >= 3 else 0
                elif isinstance(item, dict):
                    raw_cmd = item.get("command", "")
                    raw_mode = item.get("cli_mode", "exec")
                    raw_ts = item.get("timestamp_ms", 0)
                else:
                    continue
                if should_drop_command(
                    raw_cmd,
                    incognito=False,
                    history_enabled=True,
                    known_secrets=known_secrets,
                ):
                    continue
                try:
                    mode = _validate_cli_mode(raw_mode if isinstance(raw_mode, str) else "exec")
                    ts_ms = _validate_record_timestamp_ms(
                        raw_ts if type(raw_ts) is int else 0,
                        now_ms,
                    )
                except InvalidConfigurationError:
                    continue
                entries_out.append((raw_cmd.strip(), mode, ts_ms))
            if entries_out:
                prepared.append({
                    "node_scope": meta["node_scope"],
                    "last_node_id": node_id[:256],
                    "os_family": meta["os_family"][:64],
                    "os_alias": meta["os_alias"][:64],
                    "protocol": meta["protocol"][:64],
                    "entries": entries_out,
                })

        if not prepared:
            return

        with self._db_lock:
            if self._db_closed or (self._closed and not self._drain_on_close):
                raise _StoreClosedError("CompletionStore DB is closed")
            conn = self._ensure_conn_locked(create=True)
            if conn is None:
                return
            self._upsert_prepared_batches_locked(conn, prepared)

    def _prune_quotas_locked(self, conn: sqlite3.Connection, affected_scopes: set[str]) -> None:
        scopes_to_check: Iterable[str]
        if self._counts_dirty:
            scopes_to_check = [
                str(r[0]) for r in conn.execute("SELECT DISTINCT node_scope FROM command_history").fetchall()
            ]
        else:
            scopes_to_check = affected_scopes

        for scope in scopes_to_check:
            cnt = int(
                conn.execute(
                    "SELECT COUNT(*) FROM command_history WHERE node_scope = ?",
                    (scope,),
                ).fetchone()[0]
            )
            if cnt > MAX_NODE_SCOPE_HISTORY:
                excess = cnt - MAX_NODE_SCOPE_HISTORY
                conn.execute(
                    "DELETE FROM command_history WHERE id IN ("
                    "  SELECT id FROM command_history WHERE node_scope = ? "
                    "  ORDER BY last_used_ms ASC, id ASC LIMIT ?"
                    ")",
                    (scope, excess),
                )

        total = int(conn.execute("SELECT COUNT(*) FROM command_history").fetchone()[0])
        if total > MAX_USER_HISTORY:
            excess = total - MAX_USER_HISTORY
            conn.execute(
                "DELETE FROM command_history WHERE id IN ("
                "  SELECT id FROM command_history ORDER BY last_used_ms ASC, id ASC LIMIT ?"
                ")",
                (excess,),
            )

    def _upsert_history_row_locked(
        self,
        conn: sqlite3.Connection,
        *,
        node_scope: str,
        last_node_id: str,
        os_family: str,
        os_alias: str,
        protocol: str,
        cli_mode: str,
        command: str,
        cmd_hash: str,
        use_count: int,
        first_seen_ms: int,
        last_used_ms: int,
        merge_max_count: bool = False,
    ) -> bool:
        existed = (
            conn.execute(
                "SELECT 1 FROM command_history WHERE node_scope = ? AND cli_mode = ? AND cmd_hash = ?",
                (node_scope, cli_mode, cmd_hash),
            ).fetchone()
            is not None
        )
        if merge_max_count:
            count_expr = "MIN(?, MAX(command_history.use_count, excluded.use_count))"
        else:
            count_expr = "MIN(?, command_history.use_count + excluded.use_count)"
        pair_update_cond = (
            "(excluded.os_alias != '' OR excluded.os_family NOT IN ('', 'unknown')) "
            "AND ("
            "    (command_history.os_alias = '' AND command_history.os_family IN ('', 'unknown')) "
            "    OR excluded.last_used_ms >= command_history.last_used_ms "
            "    OR ("
            "        command_history.os_alias = '' "
            "        AND excluded.os_alias != '' "
            "        AND excluded.os_family = command_history.os_family"
            "    )"
            ") "
            "AND NOT ("
            "    excluded.os_alias = '' "
            "    AND command_history.os_alias != '' "
            "    AND excluded.os_family = command_history.os_family"
            ")"
        )
        conn.execute(
            f"""
            INSERT INTO command_history (
                node_scope, last_node_id, os_family, os_alias, protocol, cli_mode,
                command, cmd_hash, use_count, first_seen_ms, last_used_ms
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            ON CONFLICT(node_scope, cli_mode, cmd_hash) DO UPDATE SET
                use_count = {count_expr},
                last_used_ms = MAX(command_history.last_used_ms, excluded.last_used_ms),
                first_seen_ms = MIN(command_history.first_seen_ms, excluded.first_seen_ms),
                last_node_id = CASE
                    WHEN excluded.last_used_ms >= command_history.last_used_ms AND excluded.last_node_id != ''
                    THEN excluded.last_node_id
                    ELSE command_history.last_node_id
                END,
                os_family = CASE
                    WHEN {pair_update_cond}
                    THEN excluded.os_family
                    ELSE command_history.os_family
                END,
                os_alias = CASE
                    WHEN {pair_update_cond}
                    THEN excluded.os_alias
                    ELSE command_history.os_alias
                END,
                protocol = CASE
                    WHEN excluded.protocol != '' THEN excluded.protocol
                    ELSE command_history.protocol
                END
            """,
            (
                node_scope,
                last_node_id,
                os_family,
                os_alias,
                protocol,
                cli_mode,
                command,
                cmd_hash,
                use_count,
                first_seen_ms,
                last_used_ms,
                MAX_USE_COUNT,
            ),
        )
        return not existed

    def _upsert_prepared_batches_locked(
        self,
        conn: sqlite3.Connection,
        prepared: list[dict[str, Any]],
    ) -> None:
        inserted_new = 0
        affected_scopes: set[str] = set()
        conn.execute("BEGIN IMMEDIATE")
        try:
            for item in prepared:
                for cmd, mode, ts_ms in item["entries"]:
                    cmd_hash = _compute_cmd_hash(cmd)
                    was_new = self._upsert_history_row_locked(
                        conn,
                        node_scope=item["node_scope"],
                        last_node_id=item["last_node_id"],
                        os_family=item["os_family"],
                        os_alias=item["os_alias"],
                        protocol=item["protocol"],
                        cli_mode=mode,
                        command=cmd,
                        cmd_hash=cmd_hash,
                        use_count=1,
                        first_seen_ms=ts_ms,
                        last_used_ms=ts_ms,
                        merge_max_count=False,
                    )
                    if was_new:
                        inserted_new += 1
                        affected_scopes.add(item["node_scope"])
            if inserted_new > 0 or self._counts_dirty:
                self._prune_quotas_locked(conn, affected_scopes)
            conn.execute("COMMIT")
            self._counts_dirty = False
        except BaseException:
            with suppress(sqlite3.Error):
                conn.execute("ROLLBACK")
            self._counts_dirty = True
            raise

    def close(self, *, drain: bool = False, drain_timeout: float = DEFAULT_DRAIN_TIMEOUT_SECONDS) -> None:
        """Close store idempotently, optionally draining queued batches (with inline caller fallback)."""
        deadline = time.monotonic() + max(0.0, float(drain_timeout))
        with self._queue_lock:
            if not self._closed:
                self._closed = True
                if drain and not self._db_closed:
                    self._drain_on_close = True
                self._queue_cond.notify_all()
            worker = self._worker_thread

        if worker is not None and worker is not threading.current_thread():
            worker.join(timeout=max(0.0, deadline - time.monotonic()))

        if drain:
            while time.monotonic() < deadline:
                with self._queue_lock:
                    if not self._pending_batches:
                        break
                    active_worker = self._worker_thread
                    active_alive = (
                        self._worker_running
                        and active_worker is not None
                        and active_worker.is_alive()
                        and active_worker is not threading.current_thread()
                    )
                    if active_alive:
                        batches = None
                    else:
                        batches = []
                        while self._pending_batches and len(batches) < _WORKER_DRAIN_CHUNK:
                            batches.append(self._pending_batches.popleft())
                if active_alive and active_worker is not None:
                    active_worker.join(timeout=min(0.05, max(0.0, deadline - time.monotonic())))
                    continue
                if batches:
                    with suppress(Exception):
                        self._write_captured_batches_from_worker(batches)

        with self._queue_lock:
            if not drain:
                self._pending_batches.clear()

        with self._db_lock:
            self._db_closed = True
            if self._conn is not None:
                with suppress(sqlite3.Error):
                    self._conn.close()
                self._conn = None

    def record_commands(
        self,
        *,
        meta: dict[str, Any],
        node_id: str,
        items: list[tuple[str, str, int]],
        client_event_id: str = "",
        incognito: bool = False,
        known_secrets: Iterable[str] = (),
    ) -> dict[str, Any]:
        """Validate, sanitize fail-closed, deduplicate, and persist recorded commands."""
        total = len(items)
        if incognito or not meta["history_enabled"]:
            return {"recorded": 0, "dropped": total, "deduplicated": False}

        now_ms = _now_ms()
        accepted: list[tuple[str, str, int]] = []
        dropped = 0
        for raw_cmd, cli_mode, ts_ms in items:
            if should_drop_command(
                raw_cmd,
                incognito=False,
                history_enabled=True,
                known_secrets=known_secrets,
            ):
                dropped += 1
                continue
            accepted.append((raw_cmd.strip(), cli_mode, _validate_record_timestamp_ms(ts_ms, now_ms)))

        rec_fam = str(meta.get("os_family") or "unknown")
        rec_alias = str(meta.get("os_alias") or "")
        if rec_fam in ("", "unknown") and rec_alias and resolve_completion_os_family(rec_alias) != "unknown":
            rec_fam, rec_alias = _resolve_os_pair(rec_alias)

        with self._db_lock:
            self._assert_open_public_locked()
            if not accepted and not client_event_id and not os.path.lexists(self.db_path) and self._conn is None:
                return {"recorded": 0, "dropped": dropped, "deduplicated": False}
            conn = self._ensure_conn_locked(create=True)
            assert conn is not None

            inserted_new = 0
            affected_scopes: set[str] = set()
            conn.execute("BEGIN IMMEDIATE")
            try:
                if client_event_id:
                    existing_evt = conn.execute(
                        "SELECT recorded_count, dropped_count FROM completion_ingest_events WHERE client_event_id = ?",
                        (client_event_id,),
                    ).fetchone()
                    if existing_evt is not None:
                        conn.execute("ROLLBACK")
                        return {
                            "recorded": int(existing_evt[0]),
                            "dropped": int(existing_evt[1]),
                            "deduplicated": True,
                        }

                for cmd, mode, ts_ms in accepted:
                    was_new = self._upsert_history_row_locked(
                        conn,
                        node_scope=meta["node_scope"],
                        last_node_id=node_id,
                        os_family=rec_fam,
                        os_alias=rec_alias,
                        protocol=meta["protocol"],
                        cli_mode=mode,
                        command=cmd,
                        cmd_hash=_compute_cmd_hash(cmd),
                        use_count=1,
                        first_seen_ms=ts_ms,
                        last_used_ms=ts_ms,
                        merge_max_count=False,
                    )
                    if was_new:
                        inserted_new += 1
                        affected_scopes.add(meta["node_scope"])

                if client_event_id:
                    conn.execute(
                        "INSERT INTO completion_ingest_events (client_event_id, recorded_count, dropped_count, created_ms) "
                        "VALUES (?, ?, ?, ?)",
                        (client_event_id, len(accepted), dropped, now_ms),
                    )
                    cutoff_ms = now_ms - INGEST_EVENT_TTL_MS
                    conn.execute(
                        "DELETE FROM completion_ingest_events WHERE created_ms < ?",
                        (cutoff_ms,),
                    )
                    evt_cnt = int(
                        conn.execute("SELECT COUNT(*) FROM completion_ingest_events").fetchone()[0]
                    )
                    if evt_cnt > MAX_INGEST_EVENTS:
                        excess = evt_cnt - MAX_INGEST_EVENTS
                        conn.execute(
                            "DELETE FROM completion_ingest_events WHERE client_event_id IN ("
                            "  SELECT client_event_id FROM completion_ingest_events "
                            "  ORDER BY created_ms ASC, client_event_id ASC LIMIT ?"
                            ")",
                            (excess,),
                        )

                if inserted_new > 0 or self._counts_dirty:
                    self._prune_quotas_locked(conn, affected_scopes)

                conn.execute("COMMIT")
                self._counts_dirty = False
            except BaseException:
                with suppress(sqlite3.Error):
                    conn.execute("ROLLBACK")
                self._counts_dirty = True
                raise

        return {"recorded": len(accepted), "dropped": dropped, "deduplicated": False}

    def query_candidates(
        self,
        *,
        meta: dict[str, Any],
        query: str = "",
        cli_mode: str = "exec",
        limit: int = DEFAULT_BOOTSTRAP_MAX_CANDIDATES,
    ) -> list[dict[str, Any]]:
        """Rank completion candidates across the 4-tier hierarchy without creating DB on read."""
        now_ms = _now_ms()
        q_low = query.strip().lower()
        node_scope = meta["node_scope"]
        os_family = str(meta.get("os_family") or "unknown")
        os_alias = str(meta.get("os_alias") or "")
        protocol = meta["protocol"]
        target_scope = _row_completion_scope(os_family, os_alias)
        eff_risk_fam = resolve_completion_os_family(os_alias or os_family)

        node_rows: list[tuple[Any, ...]] = []
        snippet_rows: list[tuple[Any, ...]] = []
        os_rows: list[tuple[Any, ...]] = []
        cisco_rows: list[tuple[Any, ...]] = []

        with self._db_lock:
            self._assert_open_public_locked()
            conn = self._ensure_conn_locked(create=False)
            if conn is not None:
                node_rows = conn.execute(
                    "SELECT id, command, cmd_hash, cli_mode, use_count, last_used_ms "
                    "FROM command_history WHERE node_scope = ? AND cli_mode = ? "
                    "ORDER BY last_used_ms DESC, id DESC",
                    (node_scope, cli_mode),
                ).fetchall()
                snippet_rows = conn.execute(
                    "SELECT snippet_id, title, command_template, description, os_family, protocol, "
                    "folder_scope, pinned, use_count, last_used_ms, updated_ms "
                    "FROM user_snippets ORDER BY pinned DESC, updated_ms DESC, snippet_id ASC"
                ).fetchall()
                if target_scope in ALL_CISCO_COMPLETION_SCOPES:
                    cisco_rows = conn.execute(
                        "SELECT os_family, os_alias, command, cmd_hash, cli_mode, use_count, last_used_ms "
                        "FROM command_history "
                        "WHERE ("
                        "    os_family IN ('nos_cisco', 'ios', 'iosxe', 'iosxr', 'nxos', 'cisco') "
                        "    OR (os_family = 'unknown' AND os_alias != '')"
                        ") "
                        "  AND cli_mode = ? "
                        "  AND node_scope != ?",
                        (cli_mode, node_scope),
                    ).fetchall()
                elif os_family and os_family != "unknown":
                    os_rows = conn.execute(
                        "SELECT command, cmd_hash, cli_mode, SUM(use_count) AS total_use, MAX(last_used_ms) AS max_last "
                        "FROM command_history WHERE os_family = ? AND cli_mode = ? AND node_scope != ? "
                        "GROUP BY command, cmd_hash, cli_mode",
                        (os_family, cli_mode, node_scope),
                    ).fetchall()
                elif target_scope not in ("", "unknown"):
                    os_rows = conn.execute(
                        "SELECT command, cmd_hash, cli_mode, SUM(use_count) AS total_use, MAX(last_used_ms) AS max_last "
                        "FROM command_history "
                        "WHERE os_family = 'unknown' AND LOWER(os_alias) = ? AND cli_mode = ? AND node_scope != ? "
                        "GROUP BY command, cmd_hash, cli_mode",
                        (target_scope, cli_mode, node_scope),
                    ).fetchall()

        best_by_key: dict[tuple[str, str], dict[str, Any]] = {}

        def _consider(cand: dict[str, Any]) -> None:
            key = (cand["cli_mode"], cand["command"])
            prev = best_by_key.get(key)
            if prev is None or cand["score"] > prev["score"]:
                best_by_key[key] = cand

        # Tier 1: node_history
        for hid, cmd, chash, mode, ucnt, last_ms in node_rows:
            bonus = _match_bonus(q_low, str(cmd).lower())
            if bonus < 0:
                continue
            score = 1000.0 + _frecency_score(int(ucnt), int(last_ms), now_ms) + bonus
            _consider({
                "command": str(cmd),
                "source": "node_history",
                "risk_tier": classify_completion_risk_tier(str(cmd), os_family=eff_risk_fam),
                "cli_mode": str(mode),
                "score": score,
                "use_count": min(MAX_USE_COUNT, int(ucnt)),
                "last_used_ms": int(last_ms),
                "title": "",
                "description": "",
                "snippet_id": "",
                "history_id": int(hid),
                "cmd_hash": str(chash),
                "pinned": False,
            })

        # Tier 2: snippets
        for row in snippet_rows:
            sid, title, cmd_tpl, desc, s_os, s_proto, _folder, pinned, ucnt, last_ms, upd_ms = row
            if not _matches_snippet_target_scope(str(s_os), target_scope):
                continue
            if s_proto and protocol and str(s_proto).lower() != protocol.lower():
                continue
            cmd_bonus = _match_bonus(q_low, str(cmd_tpl).lower())
            title_bonus = _match_bonus(q_low, str(title).lower())
            desc_bonus = _match_bonus(q_low, str(desc).lower())
            bonus = max(cmd_bonus, title_bonus, desc_bonus)
            if q_low and bonus < 0:
                continue
            ref_ms = int(last_ms) if int(last_ms) > 0 else int(upd_ms)
            score = (
                600.0
                + (100.0 if bool(pinned) else 0.0)
                + _frecency_score(int(ucnt), ref_ms, now_ms)
                + max(0.0, bonus)
            )
            _consider({
                "command": str(cmd_tpl),
                "source": "snippet",
                "risk_tier": classify_completion_risk_tier(str(cmd_tpl), os_family=eff_risk_fam),
                "cli_mode": cli_mode,
                "score": score,
                "use_count": min(MAX_USE_COUNT, int(ucnt)),
                "last_used_ms": int(last_ms),
                "title": str(title),
                "description": str(desc),
                "snippet_id": str(sid),
                "history_id": 0,
                "cmd_hash": _compute_cmd_hash(str(cmd_tpl)),
                "pinned": bool(pinned),
            })

        # Tier 3: os_history (granular Cisco sub-OS isolation + bounded legacy [200.0, 299.0] fallback)
        if target_scope in ALL_CISCO_COMPLETION_SCOPES:
            if target_scope == "nos_cisco":
                all_agg: dict[tuple[str, str, str], list[int]] = {}
                for r_fam, r_alias, cmd, chash, mode, ucnt, last_ms in cisco_rows:
                    r_scope = _row_completion_scope(str(r_fam), str(r_alias))
                    if r_scope not in ALL_CISCO_COMPLETION_SCOPES:
                        continue
                    key = (str(cmd), str(chash), str(mode))
                    u_val = max(0, int(ucnt or 0))
                    l_val = int(last_ms or 0)
                    acc = all_agg.get(key)
                    if acc is None:
                        all_agg[key] = [min(MAX_USE_COUNT, u_val), l_val]
                    else:
                        acc[0] = min(MAX_USE_COUNT, acc[0] + u_val)
                        acc[1] = max(acc[1], l_val)
                for (cmd, chash, mode), (total_use, max_last) in all_agg.items():
                    bonus = _match_bonus(q_low, cmd.lower())
                    if bonus < 0:
                        continue
                    clamped_use = min(MAX_USE_COUNT, max(0, int(total_use)))
                    score = 300.0 + _frecency_score(clamped_use, int(max_last), now_ms) + bonus
                    _consider({
                        "command": cmd,
                        "source": "os_history",
                        "risk_tier": classify_completion_risk_tier(cmd, os_family=eff_risk_fam),
                        "cli_mode": mode,
                        "score": score,
                        "use_count": clamped_use,
                        "last_used_ms": int(max_last),
                        "title": "",
                        "description": "",
                        "snippet_id": "",
                        "history_id": 0,
                        "cmd_hash": chash,
                        "pinned": False,
                    })
            else:
                exact_agg: dict[tuple[str, str, str], list[int]] = {}
                legacy_agg: dict[tuple[str, str, str], list[int]] = {}
                for r_fam, r_alias, cmd, chash, mode, ucnt, last_ms in cisco_rows:
                    r_scope = _row_completion_scope(str(r_fam), str(r_alias))
                    key = (str(cmd), str(chash), str(mode))
                    u_val = max(0, int(ucnt or 0))
                    l_val = int(last_ms or 0)
                    if r_scope == target_scope:
                        acc = exact_agg.get(key)
                        if acc is None:
                            exact_agg[key] = [min(MAX_USE_COUNT, u_val), l_val]
                        else:
                            acc[0] = min(MAX_USE_COUNT, acc[0] + u_val)
                            acc[1] = max(acc[1], l_val)
                    elif r_scope == "nos_cisco":
                        acc = legacy_agg.get(key)
                        if acc is None:
                            legacy_agg[key] = [min(MAX_USE_COUNT, u_val), l_val]
                        else:
                            acc[0] = min(MAX_USE_COUNT, acc[0] + u_val)
                            acc[1] = max(acc[1], l_val)
                for (cmd, chash, mode), (total_use, max_last) in exact_agg.items():
                    bonus = _match_bonus(q_low, cmd.lower())
                    if bonus < 0:
                        continue
                    clamped_use = min(MAX_USE_COUNT, max(0, int(total_use)))
                    score = 300.0 + _frecency_score(clamped_use, int(max_last), now_ms) + bonus
                    _consider({
                        "command": cmd,
                        "source": "os_history",
                        "risk_tier": classify_completion_risk_tier(cmd, os_family=eff_risk_fam),
                        "cli_mode": mode,
                        "score": score,
                        "use_count": clamped_use,
                        "last_used_ms": int(max_last),
                        "title": "",
                        "description": "",
                        "snippet_id": "",
                        "history_id": 0,
                        "cmd_hash": chash,
                        "pinned": False,
                    })
                for key, (total_use, max_last) in legacy_agg.items():
                    if key in exact_agg:
                        continue
                    cmd, chash, mode = key
                    bonus = _match_bonus(q_low, cmd.lower())
                    if bonus < 0:
                        continue
                    clamped_use = min(MAX_USE_COUNT, max(0, int(total_use)))
                    score = 200.0 + min(
                        99.0,
                        0.5 * (_frecency_score(clamped_use, int(max_last), now_ms) + bonus),
                    )
                    _consider({
                        "command": cmd,
                        "source": "os_history",
                        "risk_tier": classify_completion_risk_tier(cmd, os_family=eff_risk_fam),
                        "cli_mode": mode,
                        "score": score,
                        "use_count": clamped_use,
                        "last_used_ms": int(max_last),
                        "title": "",
                        "description": "",
                        "snippet_id": "",
                        "history_id": 0,
                        "cmd_hash": chash,
                        "pinned": False,
                    })
        else:
            for cmd, chash, mode, total_use, max_last in os_rows:
                bonus = _match_bonus(q_low, str(cmd).lower())
                if bonus < 0:
                    continue
                clamped_use = min(MAX_USE_COUNT, max(0, int(total_use or 0)))
                score = 300.0 + _frecency_score(clamped_use, int(max_last or 0), now_ms) + bonus
                _consider({
                    "command": str(cmd),
                    "source": "os_history",
                    "risk_tier": classify_completion_risk_tier(str(cmd), os_family=eff_risk_fam),
                    "cli_mode": str(mode),
                    "score": score,
                    "use_count": clamped_use,
                    "last_used_ms": int(max_last or 0),
                    "title": "",
                    "description": "",
                    "snippet_id": "",
                    "history_id": 0,
                    "cmd_hash": str(chash),
                    "pinned": False,
                })

        # Tier 4: open-source OS catalog
        cat_entries = _get_catalog_entries_for_scope(target_scope)
        for cmd, desc, mode in cat_entries:
            if mode != cli_mode:
                continue
            cmd_bonus = _match_bonus(q_low, cmd.lower())
            desc_bonus = _match_bonus(q_low, desc.lower())
            bonus = max(cmd_bonus, desc_bonus)
            if q_low and bonus < 0:
                continue
            score = 100.0 + max(0.0, bonus)
            _consider({
                "command": cmd,
                "source": "catalog",
                "risk_tier": classify_completion_risk_tier(cmd, os_family=eff_risk_fam),
                "cli_mode": mode,
                "score": score,
                "use_count": 0,
                "last_used_ms": 0,
                "title": "",
                "description": desc,
                "snippet_id": "",
                "history_id": 0,
                "cmd_hash": _compute_cmd_hash(cmd),
                "pinned": False,
            })

        ranked = sorted(
            best_by_key.values(),
            key=lambda c: (-float(c["score"]), -int(c["last_used_ms"]), str(c["command"])),
        )
        return ranked[:limit]

    def list_history(
        self,
        *,
        query: str = "",
        node_scope: str = "",
        os_family: str = "",
        cli_mode: str = "",
        limit: int = DEFAULT_LIST_HISTORY_LIMIT,
    ) -> list[dict[str, Any]]:
        """Read-only history query (create=False) ordered by recency with granular OS filtering."""
        q_low = query.strip().lower()
        filter_scope = resolve_completion_os_scope(os_family)
        with self._db_lock:
            self._assert_open_public_locked()
            conn = self._ensure_conn_locked(create=False)
            if conn is None:
                return []
            clauses: list[str] = []
            params: list[Any] = []
            if node_scope and node_scope != "global":
                clauses.append("node_scope = ?")
                params.append(node_scope)
            if cli_mode:
                clauses.append("cli_mode = ?")
                params.append(cli_mode)
            if q_low:
                escaped = q_low.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")
                clauses.append("LOWER(command) LIKE ? ESCAPE '\\'")
                params.append(f"%{escaped}%")
            where_sql = f" WHERE {' AND '.join(clauses)}" if clauses else ""
            if filter_scope:
                limit_sql = ""
            else:
                params.append(int(limit))
                limit_sql = " LIMIT ?"
            rows = conn.execute(
                "SELECT id, node_scope, last_node_id, os_family, os_alias, protocol, "
                "cli_mode, command, cmd_hash, use_count, first_seen_ms, last_used_ms "
                f"FROM command_history{where_sql} "
                f"ORDER BY last_used_ms DESC, id DESC{limit_sql}",
                tuple(params),
            ).fetchall()

        out: list[dict[str, Any]] = []
        for r in rows:
            hid, sc, last_nid, row_os_fam, row_os_alias, proto, mode, cmd, chash, ucnt, first_ms, last_ms = r
            row_fam_str = str(row_os_fam)
            row_alias_str = str(row_os_alias)
            if filter_scope and not _matches_history_os_filter(row_fam_str, row_alias_str, filter_scope):
                continue
            risk_os = row_fam_str if row_fam_str not in ("", "unknown") else row_alias_str
            out.append({
                "history_id": int(hid),
                "node_scope": str(sc),
                "last_node_id": str(last_nid),
                "os_family": row_fam_str,
                "os_alias": row_alias_str,
                "protocol": str(proto),
                "cli_mode": str(mode),
                "command": str(cmd),
                "cmd_hash": str(chash),
                "use_count": min(MAX_USE_COUNT, int(ucnt)),
                "first_seen_ms": int(first_ms),
                "last_used_ms": int(last_ms),
                "risk_tier": classify_completion_risk_tier(str(cmd), os_family=risk_os),
            })
            if len(out) >= limit:
                break
        return out

    def delete_history_entry(
        self,
        *,
        history_id: int = 0,
        node_scope: str = "",
        cmd_hash: str = "",
        cli_mode: str = "",
    ) -> int:
        with self._db_lock:
            self._assert_open_public_locked()
            conn = self._ensure_conn_locked(create=False)
            if conn is None:
                return 0
            conn.execute("BEGIN IMMEDIATE")
            try:
                if history_id > 0:
                    if node_scope and node_scope != "global":
                        cur = conn.execute(
                            "DELETE FROM command_history WHERE id = ? AND node_scope = ?",
                            (history_id, node_scope),
                        )
                    else:
                        cur = conn.execute("DELETE FROM command_history WHERE id = ?", (history_id,))
                else:
                    clauses = ["cmd_hash = ?"]
                    params: list[Any] = [cmd_hash]
                    if node_scope and node_scope != "global":
                        clauses.append("node_scope = ?")
                        params.append(node_scope)
                    if cli_mode:
                        clauses.append("cli_mode = ?")
                        params.append(cli_mode)
                    cur = conn.execute(
                        f"DELETE FROM command_history WHERE {' AND '.join(clauses)}",
                        tuple(params),
                    )
                deleted = max(0, int(cur.rowcount or 0))
                conn.execute("COMMIT")
                return deleted
            except BaseException:
                with suppress(sqlite3.Error):
                    conn.execute("ROLLBACK")
                raise

    def clear_history(
        self,
        *,
        node_scope: str = "",
        os_family: str = "",
        clear_all: bool = False,
    ) -> int:
        filter_scope = resolve_completion_os_scope(os_family)
        with self._db_lock:
            self._assert_open_public_locked()
            conn = self._ensure_conn_locked(create=False)
            if conn is None:
                return 0
            conn.execute("BEGIN IMMEDIATE")
            try:
                if clear_all:
                    cur = conn.execute("DELETE FROM command_history")
                    deleted = max(0, int(cur.rowcount or 0))
                elif node_scope and node_scope != "global" and not filter_scope:
                    cur = conn.execute(
                        "DELETE FROM command_history WHERE node_scope = ?",
                        (node_scope,),
                    )
                    deleted = max(0, int(cur.rowcount or 0))
                elif not filter_scope:
                    deleted = 0
                else:
                    if node_scope and node_scope != "global":
                        rows = conn.execute(
                            "SELECT id, os_family, os_alias FROM command_history WHERE node_scope = ?",
                            (node_scope,),
                        ).fetchall()
                    else:
                        rows = conn.execute(
                            "SELECT id, os_family, os_alias FROM command_history"
                        ).fetchall()
                    target_ids = [
                        int(r[0])
                        for r in rows
                        if _matches_history_os_filter(str(r[1]), str(r[2]), filter_scope)
                    ]
                    deleted = 0
                    for i in range(0, len(target_ids), 500):
                        chunk = target_ids[i : i + 500]
                        placeholders = ",".join("?" for _ in chunk)
                        cur = conn.execute(
                            f"DELETE FROM command_history WHERE id IN ({placeholders})",
                            tuple(chunk),
                        )
                        deleted += max(0, int(cur.rowcount or 0))
                conn.execute("COMMIT")
                return deleted
            except BaseException:
                with suppress(sqlite3.Error):
                    conn.execute("ROLLBACK")
                raise

    def upsert_snippet(
        self,
        *,
        snippet_id: str,
        title: str,
        command_template: str,
        description: str,
        os_family: str,
        protocol: str,
        folder_scope: str,
        pinned: bool,
    ) -> dict[str, Any]:
        now_ms = _now_ms()
        with self._db_lock:
            self._assert_open_public_locked()
            conn = self._ensure_conn_locked(create=True)
            assert conn is not None
            conn.execute("BEGIN IMMEDIATE")
            try:
                existing = conn.execute(
                    "SELECT use_count, last_used_ms FROM user_snippets WHERE snippet_id = ?",
                    (snippet_id,),
                ).fetchone()
                if existing is None:
                    cnt = int(conn.execute("SELECT COUNT(*) FROM user_snippets").fetchone()[0])
                    if cnt >= MAX_SNIPPETS:
                        raise InvalidConfigurationError(
                            f"Snippet limit reached ({MAX_SNIPPETS})"
                        )
                    use_cnt = 0
                    last_ms = 0
                else:
                    use_cnt = min(MAX_USE_COUNT, int(existing[0]))
                    last_ms = int(existing[1])

                conn.execute(
                    """
                    INSERT INTO user_snippets (
                        snippet_id, title, command_template, description, os_family, protocol,
                        folder_scope, pinned, use_count, last_used_ms, updated_ms
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    ON CONFLICT(snippet_id) DO UPDATE SET
                        title = excluded.title,
                        command_template = excluded.command_template,
                        description = excluded.description,
                        os_family = excluded.os_family,
                        protocol = excluded.protocol,
                        folder_scope = excluded.folder_scope,
                        pinned = excluded.pinned,
                        updated_ms = excluded.updated_ms
                    """,
                    (
                        snippet_id,
                        title,
                        command_template,
                        description,
                        os_family,
                        protocol,
                        folder_scope,
                        1 if pinned else 0,
                        use_cnt,
                        last_ms,
                        now_ms,
                    ),
                )
                all_rows = conn.execute(
                    "SELECT snippet_id, title, command_template, description, os_family, protocol, "
                    "folder_scope, pinned, use_count, last_used_ms, updated_ms FROM user_snippets"
                ).fetchall()
                snippets_payload = [
                    {
                        "snippet_id": r[0],
                        "title": r[1],
                        "command_template": r[2],
                        "description": r[3],
                        "os_family": r[4],
                        "protocol": r[5],
                        "folder_scope": r[6],
                        "pinned": bool(r[7]),
                        "use_count": int(r[8]),
                        "last_used_ms": int(r[9]),
                        "updated_ms": int(r[10]),
                    }
                    for r in all_rows
                ]
                encoded_len = len(
                    json.dumps(snippets_payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
                )
                if encoded_len > MAX_SNIPPETS_JSON_BYTES:
                    raise InvalidConfigurationError(
                        f"Total snippets JSON exceeds maximum size of {MAX_SNIPPETS_JSON_BYTES} bytes"
                    )
                row = conn.execute(
                    "SELECT snippet_id, title, command_template, description, os_family, protocol, "
                    "folder_scope, pinned, use_count, last_used_ms, updated_ms "
                    "FROM user_snippets WHERE snippet_id = ?",
                    (snippet_id,),
                ).fetchone()
                conn.execute("COMMIT")
            except BaseException:
                with suppress(sqlite3.Error):
                    conn.execute("ROLLBACK")
                raise
        assert row is not None
        return _row_to_snippet_dict(row)

    def list_snippets(
        self,
        *,
        os_family: str = "",
        protocol: str = "",
        folder_scope: str = "",
        query: str = "",
    ) -> list[dict[str, Any]]:
        q_low = query.strip().lower()
        filter_scope = resolve_completion_os_scope(os_family)
        with self._db_lock:
            self._assert_open_public_locked()
            conn = self._ensure_conn_locked(create=False)
            if conn is None:
                return []
            rows = conn.execute(
                "SELECT snippet_id, title, command_template, description, os_family, protocol, "
                "folder_scope, pinned, use_count, last_used_ms, updated_ms "
                "FROM user_snippets ORDER BY pinned DESC, updated_ms DESC, snippet_id ASC"
            ).fetchall()

        out: list[dict[str, Any]] = []
        for row in rows:
            d = _row_to_snippet_dict(row)
            if filter_scope and not _matches_snippet_filter_scope(d["os_family"], filter_scope):
                continue
            if protocol and d["protocol"].lower() != protocol.lower():
                continue
            if folder_scope and d["folder_scope"] != folder_scope:
                continue
            if q_low and (
                q_low not in d["title"].lower()
                and q_low not in d["command_template"].lower()
                and q_low not in d["description"].lower()
            ):
                continue
            out.append(d)
        return out

    def delete_snippet(self, snippet_id: str) -> bool:
        with self._db_lock:
            self._assert_open_public_locked()
            conn = self._ensure_conn_locked(create=False)
            if conn is None:
                return False
            conn.execute("BEGIN IMMEDIATE")
            try:
                cur = conn.execute("DELETE FROM user_snippets WHERE snippet_id = ?", (snippet_id,))
                deleted = int(cur.rowcount or 0) > 0
                conn.execute("COMMIT")
                return deleted
            except BaseException:
                with suppress(sqlite3.Error):
                    conn.execute("ROLLBACK")
                raise

    def export_sync_snapshot_bytes(self) -> bytes | None:
        """Export deterministic Top-N history + snippets JSON bytes, or None if absent/empty."""
        with self._db_lock:
            self._assert_open_public_locked()
            conn = self._ensure_conn_locked(create=False)
            if conn is None:
                return None
            h_rows = conn.execute(
                "SELECT node_scope, last_node_id, os_family, os_alias, protocol, cli_mode, "
                "command, cmd_hash, use_count, first_seen_ms, last_used_ms "
                "FROM command_history"
            ).fetchall()
            s_rows = conn.execute(
                "SELECT snippet_id, title, command_template, description, os_family, protocol, "
                "folder_scope, pinned, use_count, last_used_ms, updated_ms "
                "FROM user_snippets ORDER BY pinned DESC, updated_ms DESC, snippet_id ASC"
            ).fetchall()

        if not h_rows and not s_rows:
            return None

        anchor_ms = max((int(r[10]) for r in h_rows), default=0)
        scored_history: list[tuple[float, dict[str, Any]]] = []
        for r in h_rows:
            node_scope, last_nid, os_fam, os_alias, proto, mode, cmd, chash, ucnt, first_ms, last_ms = r
            if should_drop_command(str(cmd), incognito=False, history_enabled=True):
                continue
            sc = _frecency_score(int(ucnt), int(last_ms), anchor_ms)
            scored_history.append((
                sc,
                {
                    "node_scope": str(node_scope),
                    "last_node_id": str(last_nid),
                    "os_family": str(os_fam or "unknown"),
                    "os_alias": str(os_alias),
                    "protocol": str(proto),
                    "cli_mode": str(mode),
                    "command": str(cmd),
                    "cmd_hash": str(chash),
                    "use_count": min(MAX_USE_COUNT, max(1, int(ucnt))),
                    "first_seen_ms": min(int(first_ms), int(last_ms)),
                    "last_used_ms": int(last_ms),
                },
            ))

        scored_history.sort(
            key=lambda pair: (
                -pair[0],
                -pair[1]["last_used_ms"],
                pair[1]["node_scope"],
                pair[1]["cli_mode"],
                pair[1]["cmd_hash"],
            )
        )
        per_scope: dict[str, int] = {}
        per_os: dict[str, int] = {}
        top_history: list[dict[str, Any]] = []
        for _sc, entry in scored_history:
            sc_key = entry["node_scope"]
            os_key = _row_completion_scope(entry["os_family"], entry["os_alias"])
            if per_scope.get(sc_key, 0) >= SYNC_CAP_PER_NODE_SCOPE:
                continue
            if per_os.get(os_key, 0) >= SYNC_CAP_PER_OS_FAMILY:
                continue
            per_scope[sc_key] = per_scope.get(sc_key, 0) + 1
            per_os[os_key] = per_os.get(os_key, 0) + 1
            top_history.append(entry)
            if len(top_history) >= SYNC_CAP_TOTAL_HISTORY:
                break

        snippets: list[dict[str, Any]] = []
        for r in s_rows[:MAX_SNIPPETS]:
            cand = {
                "snippet_id": str(r[0]),
                "title": str(r[1]),
                "command_template": str(r[2]),
                "description": str(r[3]),
                "os_family": str(r[4]),
                "protocol": str(r[5]),
                "folder_scope": str(r[6]),
                "pinned": bool(r[7]),
                "use_count": min(MAX_USE_COUNT, max(0, int(r[8]))),
                "last_used_ms": int(r[9]),
                "updated_ms": int(r[10]),
            }
            snippets.append(cand)
            s_bytes = len(
                json.dumps(snippets, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
            )
            if s_bytes > MAX_SNIPPETS_JSON_BYTES:
                snippets.pop()
                break

        if not top_history and not snippets:
            return None

        while True:
            payload = {
                "schema_version": COMPLETION_SYNC_SCHEMA_VERSION,
                "top_history": top_history,
                "snippets": snippets,
            }
            encoded = json.dumps(
                payload,
                sort_keys=True,
                separators=(",", ":"),
                ensure_ascii=False,
            ).encode("utf-8")
            if len(encoded) <= MAX_COMPLETION_SYNC_BYTES:
                return encoded
            if top_history:
                top_history.pop()
            elif snippets:
                snippets.pop()
            else:
                return None

    def merge_sync_snapshot(self, snapshot: dict[str, Any]) -> dict[str, int]:
        """Merge a pre-validated sync snapshot atomically inside BEGIN IMMEDIATE."""
        history_items = snapshot.get("top_history") or []
        snippet_items = snapshot.get("snippets") or []
        if not history_items and not snippet_items:
            return {"history_merged": 0, "snippets_merged": 0}

        with self._db_lock:
            self._assert_open_public_locked()
            conn = self._ensure_conn_locked(create=True)
            assert conn is not None
            inserted_new = 0
            affected_scopes: set[str] = set()
            conn.execute("BEGIN IMMEDIATE")
            try:
                for entry in history_items:
                    was_new = self._upsert_history_row_locked(
                        conn,
                        node_scope=entry["node_scope"],
                        last_node_id=entry["last_node_id"],
                        os_family=entry["os_family"],
                        os_alias=entry["os_alias"],
                        protocol=entry["protocol"],
                        cli_mode=entry["cli_mode"],
                        command=entry["command"],
                        cmd_hash=entry["cmd_hash"],
                        use_count=entry["use_count"],
                        first_seen_ms=entry["first_seen_ms"],
                        last_used_ms=entry["last_used_ms"],
                        merge_max_count=True,
                    )
                    if was_new:
                        inserted_new += 1
                        affected_scopes.add(entry["node_scope"])

                for sn in snippet_items:
                    conn.execute(
                        """
                        INSERT INTO user_snippets (
                            snippet_id, title, command_template, description, os_family, protocol,
                            folder_scope, pinned, use_count, last_used_ms, updated_ms
                        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                        ON CONFLICT(snippet_id) DO UPDATE SET
                            title = excluded.title,
                            command_template = excluded.command_template,
                            description = excluded.description,
                            os_family = excluded.os_family,
                            protocol = excluded.protocol,
                            folder_scope = excluded.folder_scope,
                            pinned = excluded.pinned,
                            use_count = MIN(?, MAX(user_snippets.use_count, excluded.use_count)),
                            last_used_ms = MAX(user_snippets.last_used_ms, excluded.last_used_ms),
                            updated_ms = excluded.updated_ms
                        WHERE excluded.updated_ms >= user_snippets.updated_ms
                        """,
                        (
                            sn["snippet_id"],
                            sn["title"],
                            sn["command_template"],
                            sn["description"],
                            sn["os_family"],
                            sn["protocol"],
                            sn["folder_scope"],
                            1 if sn["pinned"] else 0,
                            sn["use_count"],
                            sn["last_used_ms"],
                            sn["updated_ms"],
                            MAX_USE_COUNT,
                        ),
                    )
                if inserted_new > 0 or self._counts_dirty:
                    self._prune_quotas_locked(conn, affected_scopes)
                conn.execute("COMMIT")
                self._counts_dirty = False
                return {
                    "history_merged": len(history_items),
                    "snippets_merged": len(snippet_items),
                }
            except BaseException:
                with suppress(sqlite3.Error):
                    conn.execute("ROLLBACK")
                self._counts_dirty = True
                raise


class CompletionStoreHub:
    """Process-wide registry mapping canonical _hub_key(config) -> CompletionStore."""

    _lock = threading.Lock()
    _stores: ClassVar[dict[str, CompletionStore]] = {}
    _user_workspace_dirs: ClassVar[dict[str, set[str]]] = {}
    _atexit_registered = False

    @classmethod
    def _ensure_atexit_locked(cls) -> None:
        if not cls._atexit_registered:
            atexit.register(cls._atexit_close_all)
            cls._atexit_registered = True

    @classmethod
    def _latch_owner_locked(cls, store: CompletionStore, config: Any) -> None:
        raw_owner = getattr(config, "_owner_username", "")
        raw_ws = getattr(config, "_owner_workspace_dir", "")
        owner = raw_owner.strip() if isinstance(raw_owner, str) else ""
        ws_dir = os.path.normpath(os.path.abspath(raw_ws)) if isinstance(raw_ws, str) and raw_ws.strip() else ""
        if owner or ws_dir:
            bound = store.bind_owner(owner, ws_dir)
            if bound and ws_dir:
                cls._user_workspace_dirs.setdefault(bound, set()).add(ws_dir)

    @classmethod
    def get_store(cls, config: Any) -> CompletionStore:
        key = _hub_key(config)
        with cls._lock:
            cls._ensure_atexit_locked()
            store = cls._stores.get(key)
            if store is None or store._closed:
                store = CompletionStore(key)
                cls._stores[key] = store
            cls._latch_owner_locked(store, config)
            return store

    @classmethod
    def export_sync_snapshot_bytes(cls, config: Any) -> bytes | None:
        try:
            key = _hub_key(config)
        except InvalidConfigurationError:
            return None
        store = cls.get_store(config)
        for _ in range(2):
            try:
                return store.export_sync_snapshot_bytes()
            except _StoreClosedError:
                store = cls.get_store(config)
        _ = key
        return None

    @classmethod
    def merge_sync_snapshot(cls, config: Any, snapshot: dict[str, Any]) -> dict[str, int]:
        for attempt in range(2):
            store = cls.get_store(config)
            try:
                return store.merge_sync_snapshot(snapshot)
            except _StoreClosedError:
                if attempt == 1:
                    raise
        return {"history_merged": 0, "snippets_merged": 0}

    @classmethod
    def evict_user(cls, username: str, *, workspace_dirs: Iterable[str] = ()) -> int:
        if not isinstance(username, str) or not username.strip():
            return 0
        uname = username.strip()
        prefixes: set[str] = set()
        real_prefixes: set[str] = set()
        to_close: list[CompletionStore] = []
        with cls._lock:
            known_ws = cls._user_workspace_dirs.pop(uname, set())
            for d in (*known_ws, *workspace_dirs):
                if isinstance(d, str) and d.strip():
                    norm_d = os.path.normpath(os.path.abspath(d))
                    prefixes.add(norm_d)
                    with suppress(OSError):
                        real_prefixes.add(os.path.realpath(norm_d))

            for key, store in list(cls._stores.items()):
                match = store.owner_username == uname
                if not match:
                    for p in prefixes:
                        if key == p or key.startswith(p + os.sep):
                            match = True
                            break
                if not match and store.real_db_path:
                    for rp in real_prefixes:
                        if store.real_db_path == rp or store.real_db_path.startswith(rp + os.sep):
                            match = True
                            break
                if match:
                    to_close.append(cls._stores.pop(key))

        deadline = time.monotonic() + DEFAULT_DRAIN_TIMEOUT_SECONDS
        for store in to_close:
            rem = max(0.0, deadline - time.monotonic())
            with suppress(Exception):
                store.close(drain=True, drain_timeout=rem)
        return len(to_close)

    @classmethod
    def evict_all(cls, *, drain: bool = True, drain_timeout: float = DEFAULT_DRAIN_TIMEOUT_SECONDS) -> int:
        with cls._lock:
            to_close = list(cls._stores.values())
            cls._stores.clear()
            cls._user_workspace_dirs.clear()
        deadline = time.monotonic() + max(0.0, float(drain_timeout))
        for store in to_close:
            rem = max(0.0, deadline - time.monotonic())
            with suppress(Exception):
                store.close(drain=drain, drain_timeout=rem)
        return len(to_close)

    @classmethod
    def _atexit_close_all(cls) -> None:
        cls.evict_all(drain=True, drain_timeout=DEFAULT_DRAIN_TIMEOUT_SECONDS)


def enqueue_captured_commands_nowait(
    config: Any,
    *,
    node_id: str,
    commands: Iterable[str] = (),
    entries: Iterable[tuple[str, str]] = (),
    os_hint: str = "",
    protocol: str = "",
    cli_mode: str = "exec",
    incognito: bool = False,
    tags: Any = None,
    node_unique_id: str = "",
) -> bool:
    """Catch-all, zero-disk-I/O enqueue onto the store's daemon capture worker."""
    try:
        if incognito:
            return False
        raw_entries: list[tuple[str, str, int]] = []
        ts_now = _now_ms()
        for cmd in commands:
            if isinstance(cmd, str):
                raw_entries.append((cmd, cli_mode, ts_now))
        for item in entries:
            if isinstance(item, tuple) and len(item) >= 2 and isinstance(item[0], str):
                raw_entries.append((item[0], str(item[1] or cli_mode), ts_now))
        if not raw_entries:
            return False

        tags_snapshot = dict(tags) if isinstance(tags, dict) else tags
        store = CompletionStoreHub.get_store(config)
        return store.enqueue_nowait({
            "config": config,
            "node_id": str(node_id or ""),
            "node_unique_id": str(node_unique_id or ""),
            "os_hint": str(os_hint or ""),
            "protocol": str(protocol or ""),
            "tags": tags_snapshot,
            "incognito": False,
            "entries": raw_entries,
        })
    except Exception:  # noqa: BLE001
        return False


def _has_odd_trailing_backslash(s: str) -> bool:
    return ((len(s) - len(s.rstrip("\\"))) % 2) == 1


def _join_wrapped_segments(
    segments: list[str], cur: str, *, allow_backslash_cont: bool
) -> str:
    parts = list(segments) + [cur]
    acc = parts[0]
    for nxt in parts[1:]:
        if allow_backslash_cont and _has_odd_trailing_backslash(acc):
            acc = acc[:-1]
            nxt = nxt.removeprefix("> ")
        acc += nxt
    return acc


class TerminalLineTracker:
    """Zero-disk-I/O PTY stdout-echo line tracker with alt-screen, ignorespace, ECHO, and cli_mode."""

    @staticmethod
    def _compile_prompt_regex(prompt_regex: str) -> re.Pattern[str]:
        if not prompt_regex or prompt_regex == _DEFAULT_PROMPT_REGEX:
            return re.compile(r"\$[ \t]|#[ \t]|>[ \t]|\$|#|>")
        stripped_prompt = _TRAILING_UNESCAPED_DOLLAR_RE.sub("", prompt_regex)
        try:
            return re.compile(stripped_prompt)
        except re.error:
            return re.compile(r"\$[ \t]|#[ \t]|>[ \t]|\$|#|>")

    def __init__(
        self,
        *,
        prompt_regex: str = _DEFAULT_PROMPT_REGEX,
        os_family: str = "unknown",
        protocol: str = "ssh",
        child_fd: int | None = None,
        clock: Callable[[], float] = time.monotonic,
        enter_ttl_seconds: float = PENDING_ENTER_TTL_SECONDS,
    ) -> None:
        self.os_family = resolve_completion_os_family(os_family) if os_family else "unknown"
        self.protocol = str(protocol or "ssh").lower()
        self._child_fd = child_fd
        self._clock = clock
        self._enter_ttl_seconds = float(enter_ttl_seconds)
        self._prompt_re = self._compile_prompt_regex(prompt_regex)

        self.alt_screen_active = False
        self._incomplete_esc_buf = b""
        self._pending_enters: deque[tuple[float, bool]] = deque(maxlen=64)
        self._line_buf = ""
        self._last_prompt_prefix = ""
        self._last_prompt_blocked = False
        self._last_cli_mode = "exec"
        self._has_user_input_on_line = False
        self._first_input_was_ws = False
        self._prompt_from_resting = False
        self._wrapped_segments: list[str] = []
        self._wrap_depth = 0

    def _effective_os_family(self) -> str:
        fam = str(self.os_family or "unknown")
        if fam in _CANONICAL_OS_FAMILIES:
            return fam
        return resolve_completion_os_family(fam)

    def reset_pending_line(self) -> None:
        """Clear pending enters, wrapped segments, input flags, and cached prompt state."""
        self._pending_enters.clear()
        self._line_buf = ""
        self._wrapped_segments.clear()
        self._wrap_depth = 0
        self._has_user_input_on_line = False
        self._first_input_was_ws = False
        self._last_prompt_prefix = ""
        self._last_prompt_blocked = False
        self._prompt_from_resting = False

    def configure(
        self,
        *,
        prompt_regex: str | None = None,
        os_family: str | None = None,
        protocol: str | None = None,
    ) -> None:
        """Dynamically reconfigure prompt_regex, os_family, or protocol without losing buffered lines."""
        if os_family is not None:
            self.os_family = resolve_completion_os_family(os_family) if os_family else "unknown"
        if protocol is not None:
            self.protocol = str(protocol or "ssh").lower()
        if prompt_regex is not None:
            self._prompt_re = self._compile_prompt_regex(prompt_regex)
            self._last_prompt_prefix = ""
            self._last_prompt_blocked = False
            self._prompt_from_resting = False
            if self._line_buf:
                self._update_prompt_state(self._line_buf)
        elif os_family is not None and self._last_prompt_prefix:
            self._last_cli_mode = self._detect_cli_mode(self._last_prompt_prefix)

    def _is_local_echo_enabled(self) -> bool:
        if self.protocol != "local" or self._child_fd is None:
            return True
        try:
            import termios

            attrs = termios.tcgetattr(self._child_fd)
            return bool(attrs[3] & termios.ECHO)
        except Exception:  # noqa: BLE001
            return True

    def _expire_enters(self, now: float) -> None:
        while self._pending_enters and (now - self._pending_enters[0][0]) > self._enter_ttl_seconds:
            self._pending_enters.popleft()

    def _detect_cli_mode(self, prompt_prefix: str) -> str:
        low = prompt_prefix.lower()
        if "(config" in low or "config-" in low:
            return "config"
        eff_fam = self._effective_os_family()
        if eff_fam == "nos_6wind" and ("running" in low or "candidate" in low or "config" in low):
            return "config"
        if eff_fam == "nos_junos":
            stripped = prompt_prefix.rstrip()
            if stripped.endswith("#"):
                return "config"
            if stripped.endswith(">"):
                return "exec"
        return "exec"

    @staticmethod
    def _clean_line_preserve_ws(
        raw_line: str, *, preserve_leading_ws: bool = False
    ) -> str:
        """Clean ANSI/OSC/scroll artifacts while preserving bash prompt trailing (and optional leading) ws."""
        no_osc = _OSC_RE.sub("", raw_line)
        if not _ANSI_SCROLL_HINT_RE.search(no_osc):
            return no_osc
        trailing_ws = ""
        m_tws = _TRAILING_WS_BEFORE_SGR_RE.search(no_osc)
        if m_tws is not None:
            tws_tail = m_tws.group(0)
            has_cursor_back = tws_tail.startswith((
                " \x08",
                "\t\x08",
                " \x1b[D",
                "\t\x1b[D",
                " \x1b[1D",
                "\t\x1b[1D",
            ))
            if not has_cursor_back or not _TRAILING_CURSOR_LEFT_RE.search(
                no_osc[: m_tws.start()]
            ):
                trailing_ws = m_tws.group(1)
        leading_ws = ""
        if (
            preserve_leading_ws
            and not _CR_OR_CHA_RESET_RE.search(no_osc)
            and no_osc.startswith((" ", "\t"))
        ):
            leading_ws = no_osc[: len(no_osc) - len(no_osc.lstrip(" \t"))]
        cleaned = clean_cisco_scrolling(no_osc)
        if leading_ws and cleaned and not cleaned.startswith((" ", "\t")):
            cleaned = leading_ws + cleaned
        if trailing_ws and cleaned and not cleaned.endswith((" ", "\t")):
            cleaned += trailing_ws
        return cleaned

    def _strip_single_prompt_delimiter(self, prefix: str, remainder: str) -> str:
        if prefix.endswith((" ", "\t")):
            return remainder
        if self._prompt_from_resting and self._first_input_was_ws:
            return remainder
        if remainder.startswith((" ", "\t")):
            return remainder[1:]
        return remainder

    def _extract_command_from_line(
        self, raw_line: str, *, is_precleaned: bool = False
    ) -> tuple[str, str] | None:
        cleaned_line = raw_line if is_precleaned else self._clean_line_preserve_ws(raw_line)
        if not cleaned_line:
            return None

        # Exact prior prompt prefix preserves bash prompt space vs user ignorespace.
        if self._last_prompt_prefix and cleaned_line.startswith(self._last_prompt_prefix):
            if self._last_prompt_blocked:
                return None
            remainder = self._strip_single_prompt_delimiter(
                self._last_prompt_prefix,
                cleaned_line[len(self._last_prompt_prefix):],
            )
            if not remainder.strip():
                return None
            return (remainder, self._detect_cli_mode(self._last_prompt_prefix))

        if KEEPALIVE_BLOCKED_TAIL_RE.search(cleaned_line):
            return None

        match = self._prompt_re.search(cleaned_line)
        if match is None:
            match = _DEFAULT_FALLBACK_PROMPT_RE.search(cleaned_line)
        if match is None:
            return None
        prefix = cleaned_line[:match.end()]
        if KEEPALIVE_BLOCKED_TAIL_RE.search(prefix):
            return None
        remainder = self._strip_single_prompt_delimiter(
            prefix, cleaned_line[match.end():]
        )
        if not remainder.strip():
            return None
        return (remainder, self._detect_cli_mode(prefix))

    def _update_prompt_state(self, partial_line: str) -> None:
        if not partial_line:
            return
        cleaned = self._clean_line_preserve_ws(partial_line)
        if not cleaned:
            return
        # 1. Settled prompt prefix matches: never let mid-line >, #, or password: clobber it.
        if (
            self._last_prompt_prefix
            and not self._last_prompt_blocked
            and cleaned.startswith(self._last_prompt_prefix)
        ):
            if self._wrapped_segments:
                self._wrapped_segments.clear()
                self._wrap_depth = 0
            tail_after = cleaned[len(self._last_prompt_prefix):]
            if not self._has_user_input_on_line and tail_after.strip():
                if not KEEPALIVE_BLOCKED_TAIL_RE.search(cleaned):
                    reprompt_matches = list(self._prompt_re.finditer(cleaned))
                    fb_matches = list(_DEFAULT_FALLBACK_PROMPT_RE.finditer(cleaned))
                    ends_with_prompt = bool(
                        reprompt_matches
                        and not cleaned[reprompt_matches[-1].end():].strip()
                    ) or bool(
                        fb_matches and not cleaned[fb_matches[-1].end():].strip()
                    )
                    if not ends_with_prompt:
                        return
            else:
                if (
                    not self._has_user_input_on_line
                    and not self._last_prompt_prefix.endswith((" ", "\t"))
                    and tail_after in (" ", "\t")
                ):
                    self._last_prompt_prefix = cleaned
                    self._prompt_from_resting = True
                return
        # 2. Active soft-wrap or backslash continuation: preserve prompt across continuation lines.
        if self._wrapped_segments and not self._last_prompt_blocked:
            return
        # 3. Initial prompt evaluation (or overwrite via \r / CHA / reset / configure).
        if KEEPALIVE_BLOCKED_TAIL_RE.search(cleaned):
            self._last_prompt_blocked = True
            self._last_prompt_prefix = cleaned
            self._prompt_from_resting = False
            return
        if "\r" in partial_line:
            cr_tail_clean = self._clean_line_preserve_ws(
                partial_line.rsplit("\r", 1)[-1]
            )
            if cr_tail_clean and KEEPALIVE_BLOCKED_TAIL_RE.search(cr_tail_clean):
                self._last_prompt_blocked = True
                self._last_prompt_prefix = cr_tail_clean
                self._prompt_from_resting = False
                return
        matches = list(self._prompt_re.finditer(cleaned))
        if not self._has_user_input_on_line and (
            not matches or bool(cleaned[matches[-1].end():].strip())
        ):
            fb_matches = list(_DEFAULT_FALLBACK_PROMPT_RE.finditer(cleaned))
            if fb_matches and not cleaned[fb_matches[-1].end():].strip():
                matches = fb_matches
        if matches:
            if not self._has_user_input_on_line and not cleaned[matches[-1].end():].strip():
                match = matches[-1]
            else:
                match = matches[0]
            end_idx = match.end()
            self._prompt_from_resting = False
            if not self._has_user_input_on_line:
                if (
                    not cleaned[:end_idx].endswith((" ", "\t"))
                    and cleaned[end_idx:] in (" ", "\t")
                ):
                    end_idx += 1
                if cleaned[end_idx:] == "":
                    self._prompt_from_resting = True
            self._last_prompt_prefix = cleaned[:end_idx]
            self._last_prompt_blocked = False
            self._last_cli_mode = self._detect_cli_mode(self._last_prompt_prefix)

    def on_input(self, data: bytes) -> None:
        """Observe user bytes written toward PTY without capturing stdin directly."""
        try:
            if not data:
                return
            if b"\x03" in data:
                self.reset_pending_line()
                data = data[data.rfind(b"\x03") + 1:]
                if not data:
                    return
            eff_input = data
            if b"\x15" in eff_input:
                self._has_user_input_on_line = False
                if not self._wrapped_segments:
                    self._first_input_was_ws = False
                eff_input = eff_input[eff_input.rfind(b"\x15") + 1:]
            probe = eff_input.lstrip(b"\x01\x05\r\n")
            if probe and not self._has_user_input_on_line:
                self._has_user_input_on_line = True
                if not self._wrapped_segments:
                    self._first_input_was_ws = probe[:1] in (b" ", b"\t")
            now = self._clock()
            self._expire_enters(now)
            echo_ok = self._is_local_echo_enabled()
            enter_count = data.count(b"\r") + data.count(b"\n")
            if b"\r\n" in data:
                enter_count = max(1, enter_count - data.count(b"\r\n"))
            for _ in range(enter_count):
                self._pending_enters.append((now, echo_ok))
        except Exception:  # noqa: BLE001
            return

    def on_output(self, data: bytes) -> list[tuple[str, str]]:
        """Observe PTY stdout echo bytes and return completed (command, cli_mode) pairs."""
        results: list[tuple[str, str]] = []
        try:
            if not data:
                return results
            combined = self._incomplete_esc_buf + data
            m_inc = TRAILING_INCOMPLETE_ALT_RE.search(combined)
            if m_inc is not None:
                self._incomplete_esc_buf = combined[m_inc.start():]
                complete = combined[:m_inc.start()]
            else:
                self._incomplete_esc_buf = b""
                complete = combined

            # Split complete bytes around alt-screen toggles so lines inside alt screen are skipped
            pos = 0
            text_segments: list[str] = []
            for match in ALT_SCREEN_CSI_RE.finditer(complete):
                if not self.alt_screen_active and match.start() > pos:
                    text_segments.append(complete[pos:match.start()].decode("utf-8", errors="replace"))
                if match.group(1) is None:
                    self.alt_screen_active = False
                    self._line_buf = ""
                    self._wrapped_segments.clear()
                    self._wrap_depth = 0
                    self._last_prompt_prefix = ""
                    self._last_prompt_blocked = False
                    self._prompt_from_resting = False
                    self._has_user_input_on_line = False
                    self._first_input_was_ws = False
                else:
                    is_enter = match.group(2) == b"h"
                    for param in match.group(1).split(b";"):
                        if param in (b"47", b"1047", b"1049"):
                            self.alt_screen_active = is_enter
                            if is_enter:
                                self._line_buf = ""
                                self._pending_enters.clear()
                                self._wrapped_segments.clear()
                                self._wrap_depth = 0
                                self._last_prompt_prefix = ""
                                self._last_prompt_blocked = False
                                self._prompt_from_resting = False
                                self._has_user_input_on_line = False
                                self._first_input_was_ws = False
                pos = match.end()
            if not self.alt_screen_active and pos < len(complete):
                text_segments.append(complete[pos:].decode("utf-8", errors="replace"))

            if not text_segments:
                return results

            now = self._clock()
            self._expire_enters(now)
            allow_bs = self._effective_os_family() in ("linux", "unknown")
            stream_text = "".join(text_segments).replace("\r\n", "\n")

            for ch in stream_text:
                if ch == "\n":
                    raw_line = self._line_buf
                    self._line_buf = ""
                    if not self._pending_enters:
                        if self._has_user_input_on_line and not self._last_prompt_blocked:
                            cleaned_seg = self._clean_line_preserve_ws(
                                raw_line,
                                preserve_leading_ws=bool(self._wrapped_segments),
                            )
                            if self._last_prompt_prefix and cleaned_seg.startswith(self._last_prompt_prefix):
                                if cleaned_seg[len(self._last_prompt_prefix):].strip():
                                    self._wrapped_segments = [cleaned_seg]
                                    self._wrap_depth = 1
                                else:
                                    self._wrapped_segments.clear()
                                    self._wrap_depth = 0
                            elif self._wrapped_segments:
                                cur_chars = sum(len(s) for s in self._wrapped_segments) + len(cleaned_seg)
                                if (
                                    self._wrap_depth < _MAX_WRAPPED_SEGMENTS
                                    and cur_chars <= _MAX_WRAPPED_CHARS
                                ):
                                    self._wrapped_segments.append(cleaned_seg)
                                    self._wrap_depth += 1
                            elif (
                                self._extract_command_from_line(cleaned_seg, is_precleaned=True) is not None
                                and len(cleaned_seg) <= _MAX_WRAPPED_CHARS
                            ):
                                self._wrapped_segments = [cleaned_seg]
                                self._wrap_depth = 1
                        elif not self._wrapped_segments:
                            self._last_prompt_prefix = ""
                            self._last_prompt_blocked = False
                            self._prompt_from_resting = False
                    else:
                        _ts, echo_ok = self._pending_enters.popleft()
                        cleaned_cur = self._clean_line_preserve_ws(
                            raw_line,
                            preserve_leading_ws=bool(self._wrapped_segments),
                        )
                        if self._last_prompt_prefix and cleaned_cur.startswith(self._last_prompt_prefix):
                            self._wrapped_segments.clear()
                            self._wrap_depth = 0
                        full_line = _join_wrapped_segments(
                            self._wrapped_segments,
                            cleaned_cur,
                            allow_backslash_cont=allow_bs,
                        )
                        if (
                            echo_ok
                            and not self._last_prompt_blocked
                            and allow_bs
                            and _has_odd_trailing_backslash(full_line)
                            and (self._wrap_depth + 1) < _MAX_WRAPPED_SEGMENTS
                            and len(full_line) <= _MAX_WRAPPED_CHARS
                        ):
                            self._wrapped_segments = [full_line]
                            self._wrap_depth += 1
                            if not self._pending_enters:
                                self._has_user_input_on_line = False
                        else:
                            if echo_ok and not self._last_prompt_blocked:
                                extracted = self._extract_command_from_line(
                                    full_line, is_precleaned=True
                                )
                                if extracted is not None:
                                    results.append(extracted)
                            self._wrapped_segments.clear()
                            self._wrap_depth = 0
                            self._last_prompt_prefix = ""
                            self._last_prompt_blocked = False
                            self._prompt_from_resting = False
                            if not self._pending_enters:
                                self._has_user_input_on_line = False
                                self._first_input_was_ws = False
                else:
                    self._line_buf += ch
                    if len(self._line_buf) > 8192:
                        self._line_buf = self._line_buf[-4096:]

            if self._line_buf:
                self._update_prompt_state(self._line_buf)
            return results
        except Exception:  # noqa: BLE001
            return results


class CompletionService:
    """Stateless-handle completion engine resolving CompletionStoreHub.get_store(config) per call."""

    def __init__(self, config: Any) -> None:
        self.config = config

    def _call_with_retry(self, fn: Callable[[CompletionStore], Any]) -> Any:
        for attempt in range(2):
            store = CompletionStoreHub.get_store(self.config)
            try:
                return fn(store)
            except _StoreClosedError:
                if attempt == 1:
                    raise
        raise _StoreClosedError("CompletionStore closed during retry")

    def get_bootstrap(
        self,
        *,
        node_id: str = "",
        os_hint: str = "",
        protocol: str = "",
        cli_mode: str = "",
        max_candidates: int = 0,
    ) -> dict[str, Any]:
        v_node = _validate_node_id(node_id)
        v_os = _validate_os_token(os_hint, "os_hint")
        v_proto = _validate_protocol(protocol)
        v_mode = _validate_cli_mode(cli_mode, allow_empty=True)
        if type(max_candidates) is not int or max_candidates < 0:
            raise InvalidConfigurationError("max_candidates must be a non-negative integer")
        eff_max = (
            DEFAULT_BOOTSTRAP_MAX_CANDIDATES
            if max_candidates == 0
            else min(HARD_CAP_BOOTSTRAP_MAX_CANDIDATES, max_candidates)
        )
        meta = _resolve_public_target_meta(self.config, v_node, os_hint=v_os, protocol=v_proto)
        candidates = self._call_with_retry(
            lambda st: st.query_candidates(meta=meta, query="", cli_mode=v_mode, limit=eff_max)
        )
        return {"candidates": candidates, "meta": meta}

    def suggest_commands(
        self,
        *,
        query: str = "",
        node_id: str = "",
        os_hint: str = "",
        protocol: str = "",
        cli_mode: str = "",
        limit: int = 0,
    ) -> list[dict[str, Any]]:
        v_query = _validate_query(query)
        v_node = _validate_node_id(node_id)
        v_os = _validate_os_token(os_hint, "os_hint")
        v_proto = _validate_protocol(protocol)
        v_mode = _validate_cli_mode(cli_mode, allow_empty=True)
        if type(limit) is not int or limit < 0:
            raise InvalidConfigurationError("limit must be a non-negative integer")
        eff_limit = (
            DEFAULT_SUGGEST_LIMIT
            if limit == 0
            else min(HARD_CAP_SUGGEST_LIMIT, limit)
        )
        meta = _resolve_public_target_meta(self.config, v_node, os_hint=v_os, protocol=v_proto)
        return self._call_with_retry(
            lambda st: st.query_candidates(meta=meta, query=v_query, cli_mode=v_mode, limit=eff_limit)
        )

    def record_commands(
        self,
        *,
        node_id: str = "",
        commands: Iterable[str] = (),
        entries: Iterable[dict[str, Any] | tuple[str, str, int]] = (),
        os_hint: str = "",
        protocol: str = "",
        cli_mode: str = "",
        client_event_id: str = "",
        incognito: bool = False,
    ) -> dict[str, Any]:
        v_node = _validate_node_id(node_id)
        v_os = _validate_os_token(os_hint, "os_hint")
        v_proto = _validate_protocol(protocol)
        v_mode = _validate_cli_mode(cli_mode, allow_empty=True)
        v_evt = _validate_client_event_id(client_event_id)

        cmd_list = list(commands)
        ent_list = list(entries)
        if len(cmd_list) + len(ent_list) > MAX_RECORD_BATCH_SIZE:
            raise InvalidConfigurationError(
                f"record_commands batch exceeds maximum size of {MAX_RECORD_BATCH_SIZE}"
            )

        now_ms = _now_ms()
        norm_items: list[tuple[str, str, int]] = []
        for raw_cmd in cmd_list:
            if not isinstance(raw_cmd, str):
                raise InvalidConfigurationError("commands entries must be strings")
            norm_items.append((raw_cmd, v_mode, now_ms))
        for ent in ent_list:
            if isinstance(ent, dict):
                raw_cmd = ent.get("command", "")
                if not isinstance(raw_cmd, str):
                    raise InvalidConfigurationError("entry command must be a string")
                ent_mode = _validate_cli_mode(ent.get("cli_mode", "") or v_mode, allow_empty=True)
                ent_ts = _validate_record_timestamp_ms(ent.get("timestamp_ms", 0), now_ms)
                norm_items.append((raw_cmd, ent_mode, ent_ts))
            elif isinstance(ent, tuple) and len(ent) == 3:
                raw_cmd, raw_m, raw_ts = ent
                if not isinstance(raw_cmd, str):
                    raise InvalidConfigurationError("entry command must be a string")
                ent_mode = _validate_cli_mode(raw_m or v_mode, allow_empty=True)
                ent_ts = _validate_record_timestamp_ms(raw_ts, now_ms)
                norm_items.append((raw_cmd, ent_mode, ent_ts))
            else:
                raise InvalidConfigurationError("entries items must be dicts or (command, cli_mode, timestamp_ms) tuples")

        meta = _resolve_public_target_meta(self.config, v_node, os_hint=v_os, protocol=v_proto)
        known_secrets = collect_node_known_secrets(v_node, self.config, decrypt_secrets=False)
        return self._call_with_retry(
            lambda st: st.record_commands(
                meta=meta,
                node_id=v_node,
                items=norm_items,
                client_event_id=v_evt,
                incognito=bool(incognito),
                known_secrets=known_secrets,
            )
        )

    def list_history(
        self,
        *,
        query: str = "",
        node_id: str = "",
        os_family: str = "",
        cli_mode: str = "",
        limit: int = 0,
    ) -> list[dict[str, Any]]:
        """Read-only filtered history listing (empty cli_mode returns both exec and config)."""
        v_query = _validate_query(query)
        v_node = _validate_node_id(node_id)
        v_os = _validate_os_token(os_family, "os_family").strip()
        v_mode = ""
        if cli_mode:
            v_mode = _validate_cli_mode(cli_mode, allow_empty=False)
        if type(limit) is not int or limit < 0:
            raise InvalidConfigurationError("limit must be a non-negative integer")
        eff_limit = (
            DEFAULT_LIST_HISTORY_LIMIT
            if limit == 0
            else min(HARD_CAP_LIST_HISTORY_LIMIT, limit)
        )
        node_scope = ""
        if v_node:
            meta = _resolve_public_target_meta(self.config, v_node)
            node_scope = meta["node_scope"]
        return self._call_with_retry(
            lambda st: st.list_history(
                query=v_query,
                node_scope=node_scope,
                os_family=v_os,
                cli_mode=v_mode,
                limit=eff_limit,
            )
        )

    def delete_history_entry(
        self,
        *,
        history_id: int = 0,
        node_id: str = "",
        cmd_hash: str = "",
        command: str = "",
        cli_mode: str = "",
    ) -> int:
        if type(history_id) is not int or history_id < 0:
            raise InvalidConfigurationError("history_id must be a non-negative integer")
        v_node = _validate_node_id(node_id)
        if not isinstance(cmd_hash, str):
            raise InvalidConfigurationError("cmd_hash must be a string")
        if not isinstance(command, str):
            raise InvalidConfigurationError("command must be a string")
        v_mode = ""
        if cli_mode:
            v_mode = _validate_cli_mode(cli_mode, allow_empty=False)

        eff_hash = cmd_hash.strip().lower()
        if eff_hash and not _SHA256_HEX_RE.fullmatch(eff_hash):
            raise InvalidConfigurationError("cmd_hash must be a lowercase 64-hex SHA-256")
        if not eff_hash and command.strip():
            eff_hash = _compute_cmd_hash(command.strip())
        if history_id == 0 and not eff_hash:
            raise InvalidConfigurationError("Either history_id or cmd_hash/command is required")

        node_scope = ""
        if v_node:
            meta = _resolve_public_target_meta(self.config, v_node)
            node_scope = meta["node_scope"]
        return int(
            self._call_with_retry(
                lambda st: st.delete_history_entry(
                    history_id=history_id,
                    node_scope=node_scope,
                    cmd_hash=eff_hash,
                    cli_mode=v_mode,
                )
            )
        )

    def clear_history(
        self,
        *,
        node_id: str = "",
        os_family: str = "",
        all: bool = False,
    ) -> int:
        v_node = _validate_node_id(node_id)
        v_os = _validate_os_token(os_family, "os_family").strip()
        if not all and not v_node and not v_os:
            raise InvalidConfigurationError(
                "clear_history requires one of node_id, os_family, or all=True"
            )
        node_scope = ""
        if v_node:
            meta = _resolve_public_target_meta(self.config, v_node)
            node_scope = meta["node_scope"]
        return int(
            self._call_with_retry(
                lambda st: st.clear_history(
                    node_scope=node_scope,
                    os_family=v_os,
                    clear_all=bool(all),
                )
            )
        )

    def upsert_snippet(
        self,
        *,
        snippet_id: str = "",
        title: str,
        command_template: str,
        description: str = "",
        os_family: str = "",
        protocol: str = "",
        folder_scope: str = "",
        pinned: bool = False,
    ) -> dict[str, Any]:
        v_sid = _validate_snippet_id(snippet_id, allow_empty=True)
        v_title = _validate_title(title)
        v_cmd = _validate_command_template(command_template)
        v_desc = _validate_description(description)
        v_os = _validate_os_token(os_family, "os_family").strip()
        v_proto = _validate_protocol(protocol)
        v_folder = _validate_folder_scope(folder_scope)
        return self._call_with_retry(
            lambda st: st.upsert_snippet(
                snippet_id=v_sid,
                title=v_title,
                command_template=v_cmd,
                description=v_desc,
                os_family=v_os,
                protocol=v_proto,
                folder_scope=v_folder,
                pinned=bool(pinned),
            )
        )

    def list_snippets(
        self,
        *,
        os_family: str = "",
        protocol: str = "",
        folder_scope: str = "",
        query: str = "",
    ) -> list[dict[str, Any]]:
        v_os = _validate_os_token(os_family, "os_family").strip()
        v_proto = _validate_protocol(protocol)
        v_folder = _validate_folder_scope(folder_scope)
        v_query = _validate_query(query)
        return self._call_with_retry(
            lambda st: st.list_snippets(
                os_family=v_os,
                protocol=v_proto,
                folder_scope=v_folder,
                query=v_query,
            )
        )

    def delete_snippet(self, *, snippet_id: str) -> bool:
        v_sid = _validate_snippet_id(snippet_id, allow_empty=False)
        return bool(self._call_with_retry(lambda st: st.delete_snippet(v_sid)))

    def close(self) -> None:
        """Idempotent no-op: stateless CompletionService never closes shared hub stores."""
