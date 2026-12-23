"""Native 2-axis startup-frozen policy engine, multi-stage command classifier, and field guards."""

from __future__ import annotations

import datetime
import hashlib
import ipaddress
import json
import os
import posixpath
import re
import shlex
import tempfile
from collections.abc import Iterable, Sequence
from copy import deepcopy
from dataclasses import asdict, dataclass
from enum import Enum
from typing import Any

from connpy.auth_token_store import _is_mock_obj
from connpy.auth_utils import (
    MAX_FALLBACK_ENTRIES,
    MAX_JSON_INPUT_BYTES,
    MAX_JSON_INPUT_DEPTH,
    MAX_PROFILE_DEPTH,
    extract_profile_refs_from_value,
    is_compose_expression,
    is_rsa_blob,
    validate_auth_budget_tags,
    validate_compose_syntax,
    validate_fallback_entries,
    validate_json_depth_and_size,
)
from connpy.secret_store import is_enc_v2_blob
from connpy.services.exceptions import InvalidConfigurationError
from connpy.services.sftp_service import SUPPORTED_SFTP_PROTOCOLS

from .models import (
    CompiledInteractivePromptRule,
    build_merged_interactive_rules,
    is_sensitive_key,
    validate_and_compile_interactive_prompts,
    validate_safe_regex,
)
from .sftp_staging import normalize_sftp_staging_dir_config

_UTC = datetime.timezone.utc  # noqa: UP017

OS_FAMILIES: dict[str, frozenset[str]] = {
    "nos_6wind": frozenset({"6wind", "vrouter", "6wind_vrouter", "nos_6wind"}),
    "nos_cisco": frozenset({
        "cisco",
        "cisco_ios",
        "cisco_xe",
        "cisco_xr",
        "ios",
        "iosxe",
        "iosxr",
        "nxos",
        "nos_cisco",
    }),
    "nos_junos": frozenset({"junos", "juniper", "nos_junos"}),
    "nos_arista": frozenset({"arista", "arista_eos", "eos", "nos_arista"}),
    "linux": frozenset({
        "linux",
        "ubuntu",
        "debian",
        "rhel",
        "centos",
        "rocky",
        "alma",
        "fedora",
        "alpine",
    }),
}

SAFE_PIPE_FILTERS: tuple[str, ...] = (
    "include",
    "exclude",
    "begin",
    "section",
    "match",
    "count",
    "json",
    "xml",
    "display",
    "no-more",
)

ENDPOINT_IDENTITY_FIELDS: tuple[str, ...] = ("host", "port", "protocol", "jumphost", "user")

# Synchronized invariant with NodeService._CONNECTION_FIELDS:
# NodeService._CONNECTION_FIELDS - {"id", "folder", "subfolder", "type"} == ALLOWED_MCP_NODE_FIELDS
# (enc:v2 unique_id is managed server-side / via assigned_crypto_uid rather than raw MCP node updates).
ALLOWED_MCP_NODE_FIELDS: frozenset[str] = frozenset({
    "host",
    "port",
    "protocol",
    "user",
    "password",
    "jumphost",
    "options",
    "logs",
    "tags",
    "fallback",
})

_VALID_INVENTORY_MODES: frozenset[str] = frozenset({"readonly", "approval", "readwrite"})
_VALID_DEVICE_MODES: frozenset[str] = frozenset({"readonly", "configure", "full"})
_VALID_APPROVAL_MODES: tuple[str, ...] = ("cli-signed", "hybrid")
_VALID_PROTOCOLS: frozenset[str] = frozenset(
    {"ssh", "sftp", "telnet", "kubectl", "docker", "ssm", "mosh"}
)
SFTP_CAPABLE_PROTOCOLS: frozenset[str] = SUPPORTED_SFTP_PROTOCOLS
_OS_RAW_ALLOWED_RE = re.compile(r"\A[A-Za-z0-9 ._-]+\Z", re.ASCII)
_OS_ALIAS_TOKEN_RE = re.compile(r"\A[a-z0-9][a-z0-9 ._-]{0,63}\Z", re.ASCII)

OS_ALIAS_MAP: dict[str, str] = {
    "cisco ios xr": "iosxr",
    "cisco_xr": "iosxr",
    "cisco-xr": "iosxr",
    "cisco ios-xr": "iosxr",
    "ios-xr": "iosxr",
    "ios xr": "iosxr",
    "iosxr": "iosxr",
    "cisco ios xe": "iosxe",
    "cisco_xe": "iosxe",
    "cisco-xe": "iosxe",
    "cisco ios-xe": "iosxe",
    "ios-xe": "iosxe",
    "ios xe": "iosxe",
    "iosxe": "iosxe",
    "cisco nx-os": "nxos",
    "cisco nxos": "nxos",
    "cisco_nxos": "nxos",
    "nx-os": "nxos",
    "nx os": "nxos",
    "nxos": "nxos",
    "cisco ios": "cisco",
    "cisco_ios": "cisco",
    "cisco-ios": "cisco",
    "ios": "cisco",
    "nos_cisco": "cisco",
    "cisco": "cisco",
    "junos router": "junos",
    "juniper": "junos",
    "juniper junos": "junos",
    "nos_junos": "junos",
    "junos": "junos",
    "debian": "linux",
    "ubuntu": "linux",
    "openwrt": "linux",
    "rhel": "linux",
    "centos": "linux",
    "rocky": "linux",
    "alma": "linux",
    "fedora": "linux",
    "alpine": "linux",
    "linux": "linux",
    "6wind": "6wind",
    "vrouter": "6wind",
    "6wind_vrouter": "6wind",
    "6wind vrouter": "6wind",
    "nos_6wind": "6wind",
    "arista": "arista",
    "arista_eos": "arista",
    "arista eos": "arista",
    "eos": "arista",
    "nos_arista": "arista",
}

_TRUSTED_PATTERN_CANARIES: tuple[str, ...] = (
    "reboot",
    "reload",
    "rm -rf /",
    "rm /tmp/x",
    "dd if=/dev/zero of=/dev/sda",
    "kill -9 1",
    "iptables -F",
    "commit",
    "configure terminal",
    "set system host-name x",
    "systemctl stop ssh",
    "systemctl disable ssh",
    "chmod 777 /etc/passwd",
    "chown root /tmp/x",
    "mv /a /b",
    "cp /a /b",
    "tee /etc/x",
    "sed -i s/a/b/ /etc/x",
    "apt install x",
    "useradd x",
    "curl http://x",
    "sudo reboot",
    "bash /tmp/x.sh",
    "env reboot",
    "xargs rm",
    "nsenter -t 1 sh",
    "kubectl delete pod x",
    "kubectl exec pod -- rm -rf /",
    "kubectl apply -f x",
    "show version; reboot",
)


class CommandTier(str, Enum):
    """Deterministic command classification tiers."""

    L0_READONLY = "L0_READONLY"
    L1_CONFIGURE = "L1_CONFIGURE"
    L2_DESTRUCTIVE = "L2_DESTRUCTIVE"
    UNKNOWN_CMD = "UNKNOWN_CMD"
    BLOCKED_INJECTION = "BLOCKED_INJECTION"


SFTP_MCP_TOOL_TIERS: dict[str, CommandTier] = {
    "sftp_list_dir": CommandTier.L0_READONLY,
    "sftp_stat": CommandTier.L0_READONLY,
    "sftp_search": CommandTier.L0_READONLY,
    "sftp_read_file": CommandTier.L0_READONLY,
    "sftp_download": CommandTier.L0_READONLY,
    "sftp_write_file": CommandTier.L1_CONFIGURE,
    "sftp_upload": CommandTier.L1_CONFIGURE,
    "sftp_mkdir": CommandTier.L1_CONFIGURE,
    "sftp_rename": CommandTier.L1_CONFIGURE,
    "sftp_remove": CommandTier.L2_DESTRUCTIVE,
}


def _normalize_os_raw_with_validity(raw_os: Any) -> tuple[str, bool]:
    """Normalize raw OS string while reporting whether the input passed strict syntax checks."""
    if not isinstance(raw_os, str) or len(raw_os) > 256:
        return "unknown", False
    if not _OS_RAW_ALLOWED_RE.fullmatch(raw_os):
        return "unknown", False
    stripped = raw_os.strip(" ").lower()
    collapsed = re.sub(r" +", " ", stripped)
    if not _OS_ALIAS_TOKEN_RE.fullmatch(collapsed):
        return "unknown", False
    return collapsed, True


def normalize_os_raw(raw_os: Any) -> str:
    """Normalize a raw OS tag/string into lowercase collapsed form or 'unknown'."""
    return _normalize_os_raw_with_validity(raw_os)[0]


def normalize_os_alias(raw_os: Any) -> str:
    """Normalize a raw OS string and map known vendor/platform aliases to canonical tokens."""
    collapsed = normalize_os_raw(raw_os)
    if collapsed == "unknown":
        return "unknown"
    return OS_ALIAS_MAP.get(collapsed, collapsed)


def resolve_os_family(raw_os: Any) -> str:
    """Normalize an OS string into a known OS family or 'unknown'."""
    norm = normalize_os_alias(raw_os)
    if norm == "unknown":
        return "unknown"
    for family, aliases in OS_FAMILIES.items():
        if norm in aliases:
            return family
    return "unknown"


# ---------------------------------------------------------------------------
# Safe Absolute Path & Command Classifier
# ---------------------------------------------------------------------------

_PROC_BLOCKED_RE = re.compile(
    r"^/proc/[^/]+/(?:task/[^/]+/)?(?:root|cwd|fd|fdinfo|map_files|environ|mem|maps)(?:/|$)"
)
_CTRL_CHAR_RE = re.compile(r"[\x00-\x1f\x7f]")
_UNIVERSAL_INJECTION_TOKS = (";", "&&", "||", "`", "$(", "$", "{", "}", ">", "<", "&")
_EXTRA_LINUX_INJECTION_CHARS = frozenset("!~*?[]'\"\\#")
_POST_PIPE_RE = re.compile(
    r"^\s*(?:include|exclude|begin|section|match|count|json|xml|display|no-more)(?=\s|$)",
    re.IGNORECASE,
)
_FORBIDDEN_PIPE_TOKENS: frozenset[str] = frozenset({"tee", "save", "redirect", "append", "file"})
_VRF_PREFIX_RE = re.compile(r"^vrf\s+([A-Za-z0-9._-]+)(?:\s+(.*))?$", re.IGNORECASE)

_NOS_L2_EXACT_VERBS: frozenset[str] = frozenset({
    "rel",
    "relo",
    "reloa",
    "reload",
    "era",
    "eras",
    "erase",
    "form",
    "forma",
    "format",
    "zero",
    "zeroi",
    "zeroiz",
    "zeroize",
    "powero",
    "powerof",
    "poweroff",
    "halt",
    "fact",
    "factory-reset",
})

_STATEFUL_CONFIG_OS_FAMILIES: frozenset[str] = frozenset({
    "nos_cisco",
    "nos_arista",
    "nos_6wind",
    "nos_junos",
})

_NOS_ESCAPE_DIRECT_VERBS: frozenset[str] = frozenset({
    "run",
    "bash",
    "sh",
    "ksh",
    "zsh",
    "dash",
    "tclsh",
    "guestshell",
    "python",
    "python2",
    "python3",
    "admin",
    "install",
    "upgrade",
    "fpd",
    "switchover",
    "boot",
})

_SAFE_NOS_COPY_SAVE_TUPLES: frozenset[tuple[str, ...]] = frozenset({
    ("copy", "running-config", "startup-config"),
    ("copy", "running", "startup"),
})

_NOS_CONFIG_ENTRY_SEQUENCES: dict[str, frozenset[tuple[str, ...]]] = {
    "nos_cisco": frozenset({
        ("conf",),
        ("conf", "t"),
        ("conf", "term"),
        ("conf", "terminal"),
        ("conf", "excl"),
        ("conf", "exclusive"),
        ("conf", "priv"),
        ("conf", "private"),
        ("configure",),
        ("configure", "t"),
        ("configure", "term"),
        ("configure", "terminal"),
        ("configure", "excl"),
        ("configure", "exclusive"),
        ("configure", "priv"),
        ("configure", "private"),
    }),
    "nos_arista": frozenset({
        ("conf",),
        ("conf", "t"),
        ("conf", "term"),
        ("conf", "terminal"),
        ("conf", "excl"),
        ("conf", "exclusive"),
        ("conf", "priv"),
        ("conf", "private"),
        ("configure",),
        ("configure", "t"),
        ("configure", "term"),
        ("configure", "terminal"),
        ("configure", "excl"),
        ("configure", "exclusive"),
        ("configure", "priv"),
        ("configure", "private"),
    }),
    "nos_6wind": frozenset({
        ("edit", "running"),
        ("edit", "running", "exclusive"),
        ("configure",),
    }),
    "nos_junos": frozenset({
        ("configure",),
        ("configure", "private"),
        ("configure", "exclusive"),
        ("edit",),
    }),
}

_NOS_CONFIG_EXEC_DENYLIST: frozenset[str] = frozenset({
    "cl",
    "cle",
    "clea",
    "clear",
    "ping",
    "ping6",
    "traceroute",
    "trace",
    "tracepath",
    "mtr",
    "debug",
    "undebug",
    "terminal",
    "monitor",
    "send",
    "attach",
    "connect",
    "disconnect",
    "resume",
    "systat",
    "where",
    "who",
    "lock",
    "setup",
    "sho",
    "exec",
    "disable",
    "logout",
    "more",
    "dir",
    "cd",
    "pwd",
    "mkdir",
    "rmdir",
    "squeeze",
    "fsck",
    "verify",
    "start",
    "request",
    "restart",
    "file",
    "save",
    "cmd",
})

_NOS_CONFIG_EXIT_SINGLETONS: frozenset[str] = frozenset({
    "ex",
    "exi",
    "exit",
    "quit",
})

_NOS_CONFIG_EXIT_PREFIX_ANTIDESYNC: frozenset[str] = frozenset({
    "en",
    "ab",
    "abo",
    "abor",
    "qu",
    "qui",
    "ro",
    "roo",
})

_NOS_COMMIT_PREFIXES: frozenset[str] = frozenset({
    "co",
    "com",
    "comm",
    "commi",
})

_NOS_ROLLBACK_EXACT: frozenset[str] = frozenset({
    "roll",
    "rollb",
    "rollba",
    "rollbac",
    "rollback",
})

_NOS_SHELL_NAMES: frozenset[str] = frozenset({
    "sh",
    "shell",
    "bash",
    "csh",
    "ksh",
    "zsh",
})

_LINUX_L2_DIRECT_VERBS: frozenset[str] = frozenset({
    "reboot",
    "poweroff",
    "halt",
    "shutdown",
    "init",
    "telinit",
    "rm",
    "rmdir",
    "shred",
    "dd",
    "wipefs",
    "fdisk",
    "sfdisk",
    "parted",
    "mkswap",
    "kill",
    "pkill",
    "killall",
    "iptables",
    "ip6tables",
    "nft",
    "sudo",
    "su",
    "doas",
    "runuser",
    "sh",
    "bash",
    "zsh",
    "dash",
    "ash",
    "perl",
    "awk",
    "crontab",
    "at",
    "nc",
    "ncat",
    "socat",
    "curl",
    "wget",
    "scp",
    "sftp",
    "rsync",
    "chmod",
    "chown",
    "chgrp",
    "mv",
    "cp",
    "ln",
    "sed",
    "truncate",
    "tee",
    "useradd",
    "usermod",
    "userdel",
    "groupadd",
    "groupmod",
    "groupdel",
    "passwd",
    "chpasswd",
    "visudo",
    "mount",
    "umount",
    "apt",
    "apt-get",
    "dpkg",
    "dnf",
    "yum",
    "rpm",
    "apk",
})

_SYSTEMCTL_L2_TARGETS: frozenset[str] = frozenset({
    "poweroff",
    "reboot",
    "halt",
    "kexec",
    "rescue",
    "emergency",
    "shutdown",
    "suspend",
    "hibernate",
    "sleep",
    "exit",
})

_KUBECTL_L2_VERBS: frozenset[str] = frozenset({
    "delete",
    "drain",
    "exec",
    "run",
    "cp",
    "port-forward",
    "proxy",
    "apply",
    "patch",
    "edit",
    "create",
    "replace",
    "scale",
    "rollout",
    "cordon",
    "uncordon",
    "taint",
    "label",
    "annotate",
})

_NOS_FULL_L1_VERBS: frozenset[str] = frozenset({
    "edit",
    "set",
    "del",
    "delete",
    "commit",
    "rollback",
    "exit",
    "end",
    "top",
    "up",
    "abort",
    "wr",
    "write",
    "clear",
    "system",
    "debug",
    "activate",
    "deactivate",
    "insert",
    "rename",
    "replace",
    "load",
    "merge",
})

_SAFE_CAT_FILES: frozenset[str] = frozenset({
    "/proc/cpuinfo",
    "/proc/meminfo",
    "/proc/loadavg",
    "/proc/uptime",
    "/proc/version",
    "/proc/net/dev",
    "/proc/net/route",
    "/etc/hosts",
    "/etc/resolv.conf",
    "/etc/os-release",
    "/etc/issue",
    "/etc/hostname",
})

_KUBECTL_L0_VERBS: frozenset[str] = frozenset({
    "get",
    "describe",
    "version",
    "top",
    "explain",
    "cluster-info",
    "api-resources",
    "api-versions",
})
_KUBECTL_STANDALONE_FLAGS: frozenset[str] = frozenset({
    "--no-headers",
    "--show-labels",
    "--show-kind",
    "--client",
    "--short",
})
_KUBECTL_TWO_TOK_FLAGS: frozenset[str] = frozenset({
    "-n",
    "--namespace",
    "-l",
    "--selector",
    "--field-selector",
    "--sort-by",
})
_KUBECTL_BLOCKED_RESOURCES: frozenset[str] = frozenset({
    "configmap",
    "configmaps",
    "cm",
    "serviceaccount",
    "serviceaccounts",
    "sa",
    "token",
    "tokens",
    "tokenrequest",
    "tokenrequests",
    "csr",
    "certificatesigningrequest",
    "certificatesigningrequests",
    "all",
    "events",
    "ev",
})
_DIG_FLAGS: frozenset[str] = frozenset({
    "-4",
    "-6",
    "+short",
    "+trace",
    "+noall",
    "+answer",
    "+stats",
    "+nocmd",
    "+tcp",
    "+notcp",
})
_DIG_RR_TYPES: frozenset[str] = frozenset({
    "A",
    "AAAA",
    "ANY",
    "CAA",
    "CNAME",
    "MX",
    "NS",
    "PTR",
    "SOA",
    "SRV",
    "TXT",
})


def _normalize_safe_abs_path(raw: str) -> str | None:
    """Normalize an absolute POSIX path rejecting '..' traversal and sensitive /proc escapes."""
    if not isinstance(raw, str) or not raw.startswith("/") or "\x00" in raw:
        return None
    if ".." in raw.split("/"):
        return None
    collapsed = re.sub(r"^/+", "/", raw)
    norm = posixpath.normpath(collapsed)
    if not norm.startswith("/") or ".." in norm.split("/"):
        return None
    if _PROC_BLOCKED_RE.match(norm):
        return None
    return norm


def _is_int_in_range(raw: str, lo: int, hi: int) -> bool:
    if not re.fullmatch(r"[0-9]+", raw, re.ASCII):
        return False
    val = int(raw)
    return lo <= val <= hi


_SHOW_OR_DISPLAY_HEAD_RE = re.compile(r"^(?:show|display)(?=\s|$)", re.IGNORECASE)


def _is_show_or_display_head(text: str) -> bool:
    cur = text.strip()
    for _ in range(4):
        m = _VRF_PREFIX_RE.match(cur)
        if m:
            rest = (m.group(2) or "").strip()
            if not rest:
                return False
            cur = rest
        else:
            break
    return bool(_SHOW_OR_DISPLAY_HEAD_RE.match(cur))


def _tokenize_head(head: str, fam: str) -> list[str] | None:
    if fam in ("linux", "unknown") and not _is_show_or_display_head(head):
        return head.split()
    try:
        return shlex.split(head)
    except ValueError:
        return head.split()


def _check_nos_escape_or_l2(toks_low: list[str]) -> bool:
    """Detect shell/admin escapes and destructive hw/process/redundancy/crypto subcommands."""
    if not toks_low:
        return False
    b0 = toks_low[0].rsplit("/", 1)[-1]
    if b0 in _NOS_ESCAPE_DIRECT_VERBS:
        return True
    if (
        b0 == "start"
        and len(toks_low) >= 2
        and (toks_low[1].startswith("shell") or toks_low[1] in _NOS_SHELL_NAMES)
    ):
        return True
    if b0.startswith("req") and any(
        t.startswith("shell") or t in {"sh", "bash"} for t in toks_low[1:]
    ):
        return True
    if (
        b0 == "cmd"
        and len(toks_low) >= 2
        and toks_low[1].rsplit("/", 1)[-1] in (_NOS_SHELL_NAMES | {"python", "python2", "python3"})
    ):
        return True
    if b0 == "hw-module" and any(
        t in {"reload", "reset", "shutdown", "shut", "power", "off", "stop"}
        for t in toks_low[1:]
    ):
        return True
    if b0 == "process" and any(
        t in {"shutdown", "shut", "restart", "crash", "kill", "abort"}
        for t in toks_low[1:]
    ):
        return True
    if b0 == "redundancy" and any(
        t.startswith(("switch", "force-", "reload", "reset", "shut"))
        for t in toks_low[1:]
    ):
        return True
    return b0 == "crypto" and "zeroize" in toks_low[1:]


def _check_nos_l2(toks_low: list[str], *, fam: str = "unknown") -> bool:
    if not toks_low:
        return False
    t0 = toks_low[0]
    if t0 in _NOS_L2_EXACT_VERBS or t0.startswith(("reb", "shut")):
        return True
    if t0 in _NOS_ROLLBACK_EXACT or t0.startswith("rollb"):
        return True
    if t0 in ("write", "wr") and len(toks_low) >= 2 and toks_low[1].startswith("er"):
        return True
    if (
        t0.startswith("req")
        and len(toks_low) >= 3
        and toks_low[1].startswith("sys")
        and (toks_low[2].startswith(("reb", "power")) or toks_low[2] in ("halt", "zeroize"))
    ):
        return True
    if (
        t0 == "cmd"
        and len(toks_low) >= 2
        and (toks_low[1].startswith("reb") or toks_low[1] in ("poweroff", "halt", "factory-reset"))
    ):
        return True
    if t0 == "file" and len(toks_low) >= 2 and toks_low[1] == "delete":
        return True
    if t0.startswith("del") and any(t in ("/force", "/recursive") for t in toks_low[1:]):
        return True
    if t0.startswith("conf") and any(
        t.startswith(("repl", "roll", "net", "mem")) for t in toks_low[1:]
    ):
        return True
    if t0 in (_NOS_COMMIT_PREFIXES | {"commit"}) and any(
        t.startswith("repl") for t in toks_low[1:]
    ):
        return True
    if t0 == "load" and any(
        t.startswith(("overr", "repl", "upd")) or t == "factory-default"
        for t in toks_low[1:]
    ):
        return True
    if fam in ("nos_6wind", "unknown"):
        if t0 == "remove" and len(toks_low) >= 2 and toks_low[1] in {"startup", "file"}:
            return True
        if t0 == "load" and len(toks_low) >= 2 and toks_low[1] in {"startup", "file", "commit"}:
            return True
    if t0 in {"del", "dele", "delet", "delete"} and (
        fam in ("nos_cisco", "nos_arista") or len(toks_low) == 1
    ):
        return True
    return _check_nos_escape_or_l2(toks_low)


def _find_kubectl_subcmd(toks_low: list[str]) -> str | None:
    idx = 1
    while idx < len(toks_low):
        tok = toks_low[idx]
        if tok.startswith("-"):
            if "=" in tok:
                idx += 1
            elif tok in (
                "-n",
                "--namespace",
                "-l",
                "--selector",
                "--context",
                "--cluster",
                "--user",
                "--kubeconfig",
                "--server",
                "-s",
                "--as",
                "--as-group",
                "--field-selector",
                "--sort-by",
                "-o",
                "--output",
                "-f",
                "--filename",
            ):
                idx += 2
            else:
                idx += 1
            continue
        return tok
    return None


def _check_linux_l2(toks_low: list[str]) -> bool:
    b0 = toks_low[0].rsplit("/", 1)[-1]
    if b0 in _LINUX_L2_DIRECT_VERBS or b0.startswith(("mkfs", "python", "pip")):
        return True

    if b0 == "systemctl":
        for tok in toks_low[1:]:
            if tok.startswith("-"):
                continue
            if tok in ("mask", "isolate"):
                return True
            base = tok.removesuffix(".target").removesuffix(".service")
            if base in _SYSTEMCTL_L2_TARGETS:
                return True
        return False

    if b0 == "sysctl":
        for arg in toks_low[1:]:
            if arg.startswith("-"):
                continue
            key = arg.split("=", 1)[0]
            if key.startswith(("kernel.", "fs.")) or key == "vm.mmap_min_addr":
                return True
        return False

    if b0 == "ip":
        idx = 1
        while idx < len(toks_low) and toks_low[idx].startswith("-"):
            idx += 1
        if idx + 1 < len(toks_low):
            obj, verb = toks_low[idx], toks_low[idx + 1]
            if (
                obj in {"link", "addr", "address", "route", "neigh", "rule", "netns"}
                and verb in {"flush", "exec"}
            ):
                return True
        return False

    if b0 == "kubectl":
        sub = _find_kubectl_subcmd(toks_low)
        return sub in _KUBECTL_L2_VERBS

    return False


def _check_nos_unknown_l1(tokens: list[str], toks_low: list[str]) -> bool:
    low_head = " ".join(toks_low)
    t0 = toks_low[0]
    tok_tuple = tuple(toks_low)
    if tok_tuple in _SAFE_NOS_COPY_SAVE_TUPLES or tok_tuple in {
        ("edit", "running"),
        ("edit", "running", "exclusive"),
    }:
        return True
    if low_head in {
        "configure",
        "configure terminal",
        "configure exclusive",
        "configure private",
        "conf",
        "conf t",
        "write memory",
        "wr mem",
        "wr",
    }:
        return True
    if t0 in {"commit", "rollback", "exit", "end", "abort"} and len(tokens) <= 4:
        return all(
            not tok.startswith(("-", "+"))
            and "/" not in tok
            and bool(re.fullmatch(r"[A-Za-z0-9._-]+", tok, re.ASCII))
            for tok in tokens[1:]
        )
    if t0 in {"set", "delete", "del"} and len(tokens) >= 2:
        return all(
            not tok.startswith(("-", "+", "/"))
            and ".." not in tok
            and bool(re.fullmatch(r"[A-Za-z0-9._:@/-]+", tok, re.ASCII))
            for tok in tokens[1:]
        )
    return False


def _check_linux_l1(tokens: list[str], toks_low: list[str]) -> bool:
    t0 = toks_low[0]
    if t0 == "systemctl":
        rest = tokens[1:]
        if not rest or rest.count("--no-pager") > 1:
            return False
        if any(tok.startswith("-") and tok != "--no-pager" for tok in rest):
            return False
        non_flags = [tok for tok in rest if tok != "--no-pager"]
        if non_flags == ["daemon-reload"]:
            return True
        if len(non_flags) != 2:
            return False
        subcmd, unit = non_flags[0].lower(), non_flags[1]
        if subcmd not in {"restart", "reload", "start", "stop", "enable", "disable", "unmask"}:
            return False
        if unit.startswith("-") or not re.fullmatch(r"[A-Za-z0-9_.@-]+", unit, re.ASCII):
            return False
        if "." in unit and not unit.lower().endswith((".service", ".socket", ".timer", ".path")):
            return False
        base_unit = unit.lower().rsplit(".", 1)[0] if "." in unit else unit.lower()
        return base_unit not in _SYSTEMCTL_L2_TARGETS

    if t0 == "sysctl":
        if len(tokens) != 3 or tokens[1] != "-w" or "=" not in tokens[2]:
            return False
        key, val = tokens[2].split("=", 1)
        key_low = key.lower()
        if (
            not re.fullmatch(r"[a-z0-9_.]+", key_low, re.ASCII)
            or ".." in key_low
            or key_low == "vm.mmap_min_addr"
            or key_low.startswith(("kernel.", "fs."))
            or not key_low.startswith(
                ("net.ipv4.", "net.ipv6.", "net.core.", "net.netfilter.", "vm.")
            )
        ):
            return False
        return bool(val and re.fullmatch(r"[A-Za-z0-9._,:/-]+", val, re.ASCII))

    if t0 == "ip":
        if len(tokens) < 4 or any(tok.startswith("-") for tok in tokens[1:]):
            return False
        if toks_low[1] not in {"link", "addr", "address", "route", "neigh", "rule"}:
            return False
        if toks_low[2] not in {"add", "del", "delete", "set", "change", "replace"}:
            return False
        for arg in tokens[3:]:
            if ".." in arg or arg.lower() in {"netns", "exec", "flush"}:
                return False
            if not re.fullmatch(r"[A-Za-z0-9._:/-]+", arg, re.ASCII):
                return False
        return True

    if t0 in {"mkdir", "touch"}:
        args = tokens[1:]
        if t0 == "mkdir":
            p_count = args.count("-p")
            if p_count > 1:
                return False
            path_args = [a for a in args if a != "-p"]
        else:
            path_args = list(args)
        if not path_args or any(a.startswith("-") for a in path_args):
            return False
        for path_arg in path_args:
            norm = _normalize_safe_abs_path(path_arg)
            if norm is None or ".ssh" in norm.split("/"):
                return False
            if not norm.startswith(("/tmp/", "/var/tmp/")):
                return False
        return True

    return False


def _is_safe_nos_ping_traceroute(tokens: list[str], toks_low: list[str]) -> bool:
    if toks_low[0] not in {"ping", "traceroute"} or len(tokens) < 2:
        return False
    if any(t in {"flood", "sweep", "pattern", "data"} for t in toks_low[1:]):
        return False

    idx = 1
    if toks_low[idx] in {"ip", "ipv4", "ipv6"}:
        idx += 1
    elif toks_low[idx] == "vrf":
        if idx + 1 >= len(tokens):
            return False
        vname = tokens[idx + 1]
        if vname.startswith("-") or not re.fullmatch(r"[A-Za-z0-9._-]+", vname, re.ASCII):
            return False
        idx += 2

    if idx >= len(tokens):
        return False
    target = tokens[idx]
    if target.startswith("-") or not re.fullmatch(r"[A-Za-z0-9._:-]+", target, re.ASCII):
        return False
    idx += 1

    seen_mods: set[str] = set()
    while idx < len(tokens):
        mod = toks_low[idx]
        if mod in seen_mods:
            return False
        if mod in {"df-bit", "do-not-fragment", "numeric"}:
            seen_mods.add(mod)
            idx += 1
            continue
        if mod in {"vrf", "routing-instance"}:
            if idx + 1 >= len(tokens):
                return False
            val = tokens[idx + 1]
            if val.startswith("-") or not re.fullmatch(r"[A-Za-z0-9._-]+", val, re.ASCII):
                return False
            seen_mods.add(mod)
            idx += 2
            continue
        if mod == "source":
            if idx + 1 >= len(tokens):
                return False
            val = tokens[idx + 1]
            if val.startswith("-") or not re.fullmatch(r"[A-Za-z0-9._:/-]+", val, re.ASCII):
                return False
            seen_mods.add(mod)
            idx += 2
            continue
        if mod in {"repeat", "count", "-c", "timeout"}:
            if idx + 1 >= len(tokens) or not _is_int_in_range(tokens[idx + 1], 1, 10):
                return False
            seen_mods.add(mod)
            idx += 2
            continue
        if mod == "size":
            if idx + 1 >= len(tokens) or not _is_int_in_range(tokens[idx + 1], 36, 1500):
                return False
            seen_mods.add(mod)
            idx += 2
            continue
        return False
    return True


def _is_safe_linux_ro_path(raw: str) -> bool:
    norm = _normalize_safe_abs_path(raw)
    if norm is None:
        return False
    return not (norm == "/root" or norm.startswith("/root/") or ".ssh" in norm.split("/"))


def _is_safe_linux_ip_ro(tokens: list[str], toks_low: list[str]) -> bool:
    idx = 1
    while idx < len(tokens) and tokens[idx] in {"-4", "-6", "-j", "-s", "-br", "-c", "-d", "-o"}:
        idx += 1
    if idx >= len(tokens):
        return False
    if toks_low[idx] not in {
        "addr",
        "address",
        "a",
        "route",
        "r",
        "neigh",
        "n",
        "rule",
        "maddr",
        "link",
        "l",
        "vrf",
    }:
        return False
    idx += 1
    if idx == len(tokens):
        return True
    verb = toks_low[idx]
    if verb not in {"show", "list", "get"}:
        return False
    idx += 1
    used_bare = False
    while idx < len(tokens):
        kw = toks_low[idx]
        if kw in {"dev", "table", "to", "vrf", "scope", "type", "master"}:
            if idx + 1 >= len(tokens):
                return False
            val = tokens[idx + 1]
            if (
                val.startswith("-")
                or ".." in val
                or not re.fullmatch(r"[A-Za-z0-9._:/-]+", val, re.ASCII)
            ):
                return False
            idx += 2
        elif kw in {"up", "primary", "secondary"}:
            idx += 1
        elif (
            verb in {"show", "get"}
            and not used_bare
            and not tokens[idx].startswith("-")
            and ".." not in tokens[idx]
            and re.fullmatch(r"[A-Za-z0-9._:/-]+", tokens[idx], re.ASCII)
        ):
            used_bare = True
            idx += 1
        else:
            return False
    return True


def _is_safe_linux_net_diag(tokens: list[str], toks_low: list[str]) -> bool:
    t0 = toks_low[0]
    if t0 in {"ping", "ping6"}:
        idx = 1
        target: str | None = None
        while idx < len(tokens):
            tok = tokens[idx]
            if tok in {"-n", "-4", "-6"}:
                idx += 1
            elif tok == "-c":
                if idx + 1 >= len(tokens) or not _is_int_in_range(tokens[idx + 1], 1, 10):
                    return False
                idx += 2
            elif tok == "-w":
                if idx + 1 >= len(tokens) or not _is_int_in_range(tokens[idx + 1], 1, 30):
                    return False
                idx += 2
            elif tok == "-W":
                if idx + 1 >= len(tokens) or not _is_int_in_range(tokens[idx + 1], 1, 10):
                    return False
                idx += 2
            elif (
                target is None
                and not tok.startswith("-")
                and re.fullmatch(r"[A-Za-z0-9._:-]+", tok, re.ASCII)
            ):
                target = tok
                idx += 1
            else:
                return False
        return target is not None

    if t0 in {"traceroute", "tracepath"}:
        idx = 1
        target = None
        while idx < len(tokens):
            tok = tokens[idx]
            if tok in {"-n", "-4", "-6"}:
                idx += 1
            elif tok == "-w":
                if idx + 1 >= len(tokens) or not _is_int_in_range(tokens[idx + 1], 1, 10):
                    return False
                idx += 2
            elif tok == "-m":
                if idx + 1 >= len(tokens) or not _is_int_in_range(tokens[idx + 1], 1, 64):
                    return False
                idx += 2
            elif (
                target is None
                and not tok.startswith("-")
                and re.fullmatch(r"[A-Za-z0-9._:-]+", tok, re.ASCII)
            ):
                target = tok
                idx += 1
            else:
                return False
        return target is not None

    if t0 == "mtr":
        has_r = False
        has_c = False
        target = None
        idx = 1
        while idx < len(tokens):
            tok = tokens[idx]
            if tok == "-r":
                has_r = True
                idx += 1
            elif tok == "-c":
                if idx + 1 >= len(tokens) or not _is_int_in_range(tokens[idx + 1], 1, 10):
                    return False
                has_c = True
                idx += 2
            elif tok in {"-n", "-4", "-6"}:
                idx += 1
            elif (
                target is None
                and not tok.startswith("-")
                and re.fullmatch(r"[A-Za-z0-9._:-]+", tok, re.ASCII)
            ):
                target = tok
                idx += 1
            else:
                return False
        return has_r and has_c and target is not None

    if t0 == "whois":
        return (
            len(tokens) == 2
            and not tokens[1].startswith("-")
            and bool(re.fullmatch(r"[A-Za-z0-9._:-]+", tokens[1], re.ASCII))
        )

    if t0 == "nslookup":
        return len(tokens) in (2, 3) and all(
            not tok.startswith("-") and bool(re.fullmatch(r"[A-Za-z0-9._:-]+", tok, re.ASCII))
            for tok in tokens[1:]
        )

    if t0 == "dig":
        server_seen = False
        pos: list[str] = []
        for tok in tokens[1:]:
            if tok in _DIG_FLAGS:
                continue
            if tok.startswith("@"):
                if server_seen or not re.fullmatch(r"@[A-Za-z0-9._:-]+", tok, re.ASCII):
                    return False
                server_seen = True
                continue
            if tok.startswith(("-", "+")):
                return False
            pos.append(tok)
        if len(pos) == 1:
            return bool(re.fullmatch(r"[A-Za-z0-9._-]+", pos[0], re.ASCII))
        if len(pos) == 2:
            return bool(
                re.fullmatch(r"[A-Za-z0-9._-]+", pos[0], re.ASCII)
                and pos[1].upper() in _DIG_RR_TYPES
            )
        return False

    return False


def _check_linux_l0(tokens: list[str], toks_low: list[str]) -> bool:
    t0 = toks_low[0]
    if t0 in {"pwd", "whoami", "id", "hostname"}:
        return len(tokens) == 1
    if t0 == "uptime":
        return len(tokens) == 1 or (len(tokens) == 2 and tokens[1] in {"-p", "-s"})
    if t0 == "date":
        return len(tokens) == 1 or (
            len(tokens) == 2
            and (
                tokens[1] in {"-u", "--utc"}
                or bool(re.fullmatch(r"\+%[A-Za-z0-9:_%-]+", tokens[1], re.ASCII))
            )
        )
    if t0 == "uname":
        return len(tokens) == 1 or all(
            bool(re.fullmatch(r"-[asnrvmpio]+", tok, re.ASCII)) for tok in tokens[1:]
        )
    if t0 == "free":
        return len(tokens) == 1 or all(
            tok in {"-h", "-b", "-k", "-m", "-g", "-t", "-w"} for tok in tokens[1:]
        )
    if t0 == "ps":
        return tokens[1:] in (["aux"], ["-ef"], ["-e"], ["-f"], ["-e", "-f"]) or (
            len(tokens) == 3
            and tokens[1] == "-u"
            and not tokens[2].startswith("-")
            and bool(re.fullmatch(r"[A-Za-z0-9._-]+", tokens[2], re.ASCII))
        )
    if t0 in {"ls", "df"}:
        path_args: list[str] = []
        for tok in tokens[1:]:
            if tok.startswith("-"):
                if path_args:
                    return False
                if t0 == "ls" and not re.fullmatch(r"-[lahtr1dF]+", tok, re.ASCII):
                    return False
                if t0 == "df" and tok not in {"-h", "-T", "-k", "-m", "-i", "-P"}:
                    return False
            else:
                path_args.append(tok)
        return all(_is_safe_linux_ro_path(p) for p in path_args)
    if t0 == "cat":
        if len(tokens) < 2 or any(tok.startswith("-") for tok in tokens[1:]):
            return False
        for arg in tokens[1:]:
            if arg.endswith("/") or arg.startswith("//"):
                return False
            if _normalize_safe_abs_path(arg) not in _SAFE_CAT_FILES:
                return False
        return True
    if t0 == "ip":
        return _is_safe_linux_ip_ro(tokens, toks_low)
    if t0 == "ss":
        return all(
            bool(re.fullmatch(r"-[tuwxnlpasi46eomH]+", tok, re.ASCII)) for tok in tokens[1:]
        )
    if t0 == "route":
        return len(tokens) == 1 or all(tok in {"-n", "-ee", "-e"} for tok in tokens[1:])
    if t0 == "arp":
        return len(tokens) == 1 or all(tok in {"-a", "-n", "-e", "-v"} for tok in tokens[1:])
    if t0 == "ethtool":
        if len(tokens) == 2:
            return not tokens[1].startswith("-") and bool(
                re.fullmatch(r"[A-Za-z0-9._:-]+", tokens[1], re.ASCII)
            )
        if len(tokens) == 3:
            return (
                tokens[1] in {"-i", "-S", "-k", "-g", "-c", "-a", "-m", "-P", "-T"}
                and not tokens[2].startswith("-")
                and bool(re.fullmatch(r"[A-Za-z0-9._:-]+", tokens[2], re.ASCII))
            )
        return False
    if t0 == "systemctl":
        rest = tokens[1:]
        if not rest or rest.count("--no-pager") > 1:
            return False
        if any(tok.startswith("-") and tok != "--no-pager" for tok in rest):
            return False
        non_flags = [tok for tok in rest if tok != "--no-pager"]
        if len(non_flags) == 1:
            return non_flags[0].lower() in {"list-units", "list-timers"}
        if len(non_flags) == 2:
            sub, unit = non_flags[0].lower(), non_flags[1]
            return (
                sub in {"status", "is-active", "is-enabled", "is-failed"}
                and not unit.startswith("-")
                and bool(re.fullmatch(r"[A-Za-z0-9_.@-]+", unit, re.ASCII))
            )
        return False
    if t0 == "journalctl":
        has_scope = False
        idx = 1
        while idx < len(tokens):
            tok = tokens[idx]
            if tok in {"-u", "--unit"}:
                if idx + 1 >= len(tokens):
                    return False
                unit = tokens[idx + 1]
                if unit.startswith("-") or not re.fullmatch(r"[A-Za-z0-9_.@-]+", unit, re.ASCII):
                    return False
                has_scope = True
                idx += 2
            elif tok in {"-k", "--dmesg"}:
                has_scope = True
                idx += 1
            elif tok == "-n":
                if idx + 1 >= len(tokens) or not _is_int_in_range(tokens[idx + 1], 1, 1000):
                    return False
                idx += 2
            elif tok == "-p":
                if idx + 1 >= len(tokens):
                    return False
                if tokens[idx + 1].lower() not in {
                    "emerg",
                    "alert",
                    "crit",
                    "err",
                    "warning",
                    "notice",
                    "info",
                    "debug",
                    "0",
                    "1",
                    "2",
                    "3",
                    "4",
                    "5",
                    "6",
                    "7",
                }:
                    return False
                idx += 2
            elif tok in {"--no-pager", "-b", "-r", "--utc"}:
                idx += 1
            else:
                return False
        return has_scope
    return _is_safe_linux_net_diag(tokens, toks_low)


def _check_kubectl_l0(tokens: list[str]) -> bool:
    if len(tokens) < 2 or tokens[0].lower() != "kubectl":
        return False
    pos: list[str] = []
    idx = 1
    while idx < len(tokens):
        tok = tokens[idx]
        if tok.startswith(("-", "+")):
            if tok in _KUBECTL_STANDALONE_FLAGS:
                idx += 1
            elif tok in _KUBECTL_TWO_TOK_FLAGS:
                if idx + 1 >= len(tokens):
                    return False
                val = tokens[idx + 1]
                if val.startswith("-") or not re.fullmatch(
                    r"[A-Za-z0-9._:/,@=-]+", val, re.ASCII
                ):
                    return False
                idx += 2
            elif tok in {"-o", "--output"}:
                if idx + 1 >= len(tokens) or tokens[idx + 1] not in {"wide", "name"}:
                    return False
                idx += 2
            else:
                return False
        else:
            pos.append(tok)
            idx += 1

    if not pos:
        return False
    verb = pos[0].lower()
    if verb not in _KUBECTL_L0_VERBS:
        return False
    if verb in {"get", "describe", "explain"} and len(pos) < 2:
        return False
    for ptok in pos[1:]:
        if not re.fullmatch(r"[A-Za-z0-9._:/,-]+", ptok, re.ASCII):
            return False
        for seg in re.split(r"[,/]", ptok):
            seg_low = seg.lower()
            if "secret" in seg_low:
                return False
            base = seg_low.split(".", 1)[0]
            if base in _KUBECTL_BLOCKED_RESOURCES:
                return False
    return True


def classify_command(
    cmd: str,
    *,
    os_family: str = "unknown",
    trusted_patterns: Iterable[re.Pattern[str]] = (),
) -> tuple[CommandTier, str]:
    """Classify a single command fail-closed across Stages 1-4."""
    if not isinstance(cmd, str):
        return (CommandTier.BLOCKED_INJECTION, "Non-string command blocked")

    fam = (
        os_family
        if os_family in (*OS_FAMILIES.keys(), "linux", "unknown")
        else resolve_os_family(os_family)
    )
    stripped = cmd.strip()
    if not stripped or not cmd.isascii():
        return (CommandTier.BLOCKED_INJECTION, "Empty or non-ASCII command blocked")

    # Stage 1: Universal control char and shell metacharacter gate
    if _CTRL_CHAR_RE.search(cmd) or any(tok in cmd for tok in _UNIVERSAL_INJECTION_TOKS):
        return (CommandTier.BLOCKED_INJECTION, "Shell control or metacharacter injection blocked")

    if (fam == "linux" or (fam == "unknown" and not _is_show_or_display_head(stripped))) and any(
        ch in _EXTRA_LINUX_INJECTION_CHARS for ch in cmd
    ):
        return (
            CommandTier.BLOCKED_INJECTION,
            f"Shell metacharacter blocked for os_family={fam}",
        )

    # Stage 2: Hardened Pipe '|' Validation
    if "|" in stripped:
        if fam == "linux":
            return (CommandTier.BLOCKED_INJECTION, "Pipes are disallowed on linux")
        segments = stripped.split("|")
        head_seg = segments[0].strip()
        if not head_seg:
            return (CommandTier.BLOCKED_INJECTION, "Empty command before pipe")
        if fam == "unknown" and not _is_show_or_display_head(head_seg):
            return (
                CommandTier.BLOCKED_INJECTION,
                "Pipes on unknown OS are permitted only on show/display commands",
            )
        for post_seg in segments[1:]:
            if not post_seg.strip():
                return (CommandTier.BLOCKED_INJECTION, "Empty pipe segment")
            if not _POST_PIPE_RE.match(post_seg):
                return (CommandTier.BLOCKED_INJECTION, "Disallowed pipe filter")
            seg_toks = re.split(r"[\s=:,]+", post_seg.strip().lower())
            if any(tok in _FORBIDDEN_PIPE_TOKENS for tok in seg_toks):
                return (CommandTier.BLOCKED_INJECTION, "Disallowed file/output pipe keyword")
        head_cmd = head_seg
    else:
        head_cmd = stripped

    # Stage 3a: Bounded VRF Prefix Loop (nos_6wind and unknown ONLY)
    effective_head = head_cmd
    if fam in ("nos_6wind", "unknown"):
        vrf_count = 0
        while True:
            vm = _VRF_PREFIX_RE.match(effective_head)
            if not vm:
                break
            vrf_count += 1
            if vrf_count > 4:
                return (
                    CommandTier.BLOCKED_INJECTION,
                    "Exceeded maximum VRF prefix depth (4)",
                )
            rest = (vm.group(2) or "").strip()
            if not rest:
                return (CommandTier.L1_CONFIGURE, "Bare VRF context entry")
            effective_head = rest

    tokens = _tokenize_head(effective_head, fam)
    if not tokens:
        return (CommandTier.BLOCKED_INJECTION, "Empty command")
    toks_low = [t.lower() for t in tokens]

    # Stage 3b: L2_DESTRUCTIVE (before L1, L0, and trusted_patterns)
    if fam.startswith("nos_"):
        if _check_nos_l2(toks_low, fam=fam):
            return (CommandTier.L2_DESTRUCTIVE, f"Destructive NOS command for os_family={fam}")
    elif fam == "linux":
        if _check_linux_l2(toks_low):
            return (CommandTier.L2_DESTRUCTIVE, "Destructive Linux command")
    else:  # unknown: union of NOS + Linux
        if _check_nos_l2(toks_low, fam=fam) or _check_linux_l2(toks_low):
            return (CommandTier.L2_DESTRUCTIVE, "Destructive command on unknown OS")

    # Stage 3c: L1_CONFIGURE (before L0 and trusted_patterns)
    if fam.startswith("nos_"):
        t0 = toks_low[0]
        if (
            t0.startswith("conf")
            or t0 in _NOS_FULL_L1_VERBS
            or tuple(toks_low) == ("copy", "running-config", "startup-config")
            or (fam == "nos_6wind" and tuple(toks_low) == ("copy", "running", "startup"))
        ):
            return (CommandTier.L1_CONFIGURE, f"NOS configuration command for os_family={fam}")
    elif fam == "linux":
        if _check_linux_l1(tokens, toks_low):
            return (CommandTier.L1_CONFIGURE, "Closed-grammar Linux configuration command")
    else:  # unknown: non-colliding NOS subset + closed-grammar Linux L1
        if _check_nos_unknown_l1(tokens, toks_low) or _check_linux_l1(tokens, toks_low):
            return (CommandTier.L1_CONFIGURE, "Configuration command on unknown OS")

    # Stage 3d: L0_READONLY (closed default-deny per-binary grammar)
    if fam.startswith("nos_"):
        if toks_low[0] in {"show", "display"} or _is_safe_nos_ping_traceroute(tokens, toks_low):
            return (CommandTier.L0_READONLY, f"Read-only NOS command for os_family={fam}")
    elif fam == "linux":
        if _check_linux_l0(tokens, toks_low):
            return (CommandTier.L0_READONLY, "Read-only Linux command")
    else:  # unknown
        if (
            toks_low[0] in {"show", "display"}
            or _check_linux_l0(tokens, toks_low)
            or _is_safe_nos_ping_traceroute(tokens, toks_low)
            or _check_kubectl_l0(tokens)
        ):
            return (CommandTier.L0_READONLY, "Read-only command on unknown OS")

    # Stage 3e: Startup-validated trusted_commands (fullmatch ONLY)
    for pat in trusted_patterns:
        if pat.fullmatch(head_cmd) is not None:
            return (CommandTier.L0_READONLY, "Matched startup-validated trusted_commands pattern")

    # Stage 4: Default fail-closed fallback
    return (CommandTier.UNKNOWN_CMD, f"Unclassified command for os_family={fam}")


def _is_nested_config_entry(fam: str, toks_low: list[str]) -> bool:
    t0 = toks_low[0]
    if fam in ("nos_cisco", "nos_arista"):
        return t0.startswith("conf")
    if fam == "nos_6wind":
        return t0 == "configure" or tuple(toks_low) in {
            ("edit", "running"),
            ("edit", "running", "exclusive"),
        }
    if fam == "nos_junos":
        return tuple(toks_low) == ("configure",)
    return False


def _is_config_exec_denylist_cmd(fam: str, toks_low: list[str]) -> bool:
    t0 = toks_low[0]
    if t0 in _NOS_CONFIG_EXEC_DENYLIST:
        return True
    if t0 in {"ssh", "telnet"}:
        return not (len(toks_low) >= 2 and toks_low[1] in {"server", "timeout", "client", "vrf"})
    if t0 == "archive":
        return any(arg.startswith(("tar", "download", "upload")) for arg in toks_low[1:])
    if t0 == "copy":
        if fam in ("nos_cisco", "nos_arista", "unknown") and tuple(toks_low) == (
            "copy",
            "running-config",
            "startup-config",
        ):
            return False
        return not (
            fam in ("nos_6wind", "unknown")
            and tuple(toks_low) == ("copy", "running", "startup")
        )
    if t0 in {"write", "wr"}:
        return tuple(toks_low) not in {("wr",), ("wr", "mem"), ("write", "memory")}
    return _is_nested_config_entry(fam, toks_low)


def _is_config_mode_readonly_show(head_part: str, fam: str) -> bool:
    """Return True iff head_part is a read-only show/display command (or 6WIND VRF-prefixed show)."""
    head = head_part.strip()
    return bool(_SHOW_OR_DISPLAY_HEAD_RE.match(head)) or (
        fam == "nos_6wind" and _is_show_or_display_head(head)
    )


def _classify_inside_config_mode(
    cmd: Any,
    *,
    fam: str,
    trusted_patterns: Iterable[re.Pattern[str]],
) -> tuple[CommandTier, str, bool]:
    """Classify one command line while inside NOS configuration mode; returns (tier, reason, stay_in_config)."""
    # Step 0: Type / ASCII / Empty
    if not isinstance(cmd, str):
        return (CommandTier.BLOCKED_INJECTION, "Non-string command blocked", True)
    stripped = cmd.strip()
    if not stripped or not cmd.isascii():
        return (CommandTier.BLOCKED_INJECTION, "Empty or non-ASCII command blocked", True)

    # Step 1: Stage 1 substring scan (runs before '!' comments)
    if _CTRL_CHAR_RE.search(cmd) or any(tok in cmd for tok in _UNIVERSAL_INJECTION_TOKS):
        return (
            CommandTier.BLOCKED_INJECTION,
            "Shell control or metacharacter injection blocked",
            True,
        )

    # Step 2: 'do <cmd>' pass-through (before pipe check, preserves config mode)
    low_stripped = stripped.lower()
    if low_stripped == "do":
        return (CommandTier.UNKNOWN_CMD, "Empty 'do' command inside configuration mode", True)
    do_match = re.match(r"^do\s+(.+)$", stripped, re.IGNORECASE)
    if do_match:
        inner = do_match.group(1).strip()
        if inner.lower() == "do" or re.match(r"^do\s+", inner, re.IGNORECASE):
            return (
                CommandTier.BLOCKED_INJECTION,
                "Nested 'do' command blocked inside configuration mode",
                True,
            )
        tier, reason = classify_command(
            inner, os_family=fam, trusted_patterns=trusted_patterns
        )
        return (tier, reason, True)

    # Step 2b: Read-only 'show'/'display' pass-through (including safe pipes, preserves config mode)
    head_part = stripped.split("|", 1)[0].strip()
    if _is_config_mode_readonly_show(head_part, fam):
        tier, reason = classify_command(
            stripped, os_family=fam, trusted_patterns=trusted_patterns
        )
        return (tier, reason, True)

    # Step 3: Stage 2 pipe check inside config block lines
    if "|" in stripped:
        return (
            CommandTier.BLOCKED_INJECTION,
            "Pipes are disallowed on configuration block lines",
            True,
        )

    # Step 4: Comment '!'
    if stripped.startswith("!"):
        return (CommandTier.L1_CONFIGURE, f"NOS configuration comment for os_family={fam}", True)

    # Step 5: Tokenize
    tokens = _tokenize_head(stripped, fam)
    if not tokens or not tokens[0]:
        return (CommandTier.BLOCKED_INJECTION, "Empty command", True)
    toks_low = [t.lower() for t in tokens]
    t0 = toks_low[0]

    # Step 6: L2 / Escape hardening
    if _check_nos_l2(toks_low, fam=fam):
        return (CommandTier.L2_DESTRUCTIVE, f"Destructive NOS command for os_family={fam}", True)

    # Step 7: Anti-desync EXEC-only & nested-entry denylist + commit handling
    if _is_config_exec_denylist_cmd(fam, toks_low):
        return (
            CommandTier.UNKNOWN_CMD,
            f"Disallowed EXEC or nested-entry command '{t0}' inside configuration mode for os_family={fam}",
            True,
        )
    if t0 in _NOS_COMMIT_PREFIXES:
        return (
            CommandTier.UNKNOWN_CMD,
            f"Abbreviated commit verb '{t0}' disallowed inside configuration mode for os_family={fam}",
            False,
        )
    if t0 == "commit":
        if (
            len(tokens) > 8
            or not all(
                bool(re.fullmatch(r"[A-Za-z0-9._:/-]+", tok, re.ASCII)) for tok in tokens
            )
            or any(t.startswith("and-q") and t != "and-quit" for t in toks_low[1:])
        ):
            return (
                CommandTier.UNKNOWN_CMD,
                f"Malformed 'commit' arguments inside configuration mode for os_family={fam}",
                False,
            )
        if "and-quit" in toks_low[1:]:
            return (
                CommandTier.L1_CONFIGURE,
                f"NOS commit and-quit exited configuration mode for os_family={fam}",
                False,
            )
        return (
            CommandTier.L1_CONFIGURE,
            f"NOS configuration commit for os_family={fam}",
            True,
        )

    # Step 8: Normative exit transitions, prefix anti-desync, and 'root'
    if t0 in _NOS_CONFIG_EXIT_SINGLETONS:
        if len(toks_low) == 1 or (len(toks_low) == 2 and toks_low[1] == "configuration-mode"):
            return (
                CommandTier.L1_CONFIGURE,
                f"Exited NOS configuration mode for os_family={fam}",
                False,
            )
        return (
            CommandTier.UNKNOWN_CMD,
            f"Unexpected arguments to '{t0}' inside configuration mode for os_family={fam}",
            False,
        )
    if t0 in _NOS_CONFIG_EXIT_PREFIX_ANTIDESYNC:
        return (
            CommandTier.UNKNOWN_CMD,
            f"Ambiguous exit/mode-prefix command '{t0}' disallowed inside configuration mode for os_family={fam}",
            False,
        )
    if t0 in {"end", "abort"}:
        if len(tokens) <= 4 and all(
            not tok.startswith(("-", "+"))
            and bool(re.fullmatch(r"[A-Za-z0-9._-]+", tok, re.ASCII))
            for tok in tokens[1:]
        ):
            return (
                CommandTier.L1_CONFIGURE,
                f"Exited NOS configuration mode for os_family={fam}",
                False,
            )
        return (
            CommandTier.UNKNOWN_CMD,
            f"Malformed '{t0}' arguments inside configuration mode for os_family={fam}",
            False,
        )
    if t0 == "root":
        if len(toks_low) == 1:
            return (
                CommandTier.L1_CONFIGURE,
                f"NOS configuration hierarchy root for os_family={fam}",
                True,
            )
        return (
            CommandTier.UNKNOWN_CMD,
            f"Unexpected arguments to 'root' inside configuration mode for os_family={fam}",
            False,
        )

    # Step 9: Valid configuration-block statement
    return (
        CommandTier.L1_CONFIGURE,
        f"NOS configuration block statement for os_family={fam}",
        True,
    )


def classify_command_sequence(
    commands: Sequence[str],
    *,
    os_family: str = "unknown",
    trusted_patterns: Iterable[re.Pattern[str]] = (),
) -> list[tuple[CommandTier, str]]:
    """Classify a sequential list/tuple of commands with local per-call NOS config-mode state."""
    if not isinstance(commands, (list, tuple)):
        return [(CommandTier.BLOCKED_INJECTION, "Commands must be a list or tuple of strings")]
    if not commands:
        return []

    fam = (
        os_family
        if os_family in (*OS_FAMILIES.keys(), "linux", "unknown")
        else resolve_os_family(os_family)
    )
    trusted_tuple = tuple(trusted_patterns)
    in_config_mode = False
    entry_seqs = _NOS_CONFIG_ENTRY_SEQUENCES.get(fam, frozenset())
    results: list[tuple[CommandTier, str]] = []

    for cmd in commands:
        if not in_config_mode:
            if (
                fam in _STATEFUL_CONFIG_OS_FAMILIES
                and isinstance(cmd, str)
                and cmd.strip()
                and cmd.isascii()
                and not _CTRL_CHAR_RE.search(cmd)
                and not any(tok in cmd for tok in _UNIVERSAL_INJECTION_TOKS)
                and "|" not in cmd
            ):
                tokens = _tokenize_head(cmd.strip(), fam)
                if tokens and tuple(t.lower() for t in tokens) in entry_seqs:
                    in_config_mode = True
                    results.append((
                        CommandTier.L1_CONFIGURE,
                        f"Entered NOS configuration mode for os_family={fam}",
                    ))
                    continue
            results.append(
                classify_command(cmd, os_family=fam, trusted_patterns=trusted_tuple)
            )
            continue

        tier, reason, in_config_mode = _classify_inside_config_mode(
            cmd, fam=fam, trusted_patterns=trusted_tuple
        )
        results.append((tier, reason))

    return results


def _explain_command_warnings(cmd: str, tier: CommandTier, allowed: bool) -> list[str]:
    if not allowed or not isinstance(cmd, str):
        return []
    head = cmd.strip().split("|", 1)[0].strip()
    for _ in range(4):
        vm = _VRF_PREFIX_RE.match(head)
        if not vm or not (vm.group(2) or "").strip():
            break
        head = (vm.group(2) or "").strip()
    toks = [t.lower() for t in head.split()]
    if not toks:
        return []
    warnings: list[str] = []
    if (
        tier == CommandTier.L0_READONLY
        and (
            toks[0] in {"ps", "ss", "journalctl", "systemctl"}
            or (toks[0] == "kubectl" and len(toks) > 1 and toks[1] == "describe")
        )
    ):
        warnings.append(
            "Output may expose runtime/process secrets; best-effort redact_output scrubbing is applied with residual risk."
        )
    elif (
        tier == CommandTier.L1_CONFIGURE
        and (
            (toks[0] == "systemctl" and any(t in toks[1:] for t in ("stop", "disable")))
            or (toks[0] == "ip" and "link" in toks[1:] and "down" in toks[1:])
        )
    ):
        warnings.append(
            "Operational lockout risk: this configuration change can sever remote management access."
        )
    return warnings


# ---------------------------------------------------------------------------
# Strict Inventory Field Validation & Credential Redirection Helpers
# ---------------------------------------------------------------------------

_PROFILE_REF_RE = re.compile(r"^@[A-Za-z0-9._-]+$", re.ASCII)
_SAFE_HOSTNAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,254}$", re.ASCII)
_SAFE_USER_RE = re.compile(r"^[A-Za-z0-9_][A-Za-z0-9._@-]{0,127}$", re.ASCII)
_SAFE_JUMPHOST_ITEM_RE = re.compile(
    r"^[A-Za-z0-9_][A-Za-z0-9_.-]*(?:@[A-Za-z0-9_.-]+){0,2}$",
    re.ASCII,
)
_SAFE_LOG_FILE_RE = re.compile(r"^[A-Za-z0-9._-]{1,128}$", re.ASCII)
_SAFE_OS_TAG_RE = re.compile(r"\A[A-Za-z0-9][A-Za-z0-9 ._-]{0,63}\Z", re.ASCII)

_SAFE_SSH_BOOL_FLAGS: frozenset[str] = frozenset({
    "-4",
    "-6",
    "-a",
    "-C",
    "-k",
    "-N",
    "-n",
    "-q",
    "-T",
    "-t",
    "-v",
    "-x",
})
_SAFE_SSH_CRYPTO_KEYS: frozenset[str] = frozenset({
    "ciphers",
    "kexalgorithms",
    "macs",
    "hostkeyalgorithms",
    "pubkeyacceptedalgorithms",
    "pubkeyacceptedkeytypes",
})
_SAFE_SSH_OPT_KEYS: frozenset[str] = frozenset({
    "serveraliveinterval",
    "serveralivecountmax",
    "connecttimeout",
    "connectionattempts",
    "preferredauthentications",
    "pubkeyauthentication",
    "kbdinteractiveauthentication",
    "numberofpasswordprompts",
    "compression",
    "tcpkeepalive",
    "ipqos",
    "addressfamily",
})


def _validate_ssh_options_strict(raw_opts: Any) -> None:
    if raw_opts in ("", None):
        return
    if not isinstance(raw_opts, str):
        raise TypeError("Invalid options: expected string")
    if _PROFILE_REF_RE.fullmatch(raw_opts):
        return
    if not raw_opts.isascii() or len(raw_opts) > 512:
        raise ValueError("Invalid options: must be ASCII up to 512 characters")
    if _CTRL_CHAR_RE.search(raw_opts) or any(ch in raw_opts for ch in (";", "&", "|", "`", "$", ">", "<", "{", "}")):
        raise ValueError("Invalid options: control or shell metacharacters are disallowed")
    try:
        tokens = shlex.split(raw_opts)
    except ValueError as exc:
        raise ValueError(f"Invalid options: unbalanced quotes ({exc})") from None

    idx = 0
    while idx < len(tokens):
        tok = tokens[idx]
        if tok in _SAFE_SSH_BOOL_FLAGS:
            idx += 1
            continue
        if tok == "-o":
            if idx + 1 >= len(tokens):
                raise ValueError("Invalid options: missing argument after '-o'")
            spec = tokens[idx + 1]
            idx += 2
        elif tok.startswith("-o") and len(tok) > 2:
            spec = tok[2:]
            idx += 1
        else:
            raise ValueError(f"Disallowed SSH option flag: '{tok}'")

        if "=" not in spec:
            raise ValueError(f"Invalid SSH -o option '{spec}': expected Key=Value")
        key, val = spec.split("=", 1)
        k_low = key.strip().lower()
        v_str = val.strip()
        if ".." in v_str:
            raise ValueError(f"Invalid SSH option value in '{spec}'")
        if k_low == "stricthostkeychecking":
            if v_str.lower() not in {"yes", "accept-new"}:
                raise ValueError(
                    "StrictHostKeyChecking must be 'yes' or 'accept-new' via MCP"
                )
        elif k_low in _SAFE_SSH_CRYPTO_KEYS:
            if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._,@-]{0,127}", v_str, re.ASCII):
                raise ValueError(f"Invalid SSH algorithm specification for '{key}'")
        elif k_low in _SAFE_SSH_OPT_KEYS:
            if not re.fullmatch(r"[A-Za-z0-9._,:@-]{1,128}", v_str, re.ASCII):
                raise ValueError(f"Invalid SSH option value for '{key}'")
        else:
            raise ValueError(f"Disallowed SSH -o directive: '{key}'")


def _validate_tags_dict_recursive(obj: Any, depth: int = 0) -> None:
    if depth > 6:
        raise ValueError("Invalid tags: nesting exceeds maximum depth")
    if isinstance(obj, dict):
        for k, v in obj.items():
            ks = str(k)
            if ks.startswith("_") or is_sensitive_key(ks):
                raise ValueError(f"Disallowed private or sensitive tag key: '{ks}'")
            _validate_tags_dict_recursive(v, depth + 1)
    elif isinstance(obj, (list, tuple)):
        for item in obj:
            _validate_tags_dict_recursive(item, depth + 1)


_DISALLOWED_CTRL_BIDI_RE = re.compile(
    r"[\x00-\x1f\x7f-\x9f\u061c\u200e\u200f\u2028\u2029\u202a-\u202e\u2066-\u2069]"
)
_CTRL_BIDI_CHECK_FIELDS: frozenset[str] = frozenset({
    "id",
    "folder",
    "subfolder",
    "host",
    "port",
    "protocol",
    "user",
    "jumphost",
    "options",
    "logs",
    "type",
})


def _check_no_ctrl_or_bidi(val: Any, label: str, *, depth: int = 0) -> None:
    if depth > 8:
        raise ValueError(f"Invalid {label}: nesting exceeds maximum depth")
    if isinstance(val, str):
        if _DISALLOWED_CTRL_BIDI_RE.search(val):
            raise ValueError(
                f"Invalid {label}: control or BiDi characters are disallowed"
            )
        return
    if isinstance(val, dict):
        for k, v in val.items():
            _check_no_ctrl_or_bidi(str(k), f"{label} key", depth=depth + 1)
            _check_no_ctrl_or_bidi(v, f"{label}.{k}", depth=depth + 1)
        return
    if isinstance(val, (list, tuple)):
        for item in val:
            _check_no_ctrl_or_bidi(item, label, depth=depth + 1)


def validate_and_normalize_node_payload(
    node_data: dict[str, Any],
    *,
    max_bytes: int = MAX_JSON_INPUT_BYTES,
) -> dict[str, Any]:
    """Validate depth/size, normalize tags/fallback, and reject C0/C1/DEL/BiDi controls."""
    if not isinstance(node_data, dict):
        raise TypeError("Node payload must be a dict")
    validate_json_depth_and_size(
        node_data,
        max_bytes=max_bytes,
        max_depth=MAX_JSON_INPUT_DEPTH,
    )
    if len(json.dumps(node_data, default=str).encode("utf-8", errors="replace")) > max_bytes:
        raise ValueError(f"Node payload exceeds maximum size of {max_bytes} bytes")

    normalized = deepcopy(node_data)
    if "tags" in normalized and normalized["tags"] not in ("", None):
        tags_val = normalized["tags"]
        if isinstance(tags_val, str) and tags_val.strip().startswith("{"):
            tags_val = validate_json_depth_and_size(
                tags_val,
                max_bytes=max_bytes,
                max_depth=MAX_JSON_INPUT_DEPTH,
            )
            normalized["tags"] = tags_val
        validate_auth_budget_tags(tags_val)
        _check_no_ctrl_or_bidi(tags_val, "tags")

    for field_key in _CTRL_BIDI_CHECK_FIELDS:
        if field_key in normalized and normalized[field_key] not in ("", None):
            _check_no_ctrl_or_bidi(normalized[field_key], field_key)

    if "fallback" in normalized and normalized["fallback"] not in (None, "", []):
        fb_val = normalized["fallback"]
        if isinstance(fb_val, str) and fb_val.strip().startswith(("[", "{")):
            fb_val = validate_json_depth_and_size(
                fb_val,
                max_bytes=max_bytes,
                max_depth=MAX_JSON_INPUT_DEPTH,
            )
        norm_fb = validate_fallback_entries(
            fb_val,
            max_entries=MAX_FALLBACK_ENTRIES,
        )
        for entry in norm_fb:
            if isinstance(entry, dict) and entry.get("user") not in ("", None):
                _check_no_ctrl_or_bidi(entry["user"], "fallback.user")
        normalized["fallback"] = norm_fb

    if (
        "protocol" in normalized
        and normalized["protocol"] not in ("", None)
        and isinstance(normalized["protocol"], str)
    ):
        stripped_proto = normalized["protocol"].strip()
        if not stripped_proto:
            normalized["protocol"] = ""
        elif not stripped_proto.startswith("@"):
            normalized["protocol"] = stripped_proto.lower()

    pw = normalized.get("password")
    if is_compose_expression(pw):
        validate_compose_syntax(pw)
    elif isinstance(pw, (list, tuple)):
        for item in pw:
            if is_compose_expression(item):
                validate_compose_syntax(item)
    return normalized


class ProtocolResolutionError(ValueError):
    """Raised when resolving a node's effective protocol fails closed (invalid, missing, or cyclic)."""


def resolve_effective_protocol_from_raw(
    node_raw: dict[str, Any] | Any,
    profiles: dict[str, Any] | Any,
) -> str:
    """Resolve effective lowercase protocol from a raw node dict and @profile chain fail-closed."""
    if not isinstance(node_raw, dict):
        raise ProtocolResolutionError(
            "Invalid node payload for protocol resolution: expected dict"
        )
    prof_map = profiles if isinstance(profiles, dict) else {}
    cur = node_raw.get("protocol")
    visited: set[str] = set()
    depth = 0
    while isinstance(cur, str) and cur.startswith("@"):
        if not _PROFILE_REF_RE.fullmatch(cur):
            raise ProtocolResolutionError(f"Invalid protocol profile reference '{cur}'")
        pname = cur[1:]
        if depth >= MAX_PROFILE_DEPTH or pname in visited:
            raise ProtocolResolutionError(
                f"Circular or overly deep protocol profile reference involving '{pname}'"
            )
        visited.add(pname)
        prof = prof_map.get(pname)
        if not isinstance(prof, dict):
            raise ProtocolResolutionError(
                f"Referenced protocol profile '{cur}' not found"
            )
        cur = prof.get("protocol")
        depth += 1

    if cur in ("", None):
        return "ssh"
    if not isinstance(cur, str):
        raise ProtocolResolutionError("Invalid protocol: expected string")
    proto = cur.strip().lower()
    if not proto:
        return "ssh"
    if proto not in _VALID_PROTOCOLS:
        raise ProtocolResolutionError(
            f"Invalid protocol '{cur}': allowed values are {sorted(_VALID_PROTOCOLS)}"
        )
    return proto


def resolve_effective_os_from_raw(
    node_raw: dict[str, Any] | Any,
    profiles: dict[str, Any] | Any,
) -> str:
    """Resolve effective lowercase OS tag from a raw node dict and @profile tags chain."""
    if not isinstance(node_raw, dict):
        return "unknown"
    prof_map = profiles if isinstance(profiles, dict) else {}
    raw_tags = node_raw.get("tags")
    visited: set[str] = set()
    depth = 0
    while isinstance(raw_tags, str) and raw_tags.startswith("@") and depth < MAX_PROFILE_DEPTH:
        pname = raw_tags[1:]
        if not pname or pname in visited:
            raw_tags = None
            break
        visited.add(pname)
        prof = prof_map.get(pname)
        if not isinstance(prof, dict):
            raw_tags = None
            break
        raw_tags = prof.get("tags")
        depth += 1
    if isinstance(raw_tags, dict):
        return normalize_os_raw(raw_tags.get("os"))
    return "unknown"


def validate_mcp_node_fields(payload: dict[str, Any], *, partial: bool = False) -> None:
    """Strictly validate MCP node fields unconditionally across add/update/clone."""
    del partial  # Reserved for caller clarity; validation inspects all present keys.
    if not isinstance(payload, dict):
        raise TypeError("Node payload must be a dict")
    non_str_keys = [repr(k) for k in payload if not isinstance(k, str)]
    if non_str_keys:
        raise ValueError(f"Invalid node field key(s): {', '.join(non_str_keys)}")
    unknown_keys = sorted(k for k in payload if k not in ALLOWED_MCP_NODE_FIELDS)
    if unknown_keys:
        raise ValueError(f"Unsupported node field(s): {', '.join(unknown_keys)}")

    if "password" in payload and payload["password"] not in ("", None):
        pw = payload["password"]
        if isinstance(pw, list):
            if not all(isinstance(item, str) for item in pw):
                raise ValueError("Invalid password: list elements must be strings")
        elif not isinstance(pw, str):
            raise ValueError("Invalid password: expected string or list of strings")

    if "host" in payload and payload["host"] not in ("", None):
        host = payload["host"]
        if not isinstance(host, str):
            raise ValueError("Invalid host: expected string")
        if host.startswith("-"):
            raise ValueError(f"Invalid host '{host}': must not start with '-'")
        if not _PROFILE_REF_RE.fullmatch(host):
            bare = host[1:-1] if (host.startswith("[") and host.endswith("]")) else host
            is_ip = False
            try:
                ipaddress.ip_address(bare)
                is_ip = True
            except ValueError:
                is_ip = False
            if not is_ip and (".." in host or not _SAFE_HOSTNAME_RE.fullmatch(host)):
                raise ValueError(f"Invalid host '{host}'")

    if "port" in payload and payload["port"] not in ("", None):
        port = payload["port"]
        if isinstance(port, (bool, float)):
            raise ValueError(f"Invalid port: {port!r}")
        if isinstance(port, int):
            if not (1 <= port <= 65535):
                raise ValueError(f"Invalid port '{port}': must be in 1..65535")
        elif isinstance(port, str):
            ps = port.strip()
            if (
                ps
                and not _PROFILE_REF_RE.fullmatch(ps)
                and (not re.fullmatch(r"[0-9]+", ps, re.ASCII) or not (1 <= int(ps) <= 65535))
            ):
                raise ValueError(f"Invalid port '{port}': must be in 1..65535")
        else:
            raise ValueError(f"Invalid port: {port!r}")

    if "protocol" in payload and payload["protocol"] not in ("", None):
        proto = payload["protocol"]
        if not isinstance(proto, str):
            raise ValueError("Invalid protocol: expected string")
        if not _PROFILE_REF_RE.fullmatch(proto) and proto.strip().lower() not in _VALID_PROTOCOLS:
            raise ValueError(
                f"Invalid protocol '{proto}': allowed values are {sorted(_VALID_PROTOCOLS)}"
            )

    if "user" in payload and payload["user"] not in ("", None):
        user = payload["user"]
        if not isinstance(user, str):
            raise ValueError("Invalid user: expected string")
        if user.startswith("-"):
            raise ValueError(f"Invalid user '{user}': must not start with '-'")
        if not _PROFILE_REF_RE.fullmatch(user) and not _SAFE_USER_RE.fullmatch(user):
            raise ValueError(f"Invalid user '{user}'")

    if "jumphost" in payload and payload["jumphost"] not in ("", None):
        jh = payload["jumphost"]
        if not isinstance(jh, str):
            raise ValueError("Invalid jumphost: expected string")
        if not _PROFILE_REF_RE.fullmatch(jh):
            hops = [h.strip() for h in jh.split(",")]
            if not hops or any(not h for h in hops):
                raise ValueError(f"Invalid jumphost '{jh}'")
            for hop in hops:
                if (
                    hop.startswith("-")
                    or ".." in hop
                    or not _SAFE_JUMPHOST_ITEM_RE.fullmatch(hop)
                ):
                    raise ValueError(f"Invalid jumphost node ID '{hop}'")

    if "options" in payload:
        _validate_ssh_options_strict(payload["options"])

    if "logs" in payload and payload["logs"] not in ("", None):
        logs = payload["logs"]
        if not isinstance(logs, str):
            raise ValueError("Invalid logs: expected string")
        if (
            not _PROFILE_REF_RE.fullmatch(logs)
            and (
                logs in (".", "..")
                or ".." in logs
                or not _SAFE_LOG_FILE_RE.fullmatch(logs)
            )
        ):
            raise ValueError(
                f"Invalid logs '{logs}': must be @profile or safe flat filename"
            )

    if "tags" in payload and payload["tags"] not in ("", None):
        tags = payload["tags"]
        if isinstance(tags, str):
            if not _PROFILE_REF_RE.fullmatch(tags):
                raise ValueError("Invalid tags: expected dict or @profile")
        elif isinstance(tags, dict):
            _validate_tags_dict_recursive(tags)
            if "os" in tags and tags["os"] not in ("", None):
                os_val = tags["os"]
                if (
                    not isinstance(os_val, str)
                    or not _OS_RAW_ALLOWED_RE.fullmatch(os_val)
                    or os_val.strip(" ") != os_val
                    or not _SAFE_OS_TAG_RE.fullmatch(os_val)
                ):
                    raise ValueError(f"Invalid tags.os '{os_val}'")
        else:
            raise ValueError("Invalid tags: expected dict or @profile")


def _resolve_profile_field(
    profile_name: str,
    field: str,
    profiles: dict[str, Any],
    depth: int = 0,
    _visited: frozenset[str] = frozenset(),
) -> Any:
    """Resolve a field on profile_name across @profile chains up to MAX_PROFILE_DEPTH."""
    if depth >= MAX_PROFILE_DEPTH or profile_name in _visited or not isinstance(profiles, dict):
        return ""
    prof = profiles.get(profile_name)
    if not isinstance(prof, dict):
        return ""
    next_visited = _visited | {profile_name}
    val = prof.get(field, "")
    if (
        isinstance(val, str)
        and not is_compose_expression(val)
        and _PROFILE_REF_RE.fullmatch(val)
        and val[1:] in profiles
    ):
        return _resolve_profile_field(
            val[1:], field, profiles, depth=depth + 1, _visited=next_visited
        )
    if field == "password" and isinstance(val, (list, tuple)):
        out: list[Any] = []
        for item in val:
            if (
                isinstance(item, str)
                and not is_compose_expression(item)
                and _PROFILE_REF_RE.fullmatch(item)
                and item[1:] in profiles
            ):
                sub = _resolve_profile_field(
                    item[1:], "password", profiles, depth=depth + 1, _visited=next_visited
                )
                if isinstance(sub, list):
                    out.extend(sub)
                elif sub not in ("", None):
                    out.append(sub)
            elif item not in ("", None):
                out.append(item)
        return out
    if val in ("", None, []) and field in ("password", "fallback"):
        user_ref = prof.get("user")
        if (
            isinstance(user_ref, str)
            and not is_compose_expression(user_ref)
            and _PROFILE_REF_RE.fullmatch(user_ref)
            and user_ref[1:] in profiles
        ):
            return _resolve_profile_field(
                user_ref[1:], field, profiles, depth=depth + 1, _visited=next_visited
            )
    return deepcopy(val)


def _is_nonempty_secret_value(val: Any) -> bool:
    if val in (None, "", []):
        return False
    if isinstance(val, (list, tuple)):
        return any(_is_nonempty_secret_value(item) for item in val)
    if isinstance(val, dict):
        return _is_nonempty_secret_value(val.get("password")) or _is_nonempty_secret_value(
            val.get("user")
        )
    return bool(str(val))


def _value_has_secret(val: Any, field: str, profiles: dict[str, Any], depth: int = 0) -> bool:
    if depth >= MAX_PROFILE_DEPTH or val in (None, "", []):
        return False
    if isinstance(val, str):
        if is_compose_expression(val):
            return True
        if _PROFILE_REF_RE.fullmatch(val):
            ref = val[1:]
            if ref in profiles:
                return _is_nonempty_secret_value(
                    _resolve_profile_field(ref, field, profiles, depth=depth)
                )
            return False
        return True
    if isinstance(val, (list, tuple)):
        return any(_value_has_secret(item, field, profiles, depth=depth) for item in val)
    if isinstance(val, dict):
        pw = val.get("password")
        if pw not in (None, "", []):
            return _value_has_secret(pw, "password", profiles, depth=depth)
        return bool(val.get("user"))
    return bool(val)


def has_stored_secrets(node_raw: dict[str, Any], profiles: dict[str, Any]) -> bool:
    """Return True if node_raw has direct or @profile-inherited password or fallback secrets."""
    if not isinstance(node_raw, dict):
        return False
    prof_map = profiles if isinstance(profiles, dict) else {}
    if _value_has_secret(node_raw.get("password"), "password", prof_map):
        return True
    if _value_has_secret(node_raw.get("fallback"), "fallback", prof_map):
        return True
    tags = node_raw.get("tags")
    if isinstance(tags, dict):
        if _value_has_secret(tags.get("fallback"), "fallback", prof_map):
            return True
        if _value_has_secret(tags.get("_fallback"), "fallback", prof_map):
            return True
    user_val = node_raw.get("user")
    if isinstance(user_val, str) and _PROFILE_REF_RE.fullmatch(user_val):
        ref = user_val[1:]
        if ref in prof_map and (
            _is_nonempty_secret_value(_resolve_profile_field(ref, "password", prof_map))
            or _is_nonempty_secret_value(_resolve_profile_field(ref, "fallback", prof_map))
        ):
            return True
    return False


def extract_secret_profile_refs(payload: dict[str, Any], profiles: dict[str, Any]) -> set[str]:
    """Return all referenced profile names that resolve to a non-empty password or fallback."""
    if not isinstance(payload, dict) or not isinstance(profiles, dict):
        return set()
    seed_obj: dict[str, Any] = {}
    for k in ("password", "fallback", "user"):
        if k in payload:
            seed_obj[k] = payload[k]
    tags = payload.get("tags")
    if isinstance(tags, dict):
        for fk in ("fallback", "_fallback"):
            if fk in tags:
                seed_obj[f"tags_{fk}"] = tags[fk]

    frontier = list(extract_profile_refs_from_value(seed_obj))
    visited: dict[str, int] = {}
    queue: list[tuple[str, int]] = [(ref, 0) for ref in frontier]

    while queue:
        pname, depth = queue.pop(0)
        if pname in visited or depth >= MAX_PROFILE_DEPTH:
            continue
        visited[pname] = depth
        prof = profiles.get(pname)
        if not isinstance(prof, dict):
            continue
        sub_obj = {k: prof[k] for k in ("password", "fallback", "user") if k in prof}
        for sub_ref in extract_profile_refs_from_value(sub_obj):
            if sub_ref not in visited and depth + 1 < MAX_PROFILE_DEPTH:
                queue.append((sub_ref, depth + 1))

    secret_refs: set[str] = set()
    for pname in visited:
        if _is_nonempty_secret_value(_resolve_profile_field(pname, "password", profiles)) or (
            _is_nonempty_secret_value(_resolve_profile_field(pname, "fallback", profiles))
        ):
            secret_refs.add(pname)
    return secret_refs


def _is_literal_secret_replacement(
    updates: dict[str, Any],
    existing: dict[str, Any] | None = None,
    profiles: dict[str, Any] | None = None,
) -> bool:
    """Return True iff updates explicitly replace all credentials with plaintext literals or clear them."""
    if not isinstance(updates, dict) or "password" not in updates:
        return False
    prof_map = profiles if isinstance(profiles, dict) else {}
    existing_has_fb = False
    if isinstance(existing, dict):
        existing_has_fb = _value_has_secret(existing.get("fallback"), "fallback", prof_map) or (
            isinstance(existing.get("tags"), dict)
            and (
                _value_has_secret(existing["tags"].get("fallback"), "fallback", prof_map)
                or _value_has_secret(existing["tags"].get("_fallback"), "fallback", prof_map)
            )
        )

    pw = updates.get("password")
    fb_present = "fallback" in updates
    fb = updates.get("fallback")

    def _is_sealed_blob(val: str) -> bool:
        return is_rsa_blob(val) or is_enc_v2_blob(val)

    def _fb_is_cleared(val: Any) -> bool:
        return val in ("", None, [])

    def _fb_is_literal_only(val: Any) -> bool:
        if _fb_is_cleared(val):
            return True
        if extract_profile_refs_from_value(val):
            return False
        if isinstance(val, str):
            return not is_compose_expression(val) and not _is_sealed_blob(val)
        if isinstance(val, (list, tuple)):
            for item in val:
                if isinstance(item, str):
                    if item.startswith("@") or is_compose_expression(item) or _is_sealed_blob(item):
                        return False
                elif isinstance(item, dict):
                    p_val = item.get("password", "")
                    if isinstance(p_val, str) and (
                        p_val.startswith("@") or is_compose_expression(p_val) or _is_sealed_blob(p_val)
                    ):
                        return False
                    if isinstance(p_val, (list, tuple)) and not _fb_is_literal_only(p_val):
                        return False
                else:
                    return False
            return True
        if isinstance(val, dict):
            return _fb_is_literal_only([val])
        return False

    # Case (b): explicit clear
    if pw in ("", None):
        if existing_has_fb and not fb_present:
            return False
        return not (fb_present and not _fb_is_cleared(fb))

    # Case (a): explicit non-empty plaintext literal password
    if (
        not isinstance(pw, str)
        or pw == ""
        or pw.startswith("@")
        or is_compose_expression(pw)
        or _is_sealed_blob(pw)
    ):
        return False
    if existing_has_fb and not fb_present:
        return False
    return not (fb_present and not _fb_is_literal_only(fb))


def _resolve_node_endpoint_field(
    node_data: dict[str, Any], field: str, profiles: dict[str, Any]
) -> str:
    val = node_data.get(field, "")
    if (
        isinstance(val, str)
        and not is_compose_expression(val)
        and _PROFILE_REF_RE.fullmatch(val)
        and val[1:] in profiles
    ):
        res = _resolve_profile_field(val[1:], field, profiles)
        return "" if res is None else str(res).strip()
    if val in (None, ""):
        user_val = node_data.get("user", "")
        if (
            isinstance(user_val, str)
            and not is_compose_expression(user_val)
            and _PROFILE_REF_RE.fullmatch(user_val)
            and user_val[1:] in profiles
        ):
            res = _resolve_profile_field(user_val[1:], field, profiles)
            return "" if res is None else str(res).strip()
    return "" if val is None else str(val).strip()


def _norm_field_str(val: Any) -> str:
    return "" if val is None else str(val).strip()


def check_profile_endpoint_binding(
    node_data: dict[str, Any],
    profiles: dict[str, Any],
) -> tuple[bool, str]:
    """Verify any @profile secret references match the profile's own endpoint identity."""
    secret_refs = extract_secret_profile_refs(node_data, profiles)
    if not secret_refs:
        return True, ""
    for pname in sorted(secret_refs):
        for field in ENDPOINT_IDENTITY_FIELDS:
            node_val = _resolve_node_endpoint_field(node_data, field, profiles)
            if node_val == "":
                continue
            prof_val = _norm_field_str(_resolve_profile_field(pname, field, profiles))
            if node_val != prof_val:
                return (
                    False,
                    f"Credential redirection blocked: field '{field}' ({node_val!r}) does not match secret profile '@{pname}' ({prof_val!r})",
                )
    return True, ""


# ---------------------------------------------------------------------------
# Policy Configuration, Precedence & PolicyEngine
# ---------------------------------------------------------------------------


def _parse_bool_strict(raw: Any, name: str) -> bool:
    if isinstance(raw, bool):
        return raw
    if isinstance(raw, str):
        low = raw.strip().lower()
        if low in {"true", "1", "yes"}:
            return True
        if low in {"false", "0", "no"}:
            return False
    raise InvalidConfigurationError(f"Invalid boolean value for {name}: {raw!r}")


def _parse_int_range_strict(raw: Any, name: str, lo: int, hi: int) -> int:
    if isinstance(raw, (bool, float)):
        raise InvalidConfigurationError(
            f"Invalid {name}: expected integer in [{lo}, {hi}], got {raw!r}"
        )
    if type(raw) is int:
        val = raw
    elif isinstance(raw, str):
        s = raw.strip()
        if not re.fullmatch(r"[+-]?[0-9]+", s, re.ASCII):
            raise InvalidConfigurationError(
                f"Invalid {name}: expected integer in [{lo}, {hi}], got {raw!r}"
            )
        val = int(s)
    else:
        raise InvalidConfigurationError(
            f"Invalid {name}: expected integer in [{lo}, {hi}], got {raw!r}"
        )
    if val < lo or val > hi:
        raise InvalidConfigurationError(
            f"Invalid {name}: expected integer in [{lo}, {hi}], got {val}"
        )
    return val


def _parse_enum_strict(raw: Any, name: str, valid: frozenset[str]) -> str:
    if not isinstance(raw, str):
        raise InvalidConfigurationError(
            f"Invalid {name}: expected one of {sorted(valid)}, got {raw!r}"
        )
    norm = raw.strip().lower()
    if norm not in valid:
        raise InvalidConfigurationError(
            f"Invalid {name}: expected one of {sorted(valid)}, got {raw!r}"
        )
    return norm


def _parse_str_tuple_strict(raw: Any, name: str) -> tuple[str, ...]:
    if isinstance(raw, str):
        return tuple(item.strip() for item in raw.split(",") if item.strip())
    if isinstance(raw, (list, tuple)):
        out: list[str] = []
        for item in raw:
            if not isinstance(item, str):
                raise InvalidConfigurationError(
                    f"Invalid {name}: sequence elements must be strings, got {item!r}"
                )
            s = item.strip()
            if s:
                out.append(s)
        return tuple(out)
    raise InvalidConfigurationError(
        f"Invalid {name}: expected CSV string or list of strings, got {raw!r}"
    )


def _validate_protocol_tuple(raw: Any, name: str) -> tuple[str, ...]:
    items = _parse_str_tuple_strict(raw, name)
    out: list[str] = []
    for p in items:
        low = p.lower()
        if low not in _VALID_PROTOCOLS:
            raise InvalidConfigurationError(
                f"Invalid protocol '{p}' in {name}: allowed values are {sorted(_VALID_PROTOCOLS)}"
            )
        if low not in out:
            out.append(low)
    return tuple(out)


def _validate_regex_tuple(raw: Any, name: str) -> tuple[str, ...]:
    items = _parse_str_tuple_strict(raw, name)
    for pat in items:
        try:
            validate_safe_regex(pat, max_len=256)
        except ValueError as exc:
            raise InvalidConfigurationError(f"Invalid regex in {name}: {exc}") from None
    return items


def normalize_command_for_interactive_match(cmd: str, *, os_family: str) -> str:
    """Normalize whitespace and strip bounded leading 6WIND VRF prefixes for interactive matching."""
    cur = " ".join(str(cmd or "").strip().split())
    if os_family in ("nos_6wind", "unknown"):
        for _ in range(4):
            match = _VRF_PREFIX_RE.match(cur)
            if not match:
                break
            rest = (match.group(2) or "").strip()
            if not rest:
                break
            cur = rest
    return cur


def _extract_mcp_section(config_obj: Any) -> dict[str, Any]:
    raw_mcp: Any = {}
    if isinstance(config_obj, dict):
        raw_mcp = config_obj.get("mcp", {})
    elif config_obj is not None and not _is_mock_obj(config_obj):
        if callable(getattr(config_obj, "get_effective_setting", None)):
            raw_mcp = config_obj.get_effective_setting("mcp", {})
        else:
            cfg_dict = getattr(config_obj, "config", {})
            raw_mcp = cfg_dict.get("mcp", {}) if isinstance(cfg_dict, dict) else {}
    if raw_mcp is None or _is_mock_obj(raw_mcp):
        return {}
    if not isinstance(raw_mcp, dict):
        raise InvalidConfigurationError("Invalid config.mcp: expected dict")
    return raw_mcp


def resolve_interactive_rules_from_config(
    config_obj: Any,
) -> tuple[CompiledInteractivePromptRule, ...]:
    """Load merged interactive prompt rules strictly from operator config (never tags/profiles)."""
    mcp_cfg = _extract_mcp_section(config_obj)
    pol_cfg = mcp_cfg.get("policy", {})
    if pol_cfg is None:
        pol_cfg = {}
    if not isinstance(pol_cfg, dict):
        raise InvalidConfigurationError("Invalid config.mcp.policy: expected dict")
    raw_custom = pol_cfg.get("interactive_prompts")
    try:
        return build_merged_interactive_rules(raw_custom)
    except (ValueError, TypeError) as exc:
        raise InvalidConfigurationError(f"Invalid interactive_prompts: {exc}") from None


_FOLDER_SCOPE_FORBIDDEN_CHARS: frozenset[str] = frozenset("*?[]()|+{}^$\\")


def _validate_folder_scope_pattern(raw: Any, field_name: str) -> str:
    """Validate a structural '@folder' or '@subfolder@folder' scope pattern."""
    if not isinstance(raw, str):
        raise InvalidConfigurationError(
            f"Invalid folder pattern {raw!r} in {field_name}: expected '@folder' or '@subfolder@folder'"
        )
    if any(ord(ch) < 32 or ord(ch) == 127 for ch in raw):
        raise InvalidConfigurationError(
            f"Invalid folder pattern {raw!r} in {field_name}: expected '@folder' or '@subfolder@folder'"
        )
    cleaned = raw.strip()
    if (
        not cleaned
        or any(ch.isspace() for ch in cleaned)
        or any(ch in _FOLDER_SCOPE_FORBIDDEN_CHARS for ch in cleaned)
    ):
        raise InvalidConfigurationError(
            f"Invalid folder pattern {raw!r} in {field_name}: expected '@folder' or '@subfolder@folder'"
        )
    body = cleaned.removeprefix("@")
    parts = body.split("@")
    if len(parts) not in (1, 2) or not all(bool(p) for p in parts):
        raise InvalidConfigurationError(
            f"Invalid folder pattern {raw!r} in {field_name}: expected '@folder' or '@subfolder@folder'"
        )
    return cleaned


def _validate_folder_scope_tuple(raw: Any, field_name: str) -> tuple[str, ...]:
    """Parse and validate a CSV string or sequence of structural folder-scope patterns."""
    if isinstance(raw, str) and any(ord(ch) < 32 or ord(ch) == 127 for ch in raw):
        raise InvalidConfigurationError(
            f"Invalid folder pattern {raw!r} in {field_name}: expected '@folder' or '@subfolder@folder'"
        )
    items = _parse_str_tuple_strict(raw, field_name)
    return tuple(_validate_folder_scope_pattern(item, field_name) for item in items)


def _extract_structural_folder_coords(
    unique_id: str, *, is_folder: bool
) -> tuple[str, str] | None:
    """Extract (folder, subfolder) aligned with configfile._explode_unique_unlocked."""
    if not isinstance(unique_id, str) or not unique_id:
        return None
    if is_folder:
        if not unique_id.startswith("@"):
            return None
        parts = unique_id.split("@")
        if len(parts) == 2 and parts[1]:
            return (parts[1], "")
        if len(parts) == 3 and parts[1] and parts[2]:
            return (parts[2], parts[1])
        return None
    if unique_id.startswith("@"):
        return None
    parts = unique_id.split("@")
    if not parts[0]:
        return None
    if len(parts) == 1:
        return ("", "")
    if len(parts) == 2 and parts[1]:
        return (parts[1], "")
    if len(parts) == 3 and parts[1] and parts[2]:
        return (parts[2], parts[1])
    return None


@dataclass(frozen=True)
class PolicyConfig:
    """Startup-frozen 2-axis MCP policy configuration."""

    inventory_mode: str = "readonly"
    allow_inventory_delete: bool = False
    allow_clone_endpoint_override: bool = False
    backup_dir: str | None = None
    backup_keep: int = 20
    device_mode: str = "readonly"
    allow_destructive: bool = False
    max_target_nodes: int = 1
    allow_folder_targets: bool = False
    allow_wildcards: bool = False
    block_jumphosts: bool = True
    allowed_protocols: tuple[str, ...] = ("ssh", "telnet")
    denied_protocols: tuple[str, ...] = ("kubectl", "docker", "ssm", "mosh")
    allowed_write_folders: tuple[str, ...] = ()
    deny_write_folders: tuple[str, ...] = ()
    deny_target_patterns: tuple[str, ...] = ()
    reload_min_interval_ms: int = 0
    audit_log_path: str | None = None
    audit_fail_closed: bool = False
    trust_requested: bool = False
    legacy_trust_effective: bool = False
    trusted_commands: tuple[str, ...] = ()
    approval_mode: str = "cli-signed"
    proposal_dir: str | None = None
    proposal_key_file: str | None = None
    proposal_ttl_seconds: int = 900
    max_pending_proposals: int = 256
    allow_os_retag: bool = False
    elicit_write_folders: tuple[str, ...] = ()
    elicit_timeout_seconds: int = 3600
    sftp_staging_dir: str | None = None
    sftp_staging_per_user: bool = False
    interactive_prompts: tuple[dict[str, Any], ...] = ()
    allowed_folders: tuple[str, ...] = ()
    deny_folders: tuple[str, ...] = ()
    hide_write_tools: bool = False

    @property
    def has_folder_scope(self) -> bool:
        """Return True when folder-level visibility/execution scoping is active."""
        return bool(self.allowed_folders or self.deny_folders)

    def __post_init__(self) -> None:
        norm_dir = normalize_sftp_staging_dir_config(self.sftp_staging_dir)
        object.__setattr__(self, "sftp_staging_dir", norm_dir)
        if type(self.sftp_staging_per_user) is not bool:
            raise InvalidConfigurationError(
                f"Invalid sftp_staging_per_user: expected bool, got {type(self.sftp_staging_per_user).__name__}"
            )
        if not isinstance(self.allowed_folders, (tuple, list)):
            raise InvalidConfigurationError(
                f"Invalid allowed_folders: expected tuple or list of folder patterns, got {type(self.allowed_folders).__name__}"
            )
        if not isinstance(self.deny_folders, (tuple, list)):
            raise InvalidConfigurationError(
                f"Invalid deny_folders: expected tuple or list of folder patterns, got {type(self.deny_folders).__name__}"
            )
        object.__setattr__(
            self,
            "allowed_folders",
            tuple(
                _validate_folder_scope_pattern(p, "allowed_folders")
                for p in self.allowed_folders
            ),
        )
        object.__setattr__(
            self,
            "deny_folders",
            tuple(
                _validate_folder_scope_pattern(p, "deny_folders")
                for p in self.deny_folders
            ),
        )
        if type(self.hide_write_tools) is not bool:
            raise InvalidConfigurationError(
                f"Invalid hide_write_tools: expected bool, got {type(self.hide_write_tools).__name__}"
            )
        if self.hide_write_tools and (
            self.device_mode != "readonly"
            or self.inventory_mode != "readonly"
            or self.legacy_trust_effective
            or self.trust_requested
        ):
            raise InvalidConfigurationError(
                "Invalid policy configuration: hide_write_tools=True requires "
                "device_mode='readonly', inventory_mode='readonly', and trust=False"
            )

    def semantic_policy_dict(self) -> dict[str, Any]:
        """Return persistent inventory/write-guard policy rules for server/CLI parity.

        Note: ``approval_mode`` configures the proposal delivery/approval transport
        channel rather than persistent inventory/write-guard rules, so it is excluded
        here (while ``PolicyEngine.policy_hash`` still hashes full ``asdict(config)``).
        Pre-upgrade pending proposals without protocol fields or carrying legacy
        ``approval_mode`` in their stored ``semantic_policy_hash`` will surface
        advisory ``policy_changed_since_proposal=True`` on CLI ``show``/``approve``;
        this flag is warning-only and does not block approval, while
        ``ProposalExecutor`` still enforces active protocol and write-folder rules.
        """
        return {
            "allow_inventory_delete": bool(self.allow_inventory_delete),
            "allow_clone_endpoint_override": bool(self.allow_clone_endpoint_override),
            "allow_os_retag": bool(self.allow_os_retag),
            "allowed_protocols": list(self.allowed_protocols),
            "denied_protocols": list(self.denied_protocols),
            "allowed_write_folders": list(self.allowed_write_folders),
            "deny_write_folders": list(self.deny_write_folders),
        }

    def semantic_proposal_policy_hash(self) -> str:
        """Return canonical SHA-256 digest of semantic_policy_dict()."""
        canonical = json.dumps(
            self.semantic_policy_dict(),
            sort_keys=True,
            separators=(",", ":"),
        ).encode("utf-8")
        return f"sha256:{hashlib.sha256(canonical).hexdigest()}"

    @classmethod
    def from_sources(
        cls,
        *,
        config: Any = None,
        trust: bool = False,
        policy: PolicyConfig | dict[str, Any] | None = None,
    ) -> PolicyConfig:
        """Resolve PolicyConfig with precedence: CLI/override > Env > YAML > Defaults/Legacy Preset."""
        # Extract config YAML sections safely
        mcp_cfg: dict[str, Any] = {}
        ai_cfg: dict[str, Any] = {}
        if isinstance(config, dict):
            raw_mcp = config.get("mcp", {})
            raw_ai = config.get("ai", {})
        elif config is not None:
            if callable(getattr(config, "get_effective_setting", None)):
                raw_mcp = config.get_effective_setting("mcp", {})
                raw_ai = config.get_effective_setting("ai", {})
            else:
                cfg_dict = getattr(config, "config", {})
                raw_mcp = cfg_dict.get("mcp", {}) if isinstance(cfg_dict, dict) else {}
                raw_ai = cfg_dict.get("ai", {}) if isinstance(cfg_dict, dict) else {}
        else:
            raw_mcp = {}
            raw_ai = {}

        if raw_mcp is not None and not isinstance(raw_mcp, dict):
            raise InvalidConfigurationError("Invalid config.mcp: expected dict")
        if isinstance(raw_mcp, dict):
            mcp_cfg = raw_mcp
        if isinstance(raw_ai, dict):
            ai_cfg = raw_ai

        yaml_pol = mcp_cfg.get("policy", {})
        if yaml_pol is None:
            yaml_pol = {}
        if not isinstance(yaml_pol, dict):
            raise InvalidConfigurationError("Invalid config.mcp.policy: expected dict")

        tier1: dict[str, Any] = {}
        if isinstance(policy, PolicyConfig):
            tier1 = asdict(policy)
        elif isinstance(policy, dict):
            tier1 = {k: v for k, v in policy.items() if v is not None}
            if "audit_log" in tier1 and "audit_log_path" not in tier1:
                tier1["audit_log_path"] = tier1.pop("audit_log")
            if "trust" in tier1 and "trust_requested" not in tier1:
                tier1["trust_requested"] = tier1.pop("trust")
            if "proposal_ttl" in tier1 and "proposal_ttl_seconds" not in tier1:
                tier1["proposal_ttl_seconds"] = tier1.pop("proposal_ttl")
            if "elicit_timeout" in tier1 and "elicit_timeout_seconds" not in tier1:
                tier1["elicit_timeout_seconds"] = tier1.pop("elicit_timeout")
        elif policy is not None:
            raise InvalidConfigurationError("Invalid policy argument: expected PolicyConfig or dict")

        yaml_norm = dict(yaml_pol)
        if "audit_log" in yaml_norm and "audit_log_path" not in yaml_norm:
            yaml_norm["audit_log_path"] = yaml_norm.pop("audit_log")
        if "proposal_ttl" in yaml_norm and "proposal_ttl_seconds" not in yaml_norm:
            yaml_norm["proposal_ttl_seconds"] = yaml_norm.pop("proposal_ttl")
        if "elicit_timeout" in yaml_norm and "elicit_timeout_seconds" not in yaml_norm:
            yaml_norm["elicit_timeout_seconds"] = yaml_norm.pop("elicit_timeout")

        # Determine trust_requested (Tier 1 > Env > arg)
        if "trust_requested" in tier1 and tier1["trust_requested"] is not None:
            trust_requested = _parse_bool_strict(tier1["trust_requested"], "trust")
        else:
            env_trust = (
                _parse_bool_strict(os.environ["CONNPY_MCP_TRUST"], "CONNPY_MCP_TRUST")
                if "CONNPY_MCP_TRUST" in os.environ
                else False
            )
            if not isinstance(trust, bool) and trust is not None:
                trust_arg = _parse_bool_strict(trust, "trust")
            else:
                trust_arg = bool(trust)
            trust_requested = bool(trust_arg or env_trust)

        if trust_requested:
            defaults: dict[str, Any] = {
                "inventory_mode": "readwrite",
                "allow_inventory_delete": True,
                "allow_clone_endpoint_override": False,
                "backup_dir": None,
                "backup_keep": 20,
                "device_mode": "full",
                "allow_destructive": True,
                "max_target_nodes": 0,
                "allow_folder_targets": True,
                "allow_wildcards": True,
                "block_jumphosts": False,
                "allowed_protocols": (),
                "denied_protocols": (),
                "allowed_write_folders": (),
                "deny_write_folders": (),
                "elicit_write_folders": (),
                "elicit_timeout_seconds": 3600,
                "deny_target_patterns": (),
                "reload_min_interval_ms": 0,
                "audit_log_path": None,
                "audit_fail_closed": False,
                "approval_mode": "cli-signed",
                "proposal_dir": None,
                "proposal_key_file": None,
                "proposal_ttl_seconds": 900,
                "max_pending_proposals": 256,
                "allow_os_retag": False,
                "sftp_staging_dir": None,
                "sftp_staging_per_user": False,
                "allowed_folders": (),
                "deny_folders": (),
                "hide_write_tools": False,
            }
        else:
            defaults = {
                "inventory_mode": "readonly",
                "allow_inventory_delete": False,
                "allow_clone_endpoint_override": False,
                "backup_dir": None,
                "backup_keep": 20,
                "device_mode": "readonly",
                "allow_destructive": False,
                "max_target_nodes": 1,
                "allow_folder_targets": False,
                "allow_wildcards": False,
                "block_jumphosts": True,
                "allowed_protocols": ("ssh", "telnet"),
                "denied_protocols": ("kubectl", "docker", "ssm", "mosh"),
                "allowed_write_folders": (),
                "deny_write_folders": (),
                "elicit_write_folders": (),
                "elicit_timeout_seconds": 3600,
                "deny_target_patterns": (),
                "reload_min_interval_ms": 0,
                "audit_log_path": None,
                "audit_fail_closed": False,
                "approval_mode": "cli-signed",
                "proposal_dir": None,
                "proposal_key_file": None,
                "proposal_ttl_seconds": 900,
                "max_pending_proposals": 256,
                "allow_os_retag": False,
                "sftp_staging_dir": None,
                "sftp_staging_per_user": False,
                "allowed_folders": (),
                "deny_folders": (),
                "hide_write_tools": False,
            }

        env_map: dict[str, str] = {
            "inventory_mode": "CONNPY_MCP_INVENTORY_MODE",
            "allow_inventory_delete": "CONNPY_MCP_ALLOW_INVENTORY_DELETE",
            "allow_clone_endpoint_override": "CONNPY_MCP_ALLOW_CLONE_ENDPOINT_OVERRIDE",
            "backup_dir": "CONNPY_MCP_BACKUP_DIR",
            "backup_keep": "CONNPY_MCP_BACKUP_KEEP",
            "device_mode": "CONNPY_MCP_DEVICE_MODE",
            "allow_destructive": "CONNPY_MCP_ALLOW_DESTRUCTIVE",
            "max_target_nodes": "CONNPY_MCP_MAX_TARGET_NODES",
            "allow_folder_targets": "CONNPY_MCP_ALLOW_FOLDER_TARGETS",
            "allow_wildcards": "CONNPY_MCP_ALLOW_WILDCARDS",
            "block_jumphosts": "CONNPY_MCP_BLOCK_JUMPHOSTS",
            "allowed_protocols": "CONNPY_MCP_ALLOWED_PROTOCOLS",
            "denied_protocols": "CONNPY_MCP_DENIED_PROTOCOLS",
            "allowed_write_folders": "CONNPY_MCP_ALLOWED_WRITE_FOLDERS",
            "deny_write_folders": "CONNPY_MCP_DENY_WRITE_FOLDERS",
            "elicit_write_folders": "CONNPY_MCP_ELICIT_WRITE_FOLDERS",
            "elicit_timeout_seconds": "CONNPY_MCP_ELICIT_TIMEOUT",
            "deny_target_patterns": "CONNPY_MCP_DENY_TARGET_PATTERNS",
            "reload_min_interval_ms": "CONNPY_MCP_RELOAD_MIN_INTERVAL_MS",
            "audit_log_path": "CONNPY_MCP_AUDIT_LOG",
            "audit_fail_closed": "CONNPY_MCP_AUDIT_FAIL_CLOSED",
            "approval_mode": "CONNPY_MCP_APPROVAL_MODE",
            "proposal_dir": "CONNPY_MCP_PROPOSAL_DIR",
            "proposal_key_file": "CONNPY_MCP_PROPOSAL_KEY_FILE",
            "proposal_ttl_seconds": "CONNPY_MCP_PROPOSAL_TTL",
            "max_pending_proposals": "CONNPY_MCP_MAX_PENDING_PROPOSALS",
            "allow_os_retag": "CONNPY_MCP_ALLOW_OS_RETAG",
            "sftp_staging_dir": "CONNPY_MCP_SFTP_STAGING_DIR",
            "sftp_staging_per_user": "CONNPY_MCP_SFTP_STAGING_PER_USER",
            "allowed_folders": "CONNPY_MCP_ALLOWED_FOLDERS",
            "deny_folders": "CONNPY_MCP_DENY_FOLDERS",
            "hide_write_tools": "CONNPY_MCP_HIDE_WRITE_TOOLS",
        }

        def _pick(field: str) -> Any:
            if field in tier1 and tier1[field] is not None:
                return tier1[field]
            env_key = env_map.get(field)
            if env_key and env_key in os.environ:
                return os.environ[env_key]
            if field in yaml_norm and yaml_norm[field] is not None:
                return yaml_norm[field]
            return defaults[field]

        inventory_mode = _parse_enum_strict(
            _pick("inventory_mode"), "inventory_mode", _VALID_INVENTORY_MODES
        )
        allow_inventory_delete = _parse_bool_strict(
            _pick("allow_inventory_delete"), "allow_inventory_delete"
        )
        allow_clone_endpoint_override = _parse_bool_strict(
            _pick("allow_clone_endpoint_override"), "allow_clone_endpoint_override"
        )
        allow_os_retag = _parse_bool_strict(_pick("allow_os_retag"), "allow_os_retag")
        raw_approval_mode = _pick("approval_mode")
        if not isinstance(raw_approval_mode, str):
            raise InvalidConfigurationError(
                f"Invalid approval_mode {raw_approval_mode!r}: expected one of 'cli-signed' or 'hybrid'"
            )
        approval_mode = raw_approval_mode.strip().lower()
        if approval_mode not in _VALID_APPROVAL_MODES:
            raise InvalidConfigurationError(
                f"Invalid approval_mode {raw_approval_mode!r}: expected one of 'cli-signed' or 'hybrid'"
            )

        raw_proposal_dir = _pick("proposal_dir")
        if raw_proposal_dir is not None and not isinstance(raw_proposal_dir, str):
            raise InvalidConfigurationError(
                f"Invalid proposal_dir: expected string or None, got {raw_proposal_dir!r}"
            )
        if not raw_proposal_dir or not str(raw_proposal_dir).strip():
            proposal_dir = os.path.join(
                os.path.realpath(tempfile.gettempdir()),
                f"connpy_mcp_proposals_{os.getuid()}",
            )
        else:
            proposal_dir = os.path.abspath(str(raw_proposal_dir).strip())

        raw_proposal_key_file = _pick("proposal_key_file")
        if raw_proposal_key_file is not None and not isinstance(raw_proposal_key_file, str):
            raise InvalidConfigurationError(
                f"Invalid proposal_key_file: expected string or None, got {raw_proposal_key_file!r}"
            )
        if not raw_proposal_key_file or not str(raw_proposal_key_file).strip():
            proposal_key_file = os.path.join(proposal_dir, ".proposal_hmac.key")
        else:
            proposal_key_file = os.path.abspath(str(raw_proposal_key_file).strip())

        proposal_ttl_seconds = _parse_int_range_strict(
            _pick("proposal_ttl_seconds"), "proposal_ttl_seconds", 60, 86400
        )
        max_pending_proposals = _parse_int_range_strict(
            _pick("max_pending_proposals"), "max_pending_proposals", 1, 10000
        )

        raw_backup_dir = _pick("backup_dir")
        if raw_backup_dir is not None and not isinstance(raw_backup_dir, str):
            raise InvalidConfigurationError(
                f"Invalid backup_dir: expected string or None, got {raw_backup_dir!r}"
            )
        if not raw_backup_dir:
            base_dir = getattr(config, "defaultdir", None)
            if not isinstance(base_dir, str) or not base_dir:
                cfg_file = getattr(config, "file", None)
                if isinstance(cfg_file, str) and cfg_file:
                    base_dir = os.path.dirname(os.path.abspath(cfg_file))
                else:
                    base_dir = os.path.join(
                        os.path.realpath(tempfile.gettempdir()),
                        f"connpy_mcp_backups_{os.getuid()}",
                    )
            backup_dir = os.path.join(base_dir, ".backups")
        else:
            backup_dir = str(raw_backup_dir).strip()

        backup_keep = _parse_int_range_strict(_pick("backup_keep"), "backup_keep", 1, 1000)
        device_mode = _parse_enum_strict(_pick("device_mode"), "device_mode", _VALID_DEVICE_MODES)
        allow_destructive = _parse_bool_strict(_pick("allow_destructive"), "allow_destructive")
        max_target_nodes = _parse_int_range_strict(
            _pick("max_target_nodes"), "max_target_nodes", 0, 10000
        )
        allow_folder_targets = _parse_bool_strict(
            _pick("allow_folder_targets"), "allow_folder_targets"
        )
        allow_wildcards = _parse_bool_strict(_pick("allow_wildcards"), "allow_wildcards")
        block_jumphosts = _parse_bool_strict(_pick("block_jumphosts"), "block_jumphosts")
        allowed_protocols = _validate_protocol_tuple(
            _pick("allowed_protocols"), "allowed_protocols"
        )
        denied_protocols = _validate_protocol_tuple(
            _pick("denied_protocols"), "denied_protocols"
        )
        allowed_write_folders = _parse_str_tuple_strict(
            _pick("allowed_write_folders"), "allowed_write_folders"
        )
        deny_write_folders = _parse_str_tuple_strict(
            _pick("deny_write_folders"), "deny_write_folders"
        )
        elicit_write_folders = _parse_str_tuple_strict(
            _pick("elicit_write_folders"), "elicit_write_folders"
        )
        elicit_timeout_seconds = _parse_int_range_strict(
            _pick("elicit_timeout_seconds"), "elicit_timeout_seconds", 0, 86400
        )
        deny_target_patterns = _validate_regex_tuple(
            _pick("deny_target_patterns"), "deny_target_patterns"
        )
        reload_min_interval_ms = _parse_int_range_strict(
            _pick("reload_min_interval_ms"), "reload_min_interval_ms", 0, 60000
        )
        raw_audit_log = _pick("audit_log_path")
        if raw_audit_log is not None and not isinstance(raw_audit_log, str):
            raise InvalidConfigurationError(
                f"Invalid audit_log_path: expected string or None, got {raw_audit_log!r}"
            )
        if not raw_audit_log or not str(raw_audit_log).strip():
            audit_log_path = os.path.join(
                os.path.realpath(tempfile.gettempdir()),
                f"connpy_mcp_audit_{os.getuid()}",
                "audit.jsonl",
            )
        elif str(raw_audit_log).strip().lower() == "stderr":
            audit_log_path = "stderr"
        else:
            audit_log_path = os.path.abspath(str(raw_audit_log).strip())

        audit_fail_closed = _parse_bool_strict(
            _pick("audit_fail_closed"), "audit_fail_closed"
        )
        sftp_staging_dir = normalize_sftp_staging_dir_config(_pick("sftp_staging_dir"))
        sftp_staging_per_user = _parse_bool_strict(
            _pick("sftp_staging_per_user"), "sftp_staging_per_user"
        )
        allowed_folders = _validate_folder_scope_tuple(
            _pick("allowed_folders"), "allowed_folders"
        )
        deny_folders = _validate_folder_scope_tuple(
            _pick("deny_folders"), "deny_folders"
        )
        hide_write_tools = _parse_bool_strict(
            _pick("hide_write_tools"), "hide_write_tools"
        )

        # Trusted commands from tier1 or ai.trusted_commands
        raw_trusted = (
            tier1["trusted_commands"]
            if ("trusted_commands" in tier1 and tier1["trusted_commands"] is not None)
            else ai_cfg.get("trusted_commands", ())
        )
        if raw_trusted in (None, ""):
            trusted_commands: tuple[str, ...] = ()
        else:
            trusted_commands = _parse_str_tuple_strict(raw_trusted, "ai.trusted_commands")
            for pat in trusted_commands:
                try:
                    compiled = validate_safe_regex(pat, max_len=256)
                except ValueError as exc:
                    raise InvalidConfigurationError(
                        f"Invalid ai.trusted_commands pattern {pat!r}: {exc}"
                    ) from None
                for canary in _TRUSTED_PATTERN_CANARIES:
                    if compiled.fullmatch(canary) is not None:
                        raise InvalidConfigurationError(
                            f"Overbroad ai.trusted_commands pattern {pat!r} matches canary command {canary!r}"
                        )

        raw_interactive = (
            tier1["interactive_prompts"]
            if ("interactive_prompts" in tier1 and tier1["interactive_prompts"] is not None)
            else yaml_norm.get("interactive_prompts")
        )
        if raw_interactive is None:
            interactive_prompts: tuple[dict[str, Any], ...] = ()
        else:
            try:
                compiled_interactive = validate_and_compile_interactive_prompts(raw_interactive)
            except (ValueError, TypeError) as exc:
                raise InvalidConfigurationError(
                    f"Invalid interactive_prompts: {exc}"
                ) from None
            interactive_prompts = tuple(r.rule.to_policy_dict() for r in compiled_interactive)

        legacy_trust_effective = bool(
            trust_requested and device_mode == "full" and allow_destructive
        )

        return cls(
            inventory_mode=inventory_mode,
            allow_inventory_delete=allow_inventory_delete,
            allow_clone_endpoint_override=allow_clone_endpoint_override,
            backup_dir=backup_dir,
            backup_keep=backup_keep,
            device_mode=device_mode,
            allow_destructive=allow_destructive,
            max_target_nodes=max_target_nodes,
            allow_folder_targets=allow_folder_targets,
            allow_wildcards=allow_wildcards,
            block_jumphosts=block_jumphosts,
            allowed_protocols=allowed_protocols,
            denied_protocols=denied_protocols,
            allowed_write_folders=allowed_write_folders,
            deny_write_folders=deny_write_folders,
            deny_target_patterns=deny_target_patterns,
            reload_min_interval_ms=reload_min_interval_ms,
            audit_log_path=audit_log_path,
            audit_fail_closed=audit_fail_closed,
            trust_requested=trust_requested,
            legacy_trust_effective=legacy_trust_effective,
            trusted_commands=trusted_commands,
            approval_mode=approval_mode,
            proposal_dir=proposal_dir,
            proposal_key_file=proposal_key_file,
            proposal_ttl_seconds=proposal_ttl_seconds,
            max_pending_proposals=max_pending_proposals,
            allow_os_retag=allow_os_retag,
            elicit_write_folders=elicit_write_folders,
            elicit_timeout_seconds=elicit_timeout_seconds,
            sftp_staging_dir=sftp_staging_dir,
            sftp_staging_per_user=sftp_staging_per_user,
            interactive_prompts=interactive_prompts,
            allowed_folders=allowed_folders,
            deny_folders=deny_folders,
            hide_write_tools=hide_write_tools,
        )


@dataclass(frozen=True)
class PolicyDecision:
    """Result of evaluating a command or policy rule."""

    allowed: bool
    decision: str
    reason: str
    tier: CommandTier | None = None
    os_family: str = "unknown"
    warnings: tuple[str, ...] = ()
    normalized_os: str = "unknown"


class PolicyEngine:
    """Startup-frozen 2-axis authoritative MCP policy evaluator."""

    def __init__(self, config: PolicyConfig) -> None:
        if (
            not isinstance(config.approval_mode, str)
            or config.approval_mode not in _VALID_APPROVAL_MODES
        ):
            raise InvalidConfigurationError(
                f"Invalid approval_mode {config.approval_mode!r}: expected one of 'cli-signed' or 'hybrid'"
            )
        if not isinstance(config.elicit_write_folders, (tuple, list)) or any(
            not isinstance(p, str) for p in config.elicit_write_folders
        ):
            raise InvalidConfigurationError(
                "Invalid elicit_write_folders: sequence elements must be strings"
            )
        if (
            isinstance(config.elicit_timeout_seconds, bool)
            or not isinstance(config.elicit_timeout_seconds, int)
            or not (0 <= config.elicit_timeout_seconds <= 86400)
        ):
            raise InvalidConfigurationError(
                f"Invalid elicit_timeout_seconds {config.elicit_timeout_seconds!r}: expected integer in [0, 86400]"
            )
        if not isinstance(config.allowed_folders, (tuple, list)):
            raise InvalidConfigurationError(
                f"Invalid allowed_folders: expected tuple or list of folder patterns, got {type(config.allowed_folders).__name__}"
            )
        for p in config.allowed_folders:
            _validate_folder_scope_pattern(p, "allowed_folders")
        if not isinstance(config.deny_folders, (tuple, list)):
            raise InvalidConfigurationError(
                f"Invalid deny_folders: expected tuple or list of folder patterns, got {type(config.deny_folders).__name__}"
            )
        for p in config.deny_folders:
            _validate_folder_scope_pattern(p, "deny_folders")
        if type(config.hide_write_tools) is not bool:
            raise InvalidConfigurationError(
                f"Invalid hide_write_tools: expected bool, got {type(config.hide_write_tools).__name__}"
            )
        if config.hide_write_tools and (
            config.device_mode != "readonly"
            or config.inventory_mode != "readonly"
            or config.legacy_trust_effective
            or config.trust_requested
        ):
            raise InvalidConfigurationError(
                "Invalid policy configuration: hide_write_tools=True requires "
                "device_mode='readonly', inventory_mode='readonly', and trust=False"
            )
        self.config = config
        self._compiled_deny_targets: tuple[re.Pattern[str], ...] = tuple(
            validate_safe_regex(pat, max_len=256) for pat in config.deny_target_patterns
        )
        compiled_trusted: list[re.Pattern[str]] = []
        for pat in config.trusted_commands:
            cpat = validate_safe_regex(pat, max_len=256)
            for canary in _TRUSTED_PATTERN_CANARIES:
                if cpat.fullmatch(canary) is not None:
                    raise InvalidConfigurationError(
                        f"Overbroad ai.trusted_commands pattern {pat!r} matches canary command {canary!r}"
                    )
            compiled_trusted.append(cpat)
        self._compiled_trusted: tuple[re.Pattern[str], ...] = tuple(compiled_trusted)
        try:
            self._interactive_rules: tuple[CompiledInteractivePromptRule, ...] = (
                build_merged_interactive_rules(config.interactive_prompts)
            )
        except (ValueError, TypeError) as exc:
            raise InvalidConfigurationError(
                f"Invalid interactive_prompts: {exc}"
            ) from None
        canonical = json.dumps(asdict(config), sort_keys=True, separators=(",", ":")).encode(
            "utf-8"
        )
        self.policy_hash = f"sha256:{hashlib.sha256(canonical).hexdigest()}"

    def find_command_interactive_rule(
        self,
        cmd: str,
        *,
        os_family: str,
        tier: CommandTier | None = None,
        only_always_prompts: bool = False,
    ) -> CompiledInteractivePromptRule | None:
        """Return highest-priority command-specific interactive prompt rule matching cmd."""
        if os_family == "linux" or tier in (
            CommandTier.L0_READONLY,
            CommandTier.BLOCKED_INJECTION,
        ):
            return None
        norm_cmd = normalize_command_for_interactive_match(cmd, os_family=os_family)
        for compiled_rule in self._interactive_rules:
            if compiled_rule.command_re is None:
                continue
            if os_family not in compiled_rule.rule.os_families:
                continue
            if only_always_prompts and not compiled_rule.rule.always_prompts:
                continue
            if compiled_rule.command_re.search(norm_cmd) is not None:
                return compiled_rule
        return None

    @classmethod
    def from_sources(
        cls,
        *,
        config: Any = None,
        trust: bool = False,
        policy: PolicyConfig | dict[str, Any] | None = None,
    ) -> PolicyEngine:
        """Build a startup-frozen PolicyEngine from constructor, env, YAML, and defaults."""
        return cls(PolicyConfig.from_sources(config=config, trust=trust, policy=policy))

    def _decision_for_tier(
        self,
        cmd: str,
        *,
        fam: str,
        norm_os: str,
        tier: CommandTier,
        cls_reason: str,
    ) -> PolicyDecision:
        """Apply Axis B Device Plane matrix to a classified CommandTier."""
        if tier == CommandTier.BLOCKED_INJECTION:
            if self.config.legacy_trust_effective:
                return PolicyDecision(
                    allowed=True,
                    decision="allowed",
                    reason="Allowed under deprecated legacy trust mode",
                    tier=tier,
                    os_family=fam,
                    normalized_os=norm_os,
                )
            return PolicyDecision(
                allowed=False,
                decision="denied",
                reason=cls_reason,
                tier=tier,
                os_family=fam,
                normalized_os=norm_os,
            )

        if self.config.legacy_trust_effective:
            warnings = tuple(_explain_command_warnings(cmd, tier, True))
            return PolicyDecision(
                allowed=True,
                decision="allowed",
                reason="Allowed under legacy trust mode",
                tier=tier,
                os_family=fam,
                warnings=warnings,
                normalized_os=norm_os,
            )

        if tier == CommandTier.L0_READONLY:
            warnings = tuple(_explain_command_warnings(cmd, tier, True))
            return PolicyDecision(
                allowed=True,
                decision="allowed",
                reason=cls_reason,
                tier=tier,
                os_family=fam,
                warnings=warnings,
                normalized_os=norm_os,
            )

        if tier == CommandTier.L1_CONFIGURE:
            allowed = self.config.device_mode in ("configure", "full")
            warnings = tuple(_explain_command_warnings(cmd, tier, allowed))
            return PolicyDecision(
                allowed=allowed,
                decision="allowed" if allowed else "denied",
                reason=(
                    cls_reason
                    if allowed
                    else f"Device mode '{self.config.device_mode}' denies L1_CONFIGURE commands"
                ),
                tier=tier,
                os_family=fam,
                warnings=warnings,
                normalized_os=norm_os,
            )

        # L2_DESTRUCTIVE or UNKNOWN_CMD
        allowed = self.config.device_mode == "full" and self.config.allow_destructive
        return PolicyDecision(
            allowed=allowed,
            decision="allowed" if allowed else "denied",
            reason=(
                cls_reason
                if allowed
                else f"Device policy (device_mode='{self.config.device_mode}', allow_destructive={self.config.allow_destructive}) denies {tier.value}"
            ),
            tier=tier,
            os_family=fam,
            normalized_os=norm_os,
        )

    def evaluate_command(self, cmd: str, os_name: str = "unknown") -> PolicyDecision:
        """Classify cmd for os_name and enforce Axis B Device Plane matrix."""
        norm_os = normalize_os_alias(os_name)
        fam = resolve_os_family(os_name)
        tier, cls_reason = classify_command(
            cmd,
            os_family=fam,
            trusted_patterns=self._compiled_trusted,
        )
        return self._decision_for_tier(
            cmd,
            fam=fam,
            norm_os=norm_os,
            tier=tier,
            cls_reason=cls_reason,
        )

    def evaluate_commands(
        self, commands: Sequence[str], os_name: str = "unknown"
    ) -> list[PolicyDecision]:
        """Classify a sequence of commands for os_name and enforce Axis B Device Plane matrix."""
        norm_os = normalize_os_alias(os_name)
        fam = resolve_os_family(os_name)
        if not isinstance(commands, (list, tuple)):
            return [
                PolicyDecision(
                    allowed=False,
                    decision="denied",
                    reason="Commands must be a list or tuple of strings",
                    tier=CommandTier.BLOCKED_INJECTION,
                    os_family=fam,
                    normalized_os=norm_os,
                )
            ]
        classified = classify_command_sequence(
            commands,
            os_family=fam,
            trusted_patterns=self._compiled_trusted,
        )
        return [
            self._decision_for_tier(
                cmd,
                fam=fam,
                norm_os=norm_os,
                tier=tier,
                cls_reason=cls_reason,
            )
            for cmd, (tier, cls_reason) in zip(commands, classified, strict=True)
        ]

    def is_command_allowed(self, cmd: str, os_name: str = "unknown") -> bool:
        """Boolean compatibility helper for ConnpyMCPServer.is_safe_command."""
        return self.evaluate_command(cmd, os_name=os_name).allowed

    def check_target_pattern_denylist(self, node_id: str) -> str | None:
        """Return matching deny_target_patterns pattern if node_id is blocked, else None."""
        for pat in self._compiled_deny_targets:
            if pat.search(node_id):
                return pat.pattern
        return None

    def check_protocol_allowed(self, protocol: str) -> tuple[bool, str]:
        """Validate target or hop protocol against denied_protocols and allowed_protocols."""
        proto = str(protocol or "ssh").strip().lower() or "ssh"
        if self.config.denied_protocols and (
            proto in self.config.denied_protocols
            or (proto == "sftp" and "ssh" in self.config.denied_protocols)
        ):
            return False, f"Protocol '{proto}' is denied by policy"
        if self.config.allowed_protocols and not (
            proto in self.config.allowed_protocols
            or (proto == "sftp" and "ssh" in self.config.allowed_protocols)
        ):
            return (
                False,
                f"Protocol '{proto}' is not in allowed_protocols {list(self.config.allowed_protocols)}",
            )
        return True, ""

    @staticmethod
    def _match_write_folder_pattern(
        loc_val: str,
        pat_raw: str,
        *,
        case_sensitive: bool = False,
    ) -> bool:
        """Return True iff target folder location matches pattern."""
        pat = pat_raw.strip().lstrip("@")
        lv = loc_val if case_sensitive else loc_val.lower()
        pv = pat if case_sensitive else pat.lower()
        if lv == "":
            return pv == ""
        if pv == "":
            return False
        if "@" in pv:
            return lv == pv
        return lv == pv or lv.startswith(pv + "@") or lv.endswith("@" + pv)

    @staticmethod
    def _match_folder_scope_coords(
        folder: str,
        subfolder: str,
        pat_raw: str,
        *,
        case_sensitive: bool = False,
    ) -> bool:
        """Return True iff structural (folder, subfolder) coords match pat_raw."""
        if not folder:
            return False
        s = pat_raw.strip()
        body = s.removeprefix("@")
        f_cmp = folder if case_sensitive else folder.lower()
        s_cmp = subfolder if case_sensitive else subfolder.lower()
        b_cmp = body if case_sensitive else body.lower()
        if "@" not in b_cmp:
            return f_cmp == b_cmp
        pat_sub, pat_folder = b_cmp.split("@", 1)
        return f_cmp == pat_folder and s_cmp == pat_sub

    def is_in_folder_scope(
        self,
        unique_id: str,
        *,
        is_folder: bool = False,
        case_sensitive: bool = False,
    ) -> bool:
        """Evaluate startup-frozen folder scope with precedence deny_folders > allowed_folders."""
        if not self.config.has_folder_scope:
            return True
        coords = _extract_structural_folder_coords(unique_id, is_folder=is_folder)
        if coords is None:
            return False
        folder, subfolder = coords
        if any(
            self._match_folder_scope_coords(
                folder, subfolder, pat, case_sensitive=case_sensitive
            )
            for pat in self.config.deny_folders
        ):
            return False
        return not (
            self.config.allowed_folders
            and not any(
                self._match_folder_scope_coords(
                    folder, subfolder, pat, case_sensitive=case_sensitive
                )
                for pat in self.config.allowed_folders
            )
        )

    def check_write_folder_allowed(
        self,
        unique_id: str,
        *,
        is_folder: bool = False,
        case_sensitive: bool = False,
    ) -> tuple[bool, str]:
        """Enforce Axis A deny_write_folders and allowed_write_folders on target location."""
        if self.config.has_folder_scope and not self.is_in_folder_scope(
            unique_id, is_folder=is_folder, case_sensitive=case_sensitive
        ):
            return False, f"Target '{unique_id}' is outside configured folder scope"
        if not self.config.deny_write_folders and not self.config.allowed_write_folders:
            return True, ""
        loc = unique_id.lstrip("@") if is_folder else unique_id.partition("@")[2]

        for denied in self.config.deny_write_folders:
            if self._match_write_folder_pattern(loc, denied, case_sensitive=case_sensitive):
                return False, f"Write target '{unique_id}' is blocked by deny_write_folders"

        if self.config.allowed_write_folders and not any(
            self._match_write_folder_pattern(loc, allow, case_sensitive=case_sensitive)
            for allow in self.config.allowed_write_folders
        ):
            return (
                False,
                f"Write target '{unique_id}' is outside allowed_write_folders",
            )
        return True, ""

    def evaluate_device_write_folder(
        self,
        unique_id: str,
        *,
        is_folder: bool = False,
        case_sensitive: bool = False,
    ) -> tuple[str, str]:
        """Evaluate Axis B device write-folder policy with strict precedence.

        Precedence: deny_write_folders > elicit_write_folders > allowed_write_folders > default deny (RO).
        Returns (decision, reason) where decision is 'allowed', 'elicit_required', or 'denied'.
        """
        if self.config.has_folder_scope and not self.is_in_folder_scope(
            unique_id, is_folder=is_folder, case_sensitive=case_sensitive
        ):
            return "denied", f"Target '{unique_id}' is outside configured folder scope"
        if (
            not self.config.deny_write_folders
            and not self.config.elicit_write_folders
            and not self.config.allowed_write_folders
        ):
            return "allowed", ""

        loc = unique_id.lstrip("@") if is_folder else unique_id.partition("@")[2]

        for denied in self.config.deny_write_folders:
            if self._match_write_folder_pattern(loc, denied, case_sensitive=case_sensitive):
                return "denied", f"Write target '{unique_id}' is blocked by deny_write_folders"

        for elicit_pat in self.config.elicit_write_folders:
            if self._match_write_folder_pattern(loc, elicit_pat, case_sensitive=case_sensitive):
                return (
                    "elicit_required",
                    f"Write target '{unique_id}' requires MCP elicitation approval (elicit_write_folders)",
                )

        if any(
            self._match_write_folder_pattern(loc, allow, case_sensitive=case_sensitive)
            for allow in self.config.allowed_write_folders
        ):
            return "allowed", ""

        if self.config.allowed_write_folders or self.config.elicit_write_folders:
            return (
                "denied",
                f"Write target '{unique_id}' is outside allowed_write_folders / elicit_write_folders (default read-only)",
            )
        return "allowed", ""

    def evaluate_sftp_operation(
        self,
        tool_name: str,
        target_id: str,
        *,
        is_folder: bool = False,
        case_sensitive: bool = False,
    ) -> PolicyDecision:
        """Evaluate Axis B Device Plane policy for a structured MCP SFTP tool."""
        tier = SFTP_MCP_TOOL_TIERS.get(tool_name)
        if tier is None:
            return PolicyDecision(
                allowed=False,
                decision="denied",
                reason=f"Unknown SFTP MCP tool: {tool_name!r}",
                tier=CommandTier.BLOCKED_INJECTION,
            )

        if tier == CommandTier.L0_READONLY:
            return PolicyDecision(
                allowed=True,
                decision="allowed",
                reason="SFTP L0 read-only operation allowed on Device Plane",
                tier=tier,
            )

        if tier == CommandTier.L1_CONFIGURE and not (
            self.config.legacy_trust_effective
            or self.config.device_mode in ("configure", "full")
        ):
            return PolicyDecision(
                allowed=False,
                decision="denied",
                reason=(
                    f"SFTP configuration tool '{tool_name}' ({tier.value}) requires "
                    f"--device-mode configure|full (current: {self.config.device_mode!r})"
                ),
                tier=tier,
            )
        if tier == CommandTier.L2_DESTRUCTIVE and not (
            self.config.legacy_trust_effective
            or (self.config.device_mode == "full" and self.config.allow_destructive)
        ):
            return PolicyDecision(
                allowed=False,
                decision="denied",
                reason=(
                    f"SFTP destructive tool '{tool_name}' ({tier.value}) requires "
                    "--device-mode full and --allow-destructive"
                ),
                tier=tier,
            )

        wf_decision, wf_reason = self.evaluate_device_write_folder(
            target_id,
            is_folder=is_folder,
            case_sensitive=case_sensitive,
        )
        if wf_decision == "denied":
            return PolicyDecision(
                allowed=False,
                decision="denied",
                reason=wf_reason,
                tier=tier,
            )
        if wf_decision == "elicit_required":
            return PolicyDecision(
                allowed=False,
                decision="elicit_required",
                reason=wf_reason,
                tier=tier,
            )
        return PolicyDecision(
            allowed=True,
            decision="allowed",
            reason=f"SFTP {tier.value} operation allowed on Device Plane",
            tier=tier,
        )
