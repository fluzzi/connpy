"""Shared MCP contracts, sensitivity predicates, safe regex AST validator, and result builders."""

from __future__ import annotations

import re
from collections.abc import Iterable, Sequence
from contextlib import suppress
from dataclasses import dataclass
from enum import Enum
from typing import TYPE_CHECKING, Any

try:
    import re._constants as _re_constants
    import re._parser as _re_parser
except ImportError:  # pragma: no cover - Python <3.11 fallback
    import sre_constants as _re_constants  # type: ignore[no-redef]
    import sre_parse as _re_parser  # type: ignore[no-redef]

from connpy.auth_utils import (
    _MASKED_SECRET_EXACT_KEYS,
    _MASKED_SECRET_SUFFIXES,
    _NON_SECRET_KEYS,
    sanitize_log_message,
    validate_strict_int_range,
)

if TYPE_CHECKING:
    from .output_cache import OutputCache

_MAXREPEAT: int = int(getattr(_re_constants, "MAXREPEAT", getattr(_re_parser, "MAXREPEAT", 65535)))
MAX_PLAYBOOK_YAML_BYTES: int = 131_072

_ALLOWED_REGEX_OPCODES: frozenset[str] = frozenset({
    "LITERAL",
    "NOT_LITERAL",
    "ANY",
    "IN",
    "CATEGORY",
    "AT",
    "SUBPATTERN",
    "BRANCH",
    "MAX_REPEAT",
    "MIN_REPEAT",
})
_ALLOWED_IN_SUBOPCODES: frozenset[str] = frozenset({
    "LITERAL",
    "RANGE",
    "CATEGORY",
    "NEGATE",
})
_REPEAT_OPCODES: frozenset[str] = frozenset({"MAX_REPEAT", "MIN_REPEAT"})
_SIMPLE_ATOM_OPCODES: frozenset[str] = frozenset({"LITERAL", "NOT_LITERAL", "ANY", "IN", "CATEGORY"})

_CATEGORY_TO_REGEX: dict[str, str] = {
    "CATEGORY_SPACE": r"\s",
    "CATEGORY_NOT_SPACE": r"\S",
    "CATEGORY_DIGIT": r"\d",
    "CATEGORY_NOT_DIGIT": r"\D",
    "CATEGORY_WORD": r"\w",
    "CATEGORY_NOT_WORD": r"\W",
}
_NEGATED_CATEGORY_MAP: dict[str, str] = {
    "CATEGORY_SPACE": "CATEGORY_NOT_SPACE",
    "CATEGORY_NOT_SPACE": "CATEGORY_SPACE",
    "CATEGORY_DIGIT": "CATEGORY_NOT_DIGIT",
    "CATEGORY_NOT_DIGIT": "CATEGORY_DIGIT",
    "CATEGORY_WORD": "CATEGORY_NOT_WORD",
    "CATEGORY_NOT_WORD": "CATEGORY_WORD",
}
_DISJOINT_CATEGORY_PAIRS: frozenset[frozenset[str]] = frozenset({
    frozenset({"CATEGORY_SPACE", "CATEGORY_NOT_SPACE"}),
    frozenset({"CATEGORY_DIGIT", "CATEGORY_NOT_DIGIT"}),
    frozenset({"CATEGORY_WORD", "CATEGORY_NOT_WORD"}),
    frozenset({"CATEGORY_SPACE", "CATEGORY_DIGIT"}),
    frozenset({"CATEGORY_SPACE", "CATEGORY_WORD"}),
    frozenset({"CATEGORY_DIGIT", "CATEGORY_NOT_WORD"}),
})


class InventoryMode(str, Enum):
    """Inventory mutation policy modes across Phase 1-3."""

    LEGACY_READONLY = "legacy_readonly"
    READONLY = "readonly"
    APPROVAL = "approval"
    READWRITE = "readwrite"


class DeviceMode(str, Enum):
    """Device command execution policy modes across Phase 1-3."""

    LEGACY_READONLY = "legacy_readonly"
    READONLY = "readonly"
    CONFIGURE = "configure"
    FULL = "full"


class ApprovalMode(str, Enum):
    """Approval workflow modes introduced in Phase 3."""

    CLIENT = "client"
    CLI_SIGNED = "cli-signed"
    HYBRID = "hybrid"


class SupportedOS(str, Enum):
    """Closed set of recognized network operating systems."""

    SIXWIND = "6wind"
    IOSXR = "iosxr"
    IOSXE = "iosxe"
    NXOS = "nxos"
    CISCO = "cisco"
    JUNOS = "junos"
    LINUX = "linux"
    UNKNOWN = "unknown"


class ExecutionStatus(str, Enum):
    """Unified execution status enumeration for CLI and MCP responses."""

    SUCCESS = "success"
    PARTIAL_ERROR = "partial_error"
    ERROR = "error"
    DENIED = "denied"
    APPROVAL_REQUIRED = "approval_required"


def is_sensitive_key(key: str) -> bool:
    """Return True if a dictionary key name represents a credential or secret."""
    k_low = str(key).strip().lower()
    if k_low in _NON_SECRET_KEYS:
        return False
    return (
        k_low in _MASKED_SECRET_EXACT_KEYS
        or k_low in ("fallback", "_fallback")
        or k_low.endswith(_MASKED_SECRET_SUFFIXES)
    )


@dataclass
class OutputConfig:
    """Validated MCP output truncation, caching, and redaction settings."""

    max_inline_chars: int = 16000
    cache_dir: str | None = None
    cache_ttl_seconds: int = 3600
    max_file_bytes: int = 10_485_760
    max_total_cache_bytes: int = 268_435_456
    redact_secrets: bool = True

    def __post_init__(self) -> None:
        validate_strict_int_range(
            self.max_inline_chars,
            "mcp.output.max_inline_chars",
            512,
            1_000_000,
        )
        validate_strict_int_range(
            self.cache_ttl_seconds,
            "mcp.output.cache_ttl_seconds",
            60,
            86_400,
        )
        validate_strict_int_range(
            self.max_file_bytes,
            "mcp.output.max_file_bytes",
            65_536,
            52_428_800,
        )
        validate_strict_int_range(
            self.max_total_cache_bytes,
            "mcp.output.max_total_cache_bytes",
            1_048_576,
            2_147_483_648,
        )
        if not isinstance(self.redact_secrets, bool):
            raise TypeError(
                f"Invalid mcp.output.redact_secrets: expected bool, got {self.redact_secrets!r}"
            )
        if self.cache_dir == "":
            self.cache_dir = None
        elif self.cache_dir is not None and not isinstance(self.cache_dir, str):
            raise ValueError(
                f"Invalid mcp.output.cache_dir: expected str or None, got {self.cache_dir!r}"
            )
        if self.max_inline_chars > self.max_file_bytes:
            raise ValueError("mcp.output.max_inline_chars must be <= mcp.output.max_file_bytes")

    @classmethod
    def from_config(cls, config_obj: Any) -> OutputConfig:
        """Build OutputConfig from a connpy configfile or dictionary."""
        mcp_cfg: Any = {}
        if isinstance(config_obj, dict):
            mcp_cfg = config_obj.get("mcp", {})
        elif config_obj is not None:
            if callable(getattr(config_obj, "get_effective_setting", None)):
                candidate = config_obj.get_effective_setting("mcp", {})
                if isinstance(candidate, dict):
                    mcp_cfg = candidate
            if not mcp_cfg and isinstance(getattr(config_obj, "config", None), dict):
                mcp_cfg = config_obj.config.get("mcp", {})

        out_cfg = mcp_cfg.get("output", {}) if isinstance(mcp_cfg, dict) else {}
        if not isinstance(out_cfg, dict):
            out_cfg = {}

        raw_cache_dir = out_cfg.get("cache_dir")
        cache_dir = None if raw_cache_dir in (None, "") else raw_cache_dir

        return cls(
            max_inline_chars=out_cfg.get("max_inline_chars", 16000),
            cache_dir=cache_dir,
            cache_ttl_seconds=out_cfg.get("cache_ttl_seconds", 3600),
            max_file_bytes=out_cfg.get("max_file_bytes", 10_485_760),
            max_total_cache_bytes=out_cfg.get("max_total_cache_bytes", 268_435_456),
            redact_secrets=out_cfg.get("redact_secrets", True),
        )


@dataclass
class NodeExecutionResult:
    """Structured per-node execution result shared by CLI --json and ConnpyMCPServer."""

    node: str
    host: str
    os: str
    protocol: str
    port: int | None
    commands: list[str]
    command: str | None
    returncode: int
    duration_ms: int
    fallback_used: bool
    output_id: str | None
    total_lines: int
    total_chars: int
    truncated: bool
    redacted_secrets_count: int
    stdout: str
    stderr: str
    cached_truncated: bool = False
    cached_total_lines: int | None = None
    assertions: dict[str, bool] | None = None
    test_passed: bool | None = None

    def to_dict(self) -> dict[str, Any]:
        """Serialize execution result to JSON-safe dictionary omitting absent optional fields."""
        payload: dict[str, Any] = {
            "node": self.node,
            "host": self.host,
            "os": self.os,
            "protocol": self.protocol,
            "port": self.port,
            "commands": list(self.commands),
            "command": self.command,
            "returncode": self.returncode,
            "duration_ms": self.duration_ms,
            "fallback_used": self.fallback_used,
            "output_id": self.output_id,
            "total_lines": self.total_lines,
            "total_chars": self.total_chars,
            "truncated": self.truncated,
            "cached_truncated": self.cached_truncated,
            "redacted_secrets_count": self.redacted_secrets_count,
            "stdout": self.stdout,
            "stderr": self.stderr,
        }
        if self.cached_truncated:
            payload["cached_total_lines"] = self.cached_total_lines
        if self.assertions is not None:
            payload["assertions"] = dict(self.assertions)
        if self.test_passed is not None:
            payload["test_passed"] = self.test_passed
        return payload


@dataclass
class SearchNodeItem:
    """Closed-allowlist public node item returned by ConnpyMCPServer.search_nodes."""

    node: str
    id: str
    folder: str
    subfolder: str
    host: str
    port: int | None
    protocol: str
    user: str
    jumphost: str
    os: str
    tags: dict[str, Any]

    def to_dict(self) -> dict[str, Any]:
        """Serialize strictly the public allowlisted node fields."""
        return {
            "node": self.node,
            "id": self.id,
            "folder": self.folder,
            "subfolder": self.subfolder,
            "host": self.host,
            "port": self.port,
            "protocol": self.protocol,
            "user": self.user,
            "jumphost": self.jumphost,
            "os": self.os,
            "tags": dict(self.tags),
        }


# ---------------------------------------------------------------------------
# Anti-ReDoS AST Validator
# ---------------------------------------------------------------------------


def _op_name(op: Any) -> str:
    return getattr(op, "name", str(op)).upper().split(".")[-1]


def _unpack_subpattern(av: Any) -> tuple[int, int, Any]:
    if isinstance(av, tuple) and len(av) >= 4:
        return int(av[1] or 0), int(av[2] or 0), av[3]
    return 0, 0, av[-1]


def _normalize_atom(op_name: str, av: Any) -> tuple[str, Any] | None:
    """Normalize single-char AST atoms, mapping single-category IN nodes to CATEGORY."""
    if op_name in ("ANY", "NOT_LITERAL") or op_name not in ("LITERAL", "IN", "CATEGORY"):
        return None
    if op_name == "CATEGORY":
        return ("CATEGORY", _op_name(av))
    if op_name == "LITERAL":
        return ("LITERAL", int(av))
    if op_name == "IN":
        items = list(av)
        if len(items) == 1 and _op_name(items[0][0]) == "CATEGORY":
            return ("CATEGORY", _op_name(items[0][1]))
        if (
            len(items) == 2
            and _op_name(items[0][0]) == "NEGATE"
            and _op_name(items[1][0]) == "CATEGORY"
        ):
            mapped = _NEGATED_CATEGORY_MAP.get(_op_name(items[1][1]))
            if mapped is not None:
                return ("CATEGORY", mapped)
            return None
        if any(_op_name(sub_op) == "NEGATE" for sub_op, _ in items):
            return None
        return ("IN", items)
    return None


def _escape_in_char(code: int) -> str:
    ch = chr(code)
    if ch in ("\\", "]", "-", "^"):
        return "\\" + ch
    return ch


def _atom_to_regex_src(norm_op: str, norm_av: Any) -> str | None:
    if norm_op == "CATEGORY":
        return _CATEGORY_TO_REGEX.get(str(norm_av))
    if norm_op == "LITERAL":
        return re.escape(chr(int(norm_av)))
    if norm_op == "IN":
        buf = ["["]
        for sub_op, sub_av in norm_av:
            sname = _op_name(sub_op)
            if sname == "LITERAL":
                buf.append(_escape_in_char(int(sub_av)))
            elif sname == "RANGE":
                lo, hi = int(sub_av[0]), int(sub_av[1])
                buf.append(f"{_escape_in_char(lo)}-{_escape_in_char(hi)}")
            elif sname == "CATEGORY":
                cat_src = _CATEGORY_TO_REGEX.get(_op_name(sub_av))
                if cat_src is None:
                    return None
                buf.append(cat_src)
            else:
                return None
        buf.append("]")
        return "".join(buf)
    return None


def _expand_small_positive_in(norm_op: str, norm_av: Any, *, ignore_case: bool) -> set[str] | None:
    """Expand bounded positive LITERAL/IN sets (<= 512 chars) for exact disjointness checks."""
    if norm_op == "LITERAL":
        ch = chr(int(norm_av))
        if not ignore_case:
            return {ch}
        return {ch, ch.lower(), ch.upper(), ch.casefold()}
    if norm_op != "IN":
        return None
    chars: set[str] = set()
    for sub_op, sub_av in norm_av:
        sname = _op_name(sub_op)
        if sname == "LITERAL":
            ch = chr(int(sub_av))
            if ignore_case:
                chars.update((ch, ch.lower(), ch.upper(), ch.casefold()))
            else:
                chars.add(ch)
        elif sname == "RANGE":
            lo, hi = int(sub_av[0]), int(sub_av[1])
            if (hi - lo + 1) > 512:
                return None
            for cp in range(lo, hi + 1):
                ch = chr(cp)
                if ignore_case:
                    chars.update((ch, ch.lower(), ch.upper(), ch.casefold()))
                else:
                    chars.add(ch)
        else:
            return None
        if len(chars) > 1024:
            return None
    return chars


def _atoms_disjoint(
    atom_a: tuple[Any, Any],
    atom_b: tuple[Any, Any],
    *,
    ignore_case: bool = False,
) -> bool:
    """Return True iff two single-char AST atoms can never match the same character."""
    norm_a = _normalize_atom(_op_name(atom_a[0]), atom_a[1])
    norm_b = _normalize_atom(_op_name(atom_b[0]), atom_b[1])
    if norm_a is None or norm_b is None:
        return False

    op_a, av_a = norm_a
    op_b, av_b = norm_b

    if op_a == "CATEGORY" and op_b == "CATEGORY":
        return frozenset({str(av_a), str(av_b)}) in _DISJOINT_CATEGORY_PAIRS

    if op_a == "LITERAL" and op_b == "LITERAL":
        ch_a = chr(int(av_a))
        ch_b = chr(int(av_b))
        if not ignore_case:
            return ch_a != ch_b
        return (
            re.compile(re.escape(ch_a), re.IGNORECASE).fullmatch(ch_b) is None
            and re.compile(re.escape(ch_b), re.IGNORECASE).fullmatch(ch_a) is None
        )

    if op_a == "LITERAL" or op_b == "LITERAL":
        lit_av = av_a if op_a == "LITERAL" else av_b
        other_op, other_av = (op_b, av_b) if op_a == "LITERAL" else (op_a, av_a)
        other_src = _atom_to_regex_src(other_op, other_av)
        if other_src is None:
            return False
        atom_flags = re.IGNORECASE if ignore_case else 0
        try:
            atom_re = re.compile(other_src, atom_flags)
        except re.error:
            return False
        ch = chr(int(lit_av))
        if atom_re.fullmatch(ch) is not None:
            return False
        if ignore_case:
            for variant in (ch.lower(), ch.upper(), ch.casefold()):
                if len(variant) == 1 and atom_re.fullmatch(variant) is not None:
                    return False
        return True

    set_a = _expand_small_positive_in(op_a, av_a, ignore_case=ignore_case)
    set_b = _expand_small_positive_in(op_b, av_b, ignore_case=ignore_case)
    if set_a is not None and set_b is not None:
        return set_a.isdisjoint(set_b)

    return False


def _unwrap_single_atom(
    op_name: str,
    av: Any,
    cur_ic: bool,
) -> tuple[str, Any, bool] | None:
    """Unwrap up to nested single-item SUBPATTERN wrappers to extract one atom."""
    while op_name == "SUBPATTERN":
        add_flags, del_flags, sub_items = _unpack_subpattern(av)
        cur_ic = (cur_ic or bool(add_flags & re.IGNORECASE)) and not bool(
            del_flags & re.IGNORECASE
        )
        sub_list = list(sub_items)
        if len(sub_list) != 1:
            return None
        sub_op, sub_av = sub_list[0]
        op_name = _op_name(sub_op)
        av = sub_av
    if op_name in _SIMPLE_ATOM_OPCODES:
        return (op_name, av, cur_ic)
    return None


def _extract_repeat_atom(
    body: Any,
    cur_ic: bool,
    *,
    allow_subpattern: bool,
) -> tuple[str, Any, bool] | None:
    items = list(body)
    if len(items) != 1:
        return None
    sub_op, sub_av = items[0]
    sname = _op_name(sub_op)
    if allow_subpattern:
        return _unwrap_single_atom(sname, sub_av, cur_ic)
    if sname in _SIMPLE_ATOM_OPCODES:
        return (sname, sub_av, cur_ic)
    return None


def _first_consuming_from_tail(
    tail_frames: Sequence[tuple[list[tuple[Any, Any]], bool]],
) -> tuple[str, Any, bool] | None:
    """Find the next consuming AST node across enclosing non-branching sequences."""
    for items, ic in tail_frames:
        for idx, (op, av) in enumerate(items):
            oname = _op_name(op)
            if oname == "AT":
                continue
            if oname == "SUBPATTERN":
                add_flags, del_flags, sub_items = _unpack_subpattern(av)
                child_ic = (ic or bool(add_flags & re.IGNORECASE)) and not bool(
                    del_flags & re.IGNORECASE
                )
                sub_res = _first_consuming_from_tail(
                    [(list(sub_items), child_ic), *tail_frames[1:]]
                    if idx + 1 >= len(items)
                    else [(list(sub_items), child_ic), (items[idx + 1 :], ic), *tail_frames[1:]]
                )
                return sub_res
            return (oname, av, ic)
    return None


def _is_wide_repeat_non_ambiguous(
    repeat_atom: tuple[str, Any, bool] | None,
    min_rep: int,
    next_node: tuple[str, Any, bool] | None,
) -> bool:
    """Evaluate whether a wide repetition is unambiguous relative to the next AST item."""
    if next_node is None:
        return True
    if repeat_atom is None:
        return False
    r_op, r_av, r_ic = repeat_atom
    if r_op in ("ANY", "NOT_LITERAL"):
        return False

    n_op, n_av, n_ic = next_node
    if n_op in _REPEAT_OPCODES:
        n_min = int(n_av[0])
        if min_rep < 1 or n_min < 1:
            return False
        next_atom = _extract_repeat_atom(n_av[2], n_ic, allow_subpattern=True)
        if next_atom is None:
            return False
        return _atoms_disjoint(
            (r_op, r_av),
            (next_atom[0], next_atom[1]),
            ignore_case=(r_ic or next_atom[2]),
        )

    if n_op == "BRANCH":
        branches = list(n_av[1])
        if not branches:
            return False
        return all(
            _is_wide_repeat_non_ambiguous(
                repeat_atom,
                min_rep,
                _first_consuming_from_tail([(list(br), n_ic)]),
            )
            for br in branches
        )

    if min_rep < 1 and n_op not in ("LITERAL", "IN", "CATEGORY"):
        return False

    if n_op in ("LITERAL", "IN", "CATEGORY"):
        return _atoms_disjoint(
            (r_op, r_av),
            (n_op, n_av),
            ignore_case=(r_ic or n_ic),
        )

    return False


_QUANTIFIER_SUFFIX_RE = re.compile(
    r"(?:\{\d+(?:,\d*)?\}|\{\d*,\d+\}|\{,\}|[*+?])[?+]?"
)
_GLOBAL_FLAGS_GROUP_RE = re.compile(r"\(\?[aiLmsux-]+\)")
_SCOPED_GROUP_PREFIX_RE = re.compile(r"\(\?(?::|[aiLmsux-]+:|P<[A-Za-z_]\w*>)")
_ZERO_WIDTH_ESCAPES: frozenset[str] = frozenset({"A", "Z", "b", "B"})
_ALT_REPEAT_MSG = (
    "Alternation inside a regex repetition is disallowed due to ReDoS risk"
)
_ADJACENT_QUANTIFIER_MSG = (
    "Adjacent quantified regex constructs are disallowed due to backtracking risk"
)


def _skip_char_class(pattern: str, start_idx: int) -> int:
    """Advance past a '[' character class and return the index right after ']'."""
    n = len(pattern)
    idx = start_idx + 1
    if idx < n and pattern[idx] == "^":
        idx += 1
    first_idx = idx
    while idx < n:
        ch = pattern[idx]
        if ch == "\\" and idx + 1 < n:
            idx += 2
            continue
        if ch == "]" and idx > first_idx:
            return idx + 1
        idx += 1
    return n


def _handle_open_paren(pattern: str, idx: int, frames: list[list[bool]]) -> int:
    """Advance past '(' or '(?...' directive, pushing a group frame when needed."""
    if pattern.startswith("(?#", idx):
        close = pattern.find(")", idx + 3)
        return len(pattern) if close == -1 else close + 1
    gflag = _GLOBAL_FLAGS_GROUP_RE.match(pattern, idx)
    if gflag is not None:
        return gflag.end()
    sprefix = _SCOPED_GROUP_PREFIX_RE.match(pattern, idx)
    frames.append([False, False, False])
    return sprefix.end() if sprefix is not None else idx + 1


def _handle_close_paren(pattern: str, idx: int, frames: list[list[bool]]) -> int:
    """Pop group frame at ')' and enforce alternation/adjacency quantifier rules."""
    child = frames.pop()
    cur = frames[-1]
    idx += 1
    qmatch = _QUANTIFIER_SUFFIX_RE.match(pattern, idx)
    if qmatch is not None:
        if child[0]:
            raise ValueError(_ALT_REPEAT_MSG)
        if cur[1]:
            raise ValueError(_ADJACENT_QUANTIFIER_MSG)
        cur[1] = True
        cur[2] = True
        return qmatch.end()
    if child[0]:
        cur[0] = True
        cur[1] = False
        cur[2] = False
    else:
        cur[1] = child[1]
        cur[2] = child[2]
    return idx


def _consume_simple_atom(pattern: str, idx: int, frames: list[list[bool]]) -> int:
    """Advance past an escaped, bracket, or literal atom and check quantifier."""
    n = len(pattern)
    ch = pattern[idx]
    if ch == "\\":
        esc = pattern[idx + 1] if idx + 1 < n else ""
        idx += 2 if idx + 1 < n else 1
        if esc in _ZERO_WIDTH_ESCAPES:
            return idx
    elif ch == "[":
        idx = _skip_char_class(pattern, idx)
    else:
        idx += 1

    cur = frames[-1]
    qmatch = _QUANTIFIER_SUFFIX_RE.match(pattern, idx)
    if qmatch is None:
        cur[1] = False
        cur[2] = False
        return idx
    if cur[2]:
        raise ValueError(_ADJACENT_QUANTIFIER_MSG)
    cur[1] = True
    cur[2] = False
    return qmatch.end()


def _check_syntactic_group_hazards(pattern: str, *, verbose: bool = False) -> None:
    """Reject ReDoS group constructs that re._parser folds before AST inspection."""
    n = len(pattern)
    # Each frame tracks [has_pipe, prev_quantified, prev_quantified_group]
    frames: list[list[bool]] = [[False, False, False]]
    idx = 0

    while idx < n:
        ch = pattern[idx]
        if ch in ("^", "$") or (verbose and ch.isspace()):
            idx += 1
            continue
        if verbose and ch == "#":
            nl = pattern.find("\n", idx)
            idx = n if nl == -1 else nl + 1
            continue
        if ch == "|":
            frames[-1][:] = [True, False, False]
            idx += 1
            continue
        if ch == "(":
            idx = _handle_open_paren(pattern, idx, frames)
            continue
        if ch == ")" and len(frames) > 1:
            idx = _handle_close_paren(pattern, idx, frames)
            continue
        idx = _consume_simple_atom(pattern, idx, frames)


def validate_safe_regex(pattern: str, *, max_len: int = 256, flags: int = 0) -> re.Pattern[str]:
    """Compile pattern only after passing a fail-closed AST anti-ReDoS allowlist check.

    Note: This validation is a structural heuristic over Python's ``re`` AST designed
    to block catastrophic and polynomial backtracking patterns. For literal substring
    searches by autonomous agents, ``fixed_strings=True`` is the recommended mode.
    """
    if not isinstance(pattern, str) or pattern == "" or len(pattern) > max_len:
        raise ValueError(
            f"Invalid regex pattern: expected non-empty string up to {max_len} characters"
        )

    try:
        parsed = _re_parser.parse(pattern)
    except re.error as exc:
        raise ValueError(f"Invalid regex pattern: {exc}") from None

    state_flags = int(getattr(getattr(parsed, "state", None), "flags", 0) or 0)
    root_ic = bool((flags | state_flags) & re.IGNORECASE)
    _check_syntactic_group_hazards(
        pattern,
        verbose=bool((flags | state_flags) & re.VERBOSE),
    )

    total_repeats = 0
    any_wide_repeats = 0
    ambiguous_wide_repeats = 0
    non_any_wide_repeats = 0

    def _walk_sequence(
        seq_items: list[tuple[Any, Any]],
        cur_ic: bool,
        *,
        in_repeat: bool,
        outer_tails: Sequence[tuple[list[tuple[Any, Any]], bool]],
    ) -> tuple[bool, bool, tuple[int, Any, bool] | None, tuple[int, Any, bool] | None]:
        """Walk sequence returning (can_be_empty, starts_with_repeat, head_rep, tail_rep)."""
        nonlocal total_repeats, any_wide_repeats, ambiguous_wide_repeats, non_any_wide_repeats

        seq_can_be_empty = True
        seq_starts_with_repeat = False
        first_head_rep: tuple[int, Any, bool] | None = None
        active_tail_rep: tuple[int, Any, bool] | None = None

        for idx, (op, av) in enumerate(seq_items):
            oname = _op_name(op)
            if oname not in _ALLOWED_REGEX_OPCODES:
                raise ValueError(f"Disallowed regex construct: {oname}")

            if oname == "AT":
                continue

            if oname == "IN":
                for sub_op, _ in av:
                    sname = _op_name(sub_op)
                    if sname not in _ALLOWED_IN_SUBOPCODES:
                        raise ValueError(
                            f"Disallowed regex character class construct: {sname}"
                        )
                seq_can_be_empty = False
                active_tail_rep = None
                continue

            if oname in ("LITERAL", "NOT_LITERAL", "ANY", "CATEGORY"):
                seq_can_be_empty = False
                active_tail_rep = None
                continue

            if oname == "SUBPATTERN":
                add_flags, del_flags, sub_items = _unpack_subpattern(av)
                child_ic = (cur_ic or bool(add_flags & re.IGNORECASE)) and not bool(
                    del_flags & re.IGNORECASE
                )
                next_tails = (
                    [(seq_items[idx + 1 :], cur_ic), *outer_tails]
                    if idx + 1 < len(seq_items)
                    else outer_tails
                )
                sub_empty, sub_starts_rep, sub_head_rep, sub_tail_rep = _walk_sequence(
                    list(sub_items),
                    child_ic,
                    in_repeat=in_repeat,
                    outer_tails=next_tails,
                )
                if active_tail_rep is not None and sub_starts_rep:
                    raise ValueError(_ADJACENT_QUANTIFIER_MSG)
                if seq_can_be_empty and sub_starts_rep:
                    seq_starts_with_repeat = True
                    if first_head_rep is None:
                        first_head_rep = sub_head_rep
                if not sub_empty:
                    seq_can_be_empty = False
                    active_tail_rep = sub_tail_rep
                elif sub_tail_rep is not None:
                    active_tail_rep = sub_tail_rep
                continue

            if oname == "BRANCH":
                if in_repeat:
                    raise ValueError(_ALT_REPEAT_MSG)
                branches = list(av[1])
                next_tails = (
                    [(seq_items[idx + 1 :], cur_ic), *outer_tails]
                    if idx + 1 < len(seq_items)
                    else outer_tails
                )
                any_branch_empty = False
                any_branch_starts_rep = False
                any_branch_ends_rep = False
                for br in branches:
                    br_empty, br_starts_rep, _, br_tail_rep = _walk_sequence(
                        list(br),
                        cur_ic,
                        in_repeat=False,
                        outer_tails=next_tails,
                    )
                    if active_tail_rep is not None and br_starts_rep:
                        raise ValueError(_ADJACENT_QUANTIFIER_MSG)
                    any_branch_empty = any_branch_empty or br_empty
                    any_branch_starts_rep = any_branch_starts_rep or br_starts_rep
                    any_branch_ends_rep = any_branch_ends_rep or (br_tail_rep is not None)
                if seq_can_be_empty and any_branch_starts_rep:
                    seq_starts_with_repeat = True
                if not any_branch_empty:
                    seq_can_be_empty = False
                    active_tail_rep = (0, None, cur_ic) if any_branch_ends_rep else None
                elif any_branch_ends_rep:
                    active_tail_rep = (0, None, cur_ic)
                continue

            if oname in _REPEAT_OPCODES:
                if in_repeat:
                    raise ValueError(
                        "Nested regex repetitions are disallowed due to ReDoS risk"
                    )
                total_repeats += 1
                if total_repeats > 8:
                    raise ValueError(
                        "Regex contains too many repetition quantifiers "
                        "(maximum 8 allowed)"
                    )

                min_rep = int(av[0])
                max_rep = int(av[1])
                body = av[2]
                if max_rep < _MAXREPEAT and max_rep > 64:
                    raise ValueError("Bounded regex quantifier exceeds maximum of 64")

                # Validate body inside repeat (blocks nested repeats and BRANCH)
                _walk_sequence(
                    list(body),
                    cur_ic,
                    in_repeat=True,
                    outer_tails=(),
                )

                # Wide repeat accounting
                if max_rep >= _MAXREPEAT or max_rep > 32:
                    repeat_atom = _extract_repeat_atom(body, cur_ic, allow_subpattern=True)
                    if repeat_atom is not None and repeat_atom[0] == "ANY":
                        any_wide_repeats += 1
                        ambiguous_wide_repeats += 1
                    else:
                        non_any_wide_repeats += 1
                        next_tails = (
                            [(seq_items[idx + 1 :], cur_ic), *outer_tails]
                            if idx + 1 < len(seq_items)
                            else outer_tails
                        )
                        next_node = _first_consuming_from_tail(next_tails)
                        if not _is_wide_repeat_non_ambiguous(
                            repeat_atom, min_rep, next_node
                        ):
                            ambiguous_wide_repeats += 1

                    if any_wide_repeats > 1:
                        raise ValueError(
                            "Multiple unbounded '.*' wildcards are disallowed; matching "
                            "uses re.search, so omit leading/trailing '.*' "
                            "(use 'core' instead of '.*core.*')"
                        )
                    if ambiguous_wide_repeats > 1:
                        raise ValueError(
                            "Multiple ambiguous unbounded regex quantifiers are "
                            "disallowed due to ReDoS risk"
                        )
                    if non_any_wide_repeats > 5:
                        raise ValueError(
                            "Too many wide regex quantifiers "
                            "(maximum 5 non-wildcard repeats allowed)"
                        )

                cur_direct_atom = _extract_repeat_atom(body, cur_ic, allow_subpattern=False)
                cur_rep_info = (min_rep, cur_direct_atom, cur_ic)

                if active_tail_rep is not None:
                    prev_min, prev_atom, prev_ic = active_tail_rep
                    can_allow_adjacent = (
                        prev_min >= 1
                        and min_rep >= 1
                        and prev_atom is not None
                        and cur_direct_atom is not None
                        and _atoms_disjoint(
                            (prev_atom[0], prev_atom[1]),
                            (cur_direct_atom[0], cur_direct_atom[1]),
                            ignore_case=(
                                prev_ic or prev_atom[2] or cur_ic or cur_direct_atom[2]
                            ),
                        )
                    )
                    if not can_allow_adjacent:
                        raise ValueError(_ADJACENT_QUANTIFIER_MSG)

                if seq_can_be_empty:
                    seq_starts_with_repeat = True
                    if first_head_rep is None:
                        first_head_rep = cur_rep_info
                if min_rep >= 1:
                    seq_can_be_empty = False
                active_tail_rep = cur_rep_info

        return seq_can_be_empty, seq_starts_with_repeat, first_head_rep, active_tail_rep

    _walk_sequence(list(parsed), root_ic, in_repeat=False, outer_tails=())

    try:
        return re.compile(pattern, flags)
    except re.error as exc:
        raise ValueError(f"Invalid regex pattern: {exc}") from None


# ---------------------------------------------------------------------------
# Shared Node Execution Result Builder
# ---------------------------------------------------------------------------


def _resolve_port(raw_port: Any, protocol: str) -> int | None:
    if raw_port not in (None, "") and not isinstance(raw_port, bool):
        with suppress(ValueError, TypeError):
            return int(raw_port)
    if protocol in ("ssh", "sftp", "mosh"):
        return 22
    if protocol == "telnet":
        return 23
    return None


def _pre_cap_at_newline(raw_text: str, max_file_bytes: int, cap_marker: str) -> str:
    """Trim oversized raw_text on the last complete newline boundary within byte budget."""
    raw_bytes = raw_text.encode("utf-8", errors="replace")
    marker_bytes = len(cap_marker.encode("utf-8"))
    budget = max(0, max_file_bytes - marker_bytes)
    slice_bytes = raw_bytes[:budget]
    last_nl = slice_bytes.rfind(b"\n")
    if last_nl != -1:
        return slice_bytes[:last_nl].decode("utf-8", errors="replace")
    return slice_bytes.decode("utf-8", errors="ignore")


def build_node_execution_result(
    *,
    node_name: str,
    public_meta: dict[str, Any],
    commands: list[str],
    raw_output: str,
    node_status: int,
    duration_ms: int,
    fallback_used: bool,
    known_secrets: Iterable[str] = (),
    redact_enabled: bool = True,
    output_cache: OutputCache | None = None,
    max_inline_chars: int | None = None,
    max_file_bytes: int = 10_485_760,
    principal_id: str | None = None,
    context_name: str | None = None,
    assertions: dict[str, bool] | None = None,
) -> NodeExecutionResult:
    """Build a unified, redacted, and optionally cached NodeExecutionResult."""
    from .redactor import redact_output

    meta = public_meta if isinstance(public_meta, dict) else {}
    host = str(meta.get("host") or "")
    protocol = str(meta.get("protocol") or "ssh")
    tags = meta.get("tags")
    raw_os = meta.get("os") or (tags.get("os") if isinstance(tags, dict) else "") or "unknown"
    os_name = str(raw_os).lower()
    port = _resolve_port(meta.get("port"), protocol)

    cmds_list = [str(c) for c in commands]
    single_cmd = cmds_list[0] if len(cmds_list) == 1 else None
    dur_ms = max(0, int(duration_ms))
    fb_used = bool(fallback_used)

    if node_status in (0, 2):
        raw_str = raw_output if isinstance(raw_output, str) else str(raw_output or "")
        orig_total_chars = len(raw_str)
        orig_total_lines = len(raw_str.splitlines())

        work_text = raw_str
        pre_capped = False
        cap_marker = "\n[CACHE_CAPPED_AT_MAX_FILE_BYTES]\n"
        if output_cache is not None:
            raw_bytes_len = len(raw_str.encode("utf-8", errors="replace"))
            if raw_bytes_len > max_file_bytes:
                work_text = _pre_cap_at_newline(raw_str, max_file_bytes, cap_marker)
                pre_capped = True

        redacted_out, redacted_count = redact_output(
            work_text,
            known_secrets=known_secrets,
            enabled=redact_enabled,
        )
        cache_text = f"{redacted_out}{cap_marker}" if pre_capped else redacted_out

        if output_cache is not None:
            eff_inline = (
                max_inline_chars
                if max_inline_chars is not None
                else output_cache.config.max_inline_chars
            )
            stored = output_cache.store_and_format(
                cache_text,
                max_inline_chars=eff_inline,
                node_name=node_name,
                principal_id=principal_id,
                context_name=context_name,
                orig_total_chars=orig_total_chars,
                orig_total_lines=orig_total_lines,
                pre_capped=pre_capped,
            )
            output_id = stored["output_id"]
            inline_stdout = stored["inline_text"]
            total_chars = stored["total_chars"]
            total_lines = stored["total_lines"]
            truncated = stored["truncated"]
            cached_truncated = stored["cached_truncated"]
            cached_total_lines = stored["cached_total_lines"]
        else:
            output_id = None
            inline_stdout = redacted_out
            total_chars = orig_total_chars
            total_lines = orig_total_lines
            truncated = False
            cached_truncated = False
            cached_total_lines = None

        returncode = 0 if node_status == 0 else 124
        stderr = "" if node_status == 0 else "[COMMAND_TIMEOUT] Timed out waiting for device prompt"
    else:
        returncode = 1
        err_raw = (raw_output if isinstance(raw_output, str) else str(raw_output or ""))[:8192]
        san_err = sanitize_log_message(err_raw, secrets=known_secrets)
        stderr, redacted_count = redact_output(
            san_err,
            known_secrets=known_secrets,
            enabled=True,
        )
        inline_stdout = ""
        total_lines = 0
        total_chars = 0
        truncated = False
        output_id = None
        cached_truncated = False
        cached_total_lines = 0

    assertions_copy: dict[str, bool] | None = None
    test_passed: bool | None = None
    if assertions is not None:
        assertions_copy = dict(assertions)
        test_passed = bool(
            returncode == 0 and bool(assertions_copy) and all(assertions_copy.values())
        )

    return NodeExecutionResult(
        node=node_name,
        host=host,
        os=os_name,
        protocol=protocol,
        port=port,
        commands=cmds_list,
        command=single_cmd,
        returncode=returncode,
        duration_ms=dur_ms,
        fallback_used=fb_used,
        output_id=output_id,
        total_lines=total_lines,
        total_chars=total_chars,
        truncated=truncated,
        redacted_secrets_count=redacted_count,
        stdout=inline_stdout,
        stderr=stderr,
        cached_truncated=cached_truncated,
        cached_total_lines=cached_total_lines,
        assertions=assertions_copy,
        test_passed=test_passed,
    )
