"""Pure authentication, composition, masking, sanitization, and rate-limit helpers."""

from __future__ import annotations

import datetime
import importlib
import ipaddress
import json
import math
import os
import re
import shlex
import shutil
import socket
import stat
import subprocess
import threading
import time
import traceback
from collections import OrderedDict
from collections.abc import Callable, Iterable, Iterator, Mapping, Sequence
from contextlib import suppress
from copy import deepcopy
from dataclasses import dataclass
from typing import Any, NoReturn

from .exceptions import ConnpyError

_UTC = datetime.timezone.utc  # noqa: UP017


def _secret_store_module():
    return importlib.import_module("connpy.secret_store")


def _wrap_scoped_if_needed(value: Any, *, owner_scope: str, field_type: str) -> Any:
    if not owner_scope or not isinstance(value, str) or value == "":
        return value
    return _secret_store_module().wrap_scoped_secret(
        value,
        owner_scope=owner_scope,
        field_type=field_type,
    )


def _preserve_scoped_strip(raw: str) -> str:
    stripped = raw.strip()
    scope = getattr(raw, "owner_scope", "")
    ft = getattr(raw, "field_type", "")
    if scope:
        if stripped == raw:
            return raw
        return _secret_store_module().ScopedSecretStr(
            stripped,
            owner_scope=scope,
            field_type=ft,
        )
    return stripped


def is_enc_v2_blob(value: Any) -> bool:
    """Return True if value looks like an enc:v2 envelope token."""
    return isinstance(value, str) and value.startswith("enc:v2:")

MAX_FALLBACK_ENTRIES = 5
MAX_PROFILE_DEPTH = 5
MAX_COMPOSE_VARIANTS = 10
MAX_COMPOSE_EXPR_LEN = 4096
MAX_AUTH_STREAM_BYTES = 16384
MAX_TRACKER_ENTRIES = 10000
DEFAULT_MAX_AUTH_PROMPTS = 2
DEFAULT_MAX_TOTAL_AUTH_ATTEMPTS = 6
DEFAULT_MAX_HOP_HOST_ATTEMPTS = 6
MAX_EOF_FALLBACK_ADVANCES = 2
DEFAULT_TRACKER_TTL_SECONDS = 300

MIN_AUTH_PROMPTS = 1
MAX_AUTH_PROMPTS_CAP = 5
MIN_TOTAL_AUTH_ATTEMPTS = 1
MAX_TOTAL_AUTH_ATTEMPTS_CAP = 10
MIN_HOP_HOST_ATTEMPTS = 1
MAX_HOP_HOST_ATTEMPTS_CAP = 10
MAX_JSON_INPUT_BYTES = 8192
MAX_JSON_INPUT_DEPTH = 4
MAX_CONTEXT_REGEXES = 64
MAX_CONTEXT_PATTERN_LEN = 512
MAX_REMOTE_FILTER_NODES = 500

SAFE_ERROR_TEMPLATES: dict[str, str] = {
    "AUTH_FAILED": "[AUTH_FAILED] Authentication failed",
    "AUTH_TIMEOUT": "[AUTH_TIMEOUT] Authentication timed out",
    "JUMP_AUTH_FAILED": "[JUMP_AUTH_FAILED] Jumphost authentication failed",
    "TRANSPORT_ERROR": "[TRANSPORT_ERROR] Transport connection failed",
    "HOST_BUDGET_EXHAUSTED": "[HOST_BUDGET_EXHAUSTED] Host authentication attempt budget exhausted",
    "USER_BUDGET_EXHAUSTED": "[USER_BUDGET_EXHAUSTED] User authentication attempt budget exhausted",
    "EOF_BUDGET_EXHAUSTED": "[EOF_BUDGET_EXHAUSTED] EOF fallback advance budget exhausted",
    "NO_CREDS": "[NO_CREDS] No usable authentication credentials available",
    "SPAWN_ERROR": "[SPAWN_ERROR] Failed to spawn transport process",
    "VAULT_LOCKED": "[VAULT_LOCKED] Vault is locked; unlock required to access secrets",
    "AAD_OWNER_MISMATCH": "[AAD_OWNER_MISMATCH] Secret envelope owner AAD mismatch",
    "SECRET_KEY_MISMATCH": "[SECRET_KEY_MISMATCH] Secret envelope key ID mismatch",
    "HOST_KEY_CHANGED": "[HOST_KEY_CHANGED] Remote SSH host key has changed",
}

_CONTROL_CHAR_RE = re.compile(r"[\x00-\x1f\x7f]")
_ANSI_OSC_RE = re.compile(r"\x1b\][^\x07\x1b]*(?:\x07|\x1b\\)")
_ANSI_CSI_RE = re.compile(r"\x1b\[[0-9;?]*[ -/]*[@-~]|\x1b[@-Z\\-_]")
_PROFILE_REF_BODY_RE = re.compile(r"[A-Za-z0-9_.$:/-]+", re.ASCII)
_RSA_BLOB_RE = re.compile(r"""^b(["']).+\1$""", re.DOTALL)
_INSECURE_HOSTKEY_RE = re.compile(
    r"(?:^|\s)(?:-o\s*)?(?:stricthostkeychecking\s*=\s*(?:no|off)|userknownhostsfile\s*=\s*/dev/null)(?=\s|$)",
    re.IGNORECASE,
)

_NON_SECRET_KEYS: frozenset[str] = frozenset({
    "tokens_per_min",
    "max_tokens",
    "token_count",
    "ssh_key_path",
    "keyfile",
    "fallback_used",
    "allow_fallback",
    "allow_ambiguous_single_hop_prompt",
    "disable_fallback_on_insecure_hostkey",
    "skip_prompt_wait",
    "mosh_no_init",
    "max_auth_prompts",
    "max_total_auth_attempts",
    "max_hop_host_attempts",
    "max_global_user_attempts",
    "token_prefix",
    "unique_id",
})

_MASKED_SECRET_EXACT_KEYS: frozenset[str] = frozenset({
    "password",
    "passwords",
    "passphrase",
    "passphrases",
    "secret",
    "secrets",
    "token",
    "tokens",
    "api_token",
    "auth_token",
    "access_token",
    "refresh_token",
    "id_token",
    "bearer_token",
    "session_token",
    "pat_token",
    "api_key",
    "apikey",
    "client_secret",
    "private_key",
    "engineer_api_key",
    "architect_api_key",
    "engineer_auth",
    "architect_auth",
    "admin_password",
    "tacacs_password",
    "local_password",
    "backup_password",
    "enable_secret",
    "enable_password",
    "ssh_passphrase",
    "user_password",
    "jump_password",
    "jumphost_password",
    "credentials",
})

_MASKED_SECRET_SUFFIXES: tuple[str, ...] = (
    "_password",
    "_passwords",
    "_passphrase",
    "_passphrases",
    "_secret",
    "_secrets",
    "_token",
    "_api_key",
)


class SanitizedAuthError(ConnpyError):
    """Authentication error guaranteed free of secrets and chained tracebacks."""

    __suppress_context__ = True

    def __init__(self, message: str = "", code: str = "AUTH_FAILED") -> None:
        super().__init__(message)
        self.code = code
        self.__suppress_context__ = True
        self.__cause__ = None

    @property
    def __context__(self) -> None:
        """Never retain or expose an underlying exception context."""
        return None

    @__context__.setter
    def __context__(self, _value: BaseException | None) -> None:
        return

    def __reduce__(self) -> tuple[type[SanitizedAuthError], tuple[str, str]]:
        msg = str(self.args[0]) if self.args else ""
        return (self.__class__, (msg, str(self.code)))


@dataclass(frozen=True)
class AuthCandidate:
    """Immutable credential candidate entry for primary or backup authentication."""

    user: str
    password_spec: str | tuple[str, ...]
    is_fallback: bool = False
    label: str = ""


@dataclass(frozen=True)
class RuntimeAuthCandidate:
    """Per-call resolved credential candidate with decrypted secret."""

    user: str
    password: str
    has_password: bool
    is_fallback: bool = False
    label: str = ""


@dataclass
class _BudgetEntry:
    """Mutable internal counter entry stored inside AuthAttemptTracker."""

    count: int
    limit: int
    last_ts: float


def clear_exception_frames(exc: BaseException | None) -> None:
    """Clear local variables on all frames in an exception's traceback chain."""
    seen: set[int] = set()
    stack: list[BaseException] = []
    if exc is not None:
        stack.append(exc)
    while stack:
        cur = stack.pop()
        obj_id = id(cur)
        if obj_id in seen:
            continue
        seen.add(obj_id)
        cause = getattr(cur, "__cause__", None)
        ctx = getattr(cur, "__context__", None)
        if cause is not None:
            stack.append(cause)
        if ctx is not None:
            stack.append(ctx)

        tb = getattr(cur, "__traceback__", None)
        if tb is not None:
            with suppress(RuntimeError):
                traceback.clear_frames(tb)

        with suppress(AttributeError, TypeError):
            cur.__traceback__ = None
        with suppress(AttributeError, TypeError):
            cur.__cause__ = None
        with suppress(AttributeError, TypeError):
            cur.__context__ = None


def redact_known_secrets(
    text: str,
    secrets: Iterable[str] = (),
    *,
    min_len: int = 4,
) -> str:
    """Replace any non-trivial secret strings in text with '***'."""
    if not text or not secrets:
        return text
    out = str(text)
    unique_secrets = sorted(
        {s for s in secrets if isinstance(s, str) and len(s) >= min_len},
        key=len,
        reverse=True,
    )
    for sec in unique_secrets:
        out = out.replace(sec, "***")
    return out


def sanitize_log_message(message: str, *, secrets: Iterable[str] = ()) -> str:
    """Strip ANSI sequences, control chars, and known secrets from a log line."""
    text = str(message) if message is not None else ""
    text = redact_known_secrets(text, secrets=secrets, min_len=1)
    text = _ANSI_OSC_RE.sub("", text)
    text = _ANSI_CSI_RE.sub("", text)
    text = _CONTROL_CHAR_RE.sub("", text)
    return redact_known_secrets(text, secrets=secrets, min_len=1)


def sanitize_exception(
    orig_exc: BaseException | None,
    *,
    code: str = "AUTH_FAILED",
    secrets: Iterable[str] = (),
    context_label: str = "",
    clear_orig_frames: bool = True,
) -> SanitizedAuthError:
    """Convert any exception into a SanitizedAuthError without leaking secrets or tracebacks."""
    resolved_code = code if code in SAFE_ERROR_TEMPLATES else "AUTH_FAILED"
    try:
        if isinstance(orig_exc, SanitizedAuthError):
            existing_code = (
                orig_exc.code if orig_exc.code in SAFE_ERROR_TEMPLATES else resolved_code
            )
            safe_existing = sanitize_log_message(str(orig_exc), secrets=secrets).strip()
            msg = safe_existing or SAFE_ERROR_TEMPLATES[existing_code]
            return SanitizedAuthError(msg, code=existing_code)

        msg = SAFE_ERROR_TEMPLATES[resolved_code]
        if context_label:
            safe_ctx = sanitize_log_message(context_label, secrets=secrets).strip()
            if safe_ctx:
                msg = f"{msg} ({safe_ctx})"
        return SanitizedAuthError(msg, code=resolved_code)
    finally:
        if clear_orig_frames and orig_exc is not None:
            clear_exception_frames(orig_exc)


def raise_sanitized_auth_error(
    orig_exc: BaseException | None = None,
    *,
    code: str = "AUTH_FAILED",
    secrets: Iterable[str] = (),
    context_label: str = "",
) -> NoReturn:
    """Clear original frames and raise SanitizedAuthError with cause and context suppressed."""
    err: SanitizedAuthError | None = None
    try:
        err = sanitize_exception(
            orig_exc,
            code=code,
            secrets=secrets,
            context_label=context_label,
            clear_orig_frames=True,
        )
    finally:
        if orig_exc is not None:
            clear_exception_frames(orig_exc)
        del orig_exc
        del secrets
    err.__context__ = None
    err.__cause__ = None
    raise err from None


def validate_strict_int_range(
    value: Any,
    name: str,
    min_val: int,
    max_val: int,
) -> int:
    """Validate that value is a strict plain int (not bool/float/str) in [min_val, max_val]."""
    if type(value) is not int or value < min_val or value > max_val:
        raise ValueError(
            f"Invalid {name}: expected integer in [{min_val}, {max_val}], got {value!r}"
        )
    return value


def _check_depth(obj: Any, max_depth: int, cur_depth: int = 0) -> None:
    """Verify container nesting depth does not exceed max_depth iteratively."""
    stack: list[tuple[Any, int]] = [(obj, cur_depth)]
    while stack:
        cur_obj, depth = stack.pop()
        if isinstance(cur_obj, (dict, list, tuple)):
            next_depth = depth + 1
            if next_depth > max_depth:
                raise ValueError(f"JSON nesting exceeds maximum depth of {max_depth}")
            if isinstance(cur_obj, dict):
                for k, v in cur_obj.items():
                    if not isinstance(k, str):
                        raise TypeError("JSON object keys must be strings")
                    stack.append((v, next_depth))
            else:
                for item in cur_obj:
                    stack.append((item, next_depth))


def validate_json_depth_and_size(
    raw_or_obj: Any,
    *,
    max_bytes: int = MAX_JSON_INPUT_BYTES,
    max_depth: int = MAX_JSON_INPUT_DEPTH,
) -> Any:
    """Parse (if str) and enforce byte length and nesting depth limits on JSON inputs."""
    if isinstance(raw_or_obj, str):
        if len(raw_or_obj) > max_bytes or len(raw_or_obj.encode("utf-8", errors="replace")) > max_bytes:
            raise ValueError(f"JSON input exceeds maximum size of {max_bytes} bytes")
        try:
            parsed = json.loads(raw_or_obj)
        except RecursionError:
            raise ValueError(
                f"JSON nesting exceeds maximum depth of {max_depth}"
            ) from None
    else:
        parsed = raw_or_obj
    _check_depth(parsed, max_depth, 0)
    return parsed


def is_rsa_blob(value: Any) -> bool:
    """Return True if value matches an encrypted RSA bytes literal string."""
    return isinstance(value, str) and bool(_RSA_BLOB_RE.match(value))


def _tokenize_compose_body(body: str) -> list[tuple[str, str]]:
    """Tokenize compose expression body in linear O(n) time following EBNF precedence."""
    tokens: list[tuple[str, str]] = []
    n = len(body)
    i = 0
    expect_term = True

    while i < n:
        if body[i].isspace():
            i += 1
            continue

        if not expect_term:
            if body[i] != "+":
                raise_sanitized_auth_error(
                    code="AUTH_FAILED",
                    context_label="invalid compose syntax: expected '+'",
                )
            i += 1
            expect_term = True
            continue

        # 1. rsa_blob (b'...' / b"...") evaluated before bare_lit
        if body[i] == "b" and i + 1 < n and body[i + 1] in ("'", '"'):
            quote = body[i + 1]
            j = i + 2
            closed = False
            while j < n:
                if body[j] == "\\":
                    if j + 1 >= n:
                        raise_sanitized_auth_error(
                            code="AUTH_FAILED",
                            context_label="unterminated escape in rsa_blob",
                        )
                    j += 2
                elif body[j] == quote:
                    j += 1
                    closed = True
                    break
                else:
                    j += 1
            if not closed:
                raise_sanitized_auth_error(
                    code="AUTH_FAILED",
                    context_label="unterminated rsa_blob",
                )
            if j < n and not body[j].isspace() and body[j] != "+":
                raise_sanitized_auth_error(
                    code="AUTH_FAILED",
                    context_label="unexpected trailing characters after rsa_blob",
                )
            blob_str = body[i:j]
            try:
                _secret_store_module().decode_legacy_rsa_bytes_literal(blob_str)
            except Exception as exc:  # noqa: BLE001
                raise_sanitized_auth_error(
                    exc,
                    code="AUTH_FAILED",
                    context_label="invalid rsa_blob literal",
                )
            tokens.append(("rsa_blob", blob_str))
            i = j
            expect_term = False
            continue

        # 2. escaped_lit (@@...)
        if body.startswith("@@", i):
            j = i + 2
            while j < n and not body[j].isspace() and body[j] != "+":
                if body[j] in ("'", '"'):
                    raise_sanitized_auth_error(
                        code="AUTH_FAILED",
                        context_label="unexpected quote in escaped_lit",
                    )
                j += 1
            tokens.append(("escaped_lit", "@" + body[i + 2 : j]))
            i = j
            expect_term = False
            continue

        # 3. profile_ref (@[A-Za-z0-9_.$:/-]+)
        if body[i] == "@":
            match = _PROFILE_REF_BODY_RE.match(body, i + 1)
            if match is None:
                raise_sanitized_auth_error(
                    code="AUTH_FAILED",
                    context_label="invalid profile reference in compose",
                )
            end = match.end()
            if end < n and not body[end].isspace() and body[end] != "+":
                raise_sanitized_auth_error(
                    code="AUTH_FAILED",
                    context_label="invalid characters in profile reference",
                )
            tokens.append(("profile_ref", match.group(0)))
            i = end
            expect_term = False
            continue

        # 4. quoted_lit ('...' or "...")
        if body[i] in ("'", '"'):
            quote = body[i]
            j = i + 1
            chars: list[str] = []
            closed = False
            while j < n:
                if body[j] == "\\":
                    if j + 1 >= n:
                        raise_sanitized_auth_error(
                            code="AUTH_FAILED",
                            context_label="unterminated escape in quoted_lit",
                        )
                    nxt = body[j + 1]
                    if nxt in (quote, "\\"):
                        chars.append(nxt)
                    else:
                        chars.append("\\" + nxt)
                    j += 2
                elif body[j] == quote:
                    j += 1
                    closed = True
                    break
                else:
                    chars.append(body[j])
                    j += 1
            if not closed:
                raise_sanitized_auth_error(
                    code="AUTH_FAILED",
                    context_label="unterminated quoted literal in compose",
                )
            if j < n and not body[j].isspace() and body[j] != "+":
                raise_sanitized_auth_error(
                    code="AUTH_FAILED",
                    context_label="unexpected characters after quoted literal",
                )
            tokens.append(("quoted_lit", "".join(chars)))
            i = j
            expect_term = False
            continue

        # 5. bare_lit (without '+', whitespace, initial '@', or quotes)
        if body[i] == "+":
            raise_sanitized_auth_error(
                code="AUTH_FAILED",
                context_label="unexpected '+' operator in compose",
            )
        j = i
        while j < n and not body[j].isspace() and body[j] != "+":
            if body[j] in ("'", '"'):
                raise_sanitized_auth_error(
                    code="AUTH_FAILED",
                    context_label="unexpected quote in bare literal",
                )
            j += 1
        tokens.append(("bare_lit", body[i:j]))
        i = j
        expect_term = False

    if expect_term or not tokens:
        raise_sanitized_auth_error(
            code="AUTH_FAILED",
            context_label="empty or incomplete compose expression",
        )
    return tokens


def _decrypt_compose_item(
    tok_arg: Any,
    *,
    decrypt_fn: Callable[[Any], str] | None,
    missing_label: str,
    fail_label: str,
) -> str:
    if decrypt_fn is None:
        raise_sanitized_auth_error(
            code="NO_CREDS",
            context_label=missing_label,
        )
    san_err: SanitizedAuthError | None = None
    decrypted: Any = None
    try:
        decrypted = decrypt_fn(tok_arg)
    except Exception as exc:  # noqa: BLE001
        raw_code = str(getattr(exc, "error_code", "") or "")
        err_code = raw_code if raw_code in SAFE_ERROR_TEMPLATES else "AUTH_FAILED"
        san_err = sanitize_exception(
            exc,
            code=err_code,
            context_label=fail_label,
        )
    if san_err is not None:
        san_err.__context__ = None
        raise san_err from None
    return str(decrypted)


def _resolve_compose_internal(
    expr: str,
    *,
    profiles: dict[str, Any] | None,
    decrypt_fn: Callable[[str], str] | None,
    depth: int,
    visited: frozenset[str],
    max_depth: int,
    max_variants: int,
) -> list[str]:
    if not isinstance(expr, str) or len(expr) > MAX_COMPOSE_EXPR_LEN:
        raise_sanitized_auth_error(
            code="AUTH_FAILED",
            context_label="compose expression exceeds maximum length",
        )

    expr_owner_scope = getattr(expr, "owner_scope", "")
    body = expr.removeprefix("compose:")
    if not body or not body.strip():
        raise_sanitized_auth_error(
            code="AUTH_FAILED",
            context_label="empty compose expression",
        )

    tokens = _tokenize_compose_body(body)
    prof_map = profiles if isinstance(profiles, dict) else {}
    variants: list[str] = [""]

    for tok_type, tok_val in tokens:
        if tok_type in ("escaped_lit", "quoted_lit", "bare_lit"):
            if is_enc_v2_blob(tok_val):
                dec_arg = _wrap_scoped_if_needed(
                    tok_val,
                    owner_scope=expr_owner_scope,
                    field_type="compose",
                )
                term_vals = [
                    _decrypt_compose_item(
                        dec_arg,
                        decrypt_fn=decrypt_fn,
                        missing_label="cannot decrypt compose enc:v2 token without decrypt_fn",
                        fail_label="failed to decrypt compose enc:v2 token",
                    )
                ]
            else:
                term_vals = [tok_val]
        elif tok_type == "rsa_blob":
            term_vals = [
                _decrypt_compose_item(
                    tok_val,
                    decrypt_fn=decrypt_fn,
                    missing_label="cannot decrypt compose rsa_blob without decrypt_fn",
                    fail_label="failed to decrypt compose rsa_blob",
                )
            ]
        elif tok_type == "profile_ref":
            if tok_val in visited:
                raise_sanitized_auth_error(
                    code="AUTH_FAILED",
                    context_label="circular profile reference in compose",
                )
            if depth + 1 > max_depth:
                raise_sanitized_auth_error(
                    code="AUTH_FAILED",
                    context_label="compose profile recursion depth exceeded",
                )
            prof_data = prof_map.get(tok_val)
            if not isinstance(prof_data, dict):
                raise_sanitized_auth_error(
                    code="NO_CREDS",
                    context_label="referenced compose profile not found",
                )
            raw_pw = prof_data.get("password")
            if raw_pw in (None, "", []):
                raise_sanitized_auth_error(
                    code="NO_CREDS",
                    context_label="referenced compose profile has empty password",
                )
            raw_items = list(raw_pw) if isinstance(raw_pw, (list, tuple)) else [raw_pw]
            term_vals = []
            next_visited = visited | {tok_val}
            prof_scope = f"profile:{tok_val}"
            for item in raw_items:
                if not isinstance(item, str) or item == "":
                    raise_sanitized_auth_error(
                        code="NO_CREDS",
                        context_label="invalid password entry in compose profile",
                    )
                if item.startswith("compose:"):
                    scoped_item = _wrap_scoped_if_needed(
                        item,
                        owner_scope=prof_scope,
                        field_type="compose",
                    )
                    sub_vals = _resolve_compose_internal(
                        scoped_item,
                        profiles=prof_map,
                        decrypt_fn=decrypt_fn,
                        depth=depth + 1,
                        visited=next_visited,
                        max_depth=max_depth,
                        max_variants=max_variants,
                    )
                    term_vals.extend(sub_vals)
                elif (
                    item.startswith("@")
                    and _PROFILE_REF_BODY_RE.fullmatch(item[1:])
                    and item[1:] in prof_map
                ):
                    sub_vals = _resolve_compose_internal(
                        f"compose:@{item[1:]}",
                        profiles=prof_map,
                        decrypt_fn=decrypt_fn,
                        depth=depth + 1,
                        visited=next_visited,
                        max_depth=max_depth,
                        max_variants=max_variants,
                    )
                    term_vals.extend(sub_vals)
                elif is_rsa_blob(item) or is_enc_v2_blob(item):
                    dec_arg = (
                        _wrap_scoped_if_needed(
                            item,
                            owner_scope=prof_scope,
                            field_type="node.password",
                        )
                        if is_enc_v2_blob(item)
                        else item
                    )
                    term_vals.append(
                        _decrypt_compose_item(
                            dec_arg,
                            decrypt_fn=decrypt_fn,
                            missing_label="cannot decrypt profile password without decrypt_fn",
                            fail_label="failed to decrypt profile password in compose",
                        )
                    )
                else:
                    term_vals.append(item)
                if len(term_vals) > max_variants:
                    raise_sanitized_auth_error(
                        code="AUTH_FAILED",
                        context_label="compose variants limit exceeded",
                    )
        else:
            raise_sanitized_auth_error(
                code="AUTH_FAILED",
                context_label="unknown token in compose expression",
            )

        if len(variants) * len(term_vals) > max_variants:
            raise_sanitized_auth_error(
                code="AUTH_FAILED",
                context_label="compose variants limit exceeded",
            )
        variants = [prefix + suffix for prefix in variants for suffix in term_vals]

    return variants


def parse_compose_expression(
    expr: str,
    *,
    profiles: dict[str, Any] | None = None,
    decrypt_fn: Callable[[str], str] | None = None,
    max_depth: int = MAX_PROFILE_DEPTH,
    max_variants: int = MAX_COMPOSE_VARIANTS,
) -> list[str]:
    """Parse and evaluate a compose: password expression into up to max_variants strings."""
    return _resolve_compose_internal(
        expr,
        profiles=profiles,
        decrypt_fn=decrypt_fn,
        depth=0,
        visited=frozenset(),
        max_depth=max_depth,
        max_variants=max_variants,
    )


def validate_compose_syntax(expr: str) -> None:
    """Validate compose: syntax and length without resolving profiles or decrypting."""
    if not isinstance(expr, str) or len(expr) > MAX_COMPOSE_EXPR_LEN:
        raise_sanitized_auth_error(
            code="AUTH_FAILED",
            context_label="compose expression exceeds maximum length",
        )
    body = expr.removeprefix("compose:")
    if not body or not body.strip():
        raise_sanitized_auth_error(
            code="AUTH_FAILED",
            context_label="empty compose expression",
        )
    _tokenize_compose_body(body)


def extract_compose_profile_refs(expr: str) -> set[str]:
    """Return profile names referenced via @profile tokens in a compose: expression."""
    if not isinstance(expr, str) or not expr.startswith("compose:"):
        return set()
    if len(expr) > MAX_COMPOSE_EXPR_LEN:
        return set()
    body = expr[len("compose:") :]
    if not body or not body.strip():
        return set()
    try:
        tokens = _tokenize_compose_body(body)
    except SanitizedAuthError:
        return set()
    return {tok_val for tok_type, tok_val in tokens if tok_type == "profile_ref"}


def is_compose_expression(value: Any) -> bool:
    """Return True if value is a string with the explicit compose: prefix."""
    return isinstance(value, str) and value.startswith("compose:")


def _mask_secret_key(key_lower: str) -> bool:
    if key_lower in _NON_SECRET_KEYS:
        return False
    if key_lower in _MASKED_SECRET_EXACT_KEYS:
        return True
    return key_lower.endswith(_MASKED_SECRET_SUFFIXES)


def mask_node_secrets(obj: Any) -> Any:
    """Recursively mask sensitive node/profile credentials with '***' using a closed key list."""
    visiting: set[int] = set()

    def _recurse(val: Any, *, in_fallback_list: bool = False) -> Any:
        if isinstance(val, dict):
            obj_id = id(val)
            if obj_id in visiting:
                return "***"
            visiting.add(obj_id)
            try:
                out: dict[Any, Any] = {}
                for k, v in val.items():
                    k_lower = k.lower() if isinstance(k, str) else str(k).lower()
                    if _mask_secret_key(k_lower):
                        out[k] = "***"
                    elif k_lower in ("fallback", "_fallback"):
                        if isinstance(v, (dict, list, tuple)):
                            out[k] = _recurse(v, in_fallback_list=True)
                        elif v in ("", None):
                            out[k] = v
                        else:
                            out[k] = "***"
                    else:
                        out[k] = _recurse(v, in_fallback_list=False)
                return out
            finally:
                visiting.discard(obj_id)

        if isinstance(val, list):
            obj_id = id(val)
            if obj_id in visiting:
                return "***"
            visiting.add(obj_id)
            try:
                return [
                    "***"
                    if (in_fallback_list and isinstance(item, str) and item != "")
                    else _recurse(item, in_fallback_list=in_fallback_list)
                    for item in val
                ]
            finally:
                visiting.discard(obj_id)

        if isinstance(val, tuple):
            obj_id = id(val)
            if obj_id in visiting:
                return "***"
            visiting.add(obj_id)
            try:
                return tuple(
                    "***"
                    if (in_fallback_list and isinstance(item, str) and item != "")
                    else _recurse(item, in_fallback_list=in_fallback_list)
                    for item in val
                )
            finally:
                visiting.discard(obj_id)

        if isinstance(val, str) and is_enc_v2_blob(val):
            return "***"

        return val

    return _recurse(obj)


def validate_fallback_entries(
    raw_fallback: Any,
    *,
    max_entries: int = MAX_FALLBACK_ENTRIES,
) -> list[dict[str, Any] | str]:
    """Validate and normalize fallback config entries without expanding profiles."""
    if raw_fallback in (None, "", []):
        return []

    parsed = raw_fallback
    if isinstance(raw_fallback, str):
        stripped = _preserve_scoped_strip(raw_fallback)
        if not stripped:
            return []
        if stripped.startswith(("[", "{")):
            parsed = validate_json_depth_and_size(stripped)
        elif stripped.startswith("compose:"):
            validate_compose_syntax(stripped)
            return [stripped]
        elif stripped.startswith("@") and not stripped.startswith("@@") and "," in stripped:
            parts = [p.strip() for p in stripped.split(",")]
            if not parts or any(not _is_profile_ref(p) for p in parts):
                raise ValueError(
                    "Comma-separated fallback entries must be valid @profile references"
                )
            parsed = parts
        else:
            return [stripped]

    if isinstance(parsed, dict):
        items: list[Any] = [parsed]
    elif isinstance(parsed, (list, tuple)):
        items = list(parsed)
    else:
        raise TypeError(
            "Fallback must be a list of credential dicts/strings, a dict, @profile, or JSON"
        )

    if len(items) > max_entries:
        raise ValueError(f"Fallback exceeds maximum of {max_entries} entries")

    normalized: list[dict[str, Any] | str] = []
    allowed_entry_keys = {"user", "password"}
    for idx, entry in enumerate(items):
        if isinstance(entry, str):
            if not entry:
                raise ValueError(f"Fallback entry {idx} cannot be empty")
            if entry.startswith("compose:"):
                validate_compose_syntax(entry)
            normalized.append(entry)
        elif isinstance(entry, dict):
            unknown_keys = set(entry.keys()) - allowed_entry_keys
            if unknown_keys:
                raise ValueError(
                    f"Unsupported keys in fallback entry {idx}: {sorted(unknown_keys)}"
                )
            user_val = entry.get("user", "")
            pw_val = entry.get("password", "")
            if user_val is not None and not isinstance(user_val, str):
                raise ValueError(f"Fallback entry {idx} 'user' must be a string")
            if isinstance(pw_val, (list, tuple)):
                if not pw_val or not all(isinstance(p, str) and p != "" for p in pw_val):
                    raise ValueError(
                        f"Fallback entry {idx} 'password' list must contain non-empty strings"
                    )
                for p in pw_val:
                    if p.startswith("compose:"):
                        validate_compose_syntax(p)
            elif pw_val is not None and not isinstance(pw_val, str):
                raise ValueError(f"Fallback entry {idx} 'password' must be a string or list")
            elif isinstance(pw_val, str) and pw_val.startswith("compose:"):
                validate_compose_syntax(pw_val)

            if not (user_val or pw_val):
                raise ValueError(
                    f"Fallback entry {idx} must specify 'user' and/or 'password'"
                )
            normalized.append(deepcopy(entry))
        else:
            raise TypeError(f"Fallback entry {idx} must be a dict or string")

    return normalized


def _is_profile_ref(value: Any) -> bool:
    """Return True if value matches @profile reference syntax (not compose or literal)."""
    return (
        isinstance(value, str)
        and value.startswith("@")
        and bool(_PROFILE_REF_BODY_RE.fullmatch(value[1:]))
    )


def _resolve_profile_field(
    profiles: dict[str, Any],
    prof_name: str,
    field: str,
    *,
    depth: int = 0,
    visited: frozenset[str] = frozenset(),
) -> Any:
    if prof_name in visited or depth >= MAX_PROFILE_DEPTH:
        raise ValueError(f"Circular or overly deep profile reference: {prof_name}")
    if prof_name not in profiles or profiles[prof_name] is None:
        raise ValueError(f"Referenced profile does not exist: {prof_name}")
    prof = profiles[prof_name]
    if not isinstance(prof, dict):
        raise TypeError(f"Invalid profile definition for {prof_name!r}: expected dict")
    val = prof.get(field, "")
    next_visited = visited | {prof_name}
    if _is_profile_ref(val):
        return _resolve_profile_field(
            profiles,
            val[1:],
            field,
            depth=depth + 1,
            visited=next_visited,
        )
    if field == "password" and isinstance(val, (list, tuple)):
        resolved_items: list[Any] = []
        prof_scope = f"profile:{prof_name}"
        for item in val:
            if _is_profile_ref(item):
                sub = _resolve_profile_field(
                    profiles,
                    item[1:],
                    field,
                    depth=depth + 1,
                    visited=next_visited,
                )
                if isinstance(sub, list):
                    resolved_items.extend(deepcopy(sub))
                elif sub is not None:
                    resolved_items.append(deepcopy(sub))
            else:
                copied_it = deepcopy(item)
                ft = "compose" if is_compose_expression(copied_it) else "node.password"
                resolved_items.append(
                    _wrap_scoped_if_needed(copied_it, owner_scope=prof_scope, field_type=ft)
                )
        return resolved_items
    copied = deepcopy(val)
    if field == "password" and isinstance(copied, str):
        ft = "compose" if is_compose_expression(copied) else "node.password"
        return _wrap_scoped_if_needed(copied, owner_scope=f"profile:{prof_name}", field_type=ft)
    return copied


def _resolve_fallback_entries_internal(
    raw_fallback: Any,
    profiles: dict[str, Any] | None,
    *,
    max_entries: int = MAX_FALLBACK_ENTRIES,
    _depth: int = 0,
    _visited: frozenset[str] = frozenset(),
    _owner_scope_hint: str = "",
) -> list[dict[str, Any]]:
    entries = validate_fallback_entries(raw_fallback, max_entries=max_entries)
    if not entries:
        return []
    prof_map = profiles if isinstance(profiles, dict) else {}
    resolved: list[dict[str, Any]] = []

    def _apply_scope_hint(val: Any, default_ft: str = "node.fallback") -> Any:
        if isinstance(val, str) and val != "" and not getattr(val, "owner_scope", "") and _owner_scope_hint:
            ft = "compose" if is_compose_expression(val) else default_ft
            return _wrap_scoped_if_needed(val, owner_scope=_owner_scope_hint, field_type=ft)
        return val

    for entry in entries:
        if isinstance(entry, str):
            if entry.startswith("compose:"):
                resolved.append({"user": "", "password": _apply_scope_hint(entry, "compose")})
            elif _is_profile_ref(entry):
                ref_name = entry[1:]
                if ref_name in _visited or _depth >= MAX_PROFILE_DEPTH:
                    raise ValueError(
                        f"Circular or overly deep fallback profile reference: {ref_name}"
                    )
                if ref_name not in prof_map or prof_map[ref_name] is None:
                    raise ValueError(f"Referenced fallback profile does not exist: {ref_name}")
                if not isinstance(prof_map[ref_name], dict):
                    raise TypeError(
                        f"Invalid fallback profile definition for {ref_name!r}: expected dict"
                    )

                prof_obj = prof_map[ref_name]
                u = _resolve_profile_field(
                    prof_map, ref_name, "user", depth=_depth, visited=_visited
                )
                p = _resolve_profile_field(
                    prof_map, ref_name, "password", depth=_depth, visited=_visited
                )
                own_user = str(u) if u not in (None, "") else ""
                own_pw: Any = p if p not in (None, "", []) else ""
                has_own = (
                    bool(own_user)
                    or (isinstance(own_pw, list) and bool(own_pw))
                    or (isinstance(own_pw, str) and own_pw != "")
                )
                prof_fb = prof_obj.get("fallback")
                if prof_fb not in (None, "", []):
                    if has_own:
                        if len(resolved) >= max_entries:
                            raise ValueError(
                                f"Fallback exceeds maximum of {max_entries} entries"
                            )
                        resolved.append({"user": own_user, "password": own_pw})
                    sub_entries = _resolve_fallback_entries_internal(
                        prof_fb,
                        prof_map,
                        max_entries=max_entries,
                        _depth=_depth + 1,
                        _visited=_visited | {ref_name},
                        _owner_scope_hint=f"profile:{ref_name}",
                    )
                    if not has_own and not sub_entries:
                        raise ValueError(
                            f"Referenced fallback profile {ref_name!r} has no credentials"
                        )
                    for sub in sub_entries:
                        if len(resolved) >= max_entries:
                            raise ValueError(
                                f"Fallback exceeds maximum of {max_entries} entries"
                            )
                        resolved.append(sub)
                else:
                    if not has_own:
                        raise ValueError(
                            f"Referenced fallback profile {ref_name!r} has no credentials"
                        )
                    if len(resolved) >= max_entries:
                        raise ValueError(
                            f"Fallback exceeds maximum of {max_entries} entries"
                        )
                    resolved.append({"user": own_user, "password": own_pw})
            else:
                resolved.append({"user": "", "password": _apply_scope_hint(entry)})
        elif isinstance(entry, dict):
            user_raw = entry.get("user", "")
            pw_raw = entry.get("password", "")
            if _is_profile_ref(user_raw):
                u_val = _resolve_profile_field(
                    prof_map, user_raw[1:], "user", depth=_depth, visited=_visited
                )
                user_res = str(u_val) if u_val not in (None, "") else ""
            else:
                user_res = user_raw or ""

            if isinstance(pw_raw, (list, tuple)):
                pw_res_list: list[str] = []
                for p_item in pw_raw:
                    if _is_profile_ref(p_item):
                        resolved_pw = _resolve_profile_field(
                            prof_map, p_item[1:], "password", depth=_depth, visited=_visited
                        )
                        if isinstance(resolved_pw, list):
                            for x in resolved_pw:
                                if x != "":
                                    pw_res_list.append(x if isinstance(x, str) else str(x))
                        elif resolved_pw not in (None, ""):
                            pw_res_list.append(
                                resolved_pw if isinstance(resolved_pw, str) else str(resolved_pw)
                            )
                    else:
                        item_str = p_item if isinstance(p_item, str) else str(p_item)
                        pw_res_list.append(_apply_scope_hint(item_str))
                if not pw_res_list:
                    raise ValueError("Fallback entry password list resolved to empty")
                pw_res: str | list[str] = pw_res_list
            elif _is_profile_ref(pw_raw):
                resolved_pw = _resolve_profile_field(
                    prof_map, pw_raw[1:], "password", depth=_depth, visited=_visited
                )
                pw_res = resolved_pw if resolved_pw is not None else ""
            else:
                pw_res = _apply_scope_hint(pw_raw) if pw_raw is not None else ""

            resolved.append({"user": user_res, "password": pw_res})

        if len(resolved) > max_entries:
            raise ValueError(f"Fallback exceeds maximum of {max_entries} entries")

    return resolved


def resolve_fallback_entries(
    raw_fallback: Any,
    profiles: dict[str, Any] | None,
    *,
    max_entries: int = MAX_FALLBACK_ENTRIES,
) -> list[dict[str, Any]]:
    """Normalize fallback entries and resolve any @profile references safely."""
    return _resolve_fallback_entries_internal(
        raw_fallback,
        profiles,
        max_entries=max_entries,
    )


def _extract_profile_refs_internal(value: Any, seen: set[int]) -> set[str]:
    refs: set[str] = set()
    if isinstance(value, str):
        stripped = value.strip()
        if stripped.startswith("compose:"):
            refs.update(extract_compose_profile_refs(stripped))
        elif stripped.startswith("@") and _PROFILE_REF_BODY_RE.fullmatch(stripped[1:]):
            refs.add(stripped[1:])
        elif stripped.startswith("@") and not stripped.startswith("@@") and "," in stripped:
            parts = [p.strip() for p in stripped.split(",")]
            if parts and all(_is_profile_ref(p) for p in parts):
                refs.update(p[1:] for p in parts)
        elif (
            stripped.startswith(("[", "{"))
            and len(stripped) <= MAX_JSON_INPUT_BYTES
            and len(stripped.encode("utf-8", errors="replace")) <= MAX_JSON_INPUT_BYTES
        ):
            with suppress(ValueError, TypeError, RecursionError):
                parsed = json.loads(stripped)
                refs.update(_extract_profile_refs_internal(parsed, seen))
    elif isinstance(value, (list, tuple, dict)):
        obj_id = id(value)
        if obj_id in seen:
            return refs
        seen.add(obj_id)
        try:
            items = value.values() if isinstance(value, dict) else value
            for item in items:
                with suppress(RecursionError):
                    refs.update(_extract_profile_refs_internal(item, seen))
        finally:
            seen.discard(obj_id)
    return refs


def extract_profile_refs_from_value(value: Any) -> set[str]:
    """Extract all @profile names referenced directly or via compose:/fallback in a value."""
    return _extract_profile_refs_internal(value, set())


def validate_auth_budget_tags(tags: Any) -> None:
    """Validate optional auth budget and policy keys in a node/profile tags dict."""
    if not isinstance(tags, dict):
        return
    if "max_auth_prompts" in tags and tags["max_auth_prompts"] is not None:
        validate_strict_int_range(
            tags["max_auth_prompts"],
            "tags.max_auth_prompts",
            MIN_AUTH_PROMPTS,
            MAX_AUTH_PROMPTS_CAP,
        )
    if "max_total_auth_attempts" in tags and tags["max_total_auth_attempts"] is not None:
        validate_strict_int_range(
            tags["max_total_auth_attempts"],
            "tags.max_total_auth_attempts",
            MIN_TOTAL_AUTH_ATTEMPTS,
            MAX_TOTAL_AUTH_ATTEMPTS_CAP,
        )
    if "max_hop_host_attempts" in tags and tags["max_hop_host_attempts"] is not None:
        validate_strict_int_range(
            tags["max_hop_host_attempts"],
            "tags.max_hop_host_attempts",
            MIN_HOP_HOST_ATTEMPTS,
            MAX_HOP_HOST_ATTEMPTS_CAP,
        )
    if "max_global_user_attempts" in tags and tags["max_global_user_attempts"] is not None:
        validate_strict_int_range(
            tags["max_global_user_attempts"],
            "tags.max_global_user_attempts",
            1,
            1000,
        )
    for bool_key in (
        "allow_fallback",
        "allow_ambiguous_single_hop_prompt",
        "disable_fallback_on_insecure_hostkey",
        "skip_prompt_wait",
        "mosh_no_init",
    ):
        if bool_key in tags and tags[bool_key] is not None and not isinstance(tags[bool_key], bool):
            raise ValueError(f"Invalid tags.{bool_key}: expected boolean")
    if "fallback" in tags and tags["fallback"] not in (None, "", []):
        validate_fallback_entries(tags["fallback"])


def validate_config_auth_settings(cfg: Any) -> None:
    """Validate global config auth budget and policy keys."""
    if not isinstance(cfg, dict):
        raise TypeError("Config section must be a dictionary")
    if "max_auth_prompts" in cfg and cfg["max_auth_prompts"] is not None:
        validate_strict_int_range(
            cfg["max_auth_prompts"],
            "config.max_auth_prompts",
            MIN_AUTH_PROMPTS,
            MAX_AUTH_PROMPTS_CAP,
        )
    if "max_total_auth_attempts" in cfg and cfg["max_total_auth_attempts"] is not None:
        validate_strict_int_range(
            cfg["max_total_auth_attempts"],
            "config.max_total_auth_attempts",
            MIN_TOTAL_AUTH_ATTEMPTS,
            MAX_TOTAL_AUTH_ATTEMPTS_CAP,
        )
    if "max_hop_host_attempts" in cfg and cfg["max_hop_host_attempts"] is not None:
        validate_strict_int_range(
            cfg["max_hop_host_attempts"],
            "config.max_hop_host_attempts",
            MIN_HOP_HOST_ATTEMPTS,
            MAX_HOP_HOST_ATTEMPTS_CAP,
        )
    if "max_global_user_attempts" in cfg and cfg["max_global_user_attempts"] is not None:
        validate_strict_int_range(
            cfg["max_global_user_attempts"],
            "config.max_global_user_attempts",
            1,
            1000,
        )
    if (
        "disable_fallback_on_insecure_hostkey" in cfg
        and cfg["disable_fallback_on_insecure_hostkey"] is not None
        and not isinstance(cfg["disable_fallback_on_insecure_hostkey"], bool)
    ):
        raise ValueError("Invalid config.disable_fallback_on_insecure_hostkey: expected boolean")
    if "unlock_ttl_seconds" in cfg and cfg["unlock_ttl_seconds"] is not None:
        _secret_store_module().parse_unlock_ttl(cfg["unlock_ttl_seconds"])
    if (
        "auto_cache_interactive_unlock" in cfg
        and cfg["auto_cache_interactive_unlock"] is not None
        and not isinstance(cfg["auto_cache_interactive_unlock"], bool)
    ):
        raise ValueError("Invalid config.auto_cache_interactive_unlock: expected boolean")


def host_exact_re(host: str) -> re.Pattern[str]:
    """Compile an exact host boundary regex with zero FQDN subdomain wildcard risk."""
    escaped = re.escape(str(host))
    return re.compile(
        rf"(?<![A-Za-z0-9._-]){escaped}(?![A-Za-z0-9._-])(?=$|[\s:\]'\"#>$),])",
        re.IGNORECASE | re.ASCII,
    )


def normalize_prompt_line(before_bytes: bytes, after_bytes: bytes) -> str:
    """Return the normalized final prompt line stripped of ANSI and control sequences."""
    combined = (before_bytes or b"") + (after_bytes or b"")
    text = combined.decode("utf-8", errors="replace")
    text = _ANSI_OSC_RE.sub("", text)
    text = _ANSI_CSI_RE.sub("", text)
    text = text.replace("\r\n", "\n").replace("\r", "\n")
    lines = [line.strip() for line in text.split("\n") if line.strip()]
    if not lines:
        return ""
    return _CONTROL_CHAR_RE.sub("", lines[-1]).strip()


def _is_insecure_ssh_opt_spec(spec: str) -> bool:
    norm = re.sub(r"\s+", " ", spec.strip()).lower()
    if "=" in norm:
        key, val = norm.split("=", 1)
    else:
        parts = norm.split(None, 1)
        if len(parts) != 2:
            return False
        key, val = parts[0], parts[1]
    key = key.strip().strip("\"'")
    val = val.strip().strip("\"'")
    return (key == "stricthostkeychecking" and val in ("no", "off")) or (
        key == "userknownhostsfile" and val == "/dev/null"
    )


def _has_insecure_ssh_options(raw_opts: str) -> bool:
    if _INSECURE_HOSTKEY_RE.search(raw_opts):
        return True
    try:
        tokens = shlex.split(raw_opts)
    except ValueError:
        tokens = raw_opts.split()

    n = len(tokens)
    for i, tok in enumerate(tokens):
        if tok.lower() == "-o":
            if i + 1 < n and _is_insecure_ssh_opt_spec(tokens[i + 1]):
                return True
            if i + 2 < n and _is_insecure_ssh_opt_spec(f"{tokens[i + 1]} {tokens[i + 2]}"):
                return True
            continue
        if tok[:2].lower() == "-o" and len(tok) > 2:
            opt_body = tok[2:]
            if _is_insecure_ssh_opt_spec(opt_body):
                return True
            if i + 1 < n and _is_insecure_ssh_opt_spec(f"{opt_body} {tokens[i + 1]}"):
                return True
            continue
        if _is_insecure_ssh_opt_spec(tok):
            return True
        if i + 1 < n and _is_insecure_ssh_opt_spec(f"{tok} {tokens[i + 1]}"):
            return True
    return False


def has_insecure_hostkey_checking(
    options: str = "",
    tags: Any = None,
    hop_metas: Iterable[dict[str, Any]] = (),
) -> bool:
    """Return True if StrictHostKeyChecking=no/off or UserKnownHostsFile=/dev/null is configured."""
    candidates: list[str] = []
    if options:
        candidates.append(str(options))
    if isinstance(tags, dict):
        for k in ("mosh_ssh_options", "ssh_options"):
            v = tags.get(k)
            if v:
                candidates.append(str(v))
    for hop in hop_metas or ():
        if isinstance(hop, dict):
            h_opts = hop.get("options", "")
            if h_opts:
                candidates.append(str(h_opts))
            h_tags = hop.get("tags")
            if isinstance(h_tags, dict):
                for k in ("mosh_ssh_options", "ssh_options"):
                    v = h_tags.get(k)
                    if v:
                        candidates.append(str(v))
    return any(_has_insecure_ssh_options(c) for c in candidates)


class AuthAttemptTracker:
    """Thread-safe intra-process authentication attempt tracker with safe anti-flood eviction."""

    def __init__(
        self,
        *,
        ttl_seconds: float = DEFAULT_TRACKER_TTL_SECONDS,
        max_entries: int = MAX_TRACKER_ENTRIES,
        default_max_host_attempts: int = DEFAULT_MAX_TOTAL_AUTH_ATTEMPTS,
        default_max_hop_attempts: int = DEFAULT_MAX_HOP_HOST_ATTEMPTS,
        default_max_global_user_attempts: int | None = None,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        if isinstance(ttl_seconds, bool) or not isinstance(ttl_seconds, (int, float)):
            raise TypeError(f"Invalid ttl_seconds: expected number > 0, got {ttl_seconds!r}")
        ttl_val = float(ttl_seconds)
        if not math.isfinite(ttl_val) or ttl_val <= 0:
            raise ValueError(f"Invalid ttl_seconds: expected > 0, got {ttl_seconds!r}")
        if isinstance(max_entries, bool) or not isinstance(max_entries, int):
            raise TypeError(f"Invalid max_entries: expected int >= 1, got {max_entries!r}")
        if max_entries < 1:
            raise ValueError(f"Invalid max_entries: expected >= 1, got {max_entries!r}")
        self._ttl_seconds = ttl_val
        self._max_entries = max_entries
        self._default_max_host_attempts = validate_strict_int_range(
            default_max_host_attempts,
            "default_max_host_attempts",
            MIN_TOTAL_AUTH_ATTEMPTS,
            MAX_TOTAL_AUTH_ATTEMPTS_CAP,
        )
        self._default_max_hop_attempts = validate_strict_int_range(
            default_max_hop_attempts,
            "default_max_hop_attempts",
            MIN_HOP_HOST_ATTEMPTS,
            MAX_HOP_HOST_ATTEMPTS_CAP,
        )
        self._default_max_global_user_attempts: int | None = (
            validate_strict_int_range(
                default_max_global_user_attempts,
                "default_max_global_user_attempts",
                1,
                1000,
            )
            if default_max_global_user_attempts is not None
            else None
        )
        self._clock = clock
        self._lock = threading.Lock()
        self._unblocked: OrderedDict[Any, _BudgetEntry] = OrderedDict()
        self._blocked: OrderedDict[Any, _BudgetEntry] = OrderedDict()

    def _purge_expired_unlocked(self, now: float) -> None:
        for bucket in (self._unblocked, self._blocked):
            expired_keys = [
                k for k, entry in bucket.items() if (now - entry.last_ts) >= self._ttl_seconds
            ]
            for k in expired_keys:
                del bucket[k]

    def _evict_if_full_unlocked(self, now: float) -> None:
        if (len(self._unblocked) + len(self._blocked)) < self._max_entries:
            return
        self._purge_expired_unlocked(now)
        while (len(self._unblocked) + len(self._blocked)) >= self._max_entries:
            if self._unblocked:
                self._unblocked.popitem(last=False)
            elif self._blocked:
                self._blocked.popitem(last=False)
            else:
                break

    def _get_live_entry_unlocked(self, key: Any, now: float) -> _BudgetEntry | None:
        if key in self._unblocked:
            entry = self._unblocked[key]
            if (now - entry.last_ts) >= self._ttl_seconds:
                del self._unblocked[key]
                return None
            return entry
        if key in self._blocked:
            entry = self._blocked[key]
            if (now - entry.last_ts) >= self._ttl_seconds:
                del self._blocked[key]
                return None
            return entry
        return None

    def _can_acquire_unlocked(self, key: Any, limit: int, now: float) -> bool:
        if limit <= 0:
            return False
        entry = self._get_live_entry_unlocked(key, now)
        if entry is None:
            return True
        if entry.count >= limit:
            entry.limit = limit
            if key in self._unblocked:
                del self._unblocked[key]
                self._blocked[key] = entry
            return False
        return True

    def _commit_acquire_unlocked(self, key: Any, limit: int, now: float) -> None:
        entry = self._get_live_entry_unlocked(key, now)
        if entry is None:
            self._evict_if_full_unlocked(now)
            new_entry = _BudgetEntry(count=1, limit=limit, last_ts=now)
            if 1 >= limit:
                self._blocked[key] = new_entry
            else:
                self._unblocked[key] = new_entry
            return

        entry.count += 1
        entry.limit = limit
        entry.last_ts = now
        if entry.count >= limit:
            if key in self._unblocked:
                del self._unblocked[key]
            self._blocked[key] = entry
            self._blocked.move_to_end(key)
        else:
            if key in self._blocked:
                del self._blocked[key]
            self._unblocked[key] = entry
            self._unblocked.move_to_end(key)

    def try_acquire(self, key: Any, *, limit: int) -> bool:
        """Attempt to consume 1 attempt slot for key within limit. Returns False if exhausted."""
        if limit <= 0:
            return False
        now = self._clock()
        with self._lock:
            if not self._can_acquire_unlocked(key, limit, now):
                return False
            self._commit_acquire_unlocked(key, limit, now)
            return True

    def try_acquire_target_attempt(
        self,
        *,
        host: str,
        port: str = "",
        protocol: str = "ssh",
        user: str = "",
        host_limit: int | None = None,
        user_limit: int | None = None,
    ) -> tuple[bool, str | None]:
        """Atomically verify and consume both user and host attempt slots under one lock."""
        eff_host_limit = self._default_max_host_attempts if host_limit is None else int(host_limit)
        eff_user_limit = self._default_max_global_user_attempts if user_limit is None else user_limit
        host_key = self._host_key(host, port, protocol)
        user_key = self._user_key(user) if (user and eff_user_limit is not None) else None
        now = self._clock()
        with self._lock:
            if user_key is not None and not self._can_acquire_unlocked(
                user_key, int(eff_user_limit), now
            ):
                return False, "USER_BUDGET_EXHAUSTED"
            if not self._can_acquire_unlocked(host_key, eff_host_limit, now):
                return False, "HOST_BUDGET_EXHAUSTED"
            if user_key is not None:
                self._commit_acquire_unlocked(user_key, int(eff_user_limit), now)
            self._commit_acquire_unlocked(host_key, eff_host_limit, now)
            return True, None

    def remaining(self, key: Any, *, limit: int) -> int:
        """Return remaining attempt quota for key."""
        now = self._clock()
        with self._lock:
            entry = self._get_live_entry_unlocked(key, now)
            if entry is None:
                return max(0, limit)
            return max(0, limit - entry.count)

    @staticmethod
    def _host_key(host: str, port: str = "", protocol: str = "ssh") -> tuple[str, str, str, str]:
        return ("host", str(host).lower(), str(port or "").strip(), str(protocol or "").lower())

    @staticmethod
    def _hop_key(host: str, port: str = "", protocol: str = "ssh") -> tuple[str, str, str, str]:
        return ("hop", str(host).lower(), str(port or "").strip(), str(protocol or "").lower())

    @staticmethod
    def _user_key(user: str) -> tuple[str, str]:
        return ("user", str(user))

    def try_acquire_host(
        self,
        host: str,
        port: str = "",
        protocol: str = "ssh",
        *,
        limit: int | None = None,
    ) -> bool:
        """Consume 1 target-host authentication attempt if within budget."""
        eff_limit = self._default_max_host_attempts if limit is None else int(limit)
        return self.try_acquire(self._host_key(host, port, protocol), limit=eff_limit)

    def try_acquire_hop(
        self,
        host: str,
        port: str = "",
        protocol: str = "ssh",
        *,
        limit: int | None = None,
    ) -> bool:
        """Consume 1 jumphost authentication attempt if within budget."""
        eff_limit = self._default_max_hop_attempts if limit is None else int(limit)
        return self.try_acquire(self._hop_key(host, port, protocol), limit=eff_limit)

    def try_acquire_user(
        self,
        user: str,
        *,
        limit: int | None = None,
    ) -> bool:
        """Consume 1 global username authentication attempt if a global limit is active."""
        if not user:
            return True
        eff_limit = self._default_max_global_user_attempts if limit is None else limit
        if eff_limit is None:
            return True
        return self.try_acquire(self._user_key(user), limit=int(eff_limit))

    def remaining_host(
        self,
        host: str,
        port: str = "",
        protocol: str = "ssh",
        *,
        limit: int | None = None,
    ) -> int:
        """Return remaining target-host attempt quota."""
        eff_limit = self._default_max_host_attempts if limit is None else int(limit)
        return self.remaining(self._host_key(host, port, protocol), limit=eff_limit)

    def remaining_hop(
        self,
        host: str,
        port: str = "",
        protocol: str = "ssh",
        *,
        limit: int | None = None,
    ) -> int:
        """Return remaining jumphost attempt quota."""
        eff_limit = self._default_max_hop_attempts if limit is None else int(limit)
        return self.remaining(self._hop_key(host, port, protocol), limit=eff_limit)

    def remaining_user(
        self,
        user: str,
        *,
        limit: int | None = None,
    ) -> int | None:
        """Return remaining global username quota, or None if unlimited."""
        eff_limit = self._default_max_global_user_attempts if limit is None else limit
        if eff_limit is None:
            return None
        return self.remaining(self._user_key(user), limit=int(eff_limit))

    def is_blocked(self, key: Any) -> bool:
        """Return True if key currently has an active exhausted budget entry."""
        now = self._clock()
        with self._lock:
            entry = self._get_live_entry_unlocked(key, now)
            return entry is not None and entry.count >= entry.limit

    def entry_count(self) -> int:
        """Return total number of tracked entries (before TTL expiry)."""
        with self._lock:
            return len(self._unblocked) + len(self._blocked)

    def reset(self) -> None:
        """Clear all tracked entries."""
        with self._lock:
            self._unblocked.clear()
            self._blocked.clear()


def is_default_all_context_cfg(cfg_dict: Any) -> bool:
    """Return True when config uses the default unrestricted 'all' context."""
    if not isinstance(cfg_dict, dict):
        return True
    current_ctx = cfg_dict.get("current_context", "all")
    if current_ctx != "all":
        return False
    contexts = cfg_dict.get("contexts", {"all": [".*"]})
    if not isinstance(contexts, dict):
        return True
    return contexts.get("all", [".*"]) == [".*"]


def compile_active_context_patterns_with_status(
    cfg_dict: Any,
    *,
    strict: bool = False,
) -> tuple[list[re.Pattern[str]], bool]:
    """Compile active context regexes purely, returning (patterns, had_error)."""
    if is_default_all_context_cfg(cfg_dict):
        return ([re.compile(".*")], False)

    current_ctx = cfg_dict.get("current_context", "all")
    contexts = cfg_dict.get("contexts", {"all": [".*"]})
    raw_patterns = contexts.get(current_ctx, [".*"]) if isinstance(contexts, dict) else [".*"]
    flags = 0 if cfg_dict.get("case", False) else re.IGNORECASE

    if not isinstance(raw_patterns, list):
        if strict:
            raise ValueError("Context regexes must be a list")
        return ([], True)

    had_error = False
    if len(raw_patterns) > MAX_CONTEXT_REGEXES:
        if strict:
            raise ValueError(f"Context exceeds maximum of {MAX_CONTEXT_REGEXES} regexes")
        had_error = True
        raw_patterns = raw_patterns[:MAX_CONTEXT_REGEXES]

    patterns: list[re.Pattern[str]] = []
    for pat in raw_patterns:
        if not isinstance(pat, str) or not pat or len(pat) > MAX_CONTEXT_PATTERN_LEN:
            if strict:
                raise ValueError(
                    f"Context pattern must be a non-empty string up to {MAX_CONTEXT_PATTERN_LEN} chars"
                )
            had_error = True
            continue
        try:
            patterns.append(re.compile(pat, flags))
        except re.error as exc:
            if strict:
                raise ValueError(f"Invalid context regex {pat!r}: {exc}") from None
            had_error = True
    return (patterns, had_error)


def compile_active_context_patterns(
    cfg_dict: Any,
    *,
    strict: bool = False,
) -> list[re.Pattern[str]]:
    """Compile active context regexes purely respecting cfg_dict['case']."""
    patterns, _ = compile_active_context_patterns_with_status(cfg_dict, strict=strict)
    return patterns


def match_active_context_patterns(name: Any, patterns: Iterable[re.Pattern[str]]) -> bool:
    """Return True if non-empty string name matches at least one compiled context regex."""
    if not isinstance(name, str) or not name:
        return False
    return any(p.match(name) for p in patterns)


# ---------------------------------------------------------------------------
# SSH HOST_KEY_CHANGED Detection, Anti-Spoofing & Safe Recovery Helpers
# ---------------------------------------------------------------------------

_KNOWN_HOSTS_MUTATION_LOCK = threading.Lock()
_MAX_HOST_KEY_SCAN_CHARS = 65_536
_MAX_KNOWN_HOSTS_READ_BYTES = 4 * 1024 * 1024
_MAX_HOST_KEY_TARGET_LEN = 512

_SAFE_KNOWN_HOSTS_BASENAME_RE = re.compile(
    r"\A(?:known_hosts(?:2|[._-][A-Za-z0-9._-]+)?|[A-Za-z0-9][A-Za-z0-9._-]{0,127}[._-]known_hosts(?:2|[._-][A-Za-z0-9._-]+)?)\Z",
    re.ASCII,
)
_DEFAULT_SSH_DIR_KH_BASENAME_RE = re.compile(
    r"\Aknown_hosts(?:2|[._-][A-Za-z0-9._-]+)?\Z",
    re.ASCII,
)
_FORBIDDEN_KH_SUFFIXES: tuple[str, ...] = (
    ".yaml",
    ".yml",
    ".json",
    ".db",
    ".sqlite",
    ".sqlite3",
    ".py",
    ".pyc",
    ".pem",
    ".key",
    ".crt",
    ".lock",
    ".sh",
)
_SYSTEM_KNOWN_HOSTS_PATHS: frozenset[str] = frozenset(
    {
        "/etc/ssh/ssh_known_hosts",
        "/etc/ssh/ssh_known_hosts2",
    }
)
_HOST_KEY_CONTROL_CHAR_RE = re.compile(r"[\x00-\x1f\x7f-\x9f]")
_HOST_KEY_META_CHARS_RE = re.compile(r"""[\s'"`$;|&><\\*?,]""")
_BRACKETED_HOST_PORT_RE = re.compile(r"\A\[([^\[\]]+)\]:(\d{1,5})\Z", re.ASCII)
_SIMPLE_HOST_LABEL_RE = re.compile(
    r"\A[A-Za-z0-9](?:[A-Za-z0-9._-]{0,251}[A-Za-z0-9])?\Z",
    re.ASCII,
)
_SSH_O_FALLBACK_RE = re.compile(
    r"""(?:^|\s)-o\s*([A-Za-z][A-Za-z0-9]*)\s*(?:=|\s+)\s*([^\s"']+)"""
)
_SSH_O_SPEC_RE = re.compile(r"\A([A-Za-z][A-Za-z0-9]*)\s*(?:=|\s+)\s*(.+)\Z", re.DOTALL)

_HK_IND1_BANNER_RE = re.compile(r"REMOTE HOST IDENTIFICATION HAS CHANGED!", re.IGNORECASE)
_HK_IND2_OFFENDING_RE = re.compile(
    r"Offending (?:([A-Za-z0-9_-]+) )?key (?:for IP )?in ([^\n]+):(\d+)\s*(?=\n|\Z)",
    re.IGNORECASE,
)
_HK_IND3_CHANGED_RE = re.compile(
    r"(?:(?:the\s+)?[A-Za-z0-9_-]+\s+)?host key for ['\"]?([^'\"\s\n]+)['\"]? has changed",
    re.IGNORECASE,
)
_HK_HOST_KEY_DIFFERS_RE = re.compile(
    r"host key for '([^'\s\n]+)' differs",
    re.IGNORECASE,
)
_HK_IND4_KEYGEN_LINE_RE = re.compile(
    r"ssh-keygen\b[^\n]{1,600}?\s-R\s+\S+",
    re.IGNORECASE,
)
_HK_KEYGEN_CAND_RE = re.compile(r"ssh-keygen\b[^\n]{1,600}", re.IGNORECASE)
_HK_IND5_VERIF_FAILED_RE = re.compile(r"Host key verification failed\.", re.IGNORECASE)
_HK_SOLE_IND5_EXCLUSION_RE = re.compile(
    r"(?:"
    r"No [A-Za-z0-9_-]+ host key is known for [^\n]+ and you have requested strict checking"
    r"|REVOKED HOST KEY DETECTED"
    r"|Certificate invalid"
    r"|Key is not a certificate"
    r")",
    re.IGNORECASE,
)
_HK_FP_RE = re.compile(
    r"((?:SHA256:[A-Za-z0-9+/=]{16,88}|MD5:(?:[0-9a-fA-F]{2}:){15}[0-9a-fA-F]{2}))"
)
_HK_KEY_TYPE_SENT_RE = re.compile(
    r"The fingerprint for the ([A-Za-z0-9_-]+) key sent by the remote host",
    re.IGNORECASE,
)
_HK_KEY_TYPE_FP_RE = re.compile(
    r"([A-Za-z0-9_-]+) key fingerprint is ",
    re.IGNORECASE,
)
_HK_ADD_CORRECT_RE = re.compile(
    r"Add correct host key in ([^\n]+?) to get rid of this message\.",
    re.IGNORECASE,
)
_HK_PERM_DENIED_USER_HOST_RE = re.compile(
    r"(?:^|\n)[^\s@:\n]+@([A-Za-z0-9._:\[\]-]+): Permission denied"
)


@dataclass(frozen=True)
class HostKeyChangedInfo:
    """Structured metadata parsed from an OpenSSH host-key verification failure."""

    target: str
    known_hosts_path: str
    offending_line: int | None = None
    key_type: str = ""
    fingerprint: str = ""
    can_recover: bool = False
    configured_known_hosts: tuple[str, ...] = ()


def format_known_hosts_target(host: str, port: str | int | None = None) -> str:
    """Format (host, port) matching OpenSSH put_host_port() known_hosts representation."""
    if not isinstance(host, str):
        host = str(host) if host is not None else ""
    bare_host = host.strip()
    if bare_host.startswith("[") and bare_host.endswith("]"):
        bare_host = bare_host[1:-1].strip()
    if not bare_host:
        return ""
    if port in (None, "", 0, "0", 22, "22") or isinstance(port, bool):
        return bare_host
    try:
        port_int = int(str(port).strip())
    except (ValueError, TypeError):
        return bare_host
    if port_int == 22 or not (1 <= port_int <= 65535):
        return bare_host
    return f"[{bare_host}]:{port_int}"


def _iter_ssh_o_directives(raw_opts: Any) -> Iterator[tuple[str, str]]:
    """Yield (option_name_lower, option_value) pairs from OpenSSH -o flags."""
    if raw_opts is None:
        return
    text = str(raw_opts).strip()
    if not text:
        return
    try:
        tokens = shlex.split(text)
    except ValueError:
        for match in _SSH_O_FALLBACK_RE.finditer(text):
            yield match.group(1).lower(), match.group(2).strip()
        return

    n = len(tokens)
    i = 0
    while i < n:
        tok = tokens[i]
        spec: str | None = None
        if tok == "-o":
            if i + 1 < n:
                nxt = tokens[i + 1]
                if "=" in nxt or any(ch.isspace() for ch in nxt):
                    spec = nxt
                    i += 2
                elif i + 2 < n and not tokens[i + 2].startswith("-"):
                    spec = f"{nxt} {tokens[i + 2]}"
                    i += 3
                else:
                    spec = nxt
                    i += 2
            else:
                i += 1
        elif tok.startswith("-o") and len(tok) > 2:
            body = tok[2:]
            if "=" in body or any(ch.isspace() for ch in body):
                spec = body
                i += 1
            elif i + 1 < n and not tokens[i + 1].startswith("-"):
                spec = f"{body} {tokens[i + 1]}"
                i += 2
            else:
                spec = body
                i += 1
        else:
            i += 1
            continue

        if spec:
            m = _SSH_O_SPEC_RE.match(spec.strip())
            if m is not None:
                yield m.group(1).lower(), m.group(2).strip()


def _iter_node_and_hop_option_sources(
    options: Any = "",
    tags: Any = None,
    jumphost_hops: Sequence[Mapping[str, Any]] = (),
) -> Iterator[tuple[str, str | int | None]]:
    """Yield (raw_options_str, endpoint_port) for target node and each jumphost hop."""
    if options:
        yield str(options), None
    if isinstance(tags, Mapping):
        for k in ("mosh_ssh_options", "ssh_options"):
            val = tags.get(k)
            if val:
                yield str(val), None
    for hop in jumphost_hops or ():
        if not isinstance(hop, Mapping):
            continue
        hop_port = hop.get("port")
        hop_opts = hop.get("options")
        if hop_opts:
            yield str(hop_opts), hop_port
        hop_tags = hop.get("tags")
        if isinstance(hop_tags, Mapping):
            for k in ("mosh_ssh_options", "ssh_options"):
                val = hop_tags.get(k)
                if val:
                    yield str(val), hop_port


def extract_configured_known_hosts_paths(
    options: Any = "",
    tags: Any = None,
    jumphost_hops: Sequence[Mapping[str, Any]] = (),
) -> tuple[str, ...]:
    """Extract normalized UserKnownHostsFile paths from node, tags, and jumphost hops."""
    seen: set[str] = set()
    out: list[str] = []
    for raw_opts, _ep_port in _iter_node_and_hop_option_sources(options, tags, jumphost_hops):
        for key, val in _iter_ssh_o_directives(raw_opts):
            if key != "userknownhostsfile":
                continue
            try:
                parts = shlex.split(val)
            except ValueError:
                parts = val.split()
            for part in parts:
                cleaned = part.strip()
                if not cleaned or cleaned.lower() in ("/dev/null", "none"):
                    continue
                norm = os.path.abspath(os.path.expanduser(cleaned))
                if norm not in seen:
                    seen.add(norm)
                    out.append(norm)
    return tuple(out)


def extract_configured_host_key_aliases(
    options: Any = "",
    tags: Any = None,
    jumphost_hops: Sequence[Mapping[str, Any]] = (),
    *,
    node_port: str | int | None = None,
) -> tuple[tuple[str, str | int | None], ...]:
    """Extract (alias, port) pairs from HostKeyAlias directives on node and hops."""
    seen: set[tuple[str, str | int | None]] = set()
    out: list[tuple[str, str | int | None]] = []
    if options:
        for key, val in _iter_ssh_o_directives(options):
            if key == "hostkeyalias" and val:
                pair = (val, node_port)
                if pair not in seen:
                    seen.add(pair)
                    out.append(pair)
    if isinstance(tags, Mapping):
        for k in ("mosh_ssh_options", "ssh_options"):
            raw = tags.get(k)
            if not raw:
                continue
            for key, val in _iter_ssh_o_directives(raw):
                if key == "hostkeyalias" and val:
                    pair = (val, node_port)
                    if pair not in seen:
                        seen.add(pair)
                        out.append(pair)
    for hop in jumphost_hops or ():
        if not isinstance(hop, Mapping):
            continue
        hop_port = hop.get("port")
        hop_sources: list[Any] = []
        if hop.get("options"):
            hop_sources.append(hop.get("options"))
        hop_tags = hop.get("tags")
        if isinstance(hop_tags, Mapping):
            for k in ("mosh_ssh_options", "ssh_options"):
                if hop_tags.get(k):
                    hop_sources.append(hop_tags.get(k))
        for raw in hop_sources:
            for key, val in _iter_ssh_o_directives(raw):
                if key == "hostkeyalias" and val:
                    pair = (val, hop_port)
                    if pair not in seen:
                        seen.add(pair)
                        out.append(pair)
    return tuple(out)


def validate_host_key_target(target: str) -> str:
    """Validate an OpenSSH known_hosts target strictly against injection and option flags."""
    if not isinstance(target, str):
        raise TypeError("Host key target must be a string")
    if not (1 <= len(target) <= _MAX_HOST_KEY_TARGET_LEN):
        raise ValueError("Host key target length out of bounds")
    if target.startswith("-"):
        raise ValueError("Host key target must not start with '-'")
    if _HOST_KEY_CONTROL_CHAR_RE.search(target) or _HOST_KEY_META_CHARS_RE.search(target):
        raise ValueError("Host key target contains disallowed characters")

    if target.startswith("["):
        match = _BRACKETED_HOST_PORT_RE.fullmatch(target)
        if match is None:
            raise ValueError("Invalid bracketed host:port target")
        inner_host, port_str = match.group(1), match.group(2)
        port_num = int(port_str)
        if not (1 <= port_num <= 65535):
            raise ValueError("Host key target port out of range")
        try:
            ipaddress.ip_address(inner_host)
        except ValueError:
            if not _SIMPLE_HOST_LABEL_RE.fullmatch(inner_host):
                raise ValueError("Invalid hostname inside bracketed target") from None
        return target

    if ":" in target:
        try:
            ipaddress.IPv6Address(target)
        except ValueError:
            raise ValueError("Invalid IPv6 host key target") from None
        return target

    try:
        ipaddress.IPv4Address(target)
    except ValueError:
        if not _SIMPLE_HOST_LABEL_RE.fullmatch(target):
            raise ValueError("Invalid hostname key target") from None
    return target


def validate_known_hosts_path(
    path_str: str,
    *,
    configured_user_known_hosts: Sequence[str] = (),
    server_config_dir: str | None = None,
    caller_workspace_dir: str | None = None,
    enforce_workspace_confinement: bool = False,
    ssh_dir: str | None = None,
    require_exists: bool = True,
) -> str:
    """Validate a known_hosts file path fail-closed with basename, symlink, workspace, and FD checks."""
    if not isinstance(path_str, str):
        raise TypeError("known_hosts path must be a string")
    raw_stripped = path_str.strip()
    if not raw_stripped:
        raise ValueError("known_hosts path must not be empty")
    if _HOST_KEY_CONTROL_CHAR_RE.search(raw_stripped):
        raise ValueError("known_hosts path contains control characters")
    if raw_stripped.lower() in ("/dev/null", "none"):
        raise ValueError("Refusing non-persistent known_hosts path")

    expanded = os.path.expanduser(raw_stripped)
    abs_path = os.path.abspath(expanded)
    base = os.path.basename(abs_path)

    if abs_path in _SYSTEM_KNOWN_HOSTS_PATHS:
        raise ValueError("Refusing system-wide known_hosts file")

    if not _SAFE_KNOWN_HOSTS_BASENAME_RE.fullmatch(base) or base.lower().endswith(
        _FORBIDDEN_KH_SUFFIXES
    ):
        raise ValueError("Refusing non-known_hosts basename")

    parent_dir = os.path.dirname(abs_path)
    if os.path.islink(abs_path) or os.path.islink(parent_dir):
        raise ValueError("Refusing symlinked known_hosts path")

    real_parent = os.path.realpath(parent_dir)
    real_target = os.path.join(real_parent, base)
    if real_target in _SYSTEM_KNOWN_HOSTS_PATHS:
        raise ValueError("Refusing system-wide known_hosts file")
    if os.path.lexists(abs_path) and os.path.realpath(abs_path) != real_target:
        raise ValueError("Refusing symlinked known_hosts file")

    real_ws: str | None = None
    if isinstance(caller_workspace_dir, str) and caller_workspace_dir.strip():
        abs_ws = os.path.abspath(caller_workspace_dir.strip())
        if os.path.islink(abs_ws):
            if enforce_workspace_confinement:
                raise ValueError("Refusing symlinked caller workspace directory")
        else:
            real_ws = os.path.realpath(abs_ws)

    if enforce_workspace_confinement:
        if real_ws is None:
            raise ValueError("Caller workspace directory required for host key recovery")
        if not real_target.startswith(real_ws + os.sep):
            raise ValueError("known_hosts path is outside caller workspace")

    if isinstance(server_config_dir, str) and server_config_dir.strip():
        real_srv = os.path.realpath(os.path.abspath(server_config_dir.strip()))
        if (
            real_target == real_srv or real_target.startswith(real_srv + os.sep)
        ) and (real_ws is None or not real_target.startswith(real_ws + os.sep)):
            raise ValueError("known_hosts path is inside protected server directory")

    cfg_targets: set[str] = set()
    for cfg_p in configured_user_known_hosts or ():
        if not isinstance(cfg_p, str) or not cfg_p.strip():
            continue
        cp_abs = os.path.abspath(os.path.expanduser(cfg_p.strip()))
        cp_parent = os.path.dirname(cp_abs)
        if os.path.islink(cp_abs) or os.path.islink(cp_parent):
            continue
        cfg_targets.add(os.path.join(os.path.realpath(cp_parent), os.path.basename(cp_abs)))

    in_caller_ws = bool(
        real_ws is not None
        and real_target.startswith(real_ws + os.sep)
        and (real_parent in (real_ws, os.path.join(real_ws, ".ssh")) or real_target in cfg_targets)
    )

    in_default_ssh_dir = False
    if not enforce_workspace_confinement:
        exp_ssh_dir = os.path.abspath(
            os.path.expanduser(ssh_dir) if ssh_dir is not None else os.path.expanduser("~/.ssh")
        )
        if not os.path.islink(exp_ssh_dir):
            in_default_ssh_dir = bool(
                real_parent == os.path.realpath(exp_ssh_dir)
                and _DEFAULT_SSH_DIR_KH_BASENAME_RE.fullmatch(base)
            )

    if not (in_caller_ws or in_default_ssh_dir or (real_target in cfg_targets)):
        raise ValueError("known_hosts path is outside allowed SSH directories")

    if require_exists:
        open_flags = (
            os.O_RDONLY
            | getattr(os, "O_NOFOLLOW", 0)
            | getattr(os, "O_NONBLOCK", 0)
        )
        fd: int | None = None
        try:
            fd = os.open(real_target, open_flags)
            st = os.fstat(fd)
        except OSError:
            raise ValueError("known_hosts file is missing or inaccessible") from None
        finally:
            if fd is not None:
                with suppress(OSError):
                    os.close(fd)
        if not stat.S_ISREG(st.st_mode):
            raise ValueError("known_hosts path is not a regular file")
        if st.st_uid != os.getuid():
            raise ValueError("known_hosts file is not owned by the current user")

    return real_target


def _canonicalize_target_host_port(target_str: str) -> tuple[str, int, bool] | None:
    """Return (canonical_host, port, is_ip) for a valid known_hosts target, or None."""
    try:
        valid = validate_host_key_target(target_str)
    except (ValueError, TypeError):
        return None
    if valid.startswith("["):
        match = _BRACKETED_HOST_PORT_RE.fullmatch(valid)
        if match is None:
            return None
        raw_host, eff_port = match.group(1), int(match.group(2))
    else:
        raw_host, eff_port = valid, 22
    try:
        ip_obj = ipaddress.ip_address(raw_host)
        return ip_obj.compressed.lower(), eff_port, True
    except ValueError:
        return raw_host.rstrip(".").lower(), eff_port, False


def _read_known_hosts_line(valid_known_hosts_path: str, line_no: int) -> str | None:
    """Read 1-indexed line from a validated known_hosts file safely (<= 4 MiB)."""
    if line_no < 1:
        return None
    open_flags = (
        os.O_RDONLY
        | getattr(os, "O_NOFOLLOW", 0)
        | getattr(os, "O_NONBLOCK", 0)
    )
    fd: int | None = None
    try:
        fd = os.open(valid_known_hosts_path, open_flags)
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode) or st.st_size > _MAX_KNOWN_HOSTS_READ_BYTES:
            return None
        total = 0
        with os.fdopen(fd, "rb", closefd=False) as fh:
            for cur_no, raw_line in enumerate(fh, start=1):
                total += len(raw_line)
                if total > _MAX_KNOWN_HOSTS_READ_BYTES:
                    return None
                if cur_no == line_no:
                    return raw_line.decode("utf-8", errors="replace").rstrip("\r\n")
        return None
    except OSError:
        return None
    finally:
        if fd is not None:
            with suppress(OSError):
                os.close(fd)


def _ssh_keygen_find_matches_line(target: str, valid_known_hosts_path: str, line_no: int) -> bool:
    """Return True iff ssh-keygen -F <target> -f <path> matches exact offending line_no."""
    ssh_keygen_bin = shutil.which("ssh-keygen")
    if not ssh_keygen_bin or line_no < 1:
        return False
    try:
        valid_target = validate_host_key_target(target)
    except (ValueError, TypeError):
        return False
    try:
        from .auth_token_store import scrub_child_environ

        proc = subprocess.run(
            [ssh_keygen_bin, "-F", valid_target, "-f", valid_known_hosts_path],
            shell=False,
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            timeout=2.0,
            check=False,
            env=scrub_child_environ(),
        )
    except (OSError, subprocess.SubprocessError):
        return False
    return bool(re.search(rf"\bfound:\s+line\s+{line_no}(?!\d)", proc.stdout or ""))


def _parse_unhashed_line_host_tokens(line_text: str) -> tuple[str, ...] | None:
    """Return comma-separated host tokens from an unhashed known_hosts line, or None."""
    stripped = line_text.lstrip()
    if not stripped or stripped.startswith(("#", "@cert-authority", "@revoked", "|1|")):
        return None
    first_col = stripped.split(None, 1)[0]
    return tuple(tok.strip() for tok in first_col.split(",") if tok.strip())


def verify_target_matches_connection_endpoints(
    target: str,
    *,
    node_host: str = "",
    node_port: str | int | None = "",
    node_options: Any = "",
    node_tags: Any = None,
    jumphost_hops: Sequence[Mapping[str, Any]] = (),
    valid_known_hosts_path: str | None = None,
    offending_line: int | None = None,
) -> bool:
    """Verify target matches configured node, jumphost, FQDN, or HostKeyAlias endpoints."""
    parsed_tgt = _canonicalize_target_host_port(target)
    if parsed_tgt is None:
        return False
    tgt_canon_host, tgt_port, tgt_is_ip = parsed_tgt

    expected_pairs: list[tuple[str, str | int | None]] = []
    if node_host:
        expected_pairs.append((str(node_host), node_port))
    if isinstance(node_tags, Mapping) and node_tags.get("fqdn"):
        expected_pairs.append((str(node_tags["fqdn"]), node_port))
    for hop in jumphost_hops or ():
        if not isinstance(hop, Mapping):
            continue
        hop_port = hop.get("port")
        if hop.get("host"):
            expected_pairs.append((str(hop["host"]), hop_port))
        if hop.get("resolved_fqdn"):
            expected_pairs.append((str(hop["resolved_fqdn"]), hop_port))
    for alias, ep_port in extract_configured_host_key_aliases(
        node_options, node_tags, jumphost_hops, node_port=node_port
    ):
        expected_pairs.append((alias, ep_port))
        expected_pairs.append((alias, 22))

    canon_expected: list[tuple[str, str, int, bool]] = []
    for ep_h, ep_p in expected_pairs:
        if not ep_h:
            continue
        ep_fmt = format_known_hosts_target(str(ep_h), ep_p)
        parsed_ep = _canonicalize_target_host_port(ep_fmt)
        if parsed_ep is None:
            continue
        ep_canon_h, ep_eff_p, ep_is_ip = parsed_ep
        if (ep_canon_h, ep_eff_p) == (tgt_canon_host, tgt_port):
            return True
        canon_expected.append((ep_fmt, ep_canon_h, ep_eff_p, ep_is_ip))

    if not tgt_is_ip:
        return False

    line_text: str | None = None
    unhashed_tokens: tuple[str, ...] | None = None
    unhashed_canon: set[tuple[str, int]] = set()
    if valid_known_hosts_path and offending_line is not None and offending_line >= 1:
        line_text = _read_known_hosts_line(valid_known_hosts_path, offending_line)
        if line_text is not None:
            unhashed_tokens = _parse_unhashed_line_host_tokens(line_text)
            if unhashed_tokens is not None:
                for tok in unhashed_tokens:
                    c_tok = _canonicalize_target_host_port(tok)
                    if c_tok is not None:
                        unhashed_canon.add((c_tok[0], c_tok[1]))

    seen_dns_hosts: set[str] = set()
    for ep_fmt, ep_canon_h, ep_eff_p, ep_is_ip in canon_expected:
        if ep_is_ip or ep_eff_p != tgt_port:
            continue
        # (a) Co-presence on offending_line
        if valid_known_hosts_path and offending_line is not None and offending_line >= 1:
            if unhashed_tokens is not None:
                if (tgt_canon_host, tgt_port) in unhashed_canon and (
                    ep_canon_h,
                    ep_eff_p,
                ) in unhashed_canon:
                    return True
            elif (
                line_text is not None
                and line_text.lstrip().startswith("|1|")
                and _ssh_keygen_find_matches_line(
                    ep_fmt, valid_known_hosts_path, offending_line
                )
                and _ssh_keygen_find_matches_line(
                    target, valid_known_hosts_path, offending_line
                )
            ):
                return True

        # (b) DNS resolution match (CheckHostIP yes)
        if ep_canon_h in seen_dns_hosts:
            continue
        seen_dns_hosts.add(ep_canon_h)
        try:
            addr_infos = socket.getaddrinfo(ep_canon_h, None, type=socket.SOCK_STREAM)
        except OSError:
            continue
        resolved_ips: set[str] = set()
        for info in addr_infos:
            sockaddr = info[4]
            if not sockaddr:
                continue
            try:
                resolved_ips.add(ipaddress.ip_address(sockaddr[0]).compressed.lower())
            except ValueError:
                continue
        if tgt_canon_host in resolved_ips:
            if (
                unhashed_tokens is not None
                and unhashed_canon
                and (ep_canon_h, ep_eff_p) not in unhashed_canon
                and (tgt_canon_host, tgt_port) not in unhashed_canon
            ):
                continue
            return True

    return False


def _parse_ssh_keygen_hint(text: str) -> tuple[str, str]:
    """Extract (known_hosts_path, target) from an ssh-keygen -R hint line if present."""
    for m in _HK_KEYGEN_CAND_RE.finditer(text):
        cmd_str = m.group(0).strip()
        try:
            tokens = shlex.split(cmd_str)
        except ValueError:
            tokens = cmd_str.split()
        hint_path = ""
        hint_target = ""
        i = 1
        while i < len(tokens):
            tok = tokens[i]
            if tok == "-f" and i + 1 < len(tokens):
                hint_path = tokens[i + 1].strip().strip("'\"")
                i += 2
            elif tok.startswith("-f") and len(tok) > 2:
                hint_path = tok[2:].strip().strip("'\"")
                i += 1
            elif tok == "-R" and i + 1 < len(tokens):
                hint_target = tokens[i + 1].strip().strip("'\"")
                i += 2
            elif tok.startswith("-R") and len(tok) > 2:
                hint_target = tok[2:].strip().strip("'\"")
                i += 1
            else:
                i += 1
        if hint_target:
            return hint_path, hint_target
    return "", ""


def parse_host_key_changed(
    raw_output: str | bytes,
    *,
    node_host: str = "",
    node_port: str | int | None = "",
    node_options: Any = "",
    node_tags: Any = None,
    jumphost_hops: Sequence[Mapping[str, Any]] = (),
    default_known_hosts_path: str | None = None,
    server_config_dir: str | None = None,
    caller_workspace_dir: str | None = None,
    enforce_workspace_confinement: bool = False,
    ssh_dir: str | None = None,
) -> HostKeyChangedInfo | None:
    """Parse OpenSSH host-key mismatch output into HostKeyChangedInfo with anti-spoofing checks."""
    if raw_output is None:
        return None
    if isinstance(raw_output, bytes):
        text = raw_output.decode("utf-8", errors="replace")
    else:
        text = str(raw_output)
    text = _ANSI_OSC_RE.sub("", text)
    text = _ANSI_CSI_RE.sub("", text)
    text = text.replace("\r\n", "\n").replace("\r", "\n")
    if len(text) > _MAX_HOST_KEY_SCAN_CHARS:
        text = text[:_MAX_HOST_KEY_SCAN_CHARS]

    m1 = _HK_IND1_BANNER_RE.search(text)
    offending_matches = list(_HK_IND2_OFFENDING_RE.finditer(text))
    m2 = bool(offending_matches)
    m3 = _HK_IND3_CHANGED_RE.search(text)
    m4 = _HK_IND4_KEYGEN_LINE_RE.search(text)
    m5 = _HK_IND5_VERIF_FAILED_RE.search(text)

    if not (m1 or m2 or m3 or m4 or m5):
        return None
    if m5 and not (m1 or m2 or m3 or m4) and _HK_SOLE_IND5_EXCLUSION_RE.search(text):
        return None

    chosen_off = None
    for off_m in offending_matches:
        if "for ip " not in off_m.group(0).lower():
            chosen_off = off_m
            break
    if chosen_off is None and offending_matches:
        chosen_off = offending_matches[0]

    key_type = ""
    reported_path = ""
    offending_line: int | None = None
    if chosen_off is not None:
        raw_kt = (chosen_off.group(1) or "").strip()
        if raw_kt and raw_kt.lower() != "for":
            key_type = raw_kt.upper()
        reported_path = chosen_off.group(2).strip().strip("'\"")
        try:
            parsed_ln = int(chosen_off.group(3))
            if parsed_ln >= 1:
                offending_line = parsed_ln
        except ValueError:
            offending_line = None

    if not key_type:
        m_kt = _HK_KEY_TYPE_SENT_RE.search(text) or _HK_KEY_TYPE_FP_RE.search(text)
        if m_kt is not None:
            key_type = m_kt.group(1).strip().upper()

    m_fp = _HK_FP_RE.search(text)
    fingerprint = m_fp.group(1) if m_fp is not None else ""

    hint_path, hint_target = _parse_ssh_keygen_hint(text)
    configured_paths = extract_configured_known_hosts_paths(
        node_options, node_tags, jumphost_hops
    )

    add_correct_match = _HK_ADD_CORRECT_RE.search(text)
    add_correct_path = (
        add_correct_match.group(1).strip().strip("'\"") if add_correct_match is not None else ""
    )

    if reported_path:
        raw_kh_path = reported_path
    elif hint_path:
        raw_kh_path = hint_path
    elif add_correct_path:
        raw_kh_path = add_correct_path
    elif configured_paths:
        raw_kh_path = configured_paths[0]
    elif default_known_hosts_path:
        raw_kh_path = default_known_hosts_path
    else:
        raw_kh_path = "~/.ssh/known_hosts"
    known_hosts_path = os.path.expanduser(raw_kh_path.strip().strip("'\""))

    valid_kh_path: str | None = None
    try:
        valid_kh_path = validate_known_hosts_path(
            known_hosts_path,
            configured_user_known_hosts=configured_paths,
            server_config_dir=server_config_dir,
            caller_workspace_dir=caller_workspace_dir,
            enforce_workspace_confinement=enforce_workspace_confinement,
            ssh_dir=ssh_dir,
            require_exists=True,
        )
    except (ValueError, TypeError):
        valid_kh_path = None

    line_is_special_marker = False
    offending_line_text: str | None = None
    if valid_kh_path is not None and offending_line is not None:
        offending_line_text = _read_known_hosts_line(valid_kh_path, offending_line)
        if offending_line_text is not None and offending_line_text.lstrip().startswith(
            ("@cert-authority", "@revoked")
        ):
            line_is_special_marker = True

    target = ""
    ambiguous_multihop = False

    # Priority 1: ssh-keygen -R <target>
    if hint_target:
        target = hint_target

    # Priority 2: host key for <target> has changed / differs
    if not target:
        m_diff = m3 or _HK_HOST_KEY_DIFFERS_RE.search(text)
        if m_diff is not None:
            target = m_diff.group(1).strip().strip("'\"")

    # Priority 3: unambiguous user@host: Permission denied
    if not target:
        m_pd = _HK_PERM_DENIED_USER_HOST_RE.search(text)
        if m_pd is not None:
            pd_host = m_pd.group(1).strip("[]").rstrip(".").lower()
            pd_candidates: list[tuple[str, str | int | None]] = [
                (str(h.get("host", "")), h.get("port", ""))
                for h in (jumphost_hops or ())
                if isinstance(h, Mapping) and h.get("host")
            ]
            if node_host:
                pd_candidates.append((str(node_host), node_port))
            distinct_matches: list[str] = []
            for ch_host, ch_port in pd_candidates:
                if ch_host.strip().strip("[]").rstrip(".").lower() == pd_host:
                    fmt = format_known_hosts_target(ch_host, ch_port)
                    if fmt and fmt not in distinct_matches:
                        distinct_matches.append(fmt)
            if len(distinct_matches) == 1:
                target = distinct_matches[0]

    # Priority 4: line-anchored disambiguation
    if (
        not target
        and offending_line is not None
        and valid_kh_path is not None
        and not line_is_special_marker
        and offending_line_text is not None
    ):
        cand_targets: list[str] = []
        for h in jumphost_hops or ():
            if isinstance(h, Mapping) and h.get("host"):
                fmt = format_known_hosts_target(str(h["host"]), h.get("port", ""))
                if fmt and fmt not in cand_targets:
                    cand_targets.append(fmt)
        if node_host:
            fmt_node = format_known_hosts_target(str(node_host), node_port)
            if fmt_node and fmt_node not in cand_targets:
                cand_targets.append(fmt_node)

        unhashed_tokens = _parse_unhashed_line_host_tokens(offending_line_text)
        if unhashed_tokens is not None:
            matched_cands: list[str] = []
            for cand in cand_targets:
                c_canon = _canonicalize_target_host_port(cand)
                if c_canon is None:
                    continue
                for tok in unhashed_tokens:
                    t_canon = _canonicalize_target_host_port(tok)
                    if t_canon is not None and (t_canon[0], t_canon[1]) == (
                        c_canon[0],
                        c_canon[1],
                    ):
                        if cand not in matched_cands:
                            matched_cands.append(cand)
                        break
            if len(matched_cands) == 1:
                target = matched_cands[0]
            elif not jumphost_hops and unhashed_tokens:
                try:
                    target = validate_host_key_target(unhashed_tokens[0])
                except (ValueError, TypeError):
                    target = ""
        elif offending_line_text.lstrip().startswith("|1|") and cand_targets:
            hashed_matches = [
                cand
                for cand in cand_targets
                if _ssh_keygen_find_matches_line(cand, valid_kh_path, offending_line)
            ]
            if len(hashed_matches) == 1:
                target = hashed_matches[0]

    # Priority 5: direct-node fallback & multi-hop fail-closed rule
    if not target:
        if not jumphost_hops and node_host:
            target = format_known_hosts_target(str(node_host), node_port)
        else:
            target = format_known_hosts_target(str(node_host), node_port) or "unknown"
            if jumphost_hops:
                ambiguous_multihop = True

    valid_target_ok = False
    if target:
        try:
            validate_host_key_target(target)
            valid_target_ok = True
        except (ValueError, TypeError):
            valid_target_ok = False

    can_recover = bool(
        not ambiguous_multihop
        and not line_is_special_marker
        and valid_kh_path is not None
        and valid_target_ok
        and verify_target_matches_connection_endpoints(
            target,
            node_host=node_host,
            node_port=node_port,
            node_options=node_options,
            node_tags=node_tags,
            jumphost_hops=jumphost_hops,
            valid_known_hosts_path=valid_kh_path,
            offending_line=offending_line,
        )
    )

    return HostKeyChangedInfo(
        target=target,
        known_hosts_path=known_hosts_path,
        offending_line=offending_line,
        key_type=key_type,
        fingerprint=fingerprint,
        can_recover=can_recover,
        configured_known_hosts=configured_paths,
    )


def remove_known_hosts_entry(
    target: str,
    known_hosts_path: str,
    *,
    configured_user_known_hosts: Sequence[str] = (),
    server_config_dir: str | None = None,
    caller_workspace_dir: str | None = None,
    enforce_workspace_confinement: bool = False,
    ssh_dir: str | None = None,
) -> tuple[bool, str]:
    """Safely remove a target entry via ssh-keygen -f <path> -R <target> (shell=False)."""
    with _KNOWN_HOSTS_MUTATION_LOCK:
        try:
            valid_target = validate_host_key_target(target)
            valid_path = validate_known_hosts_path(
                known_hosts_path,
                configured_user_known_hosts=configured_user_known_hosts,
                server_config_dir=server_config_dir,
                caller_workspace_dir=caller_workspace_dir,
                enforce_workspace_confinement=enforce_workspace_confinement,
                ssh_dir=ssh_dir,
                require_exists=True,
            )
        except (ValueError, TypeError) as exc:
            return False, sanitize_log_message(str(exc))

        ssh_keygen_bin = shutil.which("ssh-keygen")
        if not ssh_keygen_bin:
            return False, "ssh-keygen binary not found in PATH"

        try:
            from .auth_token_store import scrub_child_environ

            proc = subprocess.run(
                [ssh_keygen_bin, "-f", valid_path, "-R", valid_target],
                shell=False,
                stdin=subprocess.DEVNULL,
                capture_output=True,
                text=True,
                timeout=10.0,
                check=False,
                env=scrub_child_environ(),
            )
        except (OSError, subprocess.SubprocessError) as exc:
            return False, sanitize_log_message(str(exc))

        if proc.returncode == 0:
            return True, sanitize_log_message((proc.stdout or "").strip())
        detail = (proc.stderr or proc.stdout or "").strip() or (
            f"ssh-keygen exited with status {proc.returncode}"
        )
        return False, sanitize_log_message(detail)


def format_host_key_changed_error(
    info: HostKeyChangedInfo,
    *,
    redact_path: bool = False,
) -> str:
    """Format a user-facing sanitized [HOST_KEY_CHANGED] error message in English."""
    safe_target = sanitize_log_message(info.target or "unknown")
    if redact_path:
        return (
            f"[HOST_KEY_CHANGED] Remote SSH host key has changed for '{safe_target}' "
            "(recorded in <server known_hosts>). Verify the new host key fingerprint "
            "out-of-band and contact a server administrator (or configure a "
            "workspace-scoped UserKnownHostsFile) to update the host key."
        )
    safe_path = sanitize_log_message(info.known_hosts_path or "~/.ssh/known_hosts")
    loc = f"{safe_path}:{info.offending_line}" if info.offending_line else safe_path
    fp_part = ""
    if info.fingerprint:
        safe_fp = sanitize_log_message(info.fingerprint)
        safe_kt = sanitize_log_message(info.key_type)
        fp_part = (
            f" (new {safe_kt} fingerprint: {safe_fp})"
            if safe_kt
            else f" (new fingerprint: {safe_fp})"
        )
    remedy = (
        f"ssh-keygen -f {shlex.quote(info.known_hosts_path)} -R {shlex.quote(info.target)}"
        if info.target and info.known_hosts_path
        else ""
    )
    msg = (
        f"[HOST_KEY_CHANGED] Remote SSH host key has changed for '{safe_target}' "
        f"(recorded in {loc}){fp_part}. Verify the new host key fingerprint out-of-band "
        "before removing the old entry."
    )
    if remedy:
        msg += f" Remediation: {remedy}"
    return msg
