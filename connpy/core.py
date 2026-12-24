#!/usr/bin/env python3
import asyncio
import datetime
import fcntl
import io
import ipaddress
import logging
import os
import re
import shlex
import shutil
import sys
import threading
import time as _time_mod
from collections.abc import Iterable
from contextlib import contextmanager, suppress
from copy import deepcopy
from pathlib import Path
from time import sleep, time

import pexpect
from pexpect.spawnbase import SpawnBase as _PexpectSpawnBase

from . import printer
from . import utils as _utils
from .auth_token_store import _is_mock_obj
from .auth_utils import (
    DEFAULT_MAX_AUTH_PROMPTS,
    DEFAULT_MAX_HOP_HOST_ATTEMPTS,
    DEFAULT_MAX_TOTAL_AUTH_ATTEMPTS,
    MAX_AUTH_PROMPTS_CAP,
    MAX_AUTH_STREAM_BYTES,
    MAX_COMPOSE_VARIANTS,
    MAX_EOF_FALLBACK_ADVANCES,
    MAX_HOP_HOST_ATTEMPTS_CAP,
    MAX_PROFILE_DEPTH,
    MAX_TOTAL_AUTH_ATTEMPTS_CAP,
    MIN_AUTH_PROMPTS,
    MIN_HOP_HOST_ATTEMPTS,
    MIN_TOTAL_AUTH_ATTEMPTS,
    AuthAttemptTracker,
    AuthCandidate,
    HostKeyChangedInfo,
    RuntimeAuthCandidate,
    SanitizedAuthError,
    _resolve_profile_field,
    format_host_key_changed_error,
    has_insecure_hostkey_checking,
    host_exact_re,
    is_compose_expression,
    is_rsa_blob,
    normalize_prompt_line,
    parse_compose_expression,
    parse_host_key_changed,
    remove_known_hosts_entry,
    resolve_fallback_entries,
    sanitize_exception,
    sanitize_log_message,
    validate_strict_int_range,
)
from .exceptions import (
    AADOwnerMismatchError,
    KeybagIntegrityError,
    LegacyCiphertextRejectedError,
)
from .hooks import ClassHook, MethodHook
from .secret_store import (
    decode_legacy_rsa_bytes_literal,
    is_enc_v2_blob,
    wrap_scoped_secret,
)
from .tunnels import LocalStream

_UTC = datetime.timezone.utc  # noqa: UP017

_LOGGER = logging.getLogger(__name__)

DEFAULT_DIRECT_CONNECT_TIMEOUT = 10
DEFAULT_MOSH_CONNECT_TIMEOUT = 15
DEFAULT_ADAPTIVE_BASE_TIMEOUT = 15
DEFAULT_SSM_DIRECT_COST = 20
DEFAULT_SSM_HOP_COST = 25
DEFAULT_OTHER_HOP_COST = 10
DEFAULT_AUTH_TIMEOUT = 25
DEFAULT_MAX_PROGRESS_EXTENSIONS = 3
MAX_STAGE_TIMEOUT_CAP = 600
DEFAULT_MAX_TOTAL_CONNECT_SECONDS = 180
MAX_PRE_AUTH_BUFFER_BYTES = 65536
INTERACTIVE_FAST_POLL_SECONDS = 0.25
NON_MOSH_TUI_DRAIN_WINDOW_SECONDS = 0.03
MOSH_STRONG_TUI_SETTLE_POLLS = 2
MOSH_NON_TUI_QUIET_SETTLE_SECONDS = 2.5
SKIP_PROMPT_PREAUTH_QUIET_SECONDS = 1.5
SKIP_PROMPT_POSTAUTH_QUIET_SECONDS = 0.5

_ALT_SCREEN_ENTER_RE = re.compile(
    rb"\x1b\[\?(?:[0-9]{1,8};){0,16}(?:1049|1047|47)(?:;[0-9]{1,8}){0,16}h"
)
_SINGLE_ANSI_INIT_TOKEN_RE = re.compile(
    rb"\x1b\][^\x07\x1b]{0,256}(?:\x07|\x1b\\)"
    rb"|\x1b\[[0-?]{0,64}[ -/]{0,16}[@-~]"
    rb"|\x1b[ -/]{1,16}[0-~]"
    rb"|\x1b[0-Z\\^_\x60a-~]"
)
_PRE_TUI_AUTH_LINE_RE = re.compile(
    rb"(?i:(?:\b(?:password|passphrase|passcode|username|user[ \t]+name|login[ \t]+as|verification[ \t]+code|authenticator[ \t]+code|security[ \t]+code|one-time[ \t]+(?:password|code)|otp|mfa|2fa|totp)\b[^\r\n]{0,96}:|^[ \t]*(?:login|(?:enable[ \t]+)?secret)[ \t]*:|\byes/no\b|are[ \t]+you[ \t]+sure[ \t]+you[ \t]+want[ \t]+to[ \t]+continue))"
)
_SSH_LOCAL_PREAUTH_LINE_RE = re.compile(
    r"(?i)^\s*(?:warning:\s+permanently\s+added\b|@\s*warning:\s+|(?:ecdsa|ed25519|rsa|dsa)\s+key\s+fingerprint\b|debug[123]:)"
)
_SSH_HOST_KEY_CHANGED_EXPECT_PAT = (
    r"(?im:"
    r"REMOTE HOST IDENTIFICATION HAS CHANGED!"
    r"|Offending [^\r\n]{1,128}?\bkey\b[^\r\n]{0,64}?\bin [^\r\n]{1,512}?:\d+"
    r"|(?:(?:the\s+)?[A-Za-z0-9_-]+\s+)?host key for [^\r\n]{1,256}? has changed"
    r"|ssh-keygen[^\r\n]{1,600}?\s-R\s+[^\r\n]+"
    r"|Host key verification failed\."
    r")"
)
_SSH_HOST_KEY_CHANGED_STR_RE = re.compile(_SSH_HOST_KEY_CHANGED_EXPECT_PAT)
_SSH_PROXY_FLAGS_WITH_ARG: frozenset[str] = frozenset(
    {
        "-B",
        "-b",
        "-c",
        "-D",
        "-E",
        "-e",
        "-F",
        "-I",
        "-i",
        "-J",
        "-L",
        "-l",
        "-m",
        "-O",
        "-o",
        "-p",
        "-Q",
        "-R",
        "-S",
        "-W",
        "-w",
    }
)


def is_interactive_tty() -> bool:
    """Return True only when both stdin and stdout are attached to interactive TTYs."""
    try:
        return bool(
            sys.stdin is not None
            and sys.stdout is not None
            and callable(getattr(sys.stdin, "isatty", None))
            and callable(getattr(sys.stdout, "isatty", None))
            and sys.stdin.isatty()
            and sys.stdout.isatty()
        )
    except (OSError, ValueError, AttributeError, io.UnsupportedOperation):
        return False


def prompt_host_key_removal_confirmation(
    hk_info: HostKeyChangedInfo,
    *,
    is_remote: bool = False,
) -> bool:
    """Display a sanitized English host-key warning, flush typeahead, and prompt [y/N]."""
    if not is_interactive_tty():
        return False

    safe_target = sanitize_log_message(hk_info.target or "unknown")
    safe_path = sanitize_log_message(hk_info.known_hosts_path or "~/.ssh/known_hosts")
    loc = f"{safe_path} (line {hk_info.offending_line})" if hk_info.offending_line else safe_path
    scope_note = " on the remote server" if is_remote else ""

    printer.warning(
        f"REMOTE HOST IDENTIFICATION HAS CHANGED for '{safe_target}'{scope_note}."
    )
    printer.warning(f"Conflicting entry recorded in: {loc}")
    if hk_info.fingerprint:
        safe_fp = sanitize_log_message(hk_info.fingerprint)
        safe_kt = sanitize_log_message(hk_info.key_type)
        fp_label = f"{safe_kt} fingerprint" if safe_kt else "fingerprint"
        printer.warning(f"New host key {fp_label}: {safe_fp}")
    printer.warning(
        "This may indicate a host rebuild/key rotation or a man-in-the-middle attack. "
        "Verify the new fingerprint out-of-band before continuing."
    )

    prompt_text = (
        f"Remove old host key for '{safe_target}' from '{safe_path}' "
        "and retry connection? [y/N]: "
    )
    with suppress(Exception):
        import termios as _termios

        _termios.tcflush(sys.stdin.fileno(), _termios.TCIFLUSH)

    try:
        sys.stdout.write(prompt_text)
        sys.stdout.flush()
        answer = sys.stdin.readline()
    except (KeyboardInterrupt, EOFError, OSError):
        with suppress(OSError, ValueError):
            sys.stdout.write("\n")
            sys.stdout.flush()
        return False

    if not isinstance(answer, str) or answer == "":
        with suppress(OSError, ValueError):
            sys.stdout.write("\n")
            sys.stdout.flush()
        return False
    return answer.strip().lower() in ("y", "yes")
_MOSH_LOCAL_OVERLAY_RE = re.compile(
    r"(?is)\A(?:mosh\s*:|mosh\s+connecting\b|\[to\s+quit:\s*ctrl-\^)"
)
_MOSH_STRONG_TUI_MODE_RE = re.compile(
    rb"\x1b\[[0-9]+;[0-9]+r"
    rb"|\x1b\[\?(?:[0-9]{1,8};){0,8}(?:1|1000|1002|1003|1004|1006)(?:;[0-9]{1,8}){0,8}h"
    rb"|\x1b="
)
_MOSH_CUP_ROW_RE = re.compile(rb"\x1b\[([0-9]{1,5});[0-9]{0,5}[Hf]")
_MOSH_NO_INIT_FRAME_RE = re.compile(
    rb"\x1b\[(?:[0-9]{0,4};?[0-9]{0,4}[Hf]|[02]?J|\?25[lh]|[0-9]{0,4};?[0-9]{0,4}r)"
)
_MOSH_SCREEN_CLEAR_RE = re.compile(rb"\x1b\[(?:H|1;1H)?\x1b\[0?2J|\x1b\[0?2J")

_CONTROL_CHAR_RE = re.compile(r"[\x00-\x1f\x7f]")
_SSM_TARGET_RE = re.compile(
    r"\A(?:(?:i|mi)-[0-9a-f]{4,17}|arn:aws[a-z-]*:ssm:[a-z0-9-]+:\d{12}:[A-Za-z0-9._/-]{1,256})\Z",
    re.ASCII,
)
_SSM_TAG_RE = re.compile(r"\A[A-Za-z0-9._-]{1,128}\Z", re.ASCII)
_SSM_UNSAFE_OPTIONS_RE = re.compile(r'[;|&$`><"\'\\\x00-\x1f\x7f]')


def validate_strict_timeout_int(
    value,
    name: str,
    min_val: int = 1,
    max_val: int = MAX_STAGE_TIMEOUT_CAP,
) -> int:
    """Strictly validate that value is a plain int within [min_val, max_val]."""
    if type(value) is not int or value < min_val or value > max_val:
        raise ValueError(
            f"Invalid {name}: expected integer in [{min_val}, {max_val}], got {value!r}"
        )
    return value


def resolve_timeouts(
    protocol,
    tags,
    hop_chain_meta,
    timeout=None,
    connect_timeout=None,
    auth_timeout=None,
    *,
    _default_cmd_timeout=10,
    _default_max_total_seconds=None,
) -> tuple[int, int, int, int, int]:
    """Resolve effective connect, auth, command, extension, and total deadline budgets."""
    default_cmd = validate_strict_timeout_int(_default_cmd_timeout, "_default_cmd_timeout")
    tags_dict = tags if isinstance(tags, dict) else {}

    if timeout is not None:
        validate_strict_timeout_int(timeout, "timeout")
    if connect_timeout is not None:
        validate_strict_timeout_int(connect_timeout, "connect_timeout")
    if auth_timeout is not None:
        validate_strict_timeout_int(auth_timeout, "auth_timeout")

    tag_ct = tags_dict.get("connect_timeout")
    tag_at = tags_dict.get("auth_timeout")
    tag_cmd = tags_dict.get("command_timeout")
    if tag_ct is not None:
        validate_strict_timeout_int(tag_ct, "tags.connect_timeout")
    if tag_at is not None:
        validate_strict_timeout_int(tag_at, "tags.auth_timeout")
    if tag_cmd is not None:
        validate_strict_timeout_int(tag_cmd, "tags.command_timeout")

    hops = hop_chain_meta or []
    if hops:
        adaptive_ct = DEFAULT_ADAPTIVE_BASE_TIMEOUT
        for hop in hops:
            hop_proto = hop.get("protocol", "ssh") if isinstance(hop, dict) else str(hop)
            if hop_proto == "ssm":
                adaptive_ct += DEFAULT_SSM_HOP_COST
            else:
                adaptive_ct += DEFAULT_OTHER_HOP_COST
        if protocol == "mosh":
            adaptive_ct = max(adaptive_ct, DEFAULT_MOSH_CONNECT_TIMEOUT)
    elif protocol == "ssm":
        adaptive_ct = DEFAULT_SSM_DIRECT_COST
    elif protocol == "mosh":
        adaptive_ct = DEFAULT_MOSH_CONNECT_TIMEOUT
    else:
        adaptive_ct = DEFAULT_DIRECT_CONNECT_TIMEOUT

    adaptive_ct = min(adaptive_ct, MAX_STAGE_TIMEOUT_CAP)

    if timeout is not None:
        eff_cmd = timeout
    elif tag_cmd is not None:
        eff_cmd = tag_cmd
    else:
        eff_cmd = default_cmd

    if auth_timeout is not None:
        eff_at = auth_timeout
    elif timeout is not None:
        eff_at = timeout
    elif tag_at is not None:
        eff_at = tag_at
    else:
        eff_at = DEFAULT_AUTH_TIMEOUT

    if connect_timeout is not None:
        eff_ct = connect_timeout
    elif timeout is not None:
        eff_ct = max(timeout, DEFAULT_MOSH_CONNECT_TIMEOUT) if protocol == "mosh" else timeout
    elif tag_ct is not None:
        eff_ct = max(tag_ct, DEFAULT_MOSH_CONNECT_TIMEOUT) if protocol == "mosh" else tag_ct
    else:
        eff_ct = adaptive_ct

    tag_max_ext = tags_dict.get("max_progress_extensions")
    if tag_max_ext is not None:
        max_ext = validate_strict_timeout_int(
            tag_max_ext,
            "tags.max_progress_extensions",
            min_val=0,
            max_val=10,
        )
    else:
        max_ext = DEFAULT_MAX_PROGRESS_EXTENSIONS

    max_total = DEFAULT_MAX_TOTAL_CONNECT_SECONDS
    if _default_max_total_seconds is not None:
        ceiling = validate_strict_timeout_int(
            _default_max_total_seconds,
            "_default_max_total_seconds",
            min_val=1,
            max_val=MAX_STAGE_TIMEOUT_CAP,
        )
        max_total = min(max_total, ceiling)

    return eff_ct, eff_at, eff_cmd, max_ext, max_total


def compile_expects(expects_map):
    """Compile ASCII expect regex strings into bytes patterns with re.DOTALL."""
    def _compile_list(items):
        compiled = []
        for pat in items:
            if isinstance(pat, str):
                compiled.append(re.compile(pat.encode("ascii"), re.DOTALL))
            elif isinstance(pat, bytes):
                compiled.append(re.compile(pat, re.DOTALL))
            elif isinstance(pat, re.Pattern):
                if isinstance(pat.pattern, str):
                    compiled.append(
                        re.compile(
                            pat.pattern.encode("ascii"),
                            (pat.flags & ~re.UNICODE) | re.DOTALL,
                        )
                    )
                else:
                    compiled.append(pat)
            else:
                compiled.append(pat)
        return compiled

    if isinstance(expects_map, dict):
        return {proto: _compile_list(pats) for proto, pats in expects_map.items()}
    return _compile_list(expects_map)


def _extract_ssh_o_keys(tokens: list[str]) -> set[str]:
    """Return lowercased -o directive keys present in tokenized SSH options."""
    keys: set[str] = set()
    idx = 0
    while idx < len(tokens):
        tok = tokens[idx]
        if tok == "-o" and idx + 1 < len(tokens):
            spec = tokens[idx + 1]
            if "=" in spec:
                keys.add(spec.split("=", 1)[0].strip().lower())
            idx += 2
        elif tok.startswith("-o") and len(tok) > 2:
            spec = tok.removeprefix("-o")
            if "=" in spec:
                keys.add(spec.split("=", 1)[0].strip().lower())
            idx += 1
        else:
            idx += 1
    return keys


def _redact_known_secrets(text: str, secrets: list[str]) -> str:
    """Replace any non-trivial known secret strings with '***'."""
    if not text or not secrets:
        return text
    out = text
    unique_secrets = sorted(
        {s for s in secrets if isinstance(s, str) and len(s) >= 4},
        key=len,
        reverse=True,
    )
    for sec in unique_secrets:
        out = out.replace(sec, "***")
    return out


def _normalize_pty_dimensions(dimensions: object) -> tuple[int, int] | None:
    """Return validated (rows, cols) in 1..65535 or None."""
    if not isinstance(dimensions, tuple) or len(dimensions) != 2:
        return None
    rows, cols = dimensions
    if type(rows) is not int or type(cols) is not int:
        return None
    if not (1 <= rows <= 65535 and 1 <= cols <= 65535):
        return None
    return (rows, cols)


def _extract_adjacent_ansi_init_prefix(raw_prefix: bytes, max_scan_bytes: int = 1024) -> bytes:
    """Return contiguous terminal-init ANSI tokens immediately preceding raw_prefix end."""
    if not raw_prefix or max_scan_bytes <= 0:
        return b""
    window = raw_prefix[-max_scan_bytes:]
    n = len(window)
    pos = 0
    run_start: int | None = None
    while pos < n:
        m = _SINGLE_ANSI_INIT_TOKEN_RE.match(window, pos)
        if m is not None:
            if run_start is None:
                run_start = pos
            pos = m.end()
        else:
            run_start = None
            pos += 1
    return window[run_start:] if run_start is not None else b""


def _has_mosh_strong_tui_signals(cand_mosh: bytes, *, pty_rows: int = 24) -> bool:
    """Return True if cand_mosh carries remote TUI mode escapes or bottom status-bar CUP."""
    if not cand_mosh:
        return False
    if _MOSH_STRONG_TUI_MODE_RE.search(cand_mosh) is not None:
        return True
    bottom_threshold = max(15, pty_rows - 1)
    for m_cup in _MOSH_CUP_ROW_RE.finditer(cand_mosh):
        try:
            row_val = int(m_cup.group(1))
        except ValueError:
            continue
        if row_val >= bottom_threshold:
            return True
    return False


def _compute_alt_screen_active(raw: bytes, *, initial: bool = False) -> bool:
    """Return True if alternate screen mode is active at the end of raw."""
    active = bool(initial)
    if not raw:
        return active
    m_inc = _utils.TRAILING_INCOMPLETE_ALT_RE.search(raw)
    complete = raw[: m_inc.start()] if m_inc is not None else raw
    for match in _utils.ALT_SCREEN_CSI_RE.finditer(complete):
        if match.group(1) is None:
            active = False
        else:
            is_enter = match.group(2) == b"h"
            for param in match.group(1).split(b";"):
                if param in (b"47", b"1047", b"1049"):
                    active = is_enter
    return active


def _strip_outer_alt_screen_enter(raw: bytes) -> bytes:
    """Remove DECSET 47/1047/1049 params from alt-screen enter CSI sequences."""
    if not raw:
        return raw

    def _repl(match: re.Match[bytes]) -> bytes:
        seq = match.group(0)
        params = seq[3:-1].split(b";")
        kept = [p for p in params if p not in (b"47", b"1047", b"1049")]
        if not kept:
            return b""
        return b"\x1b[?" + b";".join(kept) + b"h"

    return _ALT_SCREEN_ENTER_RE.sub(_repl, raw)


def _redact_known_secrets_bytes(
    raw: bytes,
    secrets: Iterable[str],
    *,
    min_len: int = 4,
) -> bytes:
    """Replace UTF-8 encodings of known non-empty secrets with b'***'."""
    if not raw or not secrets:
        return raw
    out = raw
    unique_secrets = sorted(
        {s for s in secrets if isinstance(s, str) and len(s) >= min_len and s},
        key=len,
        reverse=True,
    )
    for sec in unique_secrets:
        sec_b = sec.encode("utf-8", errors="ignore")
        if sec_b:
            out = out.replace(sec_b, b"***")
    return out


def _get_pexpect_spawn_base():
    """Return active pexpect SpawnBase class, tolerating patched pexpect modules."""
    spawn_cls = getattr(pexpect, "SpawnBase", None)
    if isinstance(spawn_cls, type):
        return spawn_cls
    spawnbase_mod = getattr(pexpect, "spawnbase", None)
    spawn_cls = getattr(spawnbase_mod, "SpawnBase", None)
    if isinstance(spawn_cls, type):
        return spawn_cls
    return _PexpectSpawnBase


def _drain_post_alt_burst(
    child,
    *,
    budget_bytes: int,
    window_seconds: float = NON_MOSH_TUI_DRAIN_WINDOW_SECONDS,
) -> tuple[bytes, bool]:
    """Coalesce immediately available PTY bytes after alt-screen entry on real SpawnBase."""
    spawn_cls = _get_pexpect_spawn_base()
    if (
        _is_mock_obj(child)
        or not isinstance(spawn_cls, type)
        or not isinstance(child, spawn_cls)
        or budget_bytes <= 0
    ):
        return b"", False

    acc = bytearray()
    saw_eof = False
    deadline = _time_mod.monotonic() + max(0.0, float(window_seconds))
    extended_incomplete = False
    reads = 0
    while len(acc) < budget_bytes and reads < 64:
        reads += 1
        remaining = deadline - _time_mod.monotonic()
        if remaining <= 0:
            if not extended_incomplete and _utils.TRAILING_INCOMPLETE_ALT_RE.search(acc):
                extended_incomplete = True
                deadline = _time_mod.monotonic() + 0.015
                remaining = 0.015
            else:
                break
        slice_timeout = min(0.015, max(0.001, remaining))
        read_size = min(16384, budget_bytes - len(acc))
        try:
            chunk = child.read_nonblocking(size=read_size, timeout=slice_timeout)
        except pexpect.TIMEOUT:
            break
        except (pexpect.EOF, OSError):
            saw_eof = True
            break
        if not chunk:
            break
        chunk_b = chunk if isinstance(chunk, bytes) else str(chunk).encode("utf-8", errors="replace")
        acc.extend(chunk_b[: budget_bytes - len(acc)])
    return bytes(acc), saw_eof


def _build_sanitized_handoff_bytes(
    pre_bytes: bytes,
    post_bytes: bytes,
    *,
    protocol: str,
    secrets: list[str],
    auth_prompts_answered: bool,
    preserve_alt_screen: bool = True,
) -> bytes:
    """Build sanitized initial screen replay bytes with zero auth/password leakage."""
    combined = (pre_bytes or b"") + (post_bytes or b"")
    if not combined:
        return b""

    alt_matches = list(_ALT_SCREEN_ENTER_RE.finditer(combined))
    m_alt = alt_matches[-1] if alt_matches else None
    if m_alt is not None:
        if protocol == "mosh":
            payload = combined[m_alt.start() :]
            if not preserve_alt_screen:
                payload = _strip_outer_alt_screen_enter(payload)
        else:
            tui_body = combined[m_alt.start() :]
            if len(alt_matches) > 1:
                first_alt_start = alt_matches[0].start()
                raw_prefix = combined[:first_alt_start]
                between = combined[first_alt_start : m_alt.start()]
                exit_matches = [
                    m
                    for m in _utils.ALT_SCREEN_CSI_RE.finditer(between)
                    if m.group(1) is None
                    or (
                        m.group(2) == b"l"
                        and any(p in (b"47", b"1047", b"1049") for p in m.group(1).split(b";"))
                    )
                ]
                if exit_matches:
                    ansi_init_prefix = _extract_adjacent_ansi_init_prefix(
                        between[exit_matches[-1].end() :]
                    )
                else:
                    ansi_init_prefix = _extract_adjacent_ansi_init_prefix(raw_prefix)
            else:
                raw_prefix = combined[: m_alt.start()]
                ansi_init_prefix = _extract_adjacent_ansi_init_prefix(raw_prefix)

            if auth_prompts_answered:
                payload = ansi_init_prefix + tui_body
            else:
                if len(alt_matches) > 1:
                    text_prefix = raw_prefix
                    if not exit_matches:
                        text_end = max(0, len(raw_prefix) - len(ansi_init_prefix))
                        text_prefix = raw_prefix[:text_end]
                else:
                    text_end = max(0, len(raw_prefix) - len(ansi_init_prefix))
                    text_prefix = raw_prefix[:text_end]
                safe_prefix = b"".join(
                    ln
                    for ln in text_prefix.splitlines(keepends=True)
                    if not _PRE_TUI_AUTH_LINE_RE.search(ln)
                )
                payload = safe_prefix + ansi_init_prefix + tui_body
        return _redact_known_secrets_bytes(payload, secrets, min_len=4)

    if protocol == "mosh":
        m_clr = _MOSH_SCREEN_CLEAR_RE.search(combined)
        if m_clr is not None:
            init_prefix = _extract_adjacent_ansi_init_prefix(combined[: m_clr.start()])
            payload = init_prefix + combined[m_clr.start() :]
            return _redact_known_secrets_bytes(
                payload,
                secrets,
                min_len=1 if auth_prompts_answered else 4,
            )

    safe_lines = b"".join(
        ln
        for ln in combined.splitlines(keepends=True)
        if not _PRE_TUI_AUTH_LINE_RE.search(ln)
    )
    if auth_prompts_answered:
        safe_lines = safe_lines.lstrip(b"\r\n")
        return _redact_known_secrets_bytes(safe_lines, secrets, min_len=1)
    return _redact_known_secrets_bytes(safe_lines, secrets, min_len=4)

@contextmanager
def copilot_terminal_mode():
    import termios
    import tty

    fd = sys.stdin.fileno()
    try:
        old_settings = termios.tcgetattr(fd)
        
        # First we switch to absolute raw mode to disable ISIG, ICANON, ECHO, etc.
        tty.setraw(fd)
        
        # Then we re-enable OPOST so rich.Live renders correctly
        new_settings = termios.tcgetattr(fd)
        new_settings[1] = new_settings[1] | termios.OPOST
        termios.tcsetattr(fd, termios.TCSANOW, new_settings)
        
        yield
    finally:
        try:
            termios.tcsetattr(fd, termios.TCSANOW, old_settings)
        except Exception as exc:  # noqa: BLE001
            _LOGGER.debug("Failed to restore terminal attributes: %s", exc)

_ALLOWED_SSH_NOARG_FLAGS = frozenset({
    "-4", "-6", "-A", "-C", "-X", "-Y", "-a", "-q", "-t", "-v", "-vv", "-vvv", "-x",
})
_NON_TUNNEL_SSH_FLAGS = frozenset({
    "-A", "-X", "-Y", "-t", "-v", "-vv", "-vvv", "-x",
})
_ALLOWED_SSH_ARG_FLAGS = frozenset({
    "-c", "-i", "-m",
})
_ALLOWED_SSH_O_KEYS = frozenset({
    "addkeystoagent",
    "ciphers",
    "compression",
    "connectionattempts",
    "connecttimeout",
    "fingerprinthash",
    "forwardagent",
    "gssapiauthentication",
    "hostkeyalgorithms",
    "identitiesonly",
    "identityfile",
    "ipqos",
    "kbdinteractiveauthentication",
    "kexalgorithms",
    "loglevel",
    "macs",
    "numberofpasswordprompts",
    "preferredauthentications",
    "pubkeyacceptedalgorithms",
    "pubkeyacceptedkeytypes",
    "pubkeyauthentication",
    "serveralivecountmax",
    "serveraliveinterval",
    "stricthostkeychecking",
    "tcpkeepalive",
    "userknownhostsfile",
    "verifyhostkeydns",
})
_SAFE_SSH_PATH_RE = re.compile(r"^[A-Za-z0-9._/@:,+~= -]+$", re.ASCII)
_SAFE_SSH_O_VALUE_RE = re.compile(r"^[A-Za-z0-9._/@:,+~=-]+$", re.ASCII)
_LEGACY_SSH_UNSAFE_RE = re.compile(r'[\s\x00-\x1f\x7f;|&$`><"\']')

#functions and classes
def _trigger_local_mosh_repaint(child_fd: int | None, child_pid: int | None) -> None:
    """Best-effort SIGCONT to local mosh-client foreground pgrp to force screen repaint."""
    import signal as _signal

    sent = False
    if isinstance(child_fd, int) and child_fd >= 0:
        with suppress(OSError, ValueError, TypeError):
            fg_pgid = os.tcgetpgrp(child_fd)
            if fg_pgid > 0 and fg_pgid != os.getpgrp():
                os.killpg(fg_pgid, _signal.SIGCONT)
                sent = True
    if not sent and isinstance(child_pid, int) and child_pid > 0 and child_pid != os.getpid():
        with suppress(ProcessLookupError, PermissionError, OSError):
            os.kill(child_pid, _signal.SIGCONT)


@ClassHook
class node:
    ''' This class generates a node object. Containts all the information and methods to connect and interact with a device using ssh or telnet.

    ### Attributes:  

        - output (str): Output of the commands you ran with run or test 
                        method.  

        - result(bool): True if expected value is found after running 
                        the commands using test method.

        - status (int): 0 if the method run or test run successfully.
                        1 if connection failed.
                        2 if expect timeouts without prompt or EOF.

        '''
    
    def __init__(
        self,
        unique,
        host,
        options='',
        logs='',
        password='',
        port='',
        protocol='',
        user='',
        config='',
        tags='',
        jumphost='',
        allow_unsafe_options=None,
        fallback=None,
        disable_fallback_on_insecure_hostkey=None,
        unique_id='',
        incognito: bool = False,
    ):
        ''' 
            
        ### Parameters:  

            - unique (str): Unique name to assign to the node.

            - host   (str): IP address or hostname of the node.

        ### Optional Parameters:  

            - options  (str): Additional options to pass the ssh/telnet for
                              connection.  

            - logs     (str): Path/file for storing the logs. You can use 
                              ${unique},${host}, ${port}, ${user}, ${protocol} 
                              as variables.  

            - password (str): Encrypted or plaintext password.  

            - port     (str): Port to connect to node, default 22 for ssh and 23 
                              for telnet.  

            - protocol (str): Select ssh, mosh, telnet, kubectl, docker or ssm. Default is ssh.  

            - user     (str): Username to of the node.  

            - config   (obj): Pass the object created with class configfile with 
                              key for decryption and extra configuration if you 
                              are using connection manager.  

            - tags   (dict) : Tags useful for automation and personal porpuse
                              like "os", "prompt" and "screenleght_command"
                              
            - jumphost (str): Reference another node to be used as a jumphost

            - allow_unsafe_options (bool): Explicitly override safety restrictions.
        '''
        self.config = config
        self.unique_id = str(unique_id or "")
        self.incognito = bool(incognito)
        if config == '':
            self.idletime = 0
            self.key = None
        else:
            self.idletime = config.config["idletime"] if (hasattr(config, "config") and isinstance(config.config, dict) and "idletime" in config.config) else 0
            self.key = getattr(config, "key", None)
        if allow_unsafe_options is not None:
            self.allow_unsafe_options = bool(allow_unsafe_options)
        elif config != '' and config is not None and hasattr(config, "config") and isinstance(config.config, dict):
            self.allow_unsafe_options = bool(config.config.get("allow_unsafe_options", False))
        else:
            self.allow_unsafe_options = False
        self.unique = unique
        profiles_map = getattr(config, "profiles", {}) if (config != '' and config is not None) else {}
        node_scope = f"node:{self.unique_id}" if self.unique_id else ""
        attr = {"host": host, "logs": logs, "options":options, "port": port, "protocol": protocol, "user": user, "tags": tags, "jumphost": jumphost}
        for key, attr_val in attr.items():
            profile = re.search("^@(.*)", str(attr_val))
            if profile and config != '':
                try:
                    setattr(self, key, deepcopy(profiles_map[profile.group(1)][key]))
                except KeyError:
                    setattr(self, key, "")
            elif attr_val == '' and key == "protocol":
                try:
                    setattr(self, key, profiles_map["default"][key])
                except (KeyError, AttributeError):
                    setattr(self, key, "ssh")
            else:
                setattr(self, key, attr_val)
        self._orig_protocol = self.protocol

        def _wrap_node_pw_item(raw_it: object, scope: str) -> object:
            if not scope or not isinstance(raw_it, str) or raw_it == "":
                return raw_it
            ft = "compose" if is_compose_expression(raw_it) else "node.password"
            return wrap_scoped_secret(raw_it, owner_scope=scope, field_type=ft)

        def _resolve_profile_pw_with_scope(prof_name: str):
            try:
                res = _resolve_profile_field(profiles_map, prof_name, "password")
            except (KeyError, ValueError, TypeError):
                raw = profiles_map[prof_name].get("password", "")
                res = deepcopy(raw)
                prof_sc = f"profile:{prof_name}"
                if isinstance(res, list):
                    res = [_wrap_node_pw_item(x, prof_sc) for x in res]
                elif isinstance(res, str) and res != "":
                    res = _wrap_node_pw_item(res, prof_sc)
            return res

        if isinstance(password, list):
            self.password = []
            for item in password:
                if (
                    isinstance(item, str)
                    and not is_compose_expression(item)
                    and item.startswith("@")
                    and config != ''
                    and item[1:] in profiles_map
                ):
                    resolved_item = _resolve_profile_pw_with_scope(item[1:])
                    if isinstance(resolved_item, list):
                        self.password.extend(resolved_item)
                    else:
                        self.password.append(resolved_item)
                else:
                    self.password.append(_wrap_node_pw_item(item, node_scope))
        else:
            if (
                isinstance(password, str)
                and not is_compose_expression(password)
                and password.startswith("@")
                and config != ''
                and password[1:] in profiles_map
            ):
                resolved_pw = _resolve_profile_pw_with_scope(password[1:])
                self.password = resolved_pw if isinstance(resolved_pw, list) else [resolved_pw]
            else:
                self.password = [_wrap_node_pw_item(password, node_scope)]

        target_passwords_snapshot = list(self.password)

        raw_fallback = fallback
        fb_from_extracted_tags = False
        if raw_fallback in (None, "", []) and isinstance(self.tags, dict):
            if "_fallback" in self.tags:
                raw_fallback = self.tags.pop("_fallback", None)
                fb_from_extracted_tags = True
            elif "fallback" in self.tags:
                raw_fallback = self.tags.get("fallback")

        if raw_fallback not in (None, "", []):
            if not fb_from_extracted_tags and node_scope:
                wrap_fb_fn = getattr(config, "_wrap_fallback_provenance_unlocked", None)
                if callable(wrap_fb_fn):
                    raw_fallback = wrap_fb_fn(deepcopy(raw_fallback), owner_scope=node_scope)
                elif isinstance(raw_fallback, str) and not (
                    raw_fallback.strip().startswith("@") and not is_compose_expression(raw_fallback)
                ):
                    raw_fallback = wrap_scoped_secret(
                        raw_fallback,
                        owner_scope=node_scope,
                        field_type=("compose" if is_compose_expression(raw_fallback) else "node.fallback"),
                    )
            resolved_fb_entries = resolve_fallback_entries(raw_fallback, profiles_map)
        else:
            resolved_fb_entries = []

        candidates: list[AuthCandidate] = []
        primary_specs = tuple(
            p for p in target_passwords_snapshot if isinstance(p, str) and p != ""
        )
        if primary_specs:
            candidates.append(
                AuthCandidate(
                    user=str(self.user or ""),
                    password_spec=primary_specs if len(primary_specs) > 1 else primary_specs[0],
                    is_fallback=False,
                    label="primary",
                )
            )
        elif self.user:
            candidates.append(
                AuthCandidate(
                    user=str(self.user or ""),
                    password_spec="",
                    is_fallback=False,
                    label="primary",
                )
            )

        for fb_idx, entry in enumerate(resolved_fb_entries, start=1):
            fb_user = str(entry.get("user") or self.user or "")
            fb_pw = entry.get("password", "")
            if isinstance(fb_pw, list):
                pw_spec: str | tuple[str, ...] = tuple(
                    x if isinstance(x, str) else str(x) for x in fb_pw if x != ""
                )
            else:
                pw_spec = fb_pw if isinstance(fb_pw, str) else str(fb_pw or "")
            candidates.append(
                AuthCandidate(
                    user=fb_user,
                    password_spec=pw_spec,
                    is_fallback=True,
                    label=f"fallback#{fb_idx}",
                )
            )
        self._auth_candidates: tuple[AuthCandidate, ...] = tuple(candidates)

        if disable_fallback_on_insecure_hostkey is not None:
            self.disable_fallback_on_insecure_hostkey = bool(disable_fallback_on_insecure_hostkey)
        elif isinstance(self.tags, dict) and "disable_fallback_on_insecure_hostkey" in self.tags:
            self.disable_fallback_on_insecure_hostkey = bool(
                self.tags["disable_fallback_on_insecure_hostkey"]
            )
        elif (
            config != ''
            and config is not None
            and hasattr(config, "config")
            and isinstance(config.config, dict)
        ):
            self.disable_fallback_on_insecure_hostkey = bool(
                config.config.get("disable_fallback_on_insecure_hostkey", False)
            )
        else:
            self.disable_fallback_on_insecure_hostkey = False

        self._jumphost_name = self.jumphost if (self.jumphost != "" and config != '') else ""
        self._hop_chain_meta = []
        self._jumphost_hops: tuple[dict, ...] = ()
        if self.jumphost != "" and config != '':
            chain_res = self._build_jumphost_chain(self.jumphost, config, include_meta=True)
            if len(chain_res) == 3:
                raw_cmd, jh_passwords, self._hop_chain_meta = chain_res
            else:
                raw_cmd, jh_passwords = chain_res
                self._hop_chain_meta = []
            self._jumphost_hops = tuple(self._collect_jumphost_hops(self._jumphost_name, config))
            if jh_passwords:
                self.password = jh_passwords + self.password
            if raw_cmd:
                escaped = raw_cmd.replace('\\', '\\\\').replace('"', '\\"')
                self.jumphost = f'-o ProxyCommand="{escaped}"'
            else:
                self.jumphost = ""

        self.last_fallback_used = False
        self.duration_ms: int = 0
        self.confirmations_sent: int = 0
        self.interactive_error: str = ""
        self.output = ""
        self.status = 1
        self.result = {}
        self.cmd_byte_positions = [(0, None)]

    def _collect_jumphost_hops(self, jumphost_name, config, visited=None, depth=0):
        """Collect structured hop metadata in SSH ProxyCommand prompt order."""
        if depth >= 5:
            return []
        if visited is None:
            visited = []
        if jumphost_name in visited:
            return []
        visited = [*visited, jumphost_name]
        try:
            jh = config.getitem(jumphost_name)
        except Exception:  # noqa: BLE001
            return []
        jh = self._resolve_jumphost_data(deepcopy(jh), config)
        hops = []
        if jh.get("jumphost", "") != "":
            hops.extend(
                self._collect_jumphost_hops(
                    jh["jumphost"],
                    config,
                    visited,
                    depth + 1,
                )
            )
        jh_tags = jh.get("tags")
        resolved_fqdn = ""
        if isinstance(jh_tags, dict) and jh_tags.get("fqdn"):
            resolved_fqdn = str(jh_tags["fqdn"])
        hops.append(
            {
                "name": jumphost_name,
                "host": str(jh.get("host", "") or ""),
                "port": str(jh.get("port", "") or ""),
                "protocol": str(jh.get("protocol", "ssh") or "ssh"),
                "user": str(jh.get("user", "") or ""),
                "options": str(jh.get("options", "") or ""),
                "tags": deepcopy(jh_tags) if isinstance(jh_tags, dict) else jh_tags,
                "resolved_fqdn": resolved_fqdn,
                "passwords": tuple(p for p in (jh.get("password") or []) if p != ""),
            }
        )
        return hops

    @staticmethod
    def _parse_proxy_jump_hops(spec: str) -> list[dict]:
        hops: list[dict] = []
        for raw_entry in str(spec or "").split(","):
            entry = raw_entry.strip()
            if not entry or entry.lower() == "none":
                continue
            dest = entry.rsplit("@", 1)[-1].strip()
            host_val = dest
            port_val = ""
            if dest.startswith("["):
                m_br = re.match(r"\A\[([^\[\]]+)\](?::(\d{1,5}))?\Z", dest)
                if m_br:
                    host_val = m_br.group(1)
                    port_val = m_br.group(2) or ""
            elif dest.count(":") == 1:
                host_part, port_part = dest.rsplit(":", 1)
                if port_part.isdigit():
                    host_val = host_part
                    port_val = port_part
            if host_val and "%" not in host_val:
                hops.append(
                    {
                        "name": host_val,
                        "host": host_val,
                        "port": port_val,
                        "protocol": "ssh",
                        "options": "",
                    }
                )
        return hops

    @staticmethod
    def _parse_proxy_command_hops(cmd_str: str) -> list[dict]:
        hops: list[dict] = []
        try:
            tokens = shlex.split(str(cmd_str or ""))
        except ValueError:
            tokens = str(cmd_str or "").split()
        n = len(tokens)
        i = 0
        while i < n:
            base = os.path.basename(tokens[i]).lower()
            if base != "ssh":
                i += 1
                continue
            i += 1
            port_val = ""
            while i < n:
                tok = tokens[i]
                if tok == "--":
                    i += 1
                    break
                if tok == "-p" and i + 1 < n:
                    port_val = tokens[i + 1].strip()
                    i += 2
                    continue
                if tok.startswith("-p") and len(tok) > 2 and tok[2:].isdigit():
                    port_val = tok[2:]
                    i += 1
                    continue
                if tok in _SSH_PROXY_FLAGS_WITH_ARG:
                    i += 2
                    continue
                if tok.startswith("-") and len(tok) > 1:
                    i += 1
                    continue
                dest = tok.rsplit("@", 1)[-1].strip()
                if dest and "%" not in dest:
                    host_val = dest
                    if host_val.startswith("[") and host_val.endswith("]"):
                        host_val = host_val[1:-1]
                    if host_val:
                        hops.append(
                            {
                                "name": host_val,
                                "host": host_val,
                                "port": port_val,
                                "protocol": "ssh",
                                "options": "",
                            }
                        )
                i += 1
                break
        return hops

    def _resolve_effective_jumphost_hops(self) -> tuple[dict, ...]:
        """Resolve jumphost hop metadata from config or raw -J/ProxyJump/ProxyCommand options."""
        existing = tuple(getattr(self, "_jumphost_hops", ()) or ())
        if existing:
            return existing

        jh_name = str(getattr(self, "_jumphost_name", "") or "")
        raw_jh = str(getattr(self, "jumphost", "") or "")
        ref = jh_name or (raw_jh if raw_jh and not raw_jh.lstrip().startswith("-o") else "")
        if ref and getattr(self, "config", "") not in ("", None):
            hops = tuple(self._collect_jumphost_hops(ref, self.config))
            self._jumphost_hops = hops
            return hops

        from .auth_utils import _iter_ssh_o_directives

        sources: list[str] = []
        if raw_jh and raw_jh.lstrip().startswith("-o"):
            sources.append(raw_jh)
        raw_opts = str(getattr(self, "options", "") or "")
        if raw_opts:
            sources.append(raw_opts)
        tags_dict = getattr(self, "tags", None)
        if isinstance(tags_dict, dict):
            for k in ("mosh_ssh_options", "ssh_options"):
                v = tags_dict.get(k)
                if v:
                    sources.append(str(v))

        collected: list[dict] = []
        seen: set[tuple[str, str]] = set()

        def _add_hop(h_dict: dict) -> None:
            key = (str(h_dict.get("host") or ""), str(h_dict.get("port") or ""))
            if key[0] and key not in seen:
                seen.add(key)
                collected.append(h_dict)

        for src in sources:
            try:
                toks = shlex.split(src)
            except ValueError:
                toks = src.split()
            j = 0
            while j < len(toks):
                tok = toks[j]
                if tok == "-J" and j + 1 < len(toks):
                    for h in self._parse_proxy_jump_hops(toks[j + 1]):
                        _add_hop(h)
                    j += 2
                elif tok.startswith("-J") and len(tok) > 2:
                    for h in self._parse_proxy_jump_hops(tok[2:]):
                        _add_hop(h)
                    j += 1
                else:
                    j += 1
            for opt_k, opt_v in _iter_ssh_o_directives(src):
                if opt_k == "proxyjump":
                    for h in self._parse_proxy_jump_hops(opt_v):
                        _add_hop(h)
                elif opt_k == "proxycommand":
                    for h in self._parse_proxy_command_hops(opt_v):
                        _add_hop(h)

        return tuple(collected)

    @staticmethod
    def _resolve_jumphost_data(jh_dict, config):
        '''Resolve @profile references and normalize passwords in a jumphost dict.'''
        profiles_map = getattr(config, "profiles", {}) if config else {}
        jh_uid = str(jh_dict.get("unique_id") or "")
        jh_scope = f"node:{jh_uid}" if jh_uid else ""
        for key, jh_val in list(jh_dict.items()):
            if key in ("password", "unique_id"):
                continue
            profile = re.search("^@(.*)", str(jh_val))
            if profile:
                try:
                    jh_dict[key] = deepcopy(profiles_map[profile.group(1)][key])
                except KeyError:
                    jh_dict[key] = ""
            elif jh_val == '' and key == "protocol":
                try:
                    jh_dict[key] = profiles_map["default"][key]
                except KeyError:
                    jh_dict[key] = "ssh"

        def _wrap_jh_pw(item: object, scope: str) -> object:
            if not scope or not isinstance(item, str) or item == "":
                return item
            ft = "compose" if is_compose_expression(item) else "node.password"
            return wrap_scoped_secret(item, owner_scope=scope, field_type=ft)

        def _resolve_prof_pw(prof_name: str):
            try:
                res = _resolve_profile_field(profiles_map, prof_name, "password")
            except (KeyError, ValueError, TypeError):
                res = deepcopy(profiles_map[prof_name].get("password", ""))
                prof_sc = f"profile:{prof_name}"
                if isinstance(res, list):
                    res = [_wrap_jh_pw(x, prof_sc) for x in res]
                elif isinstance(res, str) and res != "":
                    res = _wrap_jh_pw(res, prof_sc)
            return res

        raw_pw = jh_dict.get("password", "")
        if isinstance(raw_pw, list):
            resolved = []
            for p in raw_pw:
                if (
                    isinstance(p, str)
                    and not is_compose_expression(p)
                    and p.startswith("@")
                    and p[1:] in profiles_map
                ):
                    sub = _resolve_prof_pw(p[1:])
                    if isinstance(sub, list):
                        resolved.extend(sub)
                    else:
                        resolved.append(sub)
                else:
                    resolved.append(_wrap_jh_pw(p, jh_scope))
            jh_dict["password"] = resolved
        else:
            if (
                isinstance(raw_pw, str)
                and not is_compose_expression(raw_pw)
                and raw_pw.startswith("@")
                and raw_pw[1:] in profiles_map
            ):
                res = _resolve_prof_pw(raw_pw[1:])
                jh_dict["password"] = res if isinstance(res, list) else [res]
            else:
                jh_dict["password"] = [_wrap_jh_pw(raw_pw, jh_scope)]
        return jh_dict

    def _is_unsafe_allowed(self) -> bool:
        if getattr(self, "allow_unsafe_options", False):
            return True
        if hasattr(self, "config") and self.config and hasattr(self.config, "config") and isinstance(self.config.config, dict):
            return bool(self.config.config.get("allow_unsafe_options", False))
        return False

    def _validate_base_fields(self, check_port=True):
        """Sanitize host, user, and port against argument injection and shell metacharacters."""
        host_s = str(self.host) if self.host is not None else ""
        if not host_s:
            raise ValueError("Host cannot be empty")
        if host_s.startswith("-"):
            raise ValueError(f"Host cannot start with '-': '{self.host}'")
        host_bare = (
            host_s[1:-1]
            if (host_s.startswith("[") and host_s.endswith("]"))
            else host_s
        )
        if not host_bare or host_bare.startswith("-"):
            raise ValueError(f"Invalid characters in host: '{self.host}'")
        if _LEGACY_SSH_UNSAFE_RE.search(host_bare):
            raise ValueError(f"Invalid characters in host: '{self.host}'")

        user_s = str(self.user) if self.user is not None else ""
        if user_s:
            if user_s.startswith("-"):
                raise ValueError(f"User cannot start with '-': '{self.user}'")
            if _LEGACY_SSH_UNSAFE_RE.search(user_s):
                raise ValueError(f"Invalid characters in user: '{self.user}'")

        if check_port and self.port != "" and self.port is not None:
            if isinstance(self.port, (bool, float)):
                raise ValueError(f"Invalid TCP SSH port '{self.port}'")
            port_s = str(self.port).strip()
            if port_s and (
                not port_s.isascii()
                or not re.fullmatch(r"[0-9]+", port_s, re.ASCII)
                or not (1 <= int(port_s) <= 65535)
            ):
                raise ValueError(f"Invalid TCP SSH port '{self.port}'")

    def _validate_options_and_safety(self):
        """Validate options string for unbalanced quotes and dangerous control characters."""
        if not self.options:
            return
        opts_str = str(self.options).strip()
        if not opts_str:
            return
        if not self._is_unsafe_allowed():
            if any(c in opts_str for c in ("\n", "\r", "\x00")):
                raise ValueError("Options cannot contain newlines or null bytes")
            try:
                shlex.split(opts_str)
            except ValueError as e:
                raise ValueError(f"Invalid options: unbalanced quotes ({e})") from e

    def _validate_ssh_options(self):
        """Sanitize SSH options against local command execution directives."""
        self._validate_options_and_safety()
        if not self.options:
            return
        opts_str = str(self.options).strip()
        if not opts_str:
            return
        if not self._is_unsafe_allowed():
            dangerous_directives = ("ProxyCommand", "LocalCommand", "PermitLocalCommand", "KnownHostsCommand")
            pattern = r'(?:' + '|'.join(dangerous_directives) + r')'
            match = re.search(pattern, opts_str, re.IGNORECASE)
            if match:
                raise ValueError(f"Disallowed SSH directive in options: '{match.group(0)}'")

    @staticmethod
    def _validate_legacy_ssh_hop_fields(host, user, port):
        """Minimal injection guard for legacy SSH jumphost fields (preserves DOMAIN\\user, %scope, etc.)."""
        host_s = str(host) if host is not None else ""
        if host_s.startswith("-"):
            raise ValueError("Host cannot start with '-'")
        if not host_s or _LEGACY_SSH_UNSAFE_RE.search(host_s):
            raise ValueError(f"Invalid characters in host: '{host}'")
        host_bare = (
            host_s[1:-1]
            if (host_s.startswith("[") and host_s.endswith("]"))
            else host_s
        )
        if not host_bare or host_bare.startswith("-"):
            raise ValueError(f"Invalid characters in host: '{host}'")

        user_s = str(user) if user is not None else ""
        if user_s.startswith("-"):
            raise ValueError("User cannot start with '-'")
        if user_s and _LEGACY_SSH_UNSAFE_RE.search(user_s):
            raise ValueError(f"Invalid characters in user: '{user}'")

        port_out = ""
        if port != "" and port is not None:
            if isinstance(port, (bool, float)):
                raise ValueError(f"Invalid TCP SSH port '{port}'")
            port_s = str(port).strip()
            if port_s:
                if (
                    not port_s.isascii()
                    or not re.fullmatch(r"[0-9]+", port_s, re.ASCII)
                    or not (1 <= int(port_s) <= 65535)
                ):
                    raise ValueError(f"Invalid TCP SSH port '{port}'")
                port_out = port_s

        return host_bare, port_out

    @staticmethod
    def _validate_mosh_ssh_fields(
        host,
        user,
        port,
        tags,
        *,
        strip_non_tunnel_flags=False,
        allow_reverse_tunnel_port=None,
    ):
        """Validate host, user, TCP SSH port, and mosh_ssh_options for Mosh SSH backend.

        Accepts IPv4, hostnames, and bare or bracketed IPv6 literals (including
        IPv4-mapped IPv6 like ::ffff:1.2.3.4, without scope-id '%').
        Returns:
            tuple[str, str, str]: (host_bare_str, validated_port_str, validated_ssh_opts_str)
        """
        host_s = str(host) if host is not None else ""
        if host_s.startswith("-"):
            raise ValueError("Host cannot start with '-'")
        if not host_s:
            raise ValueError(f"Invalid characters in host: '{host}'")

        if (host_s.startswith("[") and host_s.endswith("]")) or ":" in host_s:
            inner = host_s[1:-1] if (host_s.startswith("[") and host_s.endswith("]")) else host_s
            if "%" in inner or not re.fullmatch(r"[0-9A-Fa-f:.]+", inner, re.ASCII):
                raise ValueError(f"Invalid characters in host: '{host}'")
            try:
                ipaddress.IPv6Address(inner)
            except ValueError as exc:
                raise ValueError(f"Invalid characters in host: '{host}'") from exc
            host_bare = inner
        else:
            if not re.fullmatch(r"[A-Za-z0-9._-]+", host_s, re.ASCII):
                raise ValueError(f"Invalid characters in host: '{host}'")
            host_bare = host_s

        user_s = str(user) if user is not None else ""
        if user_s.startswith("-"):
            raise ValueError("User cannot start with '-'")
        if user_s and not re.fullmatch(
            r"[A-Za-z0-9._-]+(?:@[A-Za-z0-9._-]+)?", user_s, re.ASCII
        ):
            raise ValueError(f"Invalid characters in user: '{user}'")

        port_out = ""
        if port != "" and port is not None:
            if isinstance(port, (bool, float)):
                raise ValueError(f"Invalid TCP SSH port '{port}'")
            port_s = str(port).strip()
            if port_s:
                if (
                    not port_s.isascii()
                    or not re.fullmatch(r"[0-9]+", port_s, re.ASCII)
                    or not (1 <= int(port_s) <= 65535)
                ):
                    raise ValueError(f"Invalid TCP SSH port '{port}'")
                port_out = port_s

        allowed_r_port = None
        if allow_reverse_tunnel_port is not None:
            r_port_s = str(allow_reverse_tunnel_port).strip()
            if (
                isinstance(allow_reverse_tunnel_port, (bool, float))
                or not r_port_s.isascii()
                or not re.fullmatch(r"[0-9]+", r_port_s, re.ASCII)
                or not (1 <= int(r_port_s) <= 65535)
            ):
                raise ValueError(
                    f"Invalid allow_reverse_tunnel_port '{allow_reverse_tunnel_port}'"
                )
            allowed_r_port = r_port_s

        opts_out = ""
        raw_opts = tags.get("mosh_ssh_options", "") if isinstance(tags, dict) else ""
        if raw_opts:
            ssh_opts = str(raw_opts).strip()
            if "\x00" in ssh_opts or "\n" in ssh_opts or "\r" in ssh_opts:
                raise ValueError("Disallowed control characters in mosh_ssh_options")
            if ssh_opts:
                try:
                    tokens = shlex.split(ssh_opts)
                except ValueError as exc:
                    raise ValueError(
                        "Invalid mosh_ssh_options: unbalanced quotes"
                    ) from exc
                r_count = 0
                exit_fwd_count = 0
                out_tokens = []
                idx = 0
                # Normative branch evaluation order:
                # 1. NOARG -> 2. ARG separate -> 3. ARG attached -> 4. -R -> 5. -o/-oXXX -> 6. other
                while idx < len(tokens):
                    tok = tokens[idx]
                    if tok in _ALLOWED_SSH_NOARG_FLAGS:
                        if not (strip_non_tunnel_flags and tok in _NON_TUNNEL_SSH_FLAGS):
                            out_tokens.append(tok)
                        idx += 1
                    elif tok in _ALLOWED_SSH_ARG_FLAGS:
                        if idx + 1 >= len(tokens) or not tokens[idx + 1].strip():
                            raise ValueError(
                                f"Missing argument for ssh option '{tok}' in mosh_ssh_options"
                            )
                        arg_val = tokens[idx + 1]
                        val_re = _SAFE_SSH_PATH_RE if tok == "-i" else _SAFE_SSH_O_VALUE_RE
                        if arg_val.startswith("-") or not val_re.fullmatch(arg_val):
                            raise ValueError(
                                f"Invalid argument for ssh option '{tok}' in mosh_ssh_options"
                            )
                        out_tokens.extend([tok, arg_val])
                        idx += 2
                    elif tok[:2] in _ALLOWED_SSH_ARG_FLAGS and len(tok) > 2:
                        flag_prefix = tok[:2]
                        arg_val = tok[2:]
                        val_re = _SAFE_SSH_PATH_RE if flag_prefix == "-i" else _SAFE_SSH_O_VALUE_RE
                        if (
                            not arg_val.strip()
                            or arg_val.startswith("-")
                            or not val_re.fullmatch(arg_val)
                        ):
                            raise ValueError(
                                f"Invalid argument for ssh option '{flag_prefix}' in mosh_ssh_options"
                            )
                        out_tokens.append(tok)
                        idx += 1
                    elif tok == "-R":
                        if (
                            allowed_r_port is None
                            or r_count >= 1
                            or idx + 1 >= len(tokens)
                            or tokens[idx + 1]
                            != f"{allowed_r_port}:localhost:{allowed_r_port}"
                        ):
                            raise ValueError(
                                f"Disallowed ssh option in mosh_ssh_options: '{tok}'"
                            )
                        r_count += 1
                        out_tokens.extend([tok, tokens[idx + 1]])
                        idx += 2
                    elif tok == "-o" or tok.startswith("-o"):
                        if tok == "-o":
                            if idx + 1 >= len(tokens) or not tokens[idx + 1].strip():
                                raise ValueError(
                                    "Missing argument for ssh option '-o' in mosh_ssh_options"
                                )
                            opt_spec = tokens[idx + 1]
                            step = 2
                        else:
                            opt_spec = tok[2:]
                            step = 1
                        if re.search(r"(?:localcommand|proxycommand)", opt_spec, re.IGNORECASE):
                            raise ValueError(
                                "mosh_ssh_options cannot contain LocalCommand or ProxyCommand"
                            )
                        m = re.fullmatch(r"([A-Za-z0-9]+)=(.+)", opt_spec, re.ASCII)
                        if (
                            not m
                            or not m.group(2).strip()
                            or not _SAFE_SSH_O_VALUE_RE.fullmatch(m.group(2).strip())
                        ):
                            raise ValueError(
                                f"Disallowed -o directive in mosh_ssh_options: '{opt_spec}'"
                            )
                        key_raw = m.group(1)
                        key_lower = key_raw.lower()
                        val_str = m.group(2).strip()
                        if key_lower == "exitonforwardfailure":
                            if (
                                allowed_r_port is None
                                or exit_fwd_count >= 1
                                or val_str.lower() != "yes"
                            ):
                                raise ValueError(
                                    f"Disallowed -o directive in mosh_ssh_options: '{opt_spec}'"
                                )
                            exit_fwd_count += 1
                        elif key_lower not in _ALLOWED_SSH_O_KEYS:
                            raise ValueError(
                                f"Disallowed -o directive in mosh_ssh_options: '{opt_spec}'"
                            )
                        if not (strip_non_tunnel_flags and key_lower == "forwardagent"):
                            if tok == "-o":
                                out_tokens.extend(["-o", f"{key_raw}={val_str}"])
                            else:
                                out_tokens.append(f"-o{key_raw}={val_str}")
                        idx += step
                    else:
                        if re.search(r"(?:localcommand|proxycommand)", tok, re.IGNORECASE):
                            raise ValueError(
                                "mosh_ssh_options cannot contain LocalCommand or ProxyCommand"
                            )
                        raise ValueError(
                            f"Disallowed ssh option in mosh_ssh_options: '{tok}'"
                        )
                opts_out = shlex.join(out_tokens)

        return host_bare, port_out, opts_out

    @staticmethod
    def _validate_and_prepare_ssh_options(
        raw_opts,
        *,
        field_name: str = "options",
        strip_non_tunnel_flags: bool = False,
        allow_unsafe: bool = False,
        connect_timeout: int | None = None,
    ) -> str:
        """Validate SSH options against _ALLOWED_SSH_O_KEYS and optionally inject ConnectTimeout/ServerAliveInterval."""
        out_tokens: list[str] = []
        if raw_opts:
            ssh_opts = str(raw_opts).strip()
            if _CONTROL_CHAR_RE.search(ssh_opts):
                raise ValueError(f"Disallowed control characters in {field_name}")
            if ssh_opts:
                try:
                    tokens = shlex.split(ssh_opts)
                except ValueError as exc:
                    raise ValueError(f"Invalid {field_name}: unbalanced quotes") from exc
                if allow_unsafe:
                    out_tokens = list(tokens)
                else:
                    idx = 0
                    while idx < len(tokens):
                        tok = tokens[idx]
                        if tok in _ALLOWED_SSH_NOARG_FLAGS:
                            if not (strip_non_tunnel_flags and tok in _NON_TUNNEL_SSH_FLAGS):
                                out_tokens.append(tok)
                            idx += 1
                        elif tok in _ALLOWED_SSH_ARG_FLAGS:
                            if idx + 1 >= len(tokens) or not tokens[idx + 1].strip():
                                raise ValueError(
                                    f"Missing argument for ssh option '{tok}' in {field_name}"
                                )
                            arg_val = tokens[idx + 1]
                            val_re = _SAFE_SSH_PATH_RE if tok == "-i" else _SAFE_SSH_O_VALUE_RE
                            if arg_val.startswith("-") or not val_re.fullmatch(arg_val):
                                raise ValueError(
                                    f"Invalid argument for ssh option '{tok}' in {field_name}"
                                )
                            out_tokens.extend([tok, arg_val])
                            idx += 2
                        elif tok[:2] in _ALLOWED_SSH_ARG_FLAGS and len(tok) > 2:
                            flag_prefix = tok[:2]
                            arg_val = tok[2:]
                            val_re = _SAFE_SSH_PATH_RE if flag_prefix == "-i" else _SAFE_SSH_O_VALUE_RE
                            if (
                                not arg_val.strip()
                                or arg_val.startswith("-")
                                or not val_re.fullmatch(arg_val)
                            ):
                                raise ValueError(
                                    f"Invalid argument for ssh option '{flag_prefix}' in {field_name}"
                                )
                            out_tokens.append(tok)
                            idx += 1
                        elif tok == "-o" or tok.startswith("-o"):
                            if tok == "-o":
                                if idx + 1 >= len(tokens) or not tokens[idx + 1].strip():
                                    raise ValueError(
                                        f"Missing argument for ssh option '-o' in {field_name}"
                                    )
                                opt_spec = tokens[idx + 1]
                                step = 2
                            else:
                                opt_spec = tok[2:]
                                step = 1
                            if re.search(
                                r"(?:localcommand|proxycommand|permitlocalcommand|knownhostscommand)",
                                opt_spec,
                                re.IGNORECASE,
                            ):
                                raise ValueError(
                                    f"{field_name} cannot contain LocalCommand or ProxyCommand"
                                )
                            m = re.fullmatch(r"([A-Za-z0-9]+)=(.+)", opt_spec, re.ASCII)
                            if (
                                not m
                                or not m.group(2).strip()
                                or not _SAFE_SSH_O_VALUE_RE.fullmatch(m.group(2).strip())
                            ):
                                raise ValueError(
                                    f"Disallowed -o directive in {field_name}: '{opt_spec}'"
                                )
                            key_raw = m.group(1)
                            key_lower = key_raw.lower()
                            val_str = m.group(2).strip()
                            if key_lower not in _ALLOWED_SSH_O_KEYS:
                                raise ValueError(
                                    f"Disallowed -o directive in {field_name}: '{opt_spec}'"
                                )
                            if not (strip_non_tunnel_flags and key_lower == "forwardagent"):
                                if tok == "-o":
                                    out_tokens.extend(["-o", f"{key_raw}={val_str}"])
                                else:
                                    out_tokens.append(f"-o{key_raw}={val_str}")
                            idx += step
                        else:
                            if re.search(
                                r"(?:localcommand|proxycommand|permitlocalcommand|knownhostscommand)",
                                tok,
                                re.IGNORECASE,
                            ):
                                raise ValueError(
                                    f"{field_name} cannot contain LocalCommand or ProxyCommand"
                                )
                            raise ValueError(
                                f"Disallowed ssh option in {field_name}: '{tok}'"
                            )

        if connect_timeout is not None:
            ct_val = validate_strict_timeout_int(connect_timeout, "connect_timeout")
            existing_keys = _extract_ssh_o_keys(out_tokens)
            if "connecttimeout" not in existing_keys and "connecttimeout" in _ALLOWED_SSH_O_KEYS:
                out_tokens.extend(["-o", f"ConnectTimeout={ct_val}"])
            if (
                "serveraliveinterval" not in existing_keys
                and "serveraliveinterval" in _ALLOWED_SSH_O_KEYS
            ):
                out_tokens.extend(["-o", "ServerAliveInterval=15"])

        return shlex.join(out_tokens) if out_tokens else ""

    def _build_jumphost_chain(
        self,
        jumphost_name,
        config,
        visited=None,
        depth=0,
        target_host="%h",
        target_port="%p",
        *,
        include_meta=False,
        connect_timeout=None,
    ):
        """Recursively build ProxyCommand for chained jumphosts.

        Returns:
            tuple: (raw_proxy_command, passwords_list) when include_meta=False, or
                   (raw_proxy_command, passwords_list, hop_meta) when include_meta=True.

        Raises:
            ValueError: On circular references, invalid hop fields, or exceeding max depth (5).
        """
        if depth >= 5:
            raise ValueError("Jumphost chain exceeds maximum depth of 5 hops")
        if visited is None:
            visited = []
        if jumphost_name in visited:
            cycle = " -> ".join(visited + [jumphost_name])
            raise ValueError(f"Circular jumphost reference detected: {cycle}")
        visited = visited + [jumphost_name]

        jh = config.getitem(jumphost_name)
        jh = self._resolve_jumphost_data(jh, config)

        # Unconditional control-character guard on all hop metadata fields
        for fld_name in ("host", "user", "port"):
            fld_val = jh.get(fld_name)
            if fld_val not in (None, "") and _CONTROL_CHAR_RE.search(str(fld_val)):
                raise ValueError(f"Control characters disallowed in jumphost {fld_name}")
        jh_tags = jh.get("tags")
        if isinstance(jh_tags, dict):
            for tag_fld in ("profile", "region"):
                tag_val = jh_tags.get(tag_fld)
                if tag_val not in (None, "") and _CONTROL_CHAR_RE.search(str(tag_val)):
                    raise ValueError(f"Control characters disallowed in jumphost {tag_fld}")

        if connect_timeout is not None:
            connect_timeout = validate_strict_timeout_int(connect_timeout, "connect_timeout")

        jh_proto = jh.get("protocol", "ssh")
        if jh_proto == "mosh":
            jh_host, jh_port, jh_opts = self._validate_mosh_ssh_fields(
                jh.get("host", ""),
                jh.get("user", ""),
                jh.get("port", ""),
                jh.get("tags", ""),
                strip_non_tunnel_flags=True,
            )
            if connect_timeout is not None:
                jh_opts = self._validate_and_prepare_ssh_options(
                    jh_opts,
                    field_name="mosh_ssh_options",
                    strip_non_tunnel_flags=True,
                    connect_timeout=connect_timeout,
                )
        elif jh_proto == "ssh":
            jh_host, jh_port = self._validate_legacy_ssh_hop_fields(
                jh.get("host", ""),
                jh.get("user", ""),
                jh.get("port", ""),
            )
            jh_opts = self._validate_and_prepare_ssh_options(
                jh.get("options", ""),
                field_name="jumphost options",
                allow_unsafe=self._is_unsafe_allowed(),
                connect_timeout=connect_timeout,
            )
        else:
            jh_host = str(jh.get("host", "") or "")
            jh_port = str(jh["port"]).strip() if jh.get("port") not in ("", None) else ""
            jh_opts = jh.get("options", "")

        passwords = []
        inner_proxy_opt = ""
        inner_meta: list[dict[str, str]] = []

        # Recursively resolve inner jumphost
        if jh.get("jumphost", "") != "":
            if jh_proto not in ["ssh", "mosh"]:
                raise ValueError(
                    f"Jumphost '{jumphost_name}' uses protocol '{jh_proto}' "
                    "which does not support chained jumphosts. "
                    "Only SSH or Mosh jumphosts can have their own jumphosts."
                )
            parent_port = jh_port if jh_port != "" else "22"
            inner_res = self._build_jumphost_chain(
                jh["jumphost"],
                config,
                visited,
                depth + 1,
                target_host=jh_host,
                target_port=parent_port,
                include_meta=True,
                connect_timeout=connect_timeout,
            )
            if len(inner_res) == 3:
                inner_raw_cmd, inner_passwords, inner_meta = inner_res
            else:
                inner_raw_cmd, inner_passwords = inner_res
                inner_meta = []
            passwords = inner_passwords
            escaped = inner_raw_cmd.replace("\\", "\\\\").replace('"', '\\"')
            inner_proxy_opt = f'-o ProxyCommand="{escaped}"'

        # Collect this hop's passwords
        if jh["password"] != [""]:
            passwords = passwords + jh["password"]

        hop_meta = [*inner_meta, {"name": jumphost_name, "protocol": jh_proto}]

        t_port = target_port if target_port != "" else "22"
        if jh_proto in ["ssh", "mosh", "ssm"]:
            if target_host == "%h" and t_port == "%p":
                w_target = "%h"
                w_port = "%p"
            else:
                t_host_bare, t_port_norm = self._validate_legacy_ssh_hop_fields(
                    target_host, "", t_port
                )
                w_target = f"[{t_host_bare}]" if ":" in t_host_bare else t_host_bare
                w_port = t_port_norm if t_port_norm != "" else "22"
        else:
            w_target = target_host
            w_port = t_port

        # Build raw command based on protocol
        if jh_proto in ["ssh", "mosh"]:
            cmd = f"ssh -W {w_target}:{w_port}"
            if inner_proxy_opt:
                cmd += f" {inner_proxy_opt}"
            if jh_port != "":
                cmd += f" -p {jh_port}"
            if jh_opts != "":
                cmd += f" {jh_opts}"
            jh_user = str(jh.get("user", "") or "")
            user_host = f"{jh_user}@{jh_host}" if jh_user else jh_host
            cmd += f" {user_host}"
        elif jh_proto == "ssm":
            ssm_target = str(jh.get("host", "") or "")
            if (
                ".." in ssm_target
                or ssm_target.startswith("-")
                or not _SSM_TARGET_RE.fullmatch(ssm_target)
            ):
                raise ValueError(f"Invalid SSM jumphost target: '{ssm_target}'")

            ssm_user = str(jh.get("user", "") or "")
            if ssm_user and (ssm_user.startswith("-") or _LEGACY_SSH_UNSAFE_RE.search(ssm_user)):
                raise ValueError(f"Invalid characters in SSM jumphost user: '{ssm_user}'")

            ssm_parts = [
                "aws",
                "ssm",
                "start-session",
                "--target",
                ssm_target,
                "--document-name",
                "AWS-StartSSHSession",
                "--parameters",
                "portNumber=22",
            ]
            if isinstance(jh_tags, dict):
                for tag_key in ("profile", "region"):
                    raw_val = jh_tags.get(tag_key)
                    if raw_val not in (None, ""):
                        tag_str = str(raw_val)
                        if (
                            ".." in tag_str
                            or tag_str.startswith("-")
                            or not _SSM_TAG_RE.fullmatch(tag_str)
                        ):
                            raise ValueError(f"Invalid SSM jumphost {tag_key}: '{tag_str}'")
                        ssm_parts.extend([f"--{tag_key}", tag_str])

            ssm_opts_raw = str(jh.get("options", "") or "").strip()
            if ssm_opts_raw:
                if _CONTROL_CHAR_RE.search(ssm_opts_raw) or (
                    not self._is_unsafe_allowed() and _SSM_UNSAFE_OPTIONS_RE.search(ssm_opts_raw)
                ):
                    raise ValueError("Invalid characters in SSM jumphost options")
                try:
                    ssm_opt_tokens = shlex.split(ssm_opts_raw)
                except ValueError as exc:
                    raise ValueError("Invalid SSM jumphost options: unbalanced quotes") from exc
                ssm_parts.extend(ssm_opt_tokens)

            ssm_cmd = shlex.join(ssm_parts)
            raw_ssh_opts = jh_tags.get("ssh_options", "") if isinstance(jh_tags, dict) else ""
            ssh_opts = self._validate_and_prepare_ssh_options(
                raw_ssh_opts,
                field_name="ssm ssh_options",
                strip_non_tunnel_flags=True,
                allow_unsafe=self._is_unsafe_allowed(),
                connect_timeout=connect_timeout,
            )
            bastion_user_part = f"{ssm_user}@{ssm_target}" if ssm_user else ssm_target
            outer_parts = ["ssh"]
            if ssh_opts:
                outer_parts.extend(shlex.split(ssh_opts))
            outer_parts.extend(
                ["-o", f"ProxyCommand={ssm_cmd}", "-W", f"{w_target}:{w_port}", bastion_user_part]
            )
            cmd = shlex.join(outer_parts)
        elif jh_proto in ["kubectl", "docker"]:
            if not jh_host or jh_host.startswith("-") or _LEGACY_SSH_UNSAFE_RE.search(jh_host):
                raise ValueError(f"Invalid characters in {jh_proto} jumphost host: '{jh_host}'")
            nc_cmd = "nc"
            if isinstance(jh_tags, dict) and "nc_command" in jh_tags:
                nc_cmd = str(jh_tags["nc_command"])
                if _CONTROL_CHAR_RE.search(nc_cmd) or (
                    not self._is_unsafe_allowed() and _SSM_UNSAFE_OPTIONS_RE.search(nc_cmd)
                ):
                    raise ValueError(f"Invalid nc_command in {jh_proto} jumphost")
            jh_opt_joined = ""
            jh_opt_str = str(jh.get("options", "") or "").strip()
            if jh_opt_str:
                if _CONTROL_CHAR_RE.search(jh_opt_str):
                    raise ValueError(f"Control characters disallowed in {jh_proto} options")
                if not self._is_unsafe_allowed() and _SSM_UNSAFE_OPTIONS_RE.search(jh_opt_str):
                    raise ValueError(f"Invalid characters in {jh_proto} options")
                try:
                    jh_opt_tokens = shlex.split(jh_opt_str)
                except ValueError as exc:
                    raise ValueError(f"Invalid {jh_proto} options: unbalanced quotes") from exc
                jh_opt_joined = shlex.join(jh_opt_tokens)
            if jh_proto == "kubectl":
                cmd = "kubectl exec "
                if jh_opt_joined:
                    cmd += f"{jh_opt_joined} "
                cmd += f"{jh_host} -i -- {nc_cmd} {w_target} {w_port}"
            else:
                cmd = "docker "
                if jh_opt_joined:
                    cmd += f"{jh_opt_joined} "
                cmd += f"exec -i {jh_host} {nc_cmd} {w_target} {w_port}"
        else:
            if include_meta:
                return "", passwords, inner_meta
            return "", passwords

        if include_meta:
            return cmd, passwords, hop_meta
        return cmd, passwords

    def _is_v2_vault_active(self) -> bool:
        cfg = getattr(self, "config", None)
        if cfg in ("", None) or _is_mock_obj(cfg):
            return False
        fn = getattr(cfg, "_is_v2_security_active", None)
        if not callable(fn) or _is_mock_obj(fn):
            return False
        return fn() is True

    def _decrypt_enc_v2_scalar(self, passwd: str) -> str:
        store = getattr(self.config, "secret_store", None) if self.config not in ("", None) else None
        if store is None:
            raise KeybagIntegrityError("enc:v2 SecretStore unavailable for decryption")
        owner_scope = getattr(passwd, "owner_scope", "")
        field_type = getattr(passwd, "field_type", "") or "node.password"
        if not owner_scope:
            uid = getattr(self, "unique_id", "")
            if not uid:
                raise AADOwnerMismatchError("Missing AAD owner_scope provenance on enc:v2 secret")
            owner_scope = f"node:{uid}"
        return store.decrypt(passwd, owner_scope=owner_scope, field_type=field_type)

    @MethodHook
    def _passtx(self, passwords, *, keyfile=None):
        # Decrypts passwords on demand (enc:v2 via SecretStore or legacy RSA via decode_legacy_rsa_bytes_literal).
        dpass = []
        v2_active = self._is_v2_vault_active()
        if keyfile is None:
            keyfile = self.key
        decryptor = None
        for passwd in passwords:
            if is_enc_v2_blob(passwd):
                dpass.append(self._decrypt_enc_v2_scalar(passwd))
                continue
            if not is_rsa_blob(passwd):
                dpass.append(passwd)
                continue
            if v2_active:
                raise LegacyCiphertextRejectedError(
                    "Legacy RSA ciphertext cannot be used while enc:v2 security is active"
                )
            if decryptor is None:
                if keyfile is None:
                    raise ValueError("No RSA key file configured")
                from Crypto.Cipher import PKCS1_OAEP
                from Crypto.PublicKey import RSA

                with open(keyfile) as f:
                    key = RSA.import_key(f.read())
                decryptor = PKCS1_OAEP.new(key)
            try:
                raw_bytes = decode_legacy_rsa_bytes_literal(passwd)
                decrypted = decryptor.decrypt(raw_bytes).decode("utf-8")
                dpass.append(decrypted)
            except Exception:  # noqa: BLE001
                printer.error("Decryption failed: Missing or corrupted key.")
                printer.info("Verify your RSA key and configuration settings.")
                sys.exit(1)
        return dpass

    

    @MethodHook
    def _logfile(self, logfile = None):
        # translate logs variables and generate logs path.
        if logfile is None:
            logfile = self.logs
        logfile = logfile.replace("${unique}", self.unique)
        logfile = logfile.replace("${host}", self.host)
        logfile = logfile.replace("${port}", self.port)
        logfile = logfile.replace("${user}", self.user)
        logfile = logfile.replace("${protocol}", self.protocol)
        now = datetime.datetime.now()
        dateconf = re.search(r'\$\{date \'(.*)\'}', logfile)
        if dateconf:
            logfile = re.sub(r'\$\{date (.*)}',now.strftime(dateconf.group(1)), logfile)
        return logfile

    @MethodHook
    def _logclean(self, logfile, var = False):
        """Remove special ascii characters and process terminal cursor movements to clean logs."""
        from .utils import log_cleaner
        
        if not var:
            try:
                with open(logfile) as f:
                    t = f.read()
            except Exception:  # noqa: BLE001
                return
        else:
            t = logfile
            
        result = log_cleaner(t)

        if not var:
            try:
                with open(logfile, "w") as f:
                    f.write(result)
            except Exception as exc:  # noqa: BLE001
                _LOGGER.debug("Failed writing cleaned log %s: %s", logfile, exc)
            return
        else:
            return result

    @MethodHook
    def _savelog(self):
        '''Save the log buffer to the file at regular intervals if there are changes.'''
        t = threading.current_thread()
        prev_size = 0  # Store the previous size of the buffer

        while getattr(t, "do_run", True):  # Check if thread is signaled to stop
            current_size = self.mylog.tell()  # Current size of the buffer

            # Only save if the buffer size has changed
            if current_size != prev_size:
                with open(self.logfile, "w") as f:  # Use "w" to overwrite the file
                    f.write(self._logclean(self.mylog.getvalue().decode(), True))
                prev_size = current_size  # Update the previous size
            sleep(5)

    @MethodHook
    def _filter(self, a):
        #Set time for last input when using interact
        self.lastinput = time()
        return a

    _KEEPALIVE_INIT_LOCK = threading.Lock()
    _KEEPALIVE_TAIL_BYTES = 8192
    _MAX_KEEPALIVE_PROMPT_CHARS = 512
    _MAX_KEEPALIVE_LINE_CHARS = 512
    _DEFAULT_KEEPALIVE_PROMPT = r">$|#$|\$$|>.$|#.$|\$.$"
    _DEFAULT_KEEPALIVE_PROMPT_RE = re.compile(_DEFAULT_KEEPALIVE_PROMPT)
    _UNICODE_ESC_RE = re.compile(r"(\\\\)|\\u([0-9a-fA-F]{4})|\\U([0-9a-fA-F]{8})")
    _LEADING_INLINE_FLAGS_RE = re.compile(r"^\(\?([aiLmsux]+)\)")
    _QUANTIFIER_RANGE_RE = re.compile(r"^\{(?:(\d+)(?:,(\d*))?|,(\d+))\}")
    _TRAILING_INCOMPLETE_ALT_RE = _utils.TRAILING_INCOMPLETE_ALT_RE
    _ALT_SCREEN_CSI_RE = _utils.ALT_SCREEN_CSI_RE
    _VERTICAL_CURSOR_UP_RE = _utils.VERTICAL_CURSOR_UP_RE
    _TRAILING_SPACE_BEFORE_ANSI_RE = _utils.TRAILING_SPACE_BEFORE_ANSI_RE
    _KEEPALIVE_BLOCKED_TAIL_RE = _utils.KEEPALIVE_BLOCKED_TAIL_RE
    _DISJOINT_CATEGORY_PAIRS = frozenset({
        frozenset({"CATEGORY_DIGIT", "CATEGORY_NOT_DIGIT"}),
        frozenset({"CATEGORY_DIGIT", "CATEGORY_SPACE"}),
        frozenset({"CATEGORY_DIGIT", "CATEGORY_NOT_WORD"}),
        frozenset({"CATEGORY_WORD", "CATEGORY_NOT_WORD"}),
        frozenset({"CATEGORY_WORD", "CATEGORY_SPACE"}),
        frozenset({"CATEGORY_SPACE", "CATEGORY_NOT_SPACE"}),
    })

    class _ThreadSafeBytesIO(io.BytesIO):
        """Thread-safe BytesIO subclass protecting concurrent reads and writes."""

        def __init__(self, *args, **kwargs):
            self._rw_lock = threading.RLock()
            super().__init__(*args, **kwargs)

        def write(self, buffer):
            with self._rw_lock:
                return super().write(buffer)

        def writelines(self, lines):
            with self._rw_lock:
                return super().writelines(lines)

        def getvalue(self):
            with self._rw_lock:
                return super().getvalue()

        def tell(self):
            with self._rw_lock:
                return super().tell()

        def close(self):
            with self._rw_lock:
                return super().close()

        def flush(self):
            with self._rw_lock:
                return super().flush()

        def read(self, *args, **kwargs):
            with self._rw_lock:
                return super().read(*args, **kwargs)

        def read1(self, *args, **kwargs):
            with self._rw_lock:
                return super().read1(*args, **kwargs)

        def readline(self, *args, **kwargs):
            with self._rw_lock:
                return super().readline(*args, **kwargs)

        def readlines(self, *args, **kwargs):
            with self._rw_lock:
                return super().readlines(*args, **kwargs)

        def seek(self, *args, **kwargs):
            with self._rw_lock:
                return super().seek(*args, **kwargs)

        def truncate(self, *args, **kwargs):
            with self._rw_lock:
                return super().truncate(*args, **kwargs)

    def _snapshot_mylog_bytes(self) -> tuple[object, bytes] | None:
        """Read a consistent snapshot of self.mylog without mutating stream offsets."""
        mylog = getattr(self, "mylog", None)
        if mylog is None or getattr(mylog, "closed", False) is True:
            return None
        rw_lock = getattr(mylog, "_rw_lock", None)

        def _read_raw() -> bytes | None:
            if getattr(mylog, "closed", False) is True:
                return None
            getvalue_fn = getattr(mylog, "getvalue", None)
            if not callable(getvalue_fn):
                return None
            raw = getvalue_fn()
            if isinstance(raw, bytes):
                return raw
            if isinstance(raw, bytearray):
                return bytes(raw)
            if isinstance(raw, str):
                return raw.encode("utf-8", errors="replace")
            return None

        try:
            if rw_lock is not None:
                with rw_lock:
                    data = _read_raw()
            else:
                data = _read_raw()
        except Exception:  # noqa: BLE001
            return None
        if data is None:
            return None
        return mylog, data

    def _ensure_keepalive_sync_primitives(self) -> tuple[threading.RLock, dict]:
        """Lazily initialize per-instance keepalive lock, state, and prompt cache."""
        with self._KEEPALIVE_INIT_LOCK:
            lock = getattr(self, "_keepalive_lock", None)
            if lock is None:
                lock = threading.RLock()
                self._keepalive_lock = lock
            state = getattr(self, "_keepalive_state", None)
            if state is None:
                state = {
                    "mylog_id": None,
                    "scan_offset": 0,
                    "alt_screen_active": False,
                    "pre_auth_baseline_len": 0,
                }
                self._keepalive_state = state
            if getattr(self, "_keepalive_prompt_cache", None) is None:
                self._keepalive_prompt_cache = {}
            return lock, state

    def _reset_keepalive_state(self) -> None:
        """Reset per-session keepalive tracking state while reusing the instance lock."""
        lock, state = self._ensure_keepalive_sync_primitives()
        with lock:
            snap = self._snapshot_mylog_bytes()
            if snap is not None:
                mylog_obj, raw_bytes = snap
                mylog_id = id(mylog_obj)
                baseline_len = len(raw_bytes) if getattr(self, "missingtext", False) else 0
            else:
                mylog_id = None
                baseline_len = 0
            state.update({
                "mylog_id": mylog_id,
                "scan_offset": 0,
                "alt_screen_active": False,
                "pre_auth_baseline_len": baseline_len,
            })

    def _mark_keepalive_pre_auth_baseline(self) -> None:
        """Record pre-auth mylog byte length after flushing handoff ghost output."""
        lock, state = self._ensure_keepalive_sync_primitives()
        with lock:
            if not getattr(self, "missingtext", False):
                return
            snap = self._snapshot_mylog_bytes()
            if snap is not None:
                mylog_obj, raw_bytes = snap
                state["mylog_id"] = id(mylog_obj)
                state["pre_auth_baseline_len"] = len(raw_bytes)

    def _is_local_protocol(self) -> bool:
        """Return True when the node uses local shell execution."""
        return str(getattr(self, "protocol", "") or "").strip().lower() == "local"

    def _effective_keepalive_idletime(self) -> float:
        """Return positive finite idle timeout in seconds, or 0.0 when disabled."""
        raw_idle = getattr(self, "idletime", 0)
        if isinstance(raw_idle, bool) or not isinstance(raw_idle, (int, float)):
            return 0.0
        val = float(raw_idle)
        return val if 0.0 < val < float("inf") else 0.0

    def _is_keepalive_session_eligible(self) -> bool:
        """Return True only for non-local sessions with positive idle budget."""
        return (not self._is_local_protocol()) and (self._effective_keepalive_idletime() > 0.0)

    def _is_keepalive_child_alive(self) -> tuple[bool, int]:
        """Verify the spawned PTY child and its file descriptor are open and alive."""
        child = getattr(self, "child", None)
        if child is None:
            return False, -1
        if (
            getattr(child, "closed", False) is True
            or getattr(child, "flag_eof", False) is True
            or getattr(child, "terminated", False) is True
        ):
            return False, -1
        child_fd = getattr(child, "child_fd", None)
        if type(child_fd) is not int or child_fd < 0:
            return False, -1
        spawn_cls = getattr(pexpect, "spawn", None)
        spawn_base = getattr(pexpect, "SpawnBase", None)
        if spawn_base is None and isinstance(spawn_cls, type):
            spawn_base = next(
                (base for base in spawn_cls.__mro__ if base.__name__ == "SpawnBase"),
                None,
            )
        spawn_types = tuple(
            cls for cls in (spawn_base, spawn_cls)
            if isinstance(cls, type)
        )
        if spawn_types and isinstance(child, spawn_types):
            try:
                os.fstat(child_fd)
            except OSError:
                return False, -1
        isalive_fn = getattr(child, "isalive", None)
        if not callable(isalive_fn):
            return False, -1
        try:
            if not isalive_fn():
                return False, -1
        except Exception:  # noqa: BLE001
            return False, -1
        return True, child_fd

    @staticmethod
    def _negate_category_name(cat_name: str) -> str | None:
        return {
            "CATEGORY_DIGIT": "CATEGORY_NOT_DIGIT",
            "CATEGORY_NOT_DIGIT": "CATEGORY_DIGIT",
            "CATEGORY_SPACE": "CATEGORY_NOT_SPACE",
            "CATEGORY_NOT_SPACE": "CATEGORY_SPACE",
            "CATEGORY_WORD": "CATEGORY_NOT_WORD",
            "CATEGORY_NOT_WORD": "CATEGORY_WORD",
        }.get(cat_name)

    @staticmethod
    def _category_escape_pattern(cat_name: str) -> str | None:
        return {
            "CATEGORY_DIGIT": r"\d",
            "CATEGORY_NOT_DIGIT": r"\D",
            "CATEGORY_SPACE": r"\s",
            "CATEGORY_NOT_SPACE": r"\S",
            "CATEGORY_WORD": r"\w",
            "CATEGORY_NOT_WORD": r"\W",
        }.get(cat_name)

    @staticmethod
    def _unpack_subpattern(av):
        if isinstance(av, tuple) and len(av) == 4:
            return av[1], av[2], av[3]
        return 0, 0, av[-1]

    @staticmethod
    def _fmt_re_cp(cp: int) -> str:
        return f"\\x{cp:02x}" if cp <= 0xFF else f"\\U{cp:08x}"

    @classmethod
    def _decode_keepalive_prompt_escapes(cls, raw_prompt: str) -> str:
        """Decode \\uXXXX/\\UXXXXXXXX escapes while preserving ASCII metachar literalism."""
        def _replace(match: re.Match[str]) -> str:
            if match.group(1) is not None:
                return match.group(1)
            hex_val = match.group(2) if match.group(2) is not None else match.group(3)
            cp = int(hex_val, 16)
            if cp > 0x10FFFF or 0xD800 <= cp <= 0xDFFF:
                raise ValueError(f"Invalid Unicode codepoint in prompt regex: {hex_val}")
            if cp < 0x80:
                return f"\\x{cp:02x}"
            return chr(cp)

        decoded = cls._UNICODE_ESC_RE.sub(_replace, raw_prompt)
        m_flags = cls._LEADING_INLINE_FLAGS_RE.match(decoded)
        if m_flags is not None and "L" in m_flags.group(1):
            cleaned_flags = m_flags.group(1).replace("L", "")
            prefix = f"(?{cleaned_flags})" if cleaned_flags else ""
            decoded = prefix + decoded[m_flags.end():]
        return decoded

    @staticmethod
    def _skip_verbose_ws_and_comments(pattern: str, pos: int, verbose: bool) -> int:
        if not verbose:
            return pos
        n = len(pattern)
        while pos < n:
            ch = pattern[pos]
            if ch.isspace():
                pos += 1
            elif ch == "#":
                nl = pattern.find("\n", pos)
                if nl == -1:
                    return n
                pos = nl + 1
            else:
                break
        return pos

    @classmethod
    def _consume_quantifier_token(cls, pattern: str, pos: int, verbose: bool) -> tuple[bool, int]:
        """Consume an optional regex quantifier token and return (is_multi, next_pos)."""
        n = len(pattern)
        cur = cls._skip_verbose_ws_and_comments(pattern, pos, verbose)
        if cur >= n:
            return False, pos
        ch = pattern[cur]
        if ch in ("*", "+"):
            nxt = cls._skip_verbose_ws_and_comments(pattern, cur + 1, verbose)
            if nxt < n and pattern[nxt] in ("?", "+"):
                nxt += 1
            return True, nxt
        if ch == "?":
            nxt = cls._skip_verbose_ws_and_comments(pattern, cur + 1, verbose)
            if nxt < n and pattern[nxt] in ("?", "+"):
                nxt += 1
            return False, nxt
        if ch == "{":
            m_q = cls._QUANTIFIER_RANGE_RE.match(pattern[cur:])
            if m_q is None:
                return False, pos
            if m_q.group(1) is not None:
                if m_q.group(2) is None:
                    is_multi = int(m_q.group(1)) > 1
                elif m_q.group(2) == "":
                    is_multi = True
                else:
                    is_multi = int(m_q.group(2)) > 1
            else:
                is_multi = int(m_q.group(3)) > 1
            nxt = cls._skip_verbose_ws_and_comments(pattern, cur + m_q.end(), verbose)
            if nxt < n and pattern[nxt] in ("?", "+"):
                nxt += 1
            return is_multi, nxt
        return False, pos

    @classmethod
    def _validate_keepalive_syntactic_groups(cls, pattern: str, verbose: bool) -> None:
        """Reject quantified groups containing inner alternations or multi-repeats."""
        n = len(pattern)
        i = 0
        in_class = False
        class_start = -1
        stack: list[dict[str, bool]] = []

        while i < n:
            ch = pattern[i]
            if in_class:
                if ch == "\\" and i + 1 < n:
                    i += 2
                    continue
                if ch == "]":
                    is_leading_literal = (
                        i == class_start
                        or (i == class_start + 1 and pattern[class_start] == "^")
                    )
                    if not is_leading_literal:
                        in_class = False
                        is_multi, new_pos = cls._consume_quantifier_token(
                            pattern, i + 1, verbose
                        )
                        if is_multi and stack:
                            stack[-1]["has_multi_rep"] = True
                        i = max(i + 1, new_pos)
                        continue
                i += 1
                continue

            if verbose:
                if ch.isspace():
                    i += 1
                    continue
                if ch == "#":
                    nl = pattern.find("\n", i)
                    i = n if nl == -1 else nl + 1
                    continue

            if ch == "\\" and i + 1 < n:
                i += 2
                continue

            if ch == "[":
                in_class = True
                class_start = i + 1
                i += 1
                continue

            if ch == "(":
                if pattern.startswith("(?#", i):
                    end_c = pattern.find(")", i + 3)
                    i = n if end_c == -1 else end_c + 1
                    continue
                stack.append({"has_alt": False, "has_multi_rep": False})
                i += 1
                continue

            if ch == "|":
                if stack:
                    stack[-1]["has_alt"] = True
                i += 1
                continue

            if ch == ")":
                frame = stack.pop() if stack else {"has_alt": False, "has_multi_rep": False}
                is_multi, new_pos = cls._consume_quantifier_token(pattern, i + 1, verbose)
                if is_multi and (frame["has_alt"] or frame["has_multi_rep"]):
                    raise ValueError("Quantified group contains alternation or nested repetition")
                if stack:
                    if is_multi or frame["has_multi_rep"]:
                        stack[-1]["has_multi_rep"] = True
                    if frame["has_alt"]:
                        stack[-1]["has_alt"] = True
                i = max(i + 1, new_pos)
                continue

            if ch in ("*", "+", "?", "{"):
                is_multi, new_pos = cls._consume_quantifier_token(pattern, i, verbose)
                if new_pos > i:
                    if is_multi and stack:
                        stack[-1]["has_multi_rep"] = True
                    i = new_pos
                    continue

            i += 1

    @classmethod
    def _ast_contains_any(cls, items) -> bool:
        for op, av in items:
            op_name = getattr(op, "name", str(op))
            if op_name == "ANY":
                return True
            if op_name in ("MAX_REPEAT", "MIN_REPEAT", "POSSESSIVE_REPEAT") and cls._ast_contains_any(
                av[2]
            ):
                return True
            if op_name == "SUBPATTERN" and cls._ast_contains_any(cls._unpack_subpattern(av)[2]):
                return True
            if op_name == "ATOMIC_GROUP" and cls._ast_contains_any(av):
                return True
            if op_name == "BRANCH" and any(cls._ast_contains_any(br) for br in av[1]):
                return True
            if op_name in ("ASSERT", "ASSERT_NOT") and cls._ast_contains_any(av[1]):
                return True
        return False

    @classmethod
    def _unwrap_repeat_atom(cls, sub, cur_ic: bool):
        """Extract a single 1-position atom from a repeat body, or None if complex/universal."""
        items = list(sub)
        while True:
            if len(items) != 1:
                return None
            op, av = items[0]
            op_name = getattr(op, "name", str(op))
            if op_name == "SUBPATTERN":
                add_flags, del_flags, inner_sub = cls._unpack_subpattern(av)
                cur_ic = (
                    cur_ic or bool(add_flags & re.IGNORECASE)
                ) and not bool(del_flags & re.IGNORECASE)
                items = list(inner_sub)
                continue
            if op_name == "ATOMIC_GROUP":
                items = list(av)
                continue
            break

        if op_name == "ANY" or op_name not in ("LITERAL", "NOT_LITERAL", "IN", "CATEGORY"):
            return None
        if op_name == "CATEGORY":
            return ("CATEGORY", getattr(av, "name", str(av)), cur_ic)
        if op_name == "IN":
            in_items = list(av)
            if (
                len(in_items) == 1
                and getattr(in_items[0][0], "name", str(in_items[0][0])) == "CATEGORY"
            ):
                return ("CATEGORY", getattr(in_items[0][1], "name", str(in_items[0][1])), cur_ic)
            if (
                len(in_items) == 2
                and getattr(in_items[0][0], "name", str(in_items[0][0])) == "NEGATE"
                and getattr(in_items[1][0], "name", str(in_items[1][0])) == "CATEGORY"
            ):
                cat_name = getattr(in_items[1][1], "name", str(in_items[1][1]))
                mapped = cls._negate_category_name(cat_name)
                if mapped is not None:
                    return ("CATEGORY", mapped, cur_ic)
            return ("IN", in_items, cur_ic)
        return (op_name, av, cur_ic)

    @staticmethod
    def _expand_pos_atom(atom: tuple, eff_ic: bool) -> set[str] | None:
        kind, val, _ = atom
        if kind == "LITERAL":
            ch = chr(val)
            if not eff_ic:
                return {ch}
            return {v for v in (ch, ch.lower(), ch.upper(), ch.casefold()) if len(v) == 1}
        if kind == "IN":
            if not val:
                return set()
            if getattr(val[0][0], "name", str(val[0][0])) == "NEGATE":
                return None
            out: set[str] = set()
            for iop, iav in val:
                iop_name = getattr(iop, "name", str(iop))
                if iop_name == "LITERAL":
                    ch = chr(iav)
                    if eff_ic:
                        for v in (ch, ch.lower(), ch.upper(), ch.casefold()):
                            if len(v) == 1:
                                out.add(v)
                    else:
                        out.add(ch)
                elif iop_name == "RANGE":
                    lo, hi = iav
                    if hi < lo or (hi - lo + 1) > 512:
                        return None
                    for cp in range(lo, hi + 1):
                        ch = chr(cp)
                        if eff_ic:
                            for v in (ch, ch.lower(), ch.upper(), ch.casefold()):
                                if len(v) == 1:
                                    out.add(v)
                        else:
                            out.add(ch)
                        if len(out) > 1024:
                            return None
                else:
                    return None
                if len(out) > 1024:
                    return None
            return out
        return None

    @classmethod
    def _compile_atom_re(cls, atom: tuple, eff_ic: bool) -> re.Pattern[str] | None:
        kind, val, _ = atom
        flags = re.DOTALL | (re.IGNORECASE if eff_ic else 0)
        try:
            if kind == "CATEGORY":
                cat_pat = cls._category_escape_pattern(val)
                return re.compile(cat_pat, flags) if cat_pat is not None else None
            if kind == "LITERAL":
                return re.compile(cls._fmt_re_cp(val), flags)
            if kind == "NOT_LITERAL":
                return re.compile(f"[^{cls._fmt_re_cp(val)}]", flags)
            if kind == "IN":
                if not val:
                    return None
                neg = getattr(val[0][0], "name", str(val[0][0])) == "NEGATE"
                items = val[1:] if neg else val
                parts: list[str] = []
                for iop, iav in items:
                    iop_name = getattr(iop, "name", str(iop))
                    if iop_name == "LITERAL":
                        parts.append(cls._fmt_re_cp(iav))
                    elif iop_name == "RANGE":
                        parts.append(f"{cls._fmt_re_cp(iav[0])}-{cls._fmt_re_cp(iav[1])}")
                    elif iop_name == "CATEGORY":
                        cat_name = getattr(iav, "name", str(iav))
                        cat_pat = cls._category_escape_pattern(cat_name)
                        if cat_pat is None:
                            return None
                        parts.append(cat_pat)
                    else:
                        return None
                if not parts:
                    return None
                return re.compile(f"[{'^' if neg else ''}{''.join(parts)}]", flags)
        except re.error:
            return None
        return None

    @staticmethod
    def _neg_in_excludes_category(in_atom: tuple, cat_name: str) -> bool:
        kind, val, _ = in_atom
        if kind != "IN" or not val:
            return False
        if getattr(val[0][0], "name", str(val[0][0])) != "NEGATE":
            return False
        return any(
            getattr(iop, "name", str(iop)) == "CATEGORY"
            and getattr(iav, "name", str(iav)) == cat_name
            for iop, iav in val[1:]
        )

    @classmethod
    def _atoms_disjoint(cls, atom_a, atom_b) -> bool:
        """Return True only if atom_a and atom_b cannot match any common character."""
        if atom_a is None or atom_b is None:
            return False
        kind_a, val_a, ic_a = atom_a
        kind_b, val_b, ic_b = atom_b
        eff_ic = ic_a or ic_b

        if kind_a == "CATEGORY" and kind_b == "CATEGORY":
            return frozenset({val_a, val_b}) in cls._DISJOINT_CATEGORY_PAIRS

        pos_a = cls._expand_pos_atom(atom_a, eff_ic)
        pos_b = cls._expand_pos_atom(atom_b, eff_ic)
        if pos_a is not None and pos_b is not None:
            return pos_a.isdisjoint(pos_b)
        if pos_a is not None:
            re_b = cls._compile_atom_re(atom_b, eff_ic)
            return re_b is not None and all(re_b.fullmatch(ch) is None for ch in pos_a)
        if pos_b is not None:
            re_a = cls._compile_atom_re(atom_a, eff_ic)
            return re_a is not None and all(re_a.fullmatch(ch) is None for ch in pos_b)

        return (
            (kind_a == "IN" and kind_b == "CATEGORY" and cls._neg_in_excludes_category(atom_a, val_b))
            or (kind_b == "IN" and kind_a == "CATEGORY" and cls._neg_in_excludes_category(atom_b, val_a))
        )

    @staticmethod
    def _merge_prev_repeats(list_a: list, list_b: list) -> list:
        merged = list(list_a)
        for item in list_b:
            if item not in merged:
                merged.append(item)
        return merged

    @classmethod
    def _walk_keepalive_prompt_ast(
        cls,
        items,
        cur_ic: bool,
        in_rep: bool,
        prev_repeats: list,
        any_unbounded: int,
        maxrepeat: int,
        total_repeats: list[int],
    ) -> tuple[list, int]:
        """Validate prompt AST against nested, overlapping, and backreferenced ReDoS constructs."""
        for op, av in items:
            op_name = getattr(op, "name", str(op))
            if op_name.startswith("GROUPREF"):
                raise ValueError("Backreferences are disallowed in prompt regex")
            if op_name in ("MAX_REPEAT", "MIN_REPEAT", "POSSESSIVE_REPEAT"):
                lo, hi, sub = av
                if hi != maxrepeat and hi > 64:
                    raise ValueError("Bounded repetition exceeds maximum of 64")
                is_multi = hi == maxrepeat or hi > 1
                if is_multi:
                    total_repeats[0] += 1
                    if total_repeats[0] > 16:
                        raise ValueError("Too many repetitions in prompt regex")
                    if in_rep:
                        raise ValueError("Nested repetition in prompt regex")
                    if hasattr(sub, "getwidth") and sub.getwidth()[0] == 0:
                        raise ValueError("Zero-width-capable repetition in prompt regex")
                    if hi == maxrepeat and cls._ast_contains_any(sub):
                        any_unbounded += 1
                        if any_unbounded > 1:
                            raise ValueError("Multiple unbounded wildcard repetitions on path")
                    cur_atom = cls._unwrap_repeat_atom(sub, cur_ic)
                    for prev_atom in prev_repeats:
                        if not cls._atoms_disjoint(prev_atom, cur_atom):
                            raise ValueError("Adjacent overlapping repetitions in prompt regex")
                    _, any_unbounded = cls._walk_keepalive_prompt_ast(
                        sub,
                        cur_ic,
                        True,
                        [],
                        any_unbounded,
                        maxrepeat,
                        total_repeats,
                    )
                    if lo == 0:
                        prev_repeats = cls._merge_prev_repeats(prev_repeats, [cur_atom])
                    else:
                        prev_repeats = [cur_atom]
                else:
                    sub_prev, any_unbounded = cls._walk_keepalive_prompt_ast(
                        sub,
                        cur_ic,
                        in_rep,
                        prev_repeats,
                        any_unbounded,
                        maxrepeat,
                        total_repeats,
                    )
                    if lo == 0:
                        prev_repeats = cls._merge_prev_repeats(prev_repeats, sub_prev)
                    else:
                        prev_repeats = sub_prev
            elif op_name == "SUBPATTERN":
                add_flags, del_flags, sub_items = cls._unpack_subpattern(av)
                sub_ic = (
                    cur_ic or bool(add_flags & re.IGNORECASE)
                ) and not bool(del_flags & re.IGNORECASE)
                prev_repeats, any_unbounded = cls._walk_keepalive_prompt_ast(
                    sub_items,
                    sub_ic,
                    in_rep,
                    prev_repeats,
                    any_unbounded,
                    maxrepeat,
                    total_repeats,
                )
            elif op_name == "ATOMIC_GROUP":
                prev_repeats, any_unbounded = cls._walk_keepalive_prompt_ast(
                    av,
                    cur_ic,
                    in_rep,
                    prev_repeats,
                    any_unbounded,
                    maxrepeat,
                    total_repeats,
                )
            elif op_name == "BRANCH":
                if in_rep:
                    raise ValueError("Alternation inside repetition in prompt regex")
                merged_prev: list = []
                max_any = any_unbounded
                for branch in av[1]:
                    b_prev, b_any = cls._walk_keepalive_prompt_ast(
                        branch,
                        cur_ic,
                        in_rep,
                        list(prev_repeats),
                        any_unbounded,
                        maxrepeat,
                        total_repeats,
                    )
                    merged_prev = cls._merge_prev_repeats(merged_prev, b_prev)
                    max_any = max(max_any, b_any)
                prev_repeats = merged_prev
                any_unbounded = max_any
            elif op_name in ("ASSERT", "ASSERT_NOT"):
                _, any_unbounded = cls._walk_keepalive_prompt_ast(
                    av[1],
                    cur_ic,
                    in_rep,
                    [],
                    any_unbounded,
                    maxrepeat,
                    total_repeats,
                )
            elif op_name == "AT":
                continue
            elif op_name in ("LITERAL", "NOT_LITERAL", "IN", "ANY", "CATEGORY"):
                prev_repeats = []
            else:
                raise ValueError(f"Unsupported regex AST opcode: {op_name}")
        return prev_repeats, any_unbounded

    @classmethod
    def _compile_safe_keepalive_prompt_regex(cls, raw_prompt: str) -> re.Pattern[str] | None:
        """Compile a prompt regex safely in linear-time O(N), failing closed on unsafe input."""
        try:
            decoded = cls._decode_keepalive_prompt_escapes(raw_prompt)
            re_parser = getattr(re, "_parser", None)
            if re_parser is None:
                import sre_parse as re_parser

            parsed = re_parser.parse(decoded)
            verbose = bool(parsed.state.flags & re.VERBOSE)
            cls._validate_keepalive_syntactic_groups(decoded, verbose)
            init_ic = bool(parsed.state.flags & re.IGNORECASE)
            cls._walk_keepalive_prompt_ast(
                parsed,
                init_ic,
                False,
                [],
                0,
                re_parser.MAXREPEAT,
                [0],
            )
            return re.compile(decoded)
        except (re.error, ValueError) as exc:
            _LOGGER.debug("Rejected unsafe/invalid keepalive prompt regex: %s", exc)
            return None

    def _get_keepalive_prompt_regex(self) -> re.Pattern[str] | None:
        """Return compiled prompt regex for this node, or None if invalid/unsafe."""
        raw_prompt = (
            self.tags.get("prompt") if isinstance(getattr(self, "tags", None), dict) else None
        )
        if raw_prompt is None or (isinstance(raw_prompt, (str, bytes)) and not raw_prompt.strip()):
            return self._DEFAULT_KEEPALIVE_PROMPT_RE
        if isinstance(raw_prompt, bytes):
            raw_prompt_str = raw_prompt.decode("utf-8", errors="replace")
        elif isinstance(raw_prompt, str):
            raw_prompt_str = raw_prompt
        else:
            return None
        if len(raw_prompt_str) > self._MAX_KEEPALIVE_PROMPT_CHARS:
            return None

        lock, _ = self._ensure_keepalive_sync_primitives()
        with lock:
            cache = self._keepalive_prompt_cache
            if raw_prompt_str in cache:
                return cache[raw_prompt_str]
            compiled = self._compile_safe_keepalive_prompt_regex(raw_prompt_str)
            if len(cache) >= 32:
                cache.clear()
            cache[raw_prompt_str] = compiled
            return compiled

    def _should_send_keepalive(self) -> bool:
        """Validate session, PTY liveness, terminal state, and prompt readiness before Ctrl+E."""
        try:
            lock, state = self._ensure_keepalive_sync_primitives()
            with lock:
                if not self._is_keepalive_session_eligible():
                    return False
                alive, child_fd = self._is_keepalive_child_alive()
                if not alive:
                    return False
                if self._is_child_connpy_active(child_fd):
                    return False

                snap = self._snapshot_mylog_bytes()
                if snap is None:
                    return False
                mylog_obj, raw_bytes = snap
                if state["mylog_id"] != id(mylog_obj) or len(raw_bytes) < state["scan_offset"]:
                    state["mylog_id"] = id(mylog_obj)
                    state["scan_offset"] = 0
                    state["alt_screen_active"] = False
                    state["pre_auth_baseline_len"] = 0
                if not raw_bytes:
                    return False

                delta = raw_bytes[state["scan_offset"]:]
                m_inc = self._TRAILING_INCOMPLETE_ALT_RE.search(delta)
                complete = delta[:m_inc.start()] if m_inc is not None else delta
                state["scan_offset"] += len(complete)

                for match in self._ALT_SCREEN_CSI_RE.finditer(complete):
                    if match.group(1) is None:
                        state["alt_screen_active"] = False
                    else:
                        is_enter = match.group(2) == b"h"
                        for param in match.group(1).split(b";"):
                            if param in (b"47", b"1047", b"1049"):
                                state["alt_screen_active"] = is_enter

                if state["alt_screen_active"] or m_inc is not None:
                    return False

                if (
                    getattr(self, "missingtext", False)
                    and len(raw_bytes) <= state["pre_auth_baseline_len"]
                ):
                    return False

                if len(raw_bytes) > self._KEEPALIVE_TAIL_BYTES:
                    tail_bytes = raw_bytes[-self._KEEPALIVE_TAIL_BYTES:]
                    skip = 0
                    while skip < 3 and skip < len(tail_bytes) and (tail_bytes[skip] & 0xC0) == 0x80:
                        skip += 1
                    if skip:
                        tail_bytes = tail_bytes[skip:]
                else:
                    tail_bytes = raw_bytes

                tail_str = tail_bytes.decode("utf-8", errors="replace")
                last_nl = tail_str.rfind("\n")
                last_raw_seg = tail_str[last_nl + 1:] if last_nl != -1 else tail_str
                seg_clean = self._logclean(last_raw_seg, True) or ""
                if (
                    last_nl != -1
                    and not seg_clean.strip()
                    and not self._VERTICAL_CURSOR_UP_RE.search(last_raw_seg)
                ):
                    return False

                cleaned_tail = self._logclean(tail_str, True) or ""
                non_empty = [ln for ln in cleaned_tail.split("\n") if ln.strip()]
                if not non_empty:
                    return False
                active_line = non_empty[-1][-self._MAX_KEEPALIVE_LINE_CHARS:]

                if self._KEEPALIVE_BLOCKED_TAIL_RE.search(active_line):
                    return False

                prompt_re = self._get_keepalive_prompt_regex()
                if prompt_re is None:
                    return False

                matched = bool(prompt_re.search(active_line))
                if not matched:
                    m_sp = self._TRAILING_SPACE_BEFORE_ANSI_RE.search(last_raw_seg)
                    if m_sp is not None:
                        trailing_ws = m_sp.group(0)[0]
                        matched = bool(
                            prompt_re.search((active_line + trailing_ws)[-self._MAX_KEEPALIVE_LINE_CHARS:])
                        )
                if not matched:
                    return False

                if getattr(self, "missingtext", False):
                    self.missingtext = False
                    state["pre_auth_baseline_len"] = 0
                return True
        except Exception as exc:  # noqa: BLE001
            _LOGGER.debug("Keepalive readiness check failed: %s", exc)
            return False

    @MethodHook
    def _keepalive(self):
        # Send keepalive ctrl+e when idletime passed without new inputs on interact
        if not self._is_keepalive_session_eligible():
            return
        self.lastinput = time()
        t = threading.current_thread()
        while getattr(t, "do_run", True):
            if self._is_local_protocol():
                break
            alive, _ = self._is_keepalive_child_alive()
            if not alive:
                break
            idle_budget = self._effective_keepalive_idletime()
            if idle_budget <= 0.0:
                sleep(1)
                continue
            raw_last = getattr(self, "lastinput", None)
            if isinstance(raw_last, bool) or not isinstance(raw_last, (int, float)):
                last_in = time()
                self.lastinput = last_in
            else:
                last_in = float(raw_last)
            if time() - last_in >= idle_budget and self._should_send_keepalive():
                try:
                    self.child.sendcontrol("e")
                    self.lastinput = time()
                except Exception as exc:  # noqa: BLE001
                    _LOGGER.debug("Keepalive sendcontrol failed: %s", exc)
                    alive_after, _ = self._is_keepalive_child_alive()
                    if not alive_after:
                        break
            sleep(1)


    def _setup_interact_environment(
        self,
        debug=False,
        logger=None,
        async_mode=False,
        hud_mux=None,
        *,
        dimensions: tuple[int, int] | None = None,
        use_local_tty_size: bool = True,
    ):
        try:
            norm_dims = _normalize_pty_dimensions(dimensions)
            if hud_mux is not None and not hud_mux.dormant_small_tty:
                self.child.setwinsize(max(1, hud_mux.rows - 1), hud_mux.cols)
            elif norm_dims is not None:
                self.child.setwinsize(norm_dims[0], norm_dims[1])
            elif use_local_tty_size:
                size = re.search('columns=([0-9]+).*lines=([0-9]+)',str(os.get_terminal_size()))
                self.child.setwinsize(int(size.group(2)),int(size.group(1)))
        except OSError:
            pass
        if async_mode:
            self._interact_debug = bool(debug)
        else:
            self.__dict__.pop("_interact_debug", None)
        if logger and self.protocol != "local":
            port_str = f":{self.port}" if self.port and self.protocol not in ["ssm", "kubectl", "docker"] else ""
            logger("success", f"Connected to {self.unique} at {self.host}{port_str} via: {self.protocol}")

        # Always initialize self.mylog to capture terminal context for the AI Copilot
        if not hasattr(self, 'mylog'):
            self.mylog = self._ThreadSafeBytesIO()
            
        if not async_mode:
            self.child.logfile_read = self.mylog
            
        # Only start disk-logging tasks if logfile is configured
        if hasattr(self, "logfile") and not async_mode:
            # Start the _savelog thread (sync mode)
            log_thread = threading.Thread(target=self._savelog)
            log_thread.daemon = True
            log_thread.start()
        if getattr(self, "missingtext", False) and not async_mode:
            print(self.child.after.decode(), end="")
        sync_handoff = (not async_mode) and bool(self.__dict__.pop("_handoff_is_tui", False))
        sync_handoff_bytes = (
            (self.__dict__.pop("_handoff_initial_bytes", b"") or b"")
            if sync_handoff
            else b""
        )
        sync_mosh_bytes = (
            (self.__dict__.pop("_mosh_initial_frame_bytes", b"") or b"")
            if not async_mode
            else b""
        )
        if not async_mode:
            self.__dict__.pop("_mosh_hud_active", None)
            self.__dict__.pop("_mosh_explicit_init", None)
            self.__dict__.pop("_mosh_no_init_active", None)
            self.__dict__.pop("_mosh_post_cmds_ran", None)
        self._reset_keepalive_state()
        if sync_handoff and sync_handoff_bytes:
            if hasattr(self, "mylog"):
                self.mylog.write(sync_handoff_bytes)
            if not debug:
                print(sync_handoff_bytes.decode("utf-8", errors="replace"), end="")
        elif not sync_handoff and sync_mosh_bytes:
            if hasattr(self, "mylog"):
                self.mylog.write(_strip_outer_alt_screen_enter(sync_mosh_bytes))
            if not debug:
                stdout_buf = getattr(sys.stdout, "buffer", None)
                if stdout_buf is not None:
                    stdout_buf.write(sync_mosh_bytes)
                    stdout_buf.flush()
                else:
                    print(sync_mosh_bytes.decode("utf-8", errors="replace"), end="", flush=True)
        if self._is_keepalive_session_eligible() and not async_mode:
            x = threading.Thread(target=self._keepalive)
            x.daemon = True
            x.start()
        if debug and hasattr(self, "mylog") and not async_mode:
            print(self.mylog.getvalue().decode("utf-8", errors="replace"))

    def _teardown_interact_environment(self):
        if 'logfile' in dir(self) and hasattr(self, 'mylog'):
            with open(self.logfile, "w") as f:
                f.write(self._logclean(self.mylog.getvalue().decode(), True))

    def _write_clean_logfile(self, raw_log: str) -> None:
        """Clean and synchronously write raw log output to self.logfile."""
        cleaned_log = self._logclean(raw_log, True)
        with open(self.logfile, "w") as f:
            f.write(cleaned_log)

    def _is_child_connpy_active(self, child_fd: int) -> bool:
        if self.protocol != "local":
            return False
        try:
            fg_pgid = os.tcgetpgrp(child_fd)
            if fg_pgid <= 0:
                return False
            cmdline_path = f"/proc/{fg_pgid}/cmdline"
            if os.path.exists(cmdline_path):
                with open(cmdline_path, "rb") as f:
                    raw_args = f.read().split(b"\x00")
                    is_active = False
                    for raw_arg in raw_args:
                        arg_str = raw_arg.decode(errors="ignore")
                        if not arg_str:
                            continue
                        base_name = os.path.basename(arg_str)
                        if base_name in ["conn", "connpy", "connapp"] or "connpy" in arg_str or "connapp" in arg_str:
                            is_active = True
                            break

                    return is_active
        except Exception as exc:  # noqa: BLE001
            _LOGGER.debug("Failed checking active connpy process: %s", exc)
        return False

    async def _emit_osc133_b_marker(self, pos: int) -> None:
        """Emit OSC 133;B;{pos} boundary marker through hud_mux._lock when active."""
        marker = f"\x1b]133;B;{pos}\x07".encode("ascii")
        active_mux = getattr(self, "_active_hud_mux", None)
        if active_mux is not None:
            try:
                active_mux.write_remote_output(marker)
            except Exception as exc:  # noqa: BLE001
                _LOGGER.debug("Failed writing OSC 133 marker to HUD mux: %s", exc)
            return
        stream = getattr(self, "current_local_stream", None)
        if stream is not None:
            try:
                await stream.write(marker)
            except Exception as exc:  # noqa: BLE001
                _LOGGER.debug("Failed writing OSC 133 marker: %s", exc)

    async def _async_interact_loop(self, local_stream, resize_callback, copilot_handler=None, hud_mux=None):
        import inspect

        use_hud = hud_mux is not None and isinstance(local_stream, LocalStream)
        local_stream.setup(resize_callback=resize_callback)
        self.current_local_stream = local_stream
        self._active_hud_mux = hud_mux if use_hud else None
        hotkey_scanner = None
        _non_hud_sanitizer = None
        _non_hud_tracker = None
        _non_hud_paste_scanner = None
        active_timer_cancels: set = set()
        try:
            child_fd = self.child.child_fd
            loop = asyncio.get_running_loop()

            if use_hud:
                from .cli.hud_mux import HudHotkeyScanner

                hotkey_scanner = HudHotkeyScanner(hud_mux.hotkeys, include_copilot_hotkey=True)
                with hud_mux._lock:
                    hud_mux.tracker.child_fd = child_fd

                def _loop_timer_scheduler(delay: float, cb):
                    cancel_ref: list = []

                    def _cancel() -> None:
                        handle.cancel()
                        if cancel_ref:
                            active_timer_cancels.discard(cancel_ref[0])

                    def _fire() -> None:
                        if cancel_ref:
                            active_timer_cancels.discard(cancel_ref[0])
                        cb()

                    handle = loop.call_later(max(0.0, float(delay)), _fire)
                    cancel_ref.append(_cancel)
                    active_timer_cancels.add(_cancel)
                    return _cancel

                hud_mux.set_timer_scheduler(_loop_timer_scheduler)
                hud_mux.enter()
            else:
                from .cli.hud_mux import (
                    BracketedPasteSpanScanner,
                    HudStreamSanitizer,
                    LiveShadowInputTracker,
                )

                _non_hud_sanitizer = HudStreamSanitizer(24, 80)
                _non_hud_paste_scanner = BracketedPasteSpanScanner()

            from .mcp_core.redactor import collect_node_known_secrets
            from .services.completion_service import (
                TerminalLineTracker,
                classify_completion_risk_tier,
                enqueue_captured_commands_nowait,
                resolve_completion_os_family,
                should_drop_command,
            )

            _node_tags = getattr(self, "tags", None)
            _prompt_re_str = (
                _node_tags.get("prompt", "")
                if isinstance(_node_tags, dict) and isinstance(_node_tags.get("prompt"), str)
                else ""
            )
            _os_hint = (
                str(_node_tags.get("os") or "")
                if isinstance(_node_tags, dict)
                else ""
            )
            self._active_os_hint = _os_hint
            _eff_proto = str(getattr(self, "_orig_protocol", None) or getattr(self, "protocol", "ssh") or "ssh")
            _active_proto = str(getattr(self, "protocol", "") or "").strip().lower()
            _session_known_secrets = collect_node_known_secrets(
                str(getattr(self, "unique", "") or ""),
                getattr(self, "config", None),
                decrypt_secrets=False,
            )
            self._session_known_secrets = _session_known_secrets
            _line_tracker = TerminalLineTracker(
                prompt_regex=_prompt_re_str or r">$|#$|\$$|>.$|#.$|\$.$",
                os_family=_os_hint,
                protocol=_eff_proto,
                child_fd=child_fd,
            )
            self._completion_line_tracker = _line_tracker
            if use_hud and _prompt_re_str:
                with hud_mux._lock:
                    if not hud_mux.tracker._raw_prompt_regex:
                        hud_mux.tracker.configure(prompt_regex=_prompt_re_str)
            if not use_hud:
                _non_hud_tracker = LiveShadowInputTracker(
                    protocol=_eff_proto,
                    os_family=resolve_completion_os_family(_os_hint),
                    child_fd=child_fd,
                    prompt_regex=_prompt_re_str,
                )

            # 1. Flush initial TUI handoff, Mosh initial frame, or ghost buffer (Clean UX)
            interact_debug = bool(self.__dict__.pop("_interact_debug", False))
            handoff_is_tui = bool(self.__dict__.pop("_handoff_is_tui", False))
            handoff_initial = self.__dict__.pop("_handoff_initial_bytes", b"") or b""
            mosh_initial = self.__dict__.pop("_mosh_initial_frame_bytes", b"") or b""
            mosh_hud_active = bool(self.__dict__.pop("_mosh_hud_active", False))
            mosh_explicit_init = bool(self.__dict__.pop("_mosh_explicit_init", False))
            mosh_no_init_active = bool(self.__dict__.pop("_mosh_no_init_active", False))
            mosh_post_cmds_ran = bool(self.__dict__.pop("_mosh_post_cmds_ran", False))
            ghost_buffer = b""
            if handoff_is_tui:
                replay_bytes = handoff_initial + (self.child.buffer or b"")
                ghost_buffer = replay_bytes
                if replay_bytes:
                    has_alt = bool(_ALT_SCREEN_ENTER_RE.search(replay_bytes))
                    if has_alt or not isinstance(local_stream, LocalStream) or use_hud:
                        stream_payload = replay_bytes
                    else:
                        stream_payload = b"\r\n" + replay_bytes.lstrip(b"\r\n")
                    await local_stream.write(stream_payload)
                    if use_hud:
                        saw_v = hud_mux.consume_vertical_jump()
                        alt_now = hud_mux.alt_screen_active
                        with hud_mux._lock:
                            hud_mux.tracker.on_output(
                                replay_bytes,
                                saw_vertical_cursor_jump=saw_v,
                                alt_screen_active=alt_now,
                            )
                        hud_mux.refresh_hud()
                    elif _non_hud_sanitizer is not None and _non_hud_tracker is not None:
                        _nh_res = _non_hud_sanitizer.advance_state_only(
                            replay_bytes, now=_time_mod.monotonic()
                        )
                        _non_hud_tracker.on_output(
                            replay_bytes,
                            saw_vertical_cursor_jump=_nh_res.saw_vertical_jump,
                            alt_screen_active=_non_hud_sanitizer.alt_screen_active,
                        )
                    if hasattr(self, "mylog"):
                        self.mylog.write(replay_bytes)
                    _line_tracker.on_output(replay_bytes)
            elif mosh_initial:
                replay_mosh = mosh_initial + (self.child.buffer or b"")
                ghost_buffer = replay_mosh
                if (use_hud or mosh_hud_active) and not mosh_explicit_init:
                    stream_mosh = _strip_outer_alt_screen_enter(replay_mosh)
                else:
                    stream_mosh = replay_mosh
                if (
                    not interact_debug
                    and _MOSH_SCREEN_CLEAR_RE.search(stream_mosh) is None
                ):
                    m_lead_alt = _ALT_SCREEN_ENTER_RE.match(stream_mosh)
                    if m_lead_alt is not None:
                        stream_mosh = (
                            stream_mosh[: m_lead_alt.end()]
                            + b"\x1b[H\x1b[2J"
                            + stream_mosh[m_lead_alt.end() :]
                        )
                    else:
                        stream_mosh = b"\x1b[H\x1b[2J" + stream_mosh
                await local_stream.write(stream_mosh)
                if use_hud:
                    saw_v = hud_mux.consume_vertical_jump()
                    alt_now = hud_mux.alt_screen_active
                    with hud_mux._lock:
                        hud_mux.tracker.on_output(
                            stream_mosh,
                            saw_vertical_cursor_jump=saw_v,
                            alt_screen_active=alt_now,
                        )
                    hud_mux.refresh_hud()
                elif _non_hud_sanitizer is not None and _non_hud_tracker is not None:
                    _nh_res = _non_hud_sanitizer.advance_state_only(
                        stream_mosh, now=_time_mod.monotonic()
                    )
                    _non_hud_tracker.on_output(
                        stream_mosh,
                        saw_vertical_cursor_jump=_nh_res.saw_vertical_jump,
                        alt_screen_active=_non_hud_sanitizer.alt_screen_active,
                    )
                mylog_mosh = _strip_outer_alt_screen_enter(replay_mosh)
                if hasattr(self, "mylog"):
                    self.mylog.write(mylog_mosh)
                _line_tracker.on_output(mylog_mosh)
            else:
                if getattr(self, "missingtext", False):
                    # If we are missing the password, we MUST show the password prompt
                    ghost_buffer = (self.child.after or b"") + (self.child.buffer or b"")
                else:
                    # We auto-logged in. Hide the messy password negotiation and just keep any pending live stream.
                    ghost_buffer = self.child.buffer or b""

                # Fix user's pet peeve: Strip leading newlines to avoid the empty lines
                # the router echoes after receiving the password or blank line.
                if not getattr(self, "missingtext", False):
                    ghost_buffer = ghost_buffer.lstrip(b"\r\n ")

                if ghost_buffer:
                    # Add a single clean newline so it doesn't merge with the Connected message
                    await local_stream.write(b"\r\n" + ghost_buffer)
                    if use_hud:
                        saw_v = hud_mux.consume_vertical_jump()
                        alt_now = hud_mux.alt_screen_active
                        with hud_mux._lock:
                            hud_mux.tracker.on_output(
                                b"\r\n" + ghost_buffer,
                                saw_vertical_cursor_jump=saw_v,
                                alt_screen_active=alt_now,
                            )
                        hud_mux.refresh_hud()
                    elif _non_hud_sanitizer is not None and _non_hud_tracker is not None:
                        _nh_res = _non_hud_sanitizer.advance_state_only(
                            b"\r\n" + ghost_buffer, now=_time_mod.monotonic()
                        )
                        _non_hud_tracker.on_output(
                            b"\r\n" + ghost_buffer,
                            saw_vertical_cursor_jump=_nh_res.saw_vertical_jump,
                            alt_screen_active=_non_hud_sanitizer.alt_screen_active,
                        )
                    if hasattr(self, "mylog"):
                        self.mylog.write(b"\n" + ghost_buffer)
                    _line_tracker.on_output(b"\n" + ghost_buffer)

                self._mark_keepalive_pre_auth_baseline()

            self.child.buffer = b""
            self.child.before = b""
            self.child.after = b""

            # 2. Set child fd non-blocking
            flags = fcntl.fcntl(child_fd, fcntl.F_GETFL)
            fcntl.fcntl(child_fd, fcntl.F_SETFL, flags | os.O_NONBLOCK)

            loop = asyncio.get_running_loop()
            child_reader_queue = asyncio.Queue()

            # Reset and track command byte positions for copilot context navigation
            # Each entry is (byte_position, command_text_or_None)
            self.cmd_byte_positions = [(self.mylog.tell() if hasattr(self, "mylog") else 0, None)]

            def _record_verified_hud_commands(entries) -> None:
                if not use_hud or not entries:
                    return
                recorded_any = False
                eff_fam = _line_tracker._effective_os_family()
                incog = bool(getattr(self, "incognito", False)) or hud_mux.incognito
                hist_on = hud_mux.history_enabled
                for raw_cmd, cmd_mode in entries:
                    if should_drop_command(
                        raw_cmd,
                        incognito=incog,
                        history_enabled=hist_on,
                        known_secrets=_session_known_secrets,
                    ):
                        continue
                    clean_cmd = raw_cmd.strip()
                    if not clean_cmd:
                        continue
                    rtier = classify_completion_risk_tier(clean_cmd, os_family=eff_fam)
                    hud_mux.bootstrap_cache.observe_session_command(
                        clean_cmd, cli_mode=cmd_mode, risk_tier=rtier
                    )
                    recorded_any = True
                if recorded_any and not hud_mux.modal_suspended:
                    hud_mux.refresh_hud()
            
            def _child_read_ready():
                try:
                    # Increase buffer to 64KB for better high-speed handling
                    data = os.read(child_fd, 65536)
                    if data:
                        child_reader_queue.put_nowait(data)
                    else:
                        child_reader_queue.put_nowait(b'')
                except BlockingIOError:
                    pass
                except OSError:
                    child_reader_queue.put_nowait(b'')
                    
            loop.add_reader(child_fd, _child_read_ready)
            if (
                _active_proto == "mosh"
                and not getattr(self, "missingtext", False)
                and not handoff_is_tui
                and (mosh_post_cmds_ran or not mosh_initial)
                and (
                    mosh_no_init_active
                    or (not use_hud and not mosh_hud_active)
                    or mosh_explicit_init
                )
            ):
                _trigger_local_mosh_repaint(
                    child_fd,
                    getattr(getattr(self, "child", None), "pid", None),
                )
            self.lastinput = time()
            
            async def _run_completion_popup():
                import tty as _tty

                from .cli.hud_mux import query_terminal_winsize

                cur_r, cur_c = query_terminal_winsize(local_stream.stdout_fd, (hud_mux.rows, hud_mux.cols))
                popup_res = None
                local_stream.stop_reading()
                try:
                    hud_mux.suspend_for_modal(reset_scroll_region=False)
                    try:
                        try:
                            from .cli.completion_popup import (
                                run_completion_popup_async,
                            )
                        except ImportError:
                            popup_res = None
                        else:
                            from .services.completion_service import (
                                CompletionService,
                            )

                            backend = None
                            if getattr(self, "config", None) not in ("", None):
                                with suppress(Exception):
                                    backend = CompletionService(self.config)
                            popup_res = await run_completion_popup_async(
                                bootstrap_cache=hud_mux.bootstrap_cache,
                                initial_query=hud_mux.tracker.shadow_line,
                                cli_mode=hud_mux.tracker.cli_mode,
                                os_family=hud_mux.os_alias or "unknown",
                                completion_backend=backend,
                                node_id=str(getattr(self, "unique", "") or ""),
                                rows=cur_r,
                                cols=cur_c,
                                handle_sigint=False,
                                protocol=_eff_proto,
                                alt_screen_active=hud_mux.alt_screen_active,
                                hud_mux=hud_mux,
                                stdin_fd=local_stream.stdin_fd,
                                stdout_fd=local_stream.stdout_fd,
                                theme=hud_mux.palette,
                            )
                    except Exception as exc:  # noqa: BLE001
                        _LOGGER.debug("Completion popup failed: %s", exc)
                    finally:
                        hud_mux.resume_from_modal()
                        with suppress(Exception):
                            _tty.setraw(local_stream.stdin_fd)
                        if hasattr(local_stream, "reinstall_sigwinch_and_catchup"):
                            local_stream.reinstall_sigwinch_and_catchup()
                        if _active_proto == "mosh":
                            _trigger_local_mosh_repaint(
                                child_fd,
                                getattr(getattr(self, "child", None), "pid", None),
                            )
                    # R1: Inject accepted command strictly AFTER teardown & mosh repaint.
                    if popup_res is not None and popup_res.action == "accept" and popup_res.command:
                        payload = hud_mux.tracker.build_accept_payload(popup_res.command)
                        if payload:
                            wrote_ok = False
                            with suppress(OSError):
                                os.write(child_fd, payload)
                                wrote_ok = True
                            if wrote_ok and callable(getattr(_line_tracker, "on_input", None)):
                                _line_tracker.on_input(payload)
                        hud_mux.tracker.apply_accepted_command(popup_res.command)
                        hud_mux.refresh_hud(force=True)
                finally:
                    local_stream.start_reading()

            def _write_pty_passthrough(raw: bytes) -> bool:
                if not raw:
                    return True
                try:
                    os.write(child_fd, raw)
                except OSError:
                    return False
                if callable(getattr(_line_tracker, "on_input", None)):
                    _line_tracker.on_input(raw)
                if use_hud:
                    if hud_mux.clear_transient_status():
                        hud_mux.refresh_hud()
                    hud_mux.tracker.on_input(raw)
                self.lastinput = time()
                return True

            async def _invoke_copilot() -> None:
                def to_str(val):
                    if isinstance(val, bytes):
                        return val.decode(errors="replace")
                    return str(val) if val is not None else "unknown"

                node_info = {
                    "name": to_str(getattr(self, "unique", "unknown")),
                    "host": to_str(getattr(self, "host", "unknown")),
                    "protocol": _eff_proto,
                }
                if isinstance(getattr(self, "tags", None), dict):
                    node_info["os"] = to_str(self.tags.get("os", "unknown"))
                    node_info["prompt"] = to_str(self.tags.get("prompt", r'>$|#$|\$$|>.$|#.$|\$.$'))

                accepts_hud_kw = False
                if use_hud and hud_mux.active:
                    try:
                        params = inspect.signature(copilot_handler).parameters
                        accepts_hud_kw = "hud_mux" in params or any(
                            p.kind == inspect.Parameter.VAR_KEYWORD for p in params.values()
                        )
                    except (TypeError, ValueError):
                        accepts_hud_kw = False
                if use_hud and hud_mux.active and accepts_hud_kw:
                    await copilot_handler(
                        self.mylog.getvalue(),
                        node_info,
                        local_stream,
                        child_fd,
                        self.cmd_byte_positions,
                        hud_mux=hud_mux,
                    )
                elif use_hud:
                    with hud_mux.modal_overlay_scope(reset_scroll_region=True):
                        try:
                            await copilot_handler(
                                self.mylog.getvalue(),
                                node_info,
                                local_stream,
                                child_fd,
                                self.cmd_byte_positions,
                            )
                        finally:
                            cstate = getattr(local_stream, "copilot_state", None)
                            if isinstance(cstate, dict):
                                hud_mux.update_copilot_state(
                                    persona=str(cstate.get("persona") or "engineer"),
                                    trust=bool(cstate.get("trust_mode", False)),
                                )
                else:
                    await copilot_handler(
                        self.mylog.getvalue(),
                        node_info,
                        local_stream,
                        child_fd,
                        self.cmd_byte_positions,
                    )

            async def _forward_pty_bytes(raw_bytes: bytes) -> bool:
                if not raw_bytes:
                    return True
                # In HUD mode, HudHotkeyScanner(..., include_copilot_hotkey=True) is the
                # exclusive Ctrl+Space detector; any b'\x00' arriving here is pasted or nested.
                if not use_hud and _non_hud_paste_scanner is not None:
                    has_unpasted_nul = _non_hud_paste_scanner.contains_unpasted_nul(raw_bytes)
                    if copilot_handler and has_unpasted_nul:
                        if _non_hud_tracker is not None:
                            _non_hud_tracker.refresh_echo_state()
                        if (
                            self._is_child_connpy_active(child_fd)
                            or (_non_hud_sanitizer is not None and _non_hud_sanitizer.alt_screen_active)
                            or (_non_hud_tracker is not None and _non_hud_tracker.is_sensitive_or_echo_off)
                        ):
                            return _write_pty_passthrough(raw_bytes)
                        await _invoke_copilot()
                        return True
                    if b"\x00" in raw_bytes:
                        return _write_pty_passthrough(raw_bytes)
                elif use_hud and b"\x00" in raw_bytes:
                    return _write_pty_passthrough(raw_bytes)

                if use_hud and hud_mux.clear_transient_status():
                    hud_mux.refresh_hud()

                if hasattr(self, "mylog") and (
                    b"\r" in raw_bytes or b"\n" in raw_bytes or b"\x03" in raw_bytes
                ):
                    pos = self.mylog.tell()
                    marker_cmd = "CANCELLED" if b"\x03" in raw_bytes else None
                    self.cmd_byte_positions.append((pos, marker_cmd))
                    if b"\r" in raw_bytes or b"\n" in raw_bytes:
                        await self._emit_osc133_b_marker(pos)

                try:
                    os.write(child_fd, raw_bytes)
                except OSError:
                    return False
                _line_tracker.on_input(raw_bytes)
                if use_hud:
                    hud_mux.tracker.on_input(raw_bytes)
                    hud_mux.refresh_hud()
                self.lastinput = time()
                return True

            async def _dispatch_hud_events(events) -> bool:
                for kind, action, raw in events:
                    if kind == "bytes":
                        if not await _forward_pty_bytes(raw):
                            return False
                        continue
                    # Hotkey eligibility gate (strict pass-through when ineligible)
                    nested_connpy = self._is_child_connpy_active(child_fd)
                    if use_hud:
                        hud_mux.tracker.refresh_echo_state()
                    if action == "copilot":
                        copilot_ineligible = (
                            nested_connpy
                            or hud_mux.alt_screen_active
                            or hud_mux.tracker.is_sensitive_or_echo_off
                        )
                        if copilot_ineligible or not copilot_handler:
                            if not _write_pty_passthrough(raw):
                                return False
                        else:
                            await _invoke_copilot()
                        continue
                    base_ineligible = (
                        nested_connpy
                        or hud_mux.alt_screen_active
                        or hud_mux.tracker.is_sensitive_or_echo_off
                        or hud_mux.dormant_small_tty
                    )
                    if action in ("accept", "next", "prev"):
                        active_match, _, _ = hud_mux.get_active_match()
                        ineligible = (
                            base_ineligible
                            or not hud_mux.tracker.shadow_line
                            or hud_mux.tracker.mosh_conservative_active
                            or active_match is None
                        )
                    else:
                        ineligible = base_ineligible

                    if ineligible:
                        if not await _forward_pty_bytes(raw):
                            return False
                        continue

                    if action == "accept":
                        active_match, _, _ = hud_mux.get_active_match()
                        if active_match is not None:
                            cmd_txt = str(active_match.get("command") or "")
                            payload = hud_mux.tracker.build_accept_payload(cmd_txt)
                            if payload:
                                try:
                                    os.write(child_fd, payload)
                                except OSError:
                                    return False
                                if callable(getattr(_line_tracker, "on_input", None)):
                                    _line_tracker.on_input(payload)
                            hud_mux.tracker.apply_accepted_command(cmd_txt)
                            hud_mux.refresh_hud(force=True)
                    elif action == "next":
                        hud_mux.cycle_match(1)
                    elif action == "prev":
                        hud_mux.cycle_match(-1)
                    elif action == "popup":
                        await _run_completion_popup()
                    else:
                        ext_cb = hud_mux.get_hotkey_callback(action)
                        if ext_cb is not None:
                            ext_cb()
                        elif not await _forward_pty_bytes(raw):
                            return False
                return True

            async def ingress_task():
                while True:
                    if use_hud and hotkey_scanner is not None and hotkey_scanner.has_pending():
                        deadline = hotkey_scanner.next_deadline()
                        wait_s = max(0.001, (deadline - _time_mod.monotonic()) if deadline is not None else 0.025)
                        try:
                            data = await asyncio.wait_for(local_stream.read(), timeout=wait_s)
                        except (asyncio.TimeoutError, TimeoutError):  # noqa: UP041
                            expired_events = hotkey_scanner.flush_expired(_time_mod.monotonic())
                            if expired_events and not await _dispatch_hud_events(expired_events):
                                break
                            continue
                    else:
                        data = await local_stream.read()
                    if not data:
                        break

                    if use_hud and hotkey_scanner is not None:
                        if self._is_child_connpy_active(child_fd):
                            if not await _forward_pty_bytes(data):
                                break
                        else:
                            events = hotkey_scanner.feed(data, _time_mod.monotonic())
                            if not await _dispatch_hud_events(events):
                                break
                        continue

                    if not await _forward_pty_bytes(data):
                        break
                    
            async def egress_task():
                # Continue stripping newlines from the live stream until we hit real text
                skip_newlines = (
                    (not getattr(self, "missingtext", False))
                    and (not ghost_buffer)
                    and (not handoff_is_tui)
                )
                while True:
                    data = await child_reader_queue.get()
                    if not data:
                        break
                    
                    # Batching Optimization: Drain the queue to batch writes during high-volume bursts
                    # Helps the terminal parse ANSI faster and reduces syscalls.
                    chunks = [data]
                    while not child_reader_queue.empty():
                        try:
                            extra = child_reader_queue.get_nowait()
                            if not extra:
                                chunks.append(b'') # Re-put EOF later or handle it
                                break
                            chunks.append(extra)
                        except asyncio.QueueEmpty:
                            break
                    
                    has_eof = chunks[-1] == b''
                    if has_eof:
                        chunks.pop()
                    
                    if chunks:
                        combined_data = b''.join(chunks)
                        if skip_newlines:
                            stripped = combined_data.lstrip(b'\r\n')
                            if stripped:
                                skip_newlines = False
                                combined_data = stripped
                            else:
                                if has_eof:
                                    break
                                continue
                                
                        await local_stream.write(combined_data)
                        if use_hud:
                            saw_v = hud_mux.consume_vertical_jump()
                            alt_now = hud_mux.alt_screen_active
                            with hud_mux._lock:
                                _trk_changed = hud_mux.tracker.on_output(
                                    combined_data,
                                    saw_vertical_cursor_jump=saw_v,
                                    alt_screen_active=alt_now,
                                )
                            if _trk_changed:
                                hud_mux.refresh_hud()
                        elif _non_hud_sanitizer is not None and _non_hud_tracker is not None:
                            _nh_res = _non_hud_sanitizer.advance_state_only(
                                combined_data, now=_time_mod.monotonic()
                            )
                            _non_hud_tracker.on_output(
                                combined_data,
                                saw_vertical_cursor_jump=_nh_res.saw_vertical_jump,
                                alt_screen_active=_non_hud_sanitizer.alt_screen_active,
                            )
                        if hasattr(self, 'mylog'):
                            self.mylog.write(combined_data)
                        captured_cmds = _line_tracker.on_output(combined_data)
                        if captured_cmds:
                            if use_hud:
                                _record_verified_hud_commands(captured_cmds)
                            if not getattr(self, "incognito", False):
                                enqueue_captured_commands_nowait(
                                    getattr(self, "config", None),
                                    node_id=str(getattr(self, "unique", "") or ""),
                                    node_unique_id=str(getattr(self, "unique_id", "") or ""),
                                    entries=captured_cmds,
                                    os_hint=str(getattr(self, "_active_os_hint", "") or _os_hint),
                                    protocol=_eff_proto,
                                    incognito=bool(getattr(self, "incognito", False)),
                                    tags=getattr(self, "tags", None),
                                )
                    
                    if has_eof:
                        break
                        
            async def keepalive_task():
                if not self._is_keepalive_session_eligible():
                    return
                while True:
                    await asyncio.sleep(1)
                    if self._is_local_protocol():
                        break
                    alive, _ = self._is_keepalive_child_alive()
                    if not alive:
                        break
                    idle_budget = self._effective_keepalive_idletime()
                    if idle_budget <= 0.0:
                        continue
                    raw_last = getattr(self, "lastinput", None)
                    if isinstance(raw_last, bool) or not isinstance(raw_last, (int, float)):
                        last_in = time()
                        self.lastinput = last_in
                    else:
                        last_in = float(raw_last)
                    if time() - last_in >= idle_budget and self._should_send_keepalive():
                        try:
                            self.child.sendcontrol("e")
                            self.lastinput = time()
                        except Exception as exc:  # noqa: BLE001
                            _LOGGER.debug("Keepalive sendcontrol failed: %s", exc)
                            alive_after, _ = self._is_keepalive_child_alive()
                            if not alive_after:
                                break
                            
            async def savelog_task():
                prev_size = 0
                while True:
                    await asyncio.sleep(5)
                    current_size = self.mylog.tell()
                    if current_size != prev_size:
                        try:
                            # Move heavy log cleaning & file I/O to a thread to avoid freezing the interaction loop
                            raw_log = self.mylog.getvalue().decode(errors='replace')
                            await asyncio.to_thread(self._write_clean_logfile, raw_log)
                            prev_size = current_size
                        except Exception as exc:  # noqa: BLE001
                            _LOGGER.debug("Periodic savelog sync failed: %s", exc)

            async def pwd_tracker_task():
                import socket
                hostname = socket.gethostname()
                last_cwd = None
                while True:
                    await asyncio.sleep(0.3)
                    try:
                        child_pid = getattr(self.child, 'pid', None)
                        if child_pid:
                            new_cwd = os.readlink(f"/proc/{child_pid}/cwd")
                            if new_cwd != last_cwd:
                                last_cwd = new_cwd
                                try:
                                    os.chdir(new_cwd)
                                except Exception as exc:  # noqa: BLE001
                                    _LOGGER.debug("Failed syncing cwd: %s", exc)
                                try:
                                    await local_stream.write(f"\033]7;file://{hostname}{new_cwd}\007".encode())
                                except Exception as exc:  # noqa: BLE001
                                    _LOGGER.debug("Failed writing OSC 7 update: %s", exc)
                                if isinstance(self.tags, dict):
                                    self.tags["cwd"] = new_cwd
                    except Exception as exc:  # noqa: BLE001
                        _LOGGER.debug("pwd_tracker_task iteration failed: %s", exc)

            try:
                # We wait for either the user (ingress) or the child (egress) to finish
                tasks = [
                    asyncio.create_task(ingress_task()),
                    asyncio.create_task(egress_task())
                ]
                if self.protocol == "local":
                    tasks.append(asyncio.create_task(pwd_tracker_task()))
                if self._is_keepalive_session_eligible():
                    tasks.append(asyncio.create_task(keepalive_task()))
                if hasattr(self, 'logfile') and hasattr(self, 'mylog'):
                    tasks.append(asyncio.create_task(savelog_task()))
                
                done, _pending = await asyncio.wait(
                    [tasks[0], tasks[1]], 
                    return_when=asyncio.FIRST_COMPLETED
                )
                
                # If ingress finished first (user quit), give egress a small window to catch up 
                # on the remaining output in the queue.
                if tasks[0] in done and tasks[1] not in done:
                    try:
                        await asyncio.wait_for(tasks[1], timeout=0.2)
                    except (asyncio.TimeoutError, TimeoutError, asyncio.CancelledError):  # noqa: UP041
                        pass
                
                for t in tasks:
                    if t not in done:
                        t.cancel()
                    
                # Final log sync on thread to avoid losing last lines
                if hasattr(self, 'logfile') and hasattr(self, 'mylog'):
                    try:
                        raw_log = self.mylog.getvalue().decode(errors='replace')
                        await asyncio.to_thread(self._write_clean_logfile, raw_log)
                    except Exception as exc:  # noqa: BLE001
                        _LOGGER.debug("Final savelog sync failed: %s", exc)

            finally:
                loop.remove_reader(child_fd)
                try:
                    flags = fcntl.fcntl(child_fd, fcntl.F_GETFL)
                    fcntl.fcntl(child_fd, fcntl.F_SETFL, flags & ~os.O_NONBLOCK)
                except Exception as exc:  # noqa: BLE001
                    _LOGGER.debug("Failed restoring blocking mode on child_fd: %s", exc)
        finally:
            for _cancel_fn in list(active_timer_cancels):
                with suppress(Exception):
                    _cancel_fn()
            if use_hud:
                with suppress(Exception):
                    hud_mux.set_timer_scheduler(None)
                with suppress(Exception):
                    hud_mux.leave()
            self._active_hud_mux = None
            self.current_local_stream = None
            local_stream.teardown()

    @MethodHook
    async def inject_commands(self, commands, child_fd, on_inject=None):
        """
        Inject a list of commands into the node's PTY.
        Handles screen_length_command, history tracking and delays.
        """
        if not commands:
            return

        # 0. Clear line and discard any stale partial line/prompt tracking state
        os.write(child_fd, b'\x15')
        lt = getattr(self, "_completion_line_tracker", None)
        if lt is not None and callable(getattr(lt, "reset_pending_line", None)):
            lt.reset_pending_line()
        active_mux = getattr(self, "_active_hud_mux", None)
        if active_mux is not None:
            with active_mux._lock:
                active_mux.tracker.reset_line()
        await asyncio.sleep(0.1)

        # 1. Prepare list (prepend screen_length if exists)
        slc = self.tags.get("screen_length_command") if hasattr(self, 'tags') and isinstance(self.tags, dict) else None
        
        to_send = list(commands)
        if slc and slc not in to_send:  # avoid duplicates if already there
            to_send.insert(0, slc)

        # 2. Inject one by one
        for cmd in to_send:
            # Register in node's official history (SKIP if it's the administrative screen length command)
            if cmd != slc and hasattr(self, 'cmd_byte_positions') and self.cmd_byte_positions is not None:
                log_pos = self.mylog.tell() if hasattr(self, 'mylog') else 0
                self.cmd_byte_positions.append((log_pos, cmd))
                await self._emit_osc133_b_marker(log_pos)
            
            # Write physically to PTY
            os.write(child_fd, (cmd + "\n").encode())
            
            # Notify (e.g., for gRPC or logs) - SKIP for administrative SLC
            if on_inject and cmd != slc:
                if asyncio.iscoroutinefunction(on_inject):
                    await on_inject(cmd)
                else:
                    on_inject(cmd)

            # Hook 2: Enqueue injected Copilot command (zero disk I/O, catch-all)
            if cmd != slc:
                _inj_tags = getattr(self, "tags", None)
                _inj_os = str(
                    getattr(self, "_active_os_hint", "")
                    or (_inj_tags.get("os") if isinstance(_inj_tags, dict) else "")
                    or ""
                )
                _inj_proto = str(getattr(self, "_orig_protocol", None) or getattr(self, "protocol", "ssh") or "ssh")
                if not getattr(self, "incognito", False):
                    from .services.completion_service import (
                        enqueue_captured_commands_nowait,
                    )

                    enqueue_captured_commands_nowait(
                        getattr(self, "config", None),
                        node_id=str(getattr(self, "unique", "") or ""),
                        node_unique_id=str(getattr(self, "unique_id", "") or ""),
                        commands=(cmd,),
                        os_hint=_inj_os,
                        protocol=_inj_proto,
                        incognito=bool(getattr(self, "incognito", False)),
                        tags=_inj_tags,
                    )
                active_mux = getattr(self, "_active_hud_mux", None)
                if active_mux is not None:
                    from .mcp_core.redactor import collect_node_known_secrets
                    from .services.completion_service import (
                        classify_completion_risk_tier,
                        should_drop_command,
                    )

                    _inj_secrets = getattr(self, "_session_known_secrets", None)
                    if _inj_secrets is None:
                        _inj_secrets = collect_node_known_secrets(
                            str(getattr(self, "unique", "") or ""),
                            getattr(self, "config", None),
                            decrypt_secrets=False,
                        )
                    if not should_drop_command(
                        cmd,
                        incognito=bool(getattr(self, "incognito", False)) or active_mux.incognito,
                        history_enabled=active_mux.history_enabled,
                        known_secrets=_inj_secrets,
                    ):
                        _clean_inj = cmd.strip()
                        if _clean_inj:
                            _lt_inj = getattr(self, "_completion_line_tracker", None)
                            if _lt_inj is not None and callable(
                                getattr(_lt_inj, "_effective_os_family", None)
                            ):
                                _eff_inj_fam = _lt_inj._effective_os_family()
                            else:
                                from .services.completion_service import (
                                    resolve_completion_os_family,
                                )

                                _eff_inj_fam = resolve_completion_os_family(_inj_os)
                            _inj_rtier = classify_completion_risk_tier(
                                _clean_inj, os_family=_eff_inj_fam
                            )
                            with active_mux._lock:
                                _inj_mode = active_mux.tracker.cli_mode
                            active_mux.bootstrap_cache.observe_session_command(
                                _clean_inj,
                                cli_mode=_inj_mode,
                                risk_tier=_inj_rtier,
                            )
                            if not active_mux.modal_suspended:
                                active_mux.refresh_hud()

            # Delay to avoid overwhelming the router
            await asyncio.sleep(0.8)

    @MethodHook
    def interact(self, debug=False, logger=None, ai_service=None, incognito: bool = False, hud: bool | None = None):
        '''
        Asynchronous interactive session using Smart Tunnel architecture.
        Allows multiplexing I/O and handling SIGWINCH events locally without blocking.
        '''
        prev_incognito = bool(getattr(self, "incognito", False))
        if incognito:
            self.incognito = True
        is_shell = (
            self._is_local_protocol()
            and str(getattr(self, "unique", "") or "") == "local-shell"
        )
        try:
            stdin_fd = sys.stdin.fileno()
            stdout_fd = sys.stdout.fileno()
        except (OSError, ValueError, AttributeError, io.UnsupportedOperation):
            stdin_fd = stdout_fd = None

        from .cli.hud_mux import (
            WINCH_DEBOUNCE_SECONDS,
            BootstrapCache,
            HudTerminalMux,
            LiveShadowInputTracker,
            compile_hud_hotkeys,
            should_enable_hud,
        )
        from .services.completion_service import (
            CompletionService,
            is_node_history_enabled,
        )

        hud_ok, cur_rows, cur_cols = should_enable_hud(
            getattr(self, "config", None),
            cli_hud=hud,
            is_shell=is_shell,
            stdin_fd=stdin_fd,
            stdout_fd=stdout_fd,
        )
        compiled_hk = None
        if hud_ok and stdout_fd is not None:
            cfg_dict = getattr(getattr(self, "config", None), "config", None)
            raw_hk = cfg_dict.get("hud_hotkeys") if isinstance(cfg_dict, dict) else None
            try:
                compiled_hk = compile_hud_hotkeys(raw_hk)
            except Exception as exc:  # noqa: BLE001
                _LOGGER.debug("Invalid hud_hotkeys, disabling HUD: %s", exc)
                compiled_hk = None

        init_dims: tuple[int, int] | None = None
        if hud_ok and stdout_fd is not None and compiled_hk is not None:
            init_dims = _normalize_pty_dimensions((max(1, cur_rows - 1), cur_cols))
        elif cur_rows > 0 and cur_cols > 0:
            init_dims = _normalize_pty_dimensions((cur_rows, cur_cols))
        if init_dims is None:
            try:
                ts = os.get_terminal_size()
                init_dims = _normalize_pty_dimensions((ts.lines, ts.columns))
            except OSError:
                init_dims = None

        hud_will_activate = bool(hud_ok and stdout_fd is not None and compiled_hk is not None)
        connect_kwargs: dict[str, object] = {
            "debug": debug,
            "logger": logger,
            "interactive": True,
            "dimensions": init_dims,
        }
        if hud_will_activate:
            connect_kwargs["hud_active"] = True
        connect = self._connect(**connect_kwargs)
        if connect is not True:
            hk_info = getattr(self, "_last_host_key_changed", None)
            if (
                isinstance(hk_info, HostKeyChangedInfo)
                and hk_info.can_recover
                and is_interactive_tty()
                and prompt_host_key_removal_confirmation(hk_info, is_remote=False)
            ):
                cfg_obj = getattr(self, "config", None)
                raw_ws = getattr(cfg_obj, "_owner_workspace_dir", None)
                ws_dir = raw_ws if isinstance(raw_ws, str) and raw_ws.strip() else None
                shared_cfg = (
                    getattr(cfg_obj, "_shared_config", None)
                    or getattr(cfg_obj, "shared_config", None)
                )
                raw_srv = (
                    getattr(shared_cfg, "defaultdir", None)
                    or getattr(shared_cfg, "server_root", None)
                )
                srv_dir = raw_srv if isinstance(raw_srv, str) and raw_srv.strip() else None
                removed_ok, rem_err = remove_known_hosts_entry(
                    hk_info.target,
                    hk_info.known_hosts_path,
                    configured_user_known_hosts=hk_info.configured_known_hosts,
                    server_config_dir=srv_dir,
                    caller_workspace_dir=ws_dir,
                )
                if removed_ok:
                    printer.info(
                        f"Removed old host key for '{hk_info.target}' from "
                        f"'{hk_info.known_hosts_path}'. Retrying connection..."
                    )
                    connect = self._connect(**connect_kwargs)
                else:
                    connect = f"[HOST_KEY_CHANGED] Failed to remove old host key: {rem_err}"
        if connect is True:
            owned_providers: list = []
            hud_mux = None
            try:
                if hud_ok and stdout_fd is not None and compiled_hk is not None:
                    from .services.completion_service import (
                        resolve_completion_os_family,
                    )

                    tags_dict = self.tags if isinstance(self.tags, dict) else {}
                    raw_os = str(tags_dict.get("os") or "")
                    raw_prompt = (
                        str(tags_dict.get("prompt") or "")
                        if isinstance(tags_dict.get("prompt"), str)
                        else ""
                    )
                    eff_proto = str(getattr(self, "_orig_protocol", None) or getattr(self, "protocol", "ssh") or "ssh")
                    cache = BootstrapCache()
                    tracker = LiveShadowInputTracker(
                        protocol=eff_proto,
                        os_family=resolve_completion_os_family(raw_os),
                        prompt_regex=raw_prompt,
                    )
                    self._hud_os_refresh_lock = threading.Lock()
                    self._hud_os_refresh_seq = [0]
                    os_refresh_lock = self._hud_os_refresh_lock
                    os_refresh_seq = self._hud_os_refresh_seq
                    hud_mux = HudTerminalMux(
                        stdout_fd=stdout_fd,
                        rows=cur_rows,
                        cols=cur_cols,
                        node_id=str(getattr(self, "unique", "") or ""),
                        os_alias=raw_os,
                        protocol=eff_proto,
                        is_remote=False,
                        fallback_used=bool(getattr(self, "last_fallback_used", False)),
                        logging_active=bool(hasattr(self, "logfile") and getattr(self, "logfile", "")),
                        history_enabled=bool(
                            (not getattr(self, "incognito", False))
                            and is_node_history_enabled(getattr(self, "tags", None), config=getattr(self, "config", None))
                        ),
                        incognito=bool(getattr(self, "incognito", False)),
                        hotkeys=compiled_hk,
                        bootstrap_cache=cache,
                        tracker=tracker,
                        theme=printer.get_active_styles(getattr(self, "config", None)),
                    )
                    if getattr(self, "config", None) not in ("", None):
                        _cfg_ref = self.config
                        _nid = str(getattr(self, "unique", "") or "")

                        def _bg_bootstrap() -> None:
                            try:
                                with os_refresh_lock:
                                    my_seq = os_refresh_seq[0]
                                    with hud_mux._lock:
                                        already_left = hud_mux._left
                                    if already_left:
                                        return
                                res = CompletionService(_cfg_ref).get_bootstrap(
                                    node_id=_nid,
                                    os_hint=raw_os,
                                    protocol=eff_proto,
                                )
                                with os_refresh_lock:
                                    with hud_mux._lock:
                                        torn_down = hud_mux._left or (
                                            hud_mux._entered and hud_mux._dormant_small_tty
                                        )
                                    if my_seq != os_refresh_seq[0] or torn_down:
                                        return
                                    cache.replace_from_bootstrap(
                                        res.get("candidates") or [], meta=res.get("meta")
                                    )
                                    meta = res.get("meta") or {}
                                    if meta.get("os_family") or (
                                        meta.get("prompt_regex") and not raw_prompt
                                    ):
                                        with hud_mux._lock:
                                            tracker.configure(
                                                prompt_regex=(
                                                    str(meta["prompt_regex"])
                                                    if (
                                                        meta.get("prompt_regex")
                                                        and not raw_prompt
                                                    )
                                                    else None
                                                ),
                                                os_family=(
                                                    resolve_completion_os_family(
                                                        str(meta["os_family"])
                                                    )
                                                    if meta.get("os_family")
                                                    else None
                                                ),
                                            )
                                    if meta.get("os_alias"):
                                        hud_mux.set_session_meta(os_alias=str(meta["os_alias"]))
                                    hud_mux.refresh_hud()
                            except Exception as exc:  # noqa: BLE001
                                _LOGGER.debug("Background HUD bootstrap skipped: %s", exc)

                        threading.Thread(target=_bg_bootstrap, daemon=True).start()

                if hud_mux is not None:
                    self._setup_interact_environment(debug=debug, logger=logger, async_mode=True, hud_mux=hud_mux)
                    local_stream = LocalStream(
                        winch_debounce_seconds=WINCH_DEBOUNCE_SECONDS,
                        output_writer=hud_mux.write_remote_output,
                    )
                else:
                    self._setup_interact_environment(debug=debug, logger=logger, async_mode=True)
                    local_stream = LocalStream()
                
                def resize_callback(rows, cols):
                    try:
                        if hud_mux is not None:
                            pty_r, pty_c = hud_mux.on_terminal_resize(rows, cols)
                            self.child.setwinsize(pty_r, pty_c)
                        else:
                            self.child.setwinsize(rows, cols)
                    except Exception as exc:  # noqa: BLE001
                        _LOGGER.debug("Failed resizing child window: %s", exc)
                
                # Build local copilot handler
                copilot_handler = self._build_local_copilot_handler(
                    ai_service=ai_service,
                    _owned_providers=owned_providers,
                )
                
                if hud_mux is not None:
                    asyncio.run(self._async_interact_loop(local_stream, resize_callback, copilot_handler=copilot_handler, hud_mux=hud_mux))
                else:
                    asyncio.run(self._async_interact_loop(local_stream, resize_callback, copilot_handler=copilot_handler))
            finally:
                if hud_mux is not None:
                    with suppress(Exception):
                        hud_mux.leave()
                self.incognito = prev_incognito
                for prov in owned_providers:
                    with suppress(Exception):
                        prov.close()
                self._teardown_interact_environment()
        else:
            self.incognito = prev_incognito
            if logger:
                logger("error", str(connect))
            else:
                printer.error(f"Connection failed: {connect!s}")
            sys.exit(1)

    def _build_local_copilot_handler(self, ai_service=None, _owned_providers=None):
        """Build copilot handler for local CLI sessions using rich for rendering."""
        config = getattr(self, 'config', None) if hasattr(self, 'config') else None
        return self._copilot_handler(
            config,
            ai_service=ai_service,
            _owned_providers=_owned_providers,
        )

    def _copilot_handler(self, config, ai_service=None, _owned_providers=None):
        """Unified copilot handler for local session."""
        resolved_ai_service = ai_service

        async def handler(buffer, node_info, stream, child_fd, cmd_byte_positions=None, *, hud_mux=None):
            nonlocal resolved_ai_service
            import inspect

            use_hud_micro = hud_mux is not None and bool(getattr(hud_mux, "active", False))
            try:
                from .cli.terminal_ui import CopilotInterface

                interface = CopilotInterface(
                    config, 
                    history=getattr(stream, 'copilot_history', None),
                    session_state=getattr(stream, 'copilot_state', None)
                )
                # Save history back to stream for persistence in current session
                stream.copilot_history = interface.history
                stream.copilot_state = interface.session_state
                interface.session_state['banner_shown'] = False

                init_error = None
                if resolved_ai_service is None:
                    cfg_dict = getattr(config, "config", None) if config else None
                    is_api_server = len(sys.argv) > 1 and sys.argv[1] == "api"
                    if (
                        not is_api_server
                        and isinstance(cfg_dict, dict)
                        and cfg_dict.get("service_mode") == "remote"
                        and isinstance(cfg_dict.get("remote_host"), str)
                        and cfg_dict.get("remote_host").strip()
                    ):
                        try:
                            from .auth_token_store import resolve_allow_insecure_legacy
                            from .services.provider import ServiceProvider

                            sp_kwargs = {
                                "mode": "remote",
                                "remote_host": cfg_dict["remote_host"].strip(),
                            }
                            if resolve_allow_insecure_legacy(config=config):
                                sp_kwargs["allow_insecure_legacy"] = True
                            prov = ServiceProvider(config, **sp_kwargs)
                            if _owned_providers is not None:
                                _owned_providers.append(prov)
                            resolved_ai_service = prov.ai
                        except Exception as exc:  # noqa: BLE001
                            init_error = str(exc)
                    else:
                        from .services.ai_service import AIService

                        resolved_ai_service = AIService(config)

                if init_error is not None:
                    async def on_ai_call(active_buffer, question, chunk_callback, merged_node_info):
                        return {
                            "commands": [],
                            "guide": "",
                            "notes": "",
                            "risk_level": "low",
                            "error": init_error,
                        }
                else:
                    async def on_ai_call(active_buffer, question, chunk_callback, merged_node_info):
                        return await resolved_ai_service.aask_copilot(
                            active_buffer,
                            question,
                            node_info=merged_node_info,
                            chunk_callback=chunk_callback
                        )
                # Get raw bytes from BytesIO
                raw_bytes = self.mylog.getvalue()
                
                # Stop terminal reading so prompt_toolkit (in run_session) 
                # has exclusive control of stdin without LocalStream interference.
                if hasattr(stream, 'stop_reading'):
                    stream.stop_reading()
                elif hasattr(stream, '_loop') and hasattr(stream, 'stdin_fd'):
                    # Fallback if the method is missing (in LocalStream)
                    stream._loop.remove_reader(stream.stdin_fd)
                
                try:
                    if use_hud_micro:
                        try:
                            sig_target = interface.run_session
                            sig_se = getattr(sig_target, "side_effect", None)
                            if callable(sig_se) and not isinstance(sig_se, type):
                                sig_target = sig_se
                            run_session_params = inspect.signature(sig_target).parameters
                        except (TypeError, ValueError):
                            run_session_params = {}
                        has_var_kw = any(
                            p.kind == inspect.Parameter.VAR_KEYWORD
                            for p in run_session_params.values()
                        )
                        import tty as _tty

                        from .cli.hud_mux import sanitize_hud_text
                        from .cli.terminal_ui import (
                            count_captured_command_blocks,
                            format_insert_without_enter,
                        )
                        from .services.completion_service import (
                            resolve_completion_os_family,
                        )

                        os_refresh_lock = getattr(self, "_hud_os_refresh_lock", None)
                        if os_refresh_lock is None:
                            os_refresh_lock = threading.Lock()
                            self._hud_os_refresh_lock = os_refresh_lock
                        os_refresh_seq = getattr(self, "_hud_os_refresh_seq", None)
                        if os_refresh_seq is None:
                            os_refresh_seq = [0]
                            self._hud_os_refresh_seq = os_refresh_seq

                        def _on_local_os_change(new_os: str) -> None:
                            clean_os = sanitize_hud_text(new_os).strip()
                            if not clean_os:
                                return
                            resolved_fam = resolve_completion_os_family(clean_os)
                            self._active_os_hint = clean_os
                            node_info["os"] = clean_os
                            lt = getattr(self, "_completion_line_tracker", None)
                            if lt is not None:
                                if callable(getattr(lt, "configure", None)):
                                    lt.configure(os_family=clean_os)
                                else:
                                    lt.os_family = resolved_fam
                            with os_refresh_lock:
                                os_refresh_seq[0] += 1
                                my_seq = os_refresh_seq[0]
                                hud_mux.set_session_meta(os_alias=clean_os)
                                with hud_mux._lock:
                                    hud_mux.tracker.configure(os_family=resolved_fam)
                                hud_mux.refresh_hud()
                            if config not in ("", None):
                                _cfg_ref = config
                                _nid = str(getattr(self, "unique", "") or "")
                                _proto = str(
                                    getattr(self, "_orig_protocol", None)
                                    or getattr(self, "protocol", "ssh")
                                    or "ssh"
                                )

                                def _bg_os_refresh(
                                    seq: int = my_seq,
                                    os_hint: str = clean_os[:64],
                                    raw_clean: str = clean_os,
                                ) -> None:
                                    try:
                                        if not hud_mux.active:
                                            return
                                        from .services.completion_service import (
                                            CompletionService,
                                        )

                                        res = CompletionService(_cfg_ref).get_bootstrap(
                                            node_id=_nid,
                                            os_hint=os_hint,
                                            protocol=_proto,
                                        )
                                        with os_refresh_lock:
                                            if seq != os_refresh_seq[0] or not hud_mux.active:
                                                return
                                            hud_mux.bootstrap_cache.replace_from_bootstrap(
                                                res.get("candidates") or [],
                                                meta=res.get("meta"),
                                            )
                                            meta = res.get("meta") or {}
                                            with hud_mux._lock:
                                                hud_mux.tracker.configure(
                                                    os_family=resolve_completion_os_family(
                                                        str(meta.get("os_family") or os_hint)
                                                    )
                                                )
                                            hud_mux.set_session_meta(
                                                os_alias=str(meta.get("os_alias") or raw_clean)
                                            )
                                            hud_mux.refresh_hud()
                                    except Exception as exc:  # noqa: BLE001
                                        _LOGGER.debug(
                                            "Background OS completion refresh skipped: %s", exc
                                        )

                                threading.Thread(target=_bg_os_refresh, daemon=True).start()

                        hud_mux.suspend_for_modal(reset_scroll_region=False)
                        try:
                            init_raw = self.mylog.getvalue()
                            eff_positions = (
                                self.cmd_byte_positions
                                if hasattr(self, "cmd_byte_positions")
                                else cmd_byte_positions
                            )
                            init_blocks = interface.ai_service.build_context_blocks(
                                init_raw, eff_positions, node_info
                            )
                            init_valid_cnt = count_captured_command_blocks(init_blocks, init_raw)
                            hud_mux.update_copilot_state(
                                persona=str(interface.session_state.get("persona") or "engineer"),
                                context_count=init_valid_cnt,
                                trust=bool(interface.session_state.get("trust_mode", False)),
                                synced_log_len=len(init_raw),
                            )

                            raw_bytes = init_raw
                            while True:
                                run_kwargs = {
                                    "raw_bytes": raw_bytes,
                                    "cmd_byte_positions": cmd_byte_positions,
                                    "node_info": node_info,
                                    "on_ai_call": on_ai_call,
                                }
                                if has_var_kw or "hud_mux" in run_session_params:
                                    run_kwargs["hud_mux"] = hud_mux
                                if has_var_kw or "stdin_fd" in run_session_params:
                                    run_kwargs["stdin_fd"] = getattr(stream, "stdin_fd", None)
                                if has_var_kw or "on_os_change" in run_session_params:
                                    run_kwargs["on_os_change"] = _on_local_os_change
                                action, commands, custom_cmd = await interface.run_session(
                                    **run_kwargs
                                )
                                new_p = interface.session_state.get("prompt")
                                if isinstance(new_p, str) and new_p.strip():
                                    lt_p = getattr(self, "_completion_line_tracker", None)
                                    if lt_p is not None and callable(
                                        getattr(lt_p, "configure", None)
                                    ):
                                        lt_p.configure(prompt_regex=str(new_p))
                                    with hud_mux._lock:
                                        hud_mux.tracker.configure(prompt_regex=str(new_p))

                                if action == "silent_cancel":
                                    break
                                if action == "cancel":
                                    os.write(child_fd, b"\x15\r")
                                    lt = getattr(self, "_completion_line_tracker", None)
                                    if lt is not None and callable(getattr(lt, "on_input", None)):
                                        lt.on_input(b"\x15\r")
                                    break
                                if action == "insert":
                                    cmd_str, note = format_insert_without_enter(
                                        commands or [], node_info
                                    )
                                    if note:
                                        interface.session_state["last_hud_status_msg"] = note
                                    if cmd_str:
                                        ins_payload = b"\x05\x15" + cmd_str.encode("utf-8")
                                        os.write(child_fd, ins_payload)
                                        lt = getattr(self, "_completion_line_tracker", None)
                                        if lt is not None and callable(getattr(lt, "on_input", None)):
                                            lt.on_input(ins_payload)
                                        hud_mux.tracker.apply_accepted_command(cmd_str)
                                    break
                                if action in ("send_all", "custom"):
                                    cmds_to_send = (
                                        commands if action == "send_all" else custom_cmd
                                    ) or []
                                    exec_msg = f"⚙ Executing ({len(cmds_to_send)})..."

                                    def _exec_overlay(cols: int, _m: str = exec_msg) -> bytes:
                                        return hud_mux.render_static_bar(
                                            _m, cols, fg_sgr=hud_mux.palette.bold_warning_sgr
                                        )

                                    hud_mux.set_row_overlay(_exec_overlay)
                                    hud_mux.resume_from_modal()
                                    await self.inject_commands(cmds_to_send, child_fd)

                                    prompt_pattern = node_info.get(
                                        "prompt", r'>$|#$|\$$|>.$|#.$|\$.$'
                                    )
                                    start_t = time()
                                    last_len = 0
                                    quiet_count = 0
                                    while time() - start_t < 60:
                                        await asyncio.sleep(0.15)
                                        cur_bytes = self.mylog.getvalue()
                                        if len(cur_bytes) == last_len:
                                            quiet_count += 1
                                        else:
                                            quiet_count = 0
                                            last_len = len(cur_bytes)
                                        clean_txt = self._logclean(
                                            cur_bytes.decode(errors="replace"), True
                                        ).strip()
                                        lines = [
                                            line.strip()
                                            for line in clean_txt.split("\n")
                                            if line.strip()
                                        ]
                                        last_line = lines[-1] if lines else ""
                                        if quiet_count >= 2 and re.search(
                                            prompt_pattern, last_line
                                        ):
                                            break

                                    raw_bytes = self.mylog.getvalue()
                                    mission = interface.session_state.get("mission", {})
                                    if (
                                        isinstance(mission, dict)
                                        and mission.get("active", False)
                                        and not mission.get("paused", False)
                                    ):
                                        hud_mux.suspend_for_modal(reset_scroll_region=False)
                                        continue
                                    break
                                if action == "continue":
                                    continue
                                break
                        finally:
                            hud_mux.set_row_overlay(None)
                            if interface.session_state.get("os"):
                                os_val = sanitize_hud_text(
                                    str(interface.session_state["os"])
                                ).strip()
                                if os_val:
                                    resolved_os_val = resolve_completion_os_family(os_val)
                                    self._active_os_hint = os_val
                                    lt_fin = getattr(self, "_completion_line_tracker", None)
                                    if lt_fin is not None:
                                        if callable(getattr(lt_fin, "configure", None)):
                                            lt_fin.configure(os_family=os_val)
                                        else:
                                            lt_fin.os_family = resolved_os_val
                                    with os_refresh_lock:
                                        hud_mux.set_session_meta(os_alias=os_val)
                                        with hud_mux._lock:
                                            hud_mux.tracker.configure(
                                                os_family=resolved_os_val
                                            )
                            cur_raw = self.mylog.getvalue()
                            eff_positions = (
                                self.cmd_byte_positions
                                if hasattr(self, "cmd_byte_positions")
                                else cmd_byte_positions
                            )
                            cur_blocks = interface.ai_service.build_context_blocks(
                                cur_raw, eff_positions, node_info
                            )
                            valid_cnt = count_captured_command_blocks(cur_blocks, cur_raw)
                            hud_mux.update_copilot_state(
                                persona=str(interface.session_state.get("persona") or "engineer"),
                                context_count=valid_cnt,
                                trust=bool(interface.session_state.get("trust_mode", False)),
                                status_msg=str(
                                    interface.session_state.pop("last_hud_status_msg", "") or ""
                                ),
                                synced_log_len=len(cur_raw),
                            )
                            hud_mux.resume_from_modal()
                            hud_mux.refresh_hud(force=True)
                            with suppress(Exception):
                                _tty.setraw(stream.stdin_fd)
                            if hasattr(stream, "reinstall_sigwinch_and_catchup"):
                                stream.reinstall_sigwinch_and_catchup()
                    else:
                        with copilot_terminal_mode():
                            while True:
                                action, commands, custom_cmd = await interface.run_session(
                                    raw_bytes=raw_bytes,
                                    cmd_byte_positions=self.cmd_byte_positions,
                                    node_info=node_info,
                                    on_ai_call=on_ai_call
                                )
                                if action in ("send_all", "custom"):
                                    cmds_to_send = commands if action == "send_all" else custom_cmd
                                    await self.inject_commands(cmds_to_send, child_fd)

                                    # Dynamic Wait for Device Prompt Settle
                                    prompt_pattern = node_info.get("prompt", r'>$|#$|\$$|>.$|#.$|\$.$')
                                    start_t = time()
                                    last_len = 0
                                    quiet_count = 0
                                    while time() - start_t < 60:
                                        await asyncio.sleep(0.15)
                                        cur_bytes = self.mylog.getvalue()
                                        if len(cur_bytes) == last_len:
                                            quiet_count += 1
                                        else:
                                            quiet_count = 0
                                            last_len = len(cur_bytes)

                                        clean_txt = self._logclean(cur_bytes.decode(errors='replace'), True).strip()
                                        lines = [line.strip() for line in clean_txt.split('\n') if line.strip()]
                                        last_line = lines[-1] if lines else ""
                                        if quiet_count >= 2 and re.search(prompt_pattern, last_line):
                                            break

                                    raw_bytes = self.mylog.getvalue()
                                    continue
                                if action == "continue":
                                    continue
                                break
                        os.write(child_fd, b'\x15\r')
                        lt_exit = getattr(self, "_completion_line_tracker", None)
                        if lt_exit is not None and callable(getattr(lt_exit, "on_input", None)):
                            lt_exit.on_input(b"\x15\r")
                finally:
                    if not use_hud_micro:
                        print("\033[2m Returning to session...\033[0m", flush=True)
                    # Restart terminal reading to return to interactive SSH/Telnet mode
                    if hasattr(stream, 'start_reading'):
                        stream.start_reading()
                    elif hasattr(stream, '_loop') and hasattr(stream, 'stdin_fd'):
                        stream._loop.add_reader(stream.stdin_fd, stream._read_ready)
            except Exception as e:  # noqa: BLE001
                if use_hud_micro:
                    _LOGGER.debug("HUD Copilot handler error: %s", e)
                    with suppress(Exception):
                        pal = getattr(hud_mux, "palette", None)
                        raw_err_sgr = (
                            getattr(pal, "error_sgr", None) if pal is not None else None
                        )
                        err_sgr = (
                            raw_err_sgr
                            if isinstance(raw_err_sgr, str) and raw_err_sgr
                            else "\x1b[31m"
                        )
                        hud_mux.write_scroll_region_output(
                            f"\r\n{err_sgr}[ERROR in Copilot Handler] {e}\x1b[0m\r\n".encode(
                                "utf-8", errors="replace"
                            )
                        )
                else:
                    import traceback
                    print(f"\n[ERROR in Copilot Handler] {e}", flush=True)
                    traceback.print_exc()
                    os.write(child_fd, b'\x15\r')
                    lt_err = getattr(self, "_completion_line_tracker", None)
                    if lt_err is not None and callable(getattr(lt_err, "on_input", None)):
                        lt_err.on_input(b"\x15\r")

        return handler

    @staticmethod
    def _coerce_real_bytes(val) -> bytes:
        """Convert real bytes/bytearray/str values to bytes; return b'' for mocks or sentinels."""
        if _is_mock_obj(val):
            return b""
        if isinstance(val, (bytes, bytearray)):
            return bytes(val)
        if isinstance(val, str):
            return val.encode("utf-8", errors="replace")
        return b""

    def _send_ctrl_c_safe(self) -> None:
        with suppress(OSError, pexpect.ExceptionPexpect):
            self.child.send("\x03")

    def _send_interactive_token(self, token: str) -> None:
        with suppress(OSError, pexpect.ExceptionPexpect):
            if token == "ctrl_c":
                self._send_ctrl_c_safe()
            elif token == "enter":
                self.child.sendline("")
            elif token in ("y", "yes", "n", "no"):
                self.child.sendline(token)

    def _drain_vty_after_abort(self, base_expects: list, *, max_wait: float = 2.0) -> None:
        """Bounded <= 2.0s drain (+0.5s fallback after Ctrl-C) before closing aborted VTY."""
        deadline = _time_mod.monotonic() + min(2.0, max_wait)
        rem = max(0.05, deadline - _time_mod.monotonic())
        try:
            drain_res = self.child.expect(base_expects, timeout=rem)
        except (OSError, EOFError, pexpect.ExceptionPexpect):
            return
        if drain_res == 2:
            self._send_ctrl_c_safe()
            with suppress(OSError, EOFError, pexpect.ExceptionPexpect):
                self.child.expect(base_expects, timeout=0.5)

    def _execute_interactive_plan(
        self,
        *,
        commands,
        vars,
        prompt: str,
        eff_cmd: int,
        confirm: bool,
        command_confirms,
        interactive_rules,
        context_label: str,
    ) -> tuple[int, str | None]:
        """Run normalized command plan with bounded multi-expect prompt handling.

        Returns (exec_status, early_error) where exec_status is:
          0 = completed normally / EOF
          1 = pre-send variable formatting error (early_error set)
          2 = timeout (TIMEOUT halted remaining commands)
          3 = interactive prompt abort (self.interactive_error set)
        """
        from .mcp_core.models import (
            COLLATERAL_MUTATION_BYTES_RE,
            normalize_command_specs,
        )
        from .mcp_core.policy import (
            CommandTier,
            classify_command_sequence,
            normalize_command_for_interactive_match,
            resolve_interactive_rules_from_config,
        )

        try:
            user_cmds_raw, user_confirms = normalize_command_specs(
                commands,
                default_confirm=confirm,
                command_confirms=command_confirms,
                allow_dict_items=True,
            )
        except (ValueError, TypeError) as exc:
            return 1, f"Error: {exc}"

        if vars is not None:
            user_cmds: list[str] = []
            for raw_c in user_cmds_raw:
                try:
                    user_cmds.append(raw_c.format(**vars))
                except KeyError as e:
                    return 1, f"Error: Variable {e} not defined in task or inventory"
        else:
            user_cmds = list(user_cmds_raw)

        os_fam = _utils.resolve_os_family(
            self.tags.get("os") if isinstance(self.tags, dict) else ""
        )
        seq_tiers = [t for t, _ in classify_command_sequence(user_cmds, os_family=os_fam)]

        exec_plan: list[tuple[str, bool, CommandTier, bool]] = []
        has_screen_len = isinstance(self.tags, dict) and "screen_length_command" in self.tags
        if has_screen_len:
            exec_plan.append(
                (str(self.tags["screen_length_command"]), False, CommandTier.L0_READONLY, True)
            )
        for u_cmd, u_conf, u_tier in zip(user_cmds, user_confirms, seq_tiers, strict=True):
            exec_plan.append((u_cmd, u_conf, u_tier, False))

        if os_fam == "linux":
            eff_rules: tuple = ()
        elif interactive_rules is not None:
            eff_rules = tuple(interactive_rules)
        else:
            eff_rules = resolve_interactive_rules_from_config(self.config)

        prompt_pat = re.compile(prompt.encode("utf-8"), re.DOTALL)
        base_expects = [prompt_pat, pexpect.EOF, pexpect.TIMEOUT]
        self.mylog = io.BytesIO()
        self.child.logfile_read = self.mylog

        # Step A: Initial post-connect prompt sync
        init_res = self.child.expect(base_expects, timeout=eff_cmd)
        if init_res == 2:
            self._send_ctrl_c_safe()
            self.child.close()
            return 2, None
        if init_res == 1:
            self.child.close()
            return 0, None

        if not has_screen_len:
            try:
                self.child.setwinsize(65535, 65535)
            except Exception:  # noqa: BLE001
                try:
                    self.child.setwinsize(10000, 10000)
                except Exception as exc:  # noqa: BLE001
                    _LOGGER.debug("Fallback setwinsize failed in %s: %s", context_label, exc)
            drain_res = self.child.expect(base_expects, timeout=1)
            if drain_res == 1:
                self.child.close()
                return 0, None

        # Step B: Per-command execution with bounded multi-expect state machine
        exec_status = 0
        is_real_spawn = isinstance(self.child, _PexpectSpawnBase) and not _is_mock_obj(self.child)
        max_cmd_interactions = 3

        for cmd_str, cmd_confirm, cmd_tier, is_screen_len in exec_plan:
            watch_interactive = (
                os_fam != "linux"
                and not is_screen_len
                and cmd_tier not in (CommandTier.L0_READONLY, CommandTier.BLOCKED_INJECTION)
            )
            if watch_interactive:
                norm_cmd = normalize_command_for_interactive_match(cmd_str, os_family=os_fam)
                active_rules = [
                    r
                    for r in eff_rules
                    if os_fam in r.rule.os_families
                    and (r.command_re is None or r.command_re.search(norm_cmd) is not None)
                ]
                cmd_expects = [
                    prompt_pat,
                    pexpect.EOF,
                    pexpect.TIMEOUT,
                    COLLATERAL_MUTATION_BYTES_RE,
                    *(r.prompt_bytes_re for r in active_rules),
                ]
            else:
                active_rules = []
                cmd_expects = base_expects

            self.child.sendline(cmd_str)
            cmd_deadline = _time_mod.monotonic() + eff_cmd
            rule_triggers: dict[str, int] = {}
            loop_step = 0
            outer_break = False

            while True:
                if loop_step == 0:
                    wait_timeout = eff_cmd
                else:
                    rem = cmd_deadline - _time_mod.monotonic()
                    if rem <= 0:
                        self._send_ctrl_c_safe()
                        exec_status = 2
                        outer_break = True
                        break
                    wait_timeout = rem
                loop_step += 1
                result = self.child.expect(cmd_expects, timeout=wait_timeout)

                if result == 0 or result >= len(cmd_expects):
                    break
                if result == 1:
                    exec_status = 0
                    outer_break = True
                    break
                if result == 2:
                    self._send_ctrl_c_safe()
                    exec_status = 2
                    outer_break = True
                    break

                # Active-tail & child.buffer verification (never read_nonblocking())
                before_b = self._coerce_real_bytes(getattr(self.child, "before", b""))
                after_b = self._coerce_real_bytes(getattr(self.child, "after", b""))
                buf_b = self._coerce_real_bytes(getattr(self.child, "buffer", b""))
                matched_rule_obj = active_rules[result - 4] if result >= 4 else None

                need_settle = (
                    after_b.endswith((b"\r", b"\n"))
                    or b"\n" in buf_b
                    or b"\r" in buf_b
                    or (
                        is_real_spawn
                        and (
                            buf_b != b""
                            or result == 3
                            or (
                                matched_rule_obj is not None
                                and matched_rule_obj.command_re is None
                            )
                        )
                    )
                )
                if need_settle:
                    settle_res = self.child.expect(
                        [prompt_pat, b"\n", pexpect.EOF, pexpect.TIMEOUT],
                        timeout=0.05,
                    )
                    if settle_res == 0:
                        break
                    if settle_res == 1:
                        continue
                    if settle_res == 2:
                        exec_status = 0
                        outer_break = True
                        break
                    buf_b = self._coerce_real_bytes(getattr(self.child, "buffer", b""))

                raw_tail_line = (before_b + after_b + buf_b).rsplit(b"\n", 1)[-1]
                active_line = _utils.log_cleaner(raw_tail_line.decode("utf-8", errors="replace"))
                active_line_bytes = active_line.encode("utf-8")
                if prompt_pat.search(active_line_bytes) is not None:
                    break
                if after_b and not active_line.strip():
                    continue

                if result == 3:
                    if active_line and COLLATERAL_MUTATION_BYTES_RE.search(active_line_bytes) is None:
                        continue
                    decline_tok = "no" if re.search(r"(?i)yes[,/]no", active_line) else "ctrl_c"
                    self._send_interactive_token(decline_tok)
                    self._drain_vty_after_abort(base_expects, max_wait=2.0)
                    self.interactive_error = (
                        f"[COLLATERAL_PROMPT_BLOCKED] Command {cmd_str!r} triggered collateral "
                        f"prompt {active_line.strip()!r}; aborted safely"
                    )
                    exec_status = 3
                    outer_break = True
                    break

                assert matched_rule_obj is not None
                if (
                    active_line
                    and matched_rule_obj.prompt_bytes_re.search(active_line_bytes) is None
                ):
                    continue

                if not cmd_confirm:
                    self._send_interactive_token(matched_rule_obj.rule.decline)
                    self._drain_vty_after_abort(base_expects, max_wait=2.0)
                    self.interactive_error = (
                        f"[CONFIRMATION_REQUIRED] Command {cmd_str!r} prompted "
                        f"{active_line.strip()!r} (rule '{matched_rule_obj.rule.id}'); "
                        "pass confirm=True to authorize confirmation"
                    )
                    exec_status = 3
                    outer_break = True
                    break

                rule_id = matched_rule_obj.rule.id
                cnt = rule_triggers.get(rule_id, 0) + 1
                rule_triggers[rule_id] = cnt
                if (
                    cnt > matched_rule_obj.rule.max_triggers
                    or sum(rule_triggers.values()) > max_cmd_interactions
                ):
                    self._send_interactive_token(matched_rule_obj.rule.decline)
                    self._drain_vty_after_abort(base_expects, max_wait=2.0)
                    self.interactive_error = (
                        f"[CONFIRMATION_LOOP_ABORTED] Command {cmd_str!r} exceeded "
                        f"max_triggers={matched_rule_obj.rule.max_triggers} for rule '{rule_id}'"
                    )
                    exec_status = 3
                    outer_break = True
                    break

                self._send_interactive_token(matched_rule_obj.rule.accept)
                self.confirmations_sent += 1

            if outer_break:
                break

        self.child.close()
        return exec_status, None

    @MethodHook
    def run(
        self,
        commands,
        vars=None,
        *,
        folder='',
        prompt=r'>$|#$|\$$|>.$|#.$|\$.$',
        stdout=False,
        timeout=None,
        logger=None,
        connect_timeout=None,
        auth_timeout=None,
        _default_cmd_timeout=10,
        unattended=True,
        attempt_tracker=None,
        confirm: bool = False,
        command_confirms=None,
        interactive_rules=None,
    ):
        '''
        Run a command or list of commands on the node and return the output.


        ### Parameters:  

            - commands (str/list): Commands to run on the node. Should be 
                                   str or a list of str. You can use variables
                                   as {varname} and defining them in optional
                                   parameter vars.

        ### Optional Parameters:  

            - vars  (dict): Dictionary containing the definition of variables
                            used in commands parameter.
                            Keys: Variable names.
                            Values: strings.

        ### Optional Named Parameters:  

            - folder (str): Path where output log should be stored, leave 
                            empty to disable logging.  

            - prompt (str): Prompt to be expected after a command is finished 
                            running. Usually linux uses  ">" or EOF while 
                            routers use ">" or "#". The default value should 
                            work for most nodes. Change it if your connection 
                            need some special symbol.  

            - stdout (bool):Set True to send the command output to stdout. 
                            default False.

            - timeout (int):Time in seconds for expect to wait for prompt/EOF.
                            default 10.

        ### Returns:  

            str: Output of the commands you ran on the node.

        '''
        t0 = _time_mod.monotonic()
        self.confirmations_sent = 0
        self.interactive_error = ""
        try:
            force_ssh = self.protocol == "mosh"
            effective_protocol = "ssh" if force_ssh else self.protocol
            try:
                _, _, eff_cmd, _, _ = resolve_timeouts(
                    effective_protocol,
                    self.tags,
                    getattr(self, "_hop_chain_meta", None) or [],
                    timeout=timeout,
                    connect_timeout=connect_timeout,
                    auth_timeout=auth_timeout,
                    _default_cmd_timeout=_default_cmd_timeout,
                )
            except ValueError as e:
                err = f"Connection failed code: 12\nInvalid timeout configuration: {e}"
                self.output = err
                self.status = 1
                if logger:
                    logger("error", f"Connection failed: {err}")
                return err

            connect = self._connect(
                timeout=timeout,
                logger=logger,
                force_ssh=force_ssh,
                connect_timeout=connect_timeout,
                auth_timeout=auth_timeout,
                _default_cmd_timeout=_default_cmd_timeout,
                unattended=unattended,
                attempt_tracker=attempt_tracker,
            )
            now = datetime.datetime.now().strftime('%Y-%m-%d_%H%M%S')
            if connect is True:
                if logger:
                    port_str = f":{self.port}" if self.port and effective_protocol not in ["ssm", "kubectl", "docker"] else ""
                    logger("success", f"Connected to {self.unique} at {self.host}{port_str} via: {effective_protocol}")

                if isinstance(self.tags, dict) and "prompt" in self.tags:
                    prompt = self.tags["prompt"]
                exec_status, early_err = self._execute_interactive_plan(
                    commands=commands,
                    vars=vars,
                    prompt=prompt,
                    eff_cmd=eff_cmd,
                    confirm=confirm,
                    command_confirms=command_confirms,
                    interactive_rules=interactive_rules,
                    context_label="run",
                )
                if early_err is not None:
                    self.output = early_err
                    self.status = 1
                    return self.output
                output = self._logclean(self.mylog.getvalue().decode("utf-8", errors="replace"), True)
                if logger:
                    logger("output", output)
                if folder != '':
                    with open(folder + "/" + self.unique + "_" + now + ".txt", "w") as f:
                        f.write(output)
                self.output = output
                self.status = exec_status
                return output
            else:
                self.output = connect
                self.status = 1
                if logger:
                    logger("error", f"Connection failed: {connect}")
                if folder != '':
                    with open(folder + "/" + self.unique + "_" + now + ".txt", "w") as f:
                        f.write(connect)
                return connect
        finally:
            self.duration_ms = max(0, int((_time_mod.monotonic() - t0) * 1000))

    @MethodHook
    def test(
        self,
        commands,
        expected,
        vars=None,
        *,
        folder='',
        prompt=r'>$|#$|\$$|>.$|#.$|\$.$',
        timeout=None,
        logger=None,
        connect_timeout=None,
        auth_timeout=None,
        _default_cmd_timeout=10,
        unattended=True,
        attempt_tracker=None,
        confirm: bool = False,
        command_confirms=None,
        interactive_rules=None,
    ):
        '''
        Run a command or list of commands on the node, then check if expected value appears on the output after the last command.


        ### Parameters:  

            - commands (str/list): Commands to run on the node. Should be
                                   str or a list of str. You can use variables
                                   as {varname} and defining them in optional
                                   parameter vars.

            - expected (str)     : Expected text to appear after running 
                                   all the commands on the node.You can use
                                   variables as {varname} and defining them
                                   in optional parameter vars.

        ### Optional Parameters:  

            - vars  (dict): Dictionary containing the definition of variables
                            used in commands and expected parameters.
                            Keys: Variable names.
                            Values: strings.

        ### Optional Named Parameters: 

            - folder (str): Path where output log should be stored, leave 
                            empty to not store logs.

            - prompt (str): Prompt to be expected after a command is finished
                            running. Usually linux uses  ">" or EOF while 
                            routers use ">" or "#". The default value should 
                            work for most nodes. Change it if your connection 
                            need some special symbol.

            - timeout (int):Time in seconds for expect to wait for prompt/EOF.
                            default 10.

        ### Returns: 
            bool: true if expected value is found after running the commands 
                  false if prompt is found before.

        '''
        t0 = _time_mod.monotonic()
        self.confirmations_sent = 0
        self.interactive_error = ""
        try:
            now = datetime.datetime.now().strftime("%Y-%m-%d_%H-%M-%S")
            force_ssh = self.protocol == "mosh"
            effective_protocol = "ssh" if force_ssh else self.protocol
            try:
                _, _, eff_cmd, _, _ = resolve_timeouts(
                    effective_protocol,
                    self.tags,
                    getattr(self, "_hop_chain_meta", None) or [],
                    timeout=timeout,
                    connect_timeout=connect_timeout,
                    auth_timeout=auth_timeout,
                    _default_cmd_timeout=_default_cmd_timeout,
                )
            except ValueError as e:
                err = f"Connection failed code: 12\nInvalid timeout configuration: {e}"
                self.result = None
                self.output = err
                self.status = 1
                if logger:
                    logger("error", f"Connection failed: {err}")
                return err

            connect = self._connect(
                timeout=timeout,
                logger=logger,
                force_ssh=force_ssh,
                connect_timeout=connect_timeout,
                auth_timeout=auth_timeout,
                _default_cmd_timeout=_default_cmd_timeout,
                unattended=unattended,
                attempt_tracker=attempt_tracker,
            )
            if connect is True:
                if logger:
                    port_str = f":{self.port}" if self.port and effective_protocol not in ["ssm", "kubectl", "docker"] else ""
                    logger("success", f"Connected to {self.unique} at {self.host}{port_str} via: {effective_protocol}")

                if isinstance(self.tags, dict) and "prompt" in self.tags:
                    prompt = self.tags["prompt"]
                if not isinstance(expected, list):
                    expected = [expected]
                exec_status, early_err = self._execute_interactive_plan(
                    commands=commands,
                    vars=vars,
                    prompt=prompt,
                    eff_cmd=eff_cmd,
                    confirm=confirm,
                    command_confirms=command_confirms,
                    interactive_rules=interactive_rules,
                    context_label="test",
                )
                if early_err is not None:
                    self.result = None
                    self.output = early_err
                    self.status = 1
                    return self.output
                output = self._logclean(self.mylog.getvalue().decode("utf-8", errors="replace"), True)
                if logger:
                    logger("output", output)
                if folder != '':
                    with open(folder + "/" + self.unique + "_" + now + ".txt", "w") as f:
                        f.write(output)
                self.output = output
                if exec_status == 0:
                    self.result = {}
                    for e in expected:
                        if vars is not None:
                            e = e.format(**vars)
                        updatedprompt = re.sub(r'(?<!\\)\$', '', prompt)
                        cleaned_output = output
                        try:
                            newpattern = f".*({updatedprompt}).*{e}.*"
                            cleaned_output = re.sub(newpattern, '', cleaned_output)
                        except re.error:
                            try:
                                escaped_e = re.escape(e)
                                newpattern = f".*({updatedprompt}).*{escaped_e}.*"
                                cleaned_output = re.sub(newpattern, '', cleaned_output)
                            except re.error:
                                pass

                        if e in cleaned_output:
                            self.result[e] = True
                        else:
                            try:
                                if re.search(e, cleaned_output):
                                    self.result[e] = True
                                else:
                                    self.result[e] = False
                            except re.error:
                                self.result[e] = False
                    self.status = 0
                    return self.result
                self.result = None
                self.status = exec_status
                return output
            else:
                self.result = None
                self.output = connect
                self.status = 1
                return connect
        finally:
            self.duration_ms = max(0, int((_time_mod.monotonic() - t0) * 1000))

    @staticmethod
    def _inject_ssh_timeouts(raw_opts: str, connect_timeout: int | None) -> str:
        """Append -o ConnectTimeout and -o ServerAliveInterval=15 unless already present."""
        opts_str = str(raw_opts).strip() if raw_opts else ""
        if connect_timeout is None:
            return opts_str
        ct_val = validate_strict_timeout_int(connect_timeout, "connect_timeout")
        tokens = shlex.split(opts_str) if opts_str else []
        existing_keys = _extract_ssh_o_keys(tokens)
        if "connecttimeout" not in existing_keys and "connecttimeout" in _ALLOWED_SSH_O_KEYS:
            tokens.extend(["-o", f"ConnectTimeout={ct_val}"])
        if (
            "serveraliveinterval" not in existing_keys
            and "serveraliveinterval" in _ALLOWED_SSH_O_KEYS
        ):
            tokens.extend(["-o", "ServerAliveInterval=15"])
        return shlex.join(tokens)

    def _effective_jumphost_opt(self, connect_timeout: int | None = None) -> str:
        """Return ProxyCommand option, rebuilding hop chain with connect_timeout when set."""
        if (
            connect_timeout is not None
            and getattr(self, "_jumphost_name", "")
            and getattr(self, "config", "") != ""
        ):
            chain_res = self._build_jumphost_chain(
                self._jumphost_name,
                self.config,
                include_meta=True,
                connect_timeout=connect_timeout,
            )
            raw_cmd = chain_res[0]
            if raw_cmd:
                escaped = raw_cmd.replace("\\", "\\\\").replace('"', '\\"')
                return f'-o ProxyCommand="{escaped}"'
            return ""
        return self.jumphost

    @MethodHook
    def _generate_ssh_sftp_cmd(
        self,
        force_ssh=False,
        allow_reverse_tunnel_port=None,
        *,
        connect_timeout=None,
        user_override=None,
    ):
        self._validate_base_fields(check_port=True)
        is_from_mosh = (
            self.protocol == "mosh"
            or getattr(self, "_orig_protocol", "") == "mosh"
        )
        if not is_from_mosh:
            self._validate_ssh_options()
        proto = "ssh" if force_ssh else self.protocol
        eff_user = self.user if user_override is None else user_override
        if eff_user:
            u_s = str(eff_user)
            if u_s.startswith("-") or _LEGACY_SSH_UNSAFE_RE.search(u_s):
                raise ValueError(f"Invalid characters in user: '{u_s}'")
        cmd = proto
        if is_from_mosh:
            host_bare, port_s, raw_opts = self._validate_mosh_ssh_fields(
                self.host,
                eff_user,
                self.port,
                self.tags,
                allow_reverse_tunnel_port=allow_reverse_tunnel_port,
            )
            if port_s:
                cmd += (" -p " if proto == "ssh" else " -P ") + port_s
            if raw_opts and proto == "sftp":
                sftp_tokens = []
                toks = shlex.split(raw_opts)
                i = 0
                while i < len(toks):
                    t = toks[i]
                    if t in ("-X", "-x", "-Y", "-t", "-A", "-a"):
                        i += 1
                    elif t == "-m":
                        i += 2
                    elif t.startswith("-m") and len(t) > 2:
                        i += 1
                    else:
                        sftp_tokens.append(t)
                        i += 1
                opts = shlex.join(sftp_tokens)
            else:
                opts = str(raw_opts).strip() if raw_opts else ""
            opts = self._inject_ssh_timeouts(opts, connect_timeout)
            if opts:
                cmd += " " + opts
            target_h = f"[{host_bare}]" if (proto == "sftp" and ":" in host_bare) else host_bare
        else:
            if self.port != "" and self.port is not None:
                if proto == "ssh":
                    cmd += " -p " + str(self.port)
                elif proto == "sftp":
                    cmd += " -P " + str(self.port)
            raw_opts = self.options
            opts = ""
            if raw_opts:
                opts = str(raw_opts).strip()
                if proto == "sftp":
                    opts = re.sub(r'(?<!\S)-[XxtTAaNf]\b', '', opts).strip()
            opts = self._inject_ssh_timeouts(opts, connect_timeout)
            if opts:
                cmd += " " + opts
            target_h = self.host

        jh_opt = self._effective_jumphost_opt(connect_timeout=connect_timeout)
        if jh_opt:
            cmd += " " + jh_opt
        user_host = f"{eff_user}@{target_h}" if eff_user else target_h
        cmd += f" {user_host}"
        return cmd

    @MethodHook
    def _generate_mosh_cmd(
        self,
        *,
        connect_timeout=None,
        user_override=None,
        hud_active: bool = False,
    ):
        eff_user = self.user if user_override is None else user_override
        if str(self.host).startswith("-"):
            raise ValueError("Host cannot start with '-'")
        if eff_user and str(eff_user).startswith("-"):
            raise ValueError("User cannot start with '-'")
        if not self.host or re.search(r'[\s;|&$`><"\'\\]', str(self.host)):
            raise ValueError(f"Invalid characters in host: '{self.host}'")
        if eff_user and re.search(r'[\s;|&$`><"\'\\]', str(eff_user)):
            raise ValueError(f"Invalid characters in user: '{eff_user}'")
        if isinstance(self.tags, dict) and "mosh_no_init" in self.tags:
            raw_no_init = self.tags["mosh_no_init"]
            if raw_no_init is not None and type(raw_no_init) is not bool:
                raise ValueError("Invalid tags.mosh_no_init: expected boolean")

        cmd_parts = ["mosh"]
        explicit_init_flag = False
        if isinstance(self.tags, dict):
            if self.tags.get("mosh_server"):
                server_bin = str(self.tags["mosh_server"]).strip()
                if server_bin:
                    cmd_parts.append(f"--server={shlex.quote(server_bin)}")
            if self.tags.get("mosh_udp_port"):
                udp_port = str(self.tags["mosh_udp_port"]).strip()
                if udp_port:
                    if not re.match(r"^\d+(:\d+)?$", udp_port):
                        raise ValueError(
                            f"Invalid mosh_udp_port '{udp_port}': must be PORT or PORT1:PORT2"
                        )
                    cmd_parts.append(f"-p {shlex.quote(udp_port)}")

        ssh_parts = ["ssh"]
        if self.port != "" and self.port is not None:
            port_s = str(self.port).strip()
            if port_s:
                if not re.fullmatch(r"^\d+$", port_s) or not (1 <= int(port_s) <= 65535):
                    raise ValueError(f"Invalid TCP SSH port '{self.port}'")
                ssh_parts.append(f"-p {port_s}")
        ssh_opts = ""
        if isinstance(self.tags, dict) and self.tags.get("mosh_ssh_options"):
            ssh_opts = str(self.tags["mosh_ssh_options"]).strip()
            if ssh_opts:
                if not self._is_unsafe_allowed() and re.search(
                    r'(?:LocalCommand|ProxyCommand|PermitLocalCommand|KnownHostsCommand)',
                    ssh_opts,
                    re.IGNORECASE,
                ):
                    raise ValueError("mosh_ssh_options cannot contain LocalCommand or ProxyCommand")
                try:
                    shlex.split(ssh_opts)
                except ValueError as exc:
                    raise ValueError("Invalid mosh_ssh_options: unbalanced quotes") from exc
        if connect_timeout is not None:
            ssh_opts = self._inject_ssh_timeouts(ssh_opts, connect_timeout)
        if ssh_opts:
            ssh_parts.append(ssh_opts)
        jh_opt = self._effective_jumphost_opt(connect_timeout=connect_timeout)
        if jh_opt:
            ssh_parts.append(jh_opt)

        if len(ssh_parts) > 1:
            raw_ssh = " ".join(ssh_parts)
            cmd_parts.append(f"--ssh={shlex.quote(raw_ssh)}")

        if self.options:
            opts = str(self.options).strip()
            if opts:
                if re.search(r'--(?:ssh|server|client)(?:=|\s|$)', opts):
                    raise ValueError("Options cannot override --ssh, --server or --client for mosh")
                if not self._is_unsafe_allowed() and re.search(
                    r'(?:LocalCommand|ProxyCommand|PermitLocalCommand|KnownHostsCommand)',
                    opts,
                    re.IGNORECASE,
                ):
                    raise ValueError("Options cannot contain LocalCommand or ProxyCommand")
                if any(ch in opts for ch in ("\x00", "\r", "\n")):
                    raise ValueError("Options cannot contain newlines or null bytes")
                try:
                    opt_tokens = shlex.split(opts)
                except ValueError as exc:
                    raise ValueError("Invalid options: unbalanced quotes") from exc

                ssh_short_flags = frozenset({
                    "i", "o", "F", "J", "c", "l", "m", "L", "R", "D", "W",
                    "b", "E", "S", "w", "A", "X", "Y", "t", "T", "N", "f", "v", "q",
                })
                valid_mosh_bool_long = frozenset({
                    "--ssh-agent",
                    "--no-ssh-agent",
                    "--ssh-pty",
                    "--no-ssh-pty",
                    "--init",
                    "--no-init",
                    "--noinit",
                    "--predict-overwrite",
                    "--no-predict-overwrite",
                    "--local",
                })
                valid_mosh_val_long = frozenset({
                    "--predict",
                    "--family",
                    "--port",
                    "--bind-server",
                    "--experimental-remote-ip",
                })

                for tok in opt_tokens:
                    if tok == "--":
                        raise ValueError("Options cannot contain end-of-options '--' for mosh")
                    if len(tok) > 1 and tok[0] in ("-", "+"):
                        prefix = "--" if tok.startswith("--") else tok[0]
                        rest = tok[len(prefix):]
                        opt_name, has_eq, _ = rest.partition("=")
                        opt_lc = opt_name.lower()

                        if (
                            prefix == "-"
                            and not has_eq
                            and rest[0] == "c"
                            and (rest == "c" or not "client".startswith(opt_lc))
                        ):
                            raise ValueError(
                                "SSH option '-c' is not valid in mosh 'options' "
                                "(and cannot override --client); use 'tags.mosh_ssh_options' instead"
                            )
                        if prefix == "-" and not has_eq and rest[0] == "S":
                            raise ValueError(
                                "SSH option '-S' is not valid in mosh 'options'; "
                                "use 'tags.mosh_ssh_options' instead"
                            )
                        if opt_lc and any(
                            target.startswith(opt_lc) for target in ("client", "server", "ssh")
                        ):
                            raise ValueError(
                                "Options cannot override --ssh, --server or --client for mosh"
                            )
                        if prefix in ("-", "+") and rest[0] in ssh_short_flags:
                            bad_flag = f"-{rest[0]}"
                            raise ValueError(
                                f"SSH option '{bad_flag}' is not valid in mosh 'options'; "
                                "use 'tags.mosh_ssh_options' instead"
                            )

                if not self._is_unsafe_allowed():
                    idx = 0
                    while idx < len(opt_tokens):
                        tok = opt_tokens[idx]
                        if tok in ("-a", "-n", "-4", "-6") or tok in valid_mosh_bool_long:
                            idx += 1
                        elif tok == "-p" or tok in valid_mosh_val_long:
                            if idx + 1 >= len(opt_tokens):
                                raise ValueError(f"Missing argument for mosh option '{tok}'")
                            val = opt_tokens[idx + 1]
                            if not val or val[0] in ("-", "+"):
                                raise ValueError(f"Invalid argument for mosh option '{tok}'")
                            if tok in ("-p", "--port") and not re.fullmatch(
                                r"\d+(?::\d+)?", val, re.ASCII
                            ):
                                raise ValueError(
                                    f"Invalid UDP port in mosh option '{tok}': '{val}'"
                                )
                            idx += 2
                        elif tok.startswith("-p") and len(tok) > 2:
                            val = tok[3:] if tok.startswith("-p=") else tok[2:]
                            if not re.fullmatch(r"\d+(?::\d+)?", val, re.ASCII):
                                raise ValueError(
                                    f"Invalid UDP port in mosh option '-p': '{val}'"
                                )
                            idx += 1
                        elif tok.startswith("--") and "=" in tok:
                            k, _, v = tok.partition("=")
                            if k not in valid_mosh_val_long or not v:
                                raise ValueError(f"Unsupported or invalid mosh option: '{tok}'")
                            if k == "--port" and not re.fullmatch(
                                r"\d+(?::\d+)?", v, re.ASCII
                            ):
                                raise ValueError(
                                    f"Invalid UDP port in mosh option '--port': '{v}'"
                                )
                            idx += 1
                        else:
                            raise ValueError(f"Unsupported mosh option in options: '{tok}'")

                explicit_init_flag = any(
                    tok in ("--init", "--no-init", "--noinit") for tok in opt_tokens
                )
                cmd_parts.append(opts)

        if explicit_init_flag:
            want_no_init = False
        elif isinstance(self.tags, dict) and type(self.tags.get("mosh_no_init")) is bool:
            want_no_init = self.tags["mosh_no_init"]
        else:
            want_no_init = bool(hud_active)
        if want_no_init:
            cmd_parts.insert(1, "--no-init")

        user_host = f"{eff_user}@{self.host}" if eff_user else self.host
        cmd_parts.extend(["--", user_host])
        return " ".join(cmd_parts)

    @MethodHook
    def _generate_telnet_cmd(self):
        self._validate_base_fields(check_port=True)
        self._validate_options_and_safety()
        cmd = f"telnet {self.host}"
        if self.port:
            cmd += f" {self.port}"
        if self.options:
            cmd += f" {self.options}"
        return cmd

    @MethodHook
    def _generate_kube_cmd(self):
        self._validate_base_fields(check_port=False)
        self._validate_options_and_safety()
        kube_command = self.tags.get("kube_command", "/bin/bash") if isinstance(self.tags, dict) else "/bin/bash"
        if not self._is_unsafe_allowed() and kube_command:
            k_str = str(kube_command)
            if any(c in k_str for c in ("\n", "\r", "\x00")):
                raise ValueError("kube_command cannot contain newlines or null bytes")
            try:
                shlex.split(k_str)
            except ValueError as e:
                raise ValueError(f"Invalid kube_command: unbalanced quotes ({e})") from e
        cmd = f"kubectl exec {self.options} {self.host} -it --"
        cmd += f" {kube_command}"
        return cmd

    @MethodHook
    def _generate_docker_cmd(self):
        self._validate_base_fields(check_port=False)
        self._validate_options_and_safety()
        docker_command = self.tags.get("docker_command", "/bin/bash") if isinstance(self.tags, dict) else "/bin/bash"
        if not self._is_unsafe_allowed() and docker_command:
            d_str = str(docker_command)
            if any(c in d_str for c in ("\n", "\r", "\x00")):
                raise ValueError("docker_command cannot contain newlines or null bytes")
            try:
                shlex.split(d_str)
            except ValueError as e:
                raise ValueError(f"Invalid docker_command: unbalanced quotes ({e})") from e
        cmd = f"docker {self.options} exec -it {self.host}"
        cmd += f" {docker_command}"
        return cmd

    @MethodHook
    def _generate_ssm_cmd(self):
        self._validate_base_fields(check_port=False)
        self._validate_options_and_safety()
        region = self.tags.get("region", "") if isinstance(self.tags, dict) else ""
        profile = self.tags.get("profile", "") if isinstance(self.tags, dict) else ""
        if not self._is_unsafe_allowed():
            for field_name, field_val in [("region", region), ("profile", profile)]:
                if field_val:
                    f_str = str(field_val)
                    if f_str.startswith("-"):
                        raise ValueError(f"SSM tag '{field_name}' cannot start with '-': '{field_val}'")
                    if re.search(r'[\s\x00-\x1f\x7f;|&$`><"\']', f_str):
                        raise ValueError(f"Invalid characters in SSM tag '{field_name}': '{field_val}'")
        cmd = f"aws ssm start-session --target {self.host}"
        if region:
            cmd += f" --region {region}"
        if profile:
            cmd += f" --profile {profile}"
        if self.options:
            cmd += f" {self.options}"
        return cmd


    @MethodHook
    def _get_cmd(
        self,
        force_ssh=False,
        allow_reverse_tunnel_port=None,
        *,
        connect_timeout=None,
        user_override=None,
        hud_active: bool = False,
    ):
        if force_ssh or self.protocol in ["ssh", "sftp"]:
            return self._generate_ssh_sftp_cmd(
                force_ssh=force_ssh,
                allow_reverse_tunnel_port=allow_reverse_tunnel_port,
                connect_timeout=connect_timeout,
                user_override=user_override,
            )
        elif self.protocol == "mosh":
            mosh_kwargs: dict[str, object] = {
                "connect_timeout": connect_timeout,
                "user_override": user_override,
            }
            if hud_active:
                mosh_kwargs["hud_active"] = True
            return self._generate_mosh_cmd(**mosh_kwargs)
        elif self.protocol == "telnet":
            return self._generate_telnet_cmd()
        elif self.protocol == "kubectl":
            return self._generate_kube_cmd()
        elif self.protocol == "docker":
            return self._generate_docker_cmd()
        elif self.protocol == "ssm":
            return self._generate_ssm_cmd()
        elif self.protocol == "local":
            return self.host
        else:
            printer.error(f"Invalid protocol: {self.protocol}")
            sys.exit(1)

    def _spawn_child(
        self,
        args,
        protocol=None,
        encoding=None,
        *,
        _secrets=(),
        interactive: bool = False,
        dimensions: tuple[int, int] | None = None,
        hud_active: bool = False,
    ):
        from .auth_token_store import scrub_child_environ

        if protocol is None:
            protocol = getattr(self, "protocol", "")
        env = scrub_child_environ()
        if protocol == "mosh":
            if not any(
                "utf-8" in env.get(k, "").lower() or "utf8" in env.get(k, "").lower()
                for k in ("LC_ALL", "LC_CTYPE", "LANG")
            ):
                env["LC_ALL"] = "C.UTF-8"
            if not env.get("TERM", "").strip():
                env.pop("TERM", None)
            env.setdefault("TERM", "xterm-256color")
        elif protocol == "ssh" or (interactive and protocol != "sftp"):
            if not any(env.get(k, "").strip() for k in ("LC_ALL", "LC_CTYPE", "LANG")):
                env["LANG"] = "C.UTF-8"
            if not env.get("TERM", "").strip():
                env.pop("TERM", None)
            env.setdefault("TERM", "xterm-256color")

        spawn_kwargs: dict[str, object] = {"env": env}
        if encoding is not None:
            spawn_kwargs["encoding"] = encoding
        norm_dims = _normalize_pty_dimensions(dimensions)
        if norm_dims is not None:
            spawn_kwargs["dimensions"] = norm_dims
        try:
            return pexpect.spawn(args[0], args[1:], **spawn_kwargs), None
        except Exception as exc:  # noqa: BLE001
            sanitized = sanitize_exception(
                exc,
                code="SPAWN_ERROR",
                secrets=_secrets,
                context_label="Connection failed",
            )
            return None, str(sanitized)

    def _extract_auth_budgets(self) -> tuple[int, int | None, int | None, int | None]:
        cfg_dict = (
            self.config.config
            if (self.config and hasattr(self.config, "config") and isinstance(self.config.config, dict))
            else {}
        )
        tags_dict = self.tags if isinstance(self.tags, dict) else {}

        def _pick(key: str, default_val):
            if key in tags_dict and tags_dict[key] is not None:
                return tags_dict[key]
            if key in cfg_dict and cfg_dict[key] is not None:
                return cfg_dict[key]
            return default_val

        max_auth_prompts = validate_strict_int_range(
            _pick("max_auth_prompts", DEFAULT_MAX_AUTH_PROMPTS),
            "max_auth_prompts",
            MIN_AUTH_PROMPTS,
            MAX_AUTH_PROMPTS_CAP,
        )
        raw_total = _pick("max_total_auth_attempts", None)
        max_total_auth_attempts = (
            None
            if raw_total is None
            else validate_strict_int_range(
                raw_total,
                "max_total_auth_attempts",
                MIN_TOTAL_AUTH_ATTEMPTS,
                MAX_TOTAL_AUTH_ATTEMPTS_CAP,
            )
        )
        raw_hop = _pick("max_hop_host_attempts", None)
        max_hop_host_attempts = (
            None
            if raw_hop is None
            else validate_strict_int_range(
                raw_hop,
                "max_hop_host_attempts",
                MIN_HOP_HOST_ATTEMPTS,
                MAX_HOP_HOST_ATTEMPTS_CAP,
            )
        )
        raw_global_user = _pick("max_global_user_attempts", None)
        max_global_user_attempts = (
            None
            if raw_global_user is None
            else validate_strict_int_range(
                raw_global_user,
                "max_global_user_attempts",
                1,
                1000,
            )
        )
        return (
            max_auth_prompts,
            max_total_auth_attempts,
            max_hop_host_attempts,
            max_global_user_attempts,
        )

    @staticmethod
    def _emit_aaa_fallback_log(
        logger,
        *,
        unique: str,
        host: str,
        protocol: str,
        user: str,
        label: str,
        secrets: list[str],
    ) -> None:
        raw_msg = (
            f"[AAA-FALLBACK] Activating backup credentials ({label}) "
            f"for node={unique} host={host} proto={protocol} user={user or '<default>'}"
        )
        safe_msg = sanitize_log_message(raw_msg, secrets=secrets)
        if logger:
            try:
                logger("warning", safe_msg)
                return
            except Exception:  # noqa: BLE001
                _LOGGER.debug("Fallback logger failed; falling back to stderr")
        with suppress(Exception):
            sys.stderr.write(safe_msg + "\n")
            sys.stderr.flush()

    def _build_local_decryptor(self):
        decryptor_cache = {}
        v2_active = self._is_v2_vault_active()

        def _decrypt_one(cipher_text: str) -> str:
            if is_enc_v2_blob(cipher_text):
                return self._decrypt_enc_v2_scalar(cipher_text)
            if not is_rsa_blob(cipher_text):
                return cipher_text
            if v2_active:
                raise LegacyCiphertextRejectedError(
                    "Legacy RSA ciphertext is prohibited when enc:v2 security is active"
                )
            if "fn" not in decryptor_cache:
                keyfile = getattr(self, "key", None)
                if not keyfile:
                    raise SanitizedAuthError("No RSA key configured", code="AUTH_FAILED")
                from Crypto.Cipher import PKCS1_OAEP
                from Crypto.PublicKey import RSA

                with open(keyfile) as kf:
                    rsa_key = RSA.import_key(kf.read())
                decryptor_cache["fn"] = PKCS1_OAEP.new(rsa_key)
            raw_bytes = decode_legacy_rsa_bytes_literal(cipher_text)
            return decryptor_cache["fn"].decrypt(raw_bytes).decode("utf-8")

        return _decrypt_one

    def _resolve_runtime_credentials(
        self,
        *,
        allow_fallback: bool,
        unattended: bool,
    ) -> tuple[list[RuntimeAuthCandidate], list[list[str]], list[str]]:
        profiles_map = (
            getattr(self.config, "profiles", {})
            if (getattr(self, "config", "") != "" and self.config is not None)
            else {}
        )
        local_decrypt = self._build_local_decryptor()
        passtx_desc = type(self).__dict__.get("_passtx")
        passtx_mocked = "_passtx" in self.__dict__ or not isinstance(passtx_desc, MethodHook)

        def _decrypt_plain_list(specs: list[str]) -> list[str]:
            if not specs:
                return []
            if passtx_mocked or not unattended:
                return list(self._passtx(specs))
            return [local_decrypt(s) for s in specs]

        def _expand_spec(spec: str | tuple[str, ...]) -> list[str]:
            items = list(spec) if isinstance(spec, (tuple, list)) else ([spec] if spec != "" else [])
            out: list[str] = []
            for item in items:
                if not isinstance(item, str) or item == "":
                    continue
                if is_compose_expression(item):
                    variants = parse_compose_expression(
                        item,
                        profiles=profiles_map,
                        decrypt_fn=local_decrypt,
                        max_depth=MAX_PROFILE_DEPTH,
                        max_variants=MAX_COMPOSE_VARIANTS,
                    )
                    out.extend(variants)
                else:
                    out.extend(_decrypt_plain_list([item]))
            return out

        candidates_src = list(getattr(self, "_auth_candidates", ()))
        if not candidates_src:
            # Compatibility if a subclass or test mutated self.password directly
            raw_pw_list = self.password if isinstance(self.password, list) else [self.password]
            non_empty = tuple(p for p in raw_pw_list if isinstance(p, str) and p != "")
            if non_empty or self.user:
                candidates_src = [
                    AuthCandidate(
                        user=str(self.user or ""),
                        password_spec=non_empty if len(non_empty) > 1 else (non_empty[0] if non_empty else ""),
                        is_fallback=False,
                        label="primary",
                    )
                ]

        runtime_candidates: list[RuntimeAuthCandidate] = []
        raw_secrets: list[str] = []

        for cand in candidates_src:
            if cand.is_fallback and not allow_fallback:
                continue
            if isinstance(cand.password_spec, tuple):
                raw_secrets.extend(s for s in cand.password_spec if isinstance(s, str) and s)
            elif isinstance(cand.password_spec, str) and cand.password_spec:
                raw_secrets.append(cand.password_spec)

            expanded_pws = _expand_spec(cand.password_spec)
            raw_secrets.extend(p for p in expanded_pws if isinstance(p, str) and p)
            if expanded_pws:
                for pw_val in expanded_pws:
                    runtime_candidates.append(
                        RuntimeAuthCandidate(
                            user=cand.user,
                            password=pw_val,
                            has_password=True,
                            is_fallback=cand.is_fallback,
                            label=cand.label,
                        )
                    )
            else:
                runtime_candidates.append(
                    RuntimeAuthCandidate(
                        user=cand.user,
                        password="",
                        has_password=False,
                        is_fallback=cand.is_fallback,
                        label=cand.label,
                    )
                )

        hop_runtime_passwords: list[list[str]] = []
        for hop in getattr(self, "_jumphost_hops", ()):
            h_pws = _expand_spec(hop.get("passwords", ()))
            raw_secrets.extend(p for p in h_pws if isinstance(p, str) and p)
            hop_runtime_passwords.append(h_pws)

        return runtime_candidates, hop_runtime_passwords, raw_secrets

    def _disambiguate_prompt(self, line: str) -> tuple[str, int | None]:
        """Classify password prompt line strictly using exact host boundaries."""
        tags_dict = self.tags if isinstance(self.tags, dict) else {}
        target_names = [str(self.host)]
        if tags_dict.get("fqdn"):
            target_names.append(str(tags_dict["fqdn"]))
        matched_target = any(
            host_exact_re(h).search(line) for h in target_names if h
        )

        matched_hops: list[int] = []
        for idx, hop in enumerate(getattr(self, "_jumphost_hops", ())):
            h_names = [hop.get("host", "")]
            if hop.get("resolved_fqdn"):
                h_names.append(str(hop["resolved_fqdn"]))
            if any(host_exact_re(h).search(line) for h in h_names if h):
                matched_hops.append(idx)

        total_matches = len(matched_hops) + (1 if matched_target else 0)
        if total_matches > 1:
            return "conflict", None
        if matched_hops:
            return "hop", matched_hops[0]
        if matched_target:
            return "target", None
        return "ambiguous", None

    @MethodHook
    def _connect(
        self,
        debug=False,
        timeout=None,
        max_attempts=3,
        logger=None,
        force_ssh=False,
        allow_reverse_tunnel_port=None,
        *,
        connect_timeout=None,
        auth_timeout=None,
        _default_cmd_timeout=10,
        _default_max_total_seconds=None,
        clock=_time_mod.monotonic,
        unattended=False,
        attempt_tracker=None,
        interactive: bool = False,
        dimensions: tuple[int, int] | None = None,
        hud_active: bool = False,
    ):
        self.__dict__.pop("missingtext", None)
        self.__dict__.pop("_handoff_initial_bytes", None)
        self.__dict__.pop("_handoff_is_tui", None)
        self.__dict__.pop("_mosh_initial_frame_bytes", None)
        self.__dict__.pop("_mosh_hud_active", None)
        self.__dict__.pop("_mosh_explicit_init", None)
        self.__dict__.pop("_mosh_no_init_active", None)
        self.__dict__.pop("_mosh_post_cmds_ran", None)
        self.__dict__.pop("_interact_debug", None)
        self.__dict__.pop("_last_host_key_changed", None)
        self.last_fallback_used = False
        effective_protocol = "ssh" if force_ssh else self.protocol
        if effective_protocol == "mosh" and shutil.which("mosh") is None:
            return "Connection failed: mosh binary not found in PATH"
        eff_interactive = bool(interactive and not unattended and effective_protocol != "sftp")
        eff_dims = _normalize_pty_dimensions(dimensions) if eff_interactive else None

        hop_meta = getattr(self, "_hop_chain_meta", None) or []
        try:
            validate_strict_timeout_int(
                max_attempts,
                "max_attempts",
                min_val=1,
                max_val=MAX_STAGE_TIMEOUT_CAP,
            )
            eff_ct, eff_at, _eff_cmd, max_ext, max_total = resolve_timeouts(
                effective_protocol,
                self.tags,
                hop_meta,
                timeout=timeout,
                connect_timeout=connect_timeout,
                auth_timeout=auth_timeout,
                _default_cmd_timeout=_default_cmd_timeout,
                _default_max_total_seconds=_default_max_total_seconds,
            )
        except ValueError as e:
            return f"Connection failed code: 12\nInvalid timeout configuration: {e}"

        try:
            (
                max_auth_prompts,
                max_total_auth_attempts,
                max_hop_host_attempts,
                max_global_user_attempts,
            ) = self._extract_auth_budgets()
        except ValueError as exc:
            san = sanitize_exception(
                exc,
                code="AUTH_FAILED",
                context_label="invalid auth budget config",
            )
            return str(san)

        if effective_protocol == "local":
            cmd = self._get_cmd()
            args = shlex.split(cmd)
            child, err = self._spawn_child(
                args,
                protocol=effective_protocol,
                interactive=eff_interactive,
                dimensions=eff_dims,
            )
            if err:
                return err
            self.child = child
            from pexpect import fdpexpect

            self.raw_child = fdpexpect.fdspawn(self.child.child_fd)
            if self.logs != '':
                self.logfile = self._logfile()
            return True

        cfg_dict = (
            self.config.config
            if (self.config and hasattr(self.config, "config") and isinstance(self.config.config, dict))
            else {}
        )
        tags_dict = self.tags if isinstance(self.tags, dict) else {}
        if (
            "skip_prompt_wait" in tags_dict
            and tags_dict["skip_prompt_wait"] is not None
            and not isinstance(tags_dict["skip_prompt_wait"], bool)
        ):
            return "Connection failed code: 12\nInvalid tags.skip_prompt_wait: expected boolean"
        skip_prompt_wait = bool(eff_interactive and tags_dict.get("skip_prompt_wait") is True)
        has_post_connect_cmds = bool(tags_dict.get("post_connect_commands"))
        allow_fallback = not (tags_dict.get("allow_fallback") is False)
        disable_insecure_hk = bool(
            getattr(self, "disable_fallback_on_insecure_hostkey", False)
            or tags_dict.get("disable_fallback_on_insecure_hostkey")
            or cfg_dict.get("disable_fallback_on_insecure_hostkey")
        )
        if (
            allow_fallback
            and disable_insecure_hk
            and has_insecure_hostkey_checking(
                self.options,
                self.tags,
                getattr(self, "_jumphost_hops", ()),
            )
        ):
            allow_fallback = False

        raw_secrets: list[str] = []
        try:
            runtime_candidates, hop_runtime_passwords, raw_secrets = self._resolve_runtime_credentials(
                allow_fallback=allow_fallback,
                unattended=unattended,
            )
        except Exception as exc:  # noqa: BLE001
            raw_code = str(getattr(exc, "error_code", "") or "")
            eff_code = (
                raw_code
                if raw_code in ("VAULT_LOCKED", "AAD_OWNER_MISMATCH", "SECRET_KEY_MISMATCH")
                else "AUTH_FAILED"
            )
            san = sanitize_exception(
                exc,
                code=eff_code,
                secrets=raw_secrets,
                context_label="credential resolution failed",
            )
            return str(san)

        has_configured_passwords = any(c.has_password for c in runtime_candidates)
        use_auth_chain = bool(unattended or has_configured_passwords)

        if self.logs != '':
            self.logfile = self._logfile()
        default_prompt = r'>$|#$|\$$|>.$|#.$|\$.$'
        raw_prompt = tags_dict.get("prompt") if tags_dict else None
        prompt = raw_prompt if isinstance(raw_prompt, str) and raw_prompt else default_prompt
        password_prompt = (
            r'[pP]assword:|[uU]sername:' if effective_protocol != 'telnet' else r'[pP]assword:'
        )

        _unicode_esc_re = re.compile(r"(\\\\)|\\u([0-9a-fA-F]{4})|\\U([0-9a-fA-F]{8})")
        _ansi_seq = r"(?:\x1b\[[0-9;?]{0,64}[a-zA-Z]|\x1b\([0-9A-Za-z])"
        _mosh_anchored_tail = rf"(?-x:[\x20\t]{{0,16}}(?:{_ansi_seq}[\x20\t]{{0,16}}){{0,32}})$"
        _user_anchored_tail = rf"(?-x:(?:[\x20\t]{{0,16}}(?:{_ansi_seq}[\x20\t]{{0,16}}){{1,32}})?)$"

        def _decode_unicode_escapes(pat_str: str) -> str:
            def _repl(m: re.Match[str]) -> str:
                if m.group(1):
                    return m.group(1)
                hex_str = m.group(2) or m.group(3)
                cp = int(hex_str, 16)
                if cp > 0x10FFFF or 0xD800 <= cp <= 0xDFFF:
                    return m.group(0)
                if cp < 0x80:
                    return f"\\x{cp:02x}"
                return chr(cp)

            return _unicode_esc_re.sub(_repl, pat_str)

        def _split_top_level_branches(pat_str: str) -> list[str]:
            branches: list[str] = []
            in_char_class = False
            class_first = 0
            paren_depth = 0
            start = 0
            i = 0
            n = len(pat_str)
            while i < n:
                ch = pat_str[i]
                if ch == "\\" and i + 1 < n:
                    i += 2
                    continue
                if in_char_class:
                    if ch == "]" and i > class_first:
                        in_char_class = False
                    i += 1
                    continue
                if ch == "[":
                    in_char_class = True
                    class_first = i + 2 if (i + 1 < n and pat_str[i + 1] == "^") else i + 1
                elif ch == "(":
                    paren_depth += 1
                elif ch == ")" and paren_depth > 0:
                    paren_depth -= 1
                elif ch == "|" and paren_depth == 0:
                    branches.append(pat_str[start:i])
                    start = i + 1
                i += 1
            branches.append(pat_str[start:])
            return branches

        def _has_unescaped_trailing_dollar(branch: str) -> bool:
            if not branch.endswith("$"):
                return False
            num_bs = len(branch) - 1 - len(branch[:-1].rstrip("\\"))
            return (num_bs % 2) == 0

        def _adapt_prompt_pattern(raw_pat: str, anchored_tail: str) -> str:
            decoded = _decode_unicode_escapes(raw_pat)
            leading_flags = ""
            m_flags = re.match(r"^\(\?([aiLmsux]+)\)", decoded)
            if m_flags:
                clean_flags = m_flags.group(1).replace("u", "").replace("L", "")
                if clean_flags:
                    leading_flags = f"(?{clean_flags})"
                decoded = decoded[m_flags.end():]

            branches = _split_top_level_branches(decoded)
            out_parts: list[str] = []
            anchored_run: list[str] = []

            def _flush_anchored() -> None:
                if anchored_run:
                    joined = "|".join(anchored_run)
                    out_parts.append(f"(?:{joined}){anchored_tail}")
                    anchored_run.clear()

            for br in branches:
                if _has_unescaped_trailing_dollar(br):
                    anchored_run.append(br[:-1])
                else:
                    _flush_anchored()
                    out_parts.append(br)
            _flush_anchored()
            return leading_flags + "|".join(out_parts)

        def _precompile_user_pat(pat_str: str):
            decoded = _decode_unicode_escapes(pat_str)
            try:
                decoded.encode("ascii")
            except UnicodeEncodeError:
                return re.compile(decoded.encode("utf-8"), re.DOTALL)
            return decoded

        user_prompt = _adapt_prompt_pattern(prompt, _user_anchored_tail)
        mosh_prompt = _adapt_prompt_pattern(prompt, _mosh_anchored_tail)
        user_prompt_pat = _precompile_user_pat(user_prompt)
        mosh_prompt_pat = _precompile_user_pat(mosh_prompt)

        expects = {
            "ssh": [
                'yes/no',
                r'(?m:^(?:(?:ssh|sftp):[^\r\n]{1,256} )?Connection refused(?:\r?\n))',
                r'(?im:^(?:(?:ssh|sftp|debug\d+):[^\r\n]{1,256}not supported|Permission denied \([^)\r\n]{1,256}\)\.)(?:\r?\n))',
                r'(?im:^(?:(?:ssh|sftp):[^\r\n]{1,256}Invalid|usage:\s*(?:ssh|sftp)\b[^\r\n]{0,256})(?:\r?\n))',
                _SSH_HOST_KEY_CHANGED_EXPECT_PAT,
                r'(?im:^(?:(?:ssh|sftp):[^\r\n]{1,256}(?:Operation timed out|Connection timed out)|kex_exchange_identification:[^\r\n]{1,256}timed out|Connection timed out during banner exchange)(?:\r?\n))',
                r'(?im:^(?:ssh|sftp|ssh_exchange_identification):[^\r\n]{1,256}(?:Resource temporarily unavailable|Name or service not known|Temporary failure in name resolution|No address associated with hostname|unavailable)(?:\r?\n))',
                r'(?im:^(?:Connection to [^\r\n]{1,256} closed(?: by remote host)?\.?|Connection closed by (?:remote host|foreign host|authenticating user [^\r\n]{1,128}|[^\r\n]{1,256} port \d{1,5})|(?:kex|ssh)_exchange_identification: Connection closed[^\r\n]{0,256})(?:\r?\n))',
                password_prompt,
                user_prompt_pat,
                'suspend',
                pexpect.EOF,
                pexpect.TIMEOUT,
                r'(?im:^(?:(?:ssh|sftp):[^\r\n]{1,256})?No route to host(?:\r?\n))',
                r'(?im:^(?:ssh|sftp):[^\r\n]{1,256}resolve hostname[^\r\n]{0,256}(?:\r?\n))',
                r'(?im:^(?:(?:ssh|sftp):|Unable to negotiate with )[^\r\n]{1,256}no matching[^\r\n]{0,256}(?:\r?\n))',
                r'(?im:^Bad (?:owner|permissions)[^\r\n]{0,256}(?:\r?\n))',
                r'(?im:^Enter passphrase for key\b[^\r\n]{0,256}:)',
            ],
            "sftp": [
                'yes/no',
                r'(?m:^(?:(?:ssh|sftp):[^\r\n]{1,256} )?Connection refused(?:\r?\n))',
                r'(?im:^(?:(?:ssh|sftp|debug\d+):[^\r\n]{1,256}not supported|Permission denied \([^)\r\n]{1,256}\)\.)(?:\r?\n))',
                r'(?im:^(?:(?:ssh|sftp):[^\r\n]{1,256}Invalid|usage:\s*(?:ssh|sftp)\b[^\r\n]{0,256})(?:\r?\n))',
                _SSH_HOST_KEY_CHANGED_EXPECT_PAT,
                r'(?im:^(?:(?:ssh|sftp):[^\r\n]{1,256}(?:Operation timed out|Connection timed out)|kex_exchange_identification:[^\r\n]{1,256}timed out|Connection timed out during banner exchange)(?:\r?\n))',
                r'(?im:^(?:ssh|sftp|ssh_exchange_identification):[^\r\n]{1,256}(?:Resource temporarily unavailable|Name or service not known|Temporary failure in name resolution|No address associated with hostname|unavailable)(?:\r?\n))',
                r'(?im:^(?:Connection to [^\r\n]{1,256} closed(?: by remote host)?\.?|Connection closed by (?:remote host|foreign host|authenticating user [^\r\n]{1,128}|[^\r\n]{1,256} port \d{1,5})|(?:kex|ssh)_exchange_identification: Connection closed[^\r\n]{0,256})(?:\r?\n))',
                password_prompt,
                user_prompt_pat,
                'suspend',
                pexpect.EOF,
                pexpect.TIMEOUT,
                r'(?im:^(?:(?:ssh|sftp):[^\r\n]{1,256})?No route to host(?:\r?\n))',
                r'(?im:^(?:ssh|sftp):[^\r\n]{1,256}resolve hostname[^\r\n]{0,256}(?:\r?\n))',
                r'(?im:^(?:(?:ssh|sftp):|Unable to negotiate with )[^\r\n]{1,256}no matching[^\r\n]{0,256}(?:\r?\n))',
                r'(?im:^Bad (?:owner|permissions)[^\r\n]{0,256}(?:\r?\n))',
                r'(?im:^Enter passphrase for key\b[^\r\n]{0,256}:)',
            ],
            "telnet": [
                r'[uU]sername:',
                r'(?im:^(?:telnet:[^\r\n]{1,256} )?(?:Unable to connect to remote host: )?Connection refused(?:\r?\n))',
                r'(?im:^(?:telnet:[^\r\n]{1,256}not supported|[^\r\n]{0,64}Authentication not supported)(?:\r?\n))',
                r'(?im:^(?:telnet:|usage:\s*telnet\b)[^\r\n]{0,256}(?:invalid|unrecognized option)[^\r\n]{0,256}(?:\r?\n))',
                'ssh-keygen.*"',
                r'(?im:^(?:telnet:[^\r\n]{1,256}(?:Operation timed out|Connection timed out)|Connection timed out)(?:\r?\n))',
                r'(?im:^(?:telnet:[^\r\n]{1,256}(?:Name or service not known|Temporary failure in name resolution|unavailable)|[^\r\n]{0,128}: Name or service not known)(?:\r?\n))',
                r'(?im:^(?:Connection closed by (?:foreign host|remote host)|telnet:[^\r\n]{1,256}closed)(?:\r?\n))',
                password_prompt,
                user_prompt_pat,
                'suspend',
                pexpect.EOF,
                pexpect.TIMEOUT,
                r'(?im:^(?:telnet:[^\r\n]{1,256})?No route to host(?:\r?\n))',
                r'(?im:^telnet:[^\r\n]{1,256}resolve hostname[^\r\n]{0,256}(?:\r?\n))',
                r'(?im:^telnet:[^\r\n]{1,256}no matching[^\r\n]{0,256}(?:\r?\n))',
                r'(?im:^Bad (?:owner|permissions)[^\r\n]{0,256}(?:\r?\n))',
            ],
            "kubectl": [
                r'[uU]sername:',
                r'[rR]efused',
                r'[Ee]rror',
                'DEPRECATED',
                pexpect.TIMEOUT,
                password_prompt,
                user_prompt_pat,
                pexpect.EOF,
                "expired|invalid",
            ],
            "docker": [
                r'[uU]sername:',
                'Cannot',
                r'[Ee]rror',
                'failed',
                'not a docker command',
                'unknown',
                'unable to resolve',
                pexpect.TIMEOUT,
                password_prompt,
                user_prompt_pat,
                pexpect.EOF,
            ],
            "ssm": [
                r'[uU]sername:',
                r'(?im:^(?:Cannot (?:perform start-session|connect to instance|start session)[^\r\n]{0,256})(?:\r?\n))',
                r'(?im:^(?:An error occurred \([^)\r\n]{1,128}\)[^\r\n]{0,256}|aws: error:[^\r\n]{1,512}|Error: (?:Target|An error|Unable|The security token|Invalid|AccessDenied|SessionManager)[^\r\n]{1,256})(?:\r?\n))',
                r'(?im:^(?:TargetNotConnected[^\r\n]{0,256}|(?:SessionManagerPlugin|Starting session|An error occurred)[^\r\n]{0,256}failed[^\r\n]{0,256})(?:\r?\n))',
                'SessionManagerPlugin',
                r'(?im:^(?:Unknown(?:Error|ClientException)[^\r\n]{0,256}|An error occurred \([^)\r\n]{0,128}Unknown[^)\r\n]{0,128}\)[^\r\n]{0,256}|aws: [^\r\n]{1,256}invalid choice[^\r\n]{0,256})(?:\r?\n))',
                r'(?im:^(?:Could not resolve host|Unable to locate credentials|Unable to resolve [^\r\n]{1,256})(?:\r?\n))',
                pexpect.TIMEOUT,
                password_prompt,
                user_prompt_pat,
                pexpect.EOF,
            ],
        }
        expects["mosh"] = [
            'yes/no',
            r'(?:ssh: connect to host .* port .*: Connection refused|Connection refused)',
            r'(?:(?:ssh|mosh): .*supported|Permission denied \([^)\r\n]{1,256}\)\.)',
            r'(?:(?:ssh|mosh): (?:Invalid|usage)|Unknown option:[^\r\n]{0,256})',
            _SSH_HOST_KEY_CHANGED_EXPECT_PAT,
            r'(?:ssh: connect to host .* port .*: Connection timed out|mosh: .* timed out)',
            r'(?:ssh|mosh): .*unavailable',
            r'(?:Connection to [^\r\n]{1,256} closed[^\r\n]{0,64}|Connection closed by (?:remote host|foreign host|UNKNOWN\b[^\r\n]{0,256}))',
            password_prompt,
            mosh_prompt_pat,
            'suspend',
            pexpect.EOF,
            pexpect.TIMEOUT,
            "No route to host",
            r'(?i:resolve hostname[^\r\n]{0,256}|could not get canonical name[^\r\n]{0,256}|Name or service not known[^\r\n]{0,256}|Temporary failure in name resolution[^\r\n]{0,256}|No address associated with hostname[^\r\n]{0,256})',
            r'(?:ssh|mosh): .*no matching',
            r"[bB]ad (owner|permissions)",
            "mosh-server:.*not found|command not found",
            r"(?:Did not find mosh server startup message[^\r\n]{0,256}|Did not find remote IP address[^\r\n]{0,256}|(?:mosh: )?Nothing received from server on UDP port \d+\.?|Nothing received from server)",
            "needs a UTF-8 native locale to run|requires a UTF-8 locale|locale.*not available",
            r"(?im:^Enter passphrase for key\b[^\r\n]{0,256}:)",
        ]

        compiled_expects = compile_expects(expects)

        error_indices = {
            "ssh": [4, 1, 2, 3, 5, 6, 7, 12, 13, 14, 15, 16, 17],
            "sftp": [4, 1, 2, 3, 5, 6, 7, 12, 13, 14, 15, 16, 17],
            "telnet": [1, 2, 3, 4, 5, 6, 7, 12, 13, 14, 15, 16],
            "kubectl": [1, 2, 3, 4, 8],
            "docker": [1, 2, 3, 4, 5, 6, 7],
            "ssm": [1, 2, 3, 4, 5, 6, 7],
            "mosh": [4, 1, 2, 3, 5, 6, 7, 12, 13, 14, 15, 16, 17, 18, 19, 20],
        }

        eof_indices = {
            "ssh": [8, 9, 10, 11],
            "sftp": [8, 9, 10, 11],
            "telnet": [8, 9, 10, 11],
            "kubectl": [5, 6, 7],
            "docker": [8, 9, 10],
            "ssm": [8, 9, 10],
            "mosh": [8, 9, 10, 11],
        }

        initial_indices = {
            "ssh": [0],
            "sftp": [0],
            "telnet": [0],
            "kubectl": [0],
            "docker": [0],
            "ssm": [0],
            "mosh": [0],
        }

        def _to_bytes(val) -> bytes:
            if val is None:
                return b""
            if isinstance(val, bytes):
                return val
            return str(val).encode("utf-8", errors="replace")

        def _to_str(val) -> str:
            if val is None:
                return ""
            if isinstance(val, bytes):
                return val.decode("utf-8", errors="replace")
            return str(val)

        tracker = (
            attempt_tracker
            if attempt_tracker is not None
            else AuthAttemptTracker(
                default_max_host_attempts=DEFAULT_MAX_TOTAL_AUTH_ATTEMPTS,
                default_max_hop_attempts=DEFAULT_MAX_HOP_HOST_ATTEMPTS,
                clock=clock,
            )
        )
        deadline = clock() + max_total
        budget_warned = False
        proto_expects = compiled_expects[effective_protocol]
        interactive_expects = (
            [*proto_expects, _ALT_SCREEN_ENTER_RE]
            if (eff_interactive and effective_protocol in ("ssh", "telnet", "kubectl", "docker", "ssm"))
            else None
        )
        alt_screen_idx = len(proto_expects) if interactive_expects is not None else None
        mosh_pre_alt_expects = (
            [*proto_expects, _ALT_SCREEN_ENTER_RE]
            if (eff_interactive and effective_protocol == "mosh")
            else None
        )
        mosh_alt_idx = len(proto_expects) if mosh_pre_alt_expects is not None else None
        pw_prompt_idx = 5 if effective_protocol == "kubectl" else 8
        suspend_idx = 10 if effective_protocol in ("ssh", "sftp", "telnet", "mosh") else None
        stream_limit = MAX_AUTH_STREAM_BYTES if unattended else MAX_PRE_AUTH_BUFFER_BYTES
        jumphost_hops = self._resolve_effective_jumphost_hops()
        eff_pty_rows = eff_dims[0] if eff_dims is not None else 24
        fast_handoff_triggered = False

        def _resolve_hk_changed(raw_text: str) -> str | None:
            raw_ws = getattr(self.config, "_owner_workspace_dir", None)
            ws_dir = raw_ws if isinstance(raw_ws, str) and raw_ws.strip() else None
            shared_cfg = (
                getattr(self.config, "_shared_config", None)
                or getattr(self.config, "shared_config", None)
            )
            raw_srv = (
                getattr(shared_cfg, "defaultdir", None)
                or getattr(shared_cfg, "server_root", None)
            )
            srv_dir = raw_srv if isinstance(raw_srv, str) and raw_srv.strip() else None
            hk_info = parse_host_key_changed(
                raw_text,
                node_host=str(self.host or ""),
                node_port=self.port,
                node_options=self.options,
                node_tags=self.tags,
                jumphost_hops=jumphost_hops,
                server_config_dir=srv_dir,
                caller_workspace_dir=ws_dir,
            )
            if hk_info is None:
                return None
            self._last_host_key_changed = hk_info
            should_redact_path = False
            if ws_dir is not None:
                real_ws = os.path.realpath(os.path.abspath(ws_dir))
                real_kh = os.path.realpath(os.path.abspath(hk_info.known_hosts_path))
                should_redact_path = not real_kh.startswith(real_ws + os.sep)
            return _redact_known_secrets(
                format_host_key_changed_error(hk_info, redact_path=should_redact_path),
                raw_secrets,
            )

        st: dict[str, object] = {
            "cand_idx": 0,
            "connect_retries": 0,
            "eof_fallback_advances": 0,
            "target_creds_sent": False,
            "cur_cand": None,
            "cur_user": "",
            "handshake_progressed": False,
            "prompts_this_conn": 0,
            "cand_sent_pw_this_conn": False,
            "logged_fallback_this_cand": False,
            "stage": "connect",
            "last_observed_bytes_len": 0,
        }

        def _handle_username_prompt(child_obj) -> tuple[bool, str | None]:
            if not use_auth_chain:
                manual_user = (
                    (runtime_candidates[0].user if runtime_candidates else "")
                    or str(self.user or "")
                )
                if manual_user:
                    child_obj.sendline(manual_user)
                    st["last_observed_bytes_len"] = 0
                    return False, None
                self.missingtext = True
                return True, None

            cand_idx_cur = int(st["cand_idx"])
            prompts_cur = int(st["prompts_this_conn"])
            cur_cand = st["cur_cand"]

            if st["cand_sent_pw_this_conn"]:
                if (cand_idx_cur + 1) >= len(runtime_candidates):
                    return False, str(sanitize_exception(None, code="AUTH_FAILED", secrets=raw_secrets))
                if prompts_cur >= max_auth_prompts:
                    st["cand_idx"] = cand_idx_cur + 1
                    return False, "__NEXT__:next_candidate"
                cand_idx_cur += 1
                st["cand_idx"] = cand_idx_cur
                cur_cand = runtime_candidates[cand_idx_cur]
                st["cur_cand"] = cur_cand
                st["cur_user"] = cur_cand.user
                st["cand_sent_pw_this_conn"] = False
                st["logged_fallback_this_cand"] = False

            u_to_send = cur_cand.user if cur_cand is not None else ""
            if not u_to_send:
                if (cand_idx_cur + 1) < len(runtime_candidates) and runtime_candidates[cand_idx_cur + 1].user:
                    cand_idx_cur += 1
                    st["cand_idx"] = cand_idx_cur
                    cur_cand = runtime_candidates[cand_idx_cur]
                    st["cur_cand"] = cur_cand
                    st["cur_user"] = cur_cand.user
                    u_to_send = cur_cand.user
                    st["logged_fallback_this_cand"] = False
                else:
                    return False, str(sanitize_exception(None, code="NO_CREDS", secrets=raw_secrets))

            if not tracker.try_acquire_user(u_to_send, limit=max_global_user_attempts):
                return False, str(
                    sanitize_exception(None, code="USER_BUDGET_EXHAUSTED", secrets=raw_secrets)
                )

            if cur_cand is not None and cur_cand.is_fallback and not st["logged_fallback_this_cand"]:
                self._emit_aaa_fallback_log(
                    logger,
                    unique=str(self.unique),
                    host=str(self.host),
                    protocol=effective_protocol,
                    user=u_to_send,
                    label=cur_cand.label,
                    secrets=raw_secrets,
                )
                self.last_fallback_used = True
                st["logged_fallback_this_cand"] = True

            child_obj.sendline(u_to_send)
            st["handshake_progressed"] = True
            st["stage"] = "auth"
            st["last_observed_bytes_len"] = 0
            return False, None

        def _handle_target_password_prompt(child_obj) -> tuple[bool, str | None]:
            cand_idx_cur = int(st["cand_idx"])
            prompts_cur = int(st["prompts_this_conn"])
            cur_cand = st["cur_cand"]
            cur_user = str(st["cur_user"])

            if not use_auth_chain:
                self.missingtext = True
                return True, None

            if st["cand_sent_pw_this_conn"]:
                if (cand_idx_cur + 1) >= len(runtime_candidates):
                    return False, str(sanitize_exception(None, code="AUTH_FAILED", secrets=raw_secrets))
                nxt = runtime_candidates[cand_idx_cur + 1]
                if nxt.user == cur_user and prompts_cur < max_auth_prompts:
                    cand_idx_cur += 1
                    st["cand_idx"] = cand_idx_cur
                    cur_cand = nxt
                    st["cur_cand"] = cur_cand
                    st["cand_sent_pw_this_conn"] = False
                    st["logged_fallback_this_cand"] = False
                else:
                    st["cand_idx"] = cand_idx_cur + 1
                    return False, "__NEXT__:next_candidate"

            if cur_cand is None or not cur_cand.has_password:
                if (cand_idx_cur + 1) < len(runtime_candidates):
                    nxt = runtime_candidates[cand_idx_cur + 1]
                    if nxt.user == cur_user and prompts_cur < max_auth_prompts:
                        cand_idx_cur += 1
                        st["cand_idx"] = cand_idx_cur
                        cur_cand = nxt
                        st["cur_cand"] = cur_cand
                        st["cand_sent_pw_this_conn"] = False
                        st["logged_fallback_this_cand"] = False
                    else:
                        st["cand_idx"] = cand_idx_cur + 1
                        return False, "__NEXT__:next_candidate"
                else:
                    return False, str(sanitize_exception(None, code="NO_CREDS", secrets=raw_secrets))

            if not cur_cand.has_password:
                return False, str(sanitize_exception(None, code="NO_CREDS", secrets=raw_secrets))

            if prompts_cur >= max_auth_prompts:
                if (cand_idx_cur + 1) < len(runtime_candidates):
                    st["cand_idx"] = cand_idx_cur + 1
                    return False, "__NEXT__:next_candidate"
                return False, str(sanitize_exception(None, code="AUTH_FAILED", secrets=raw_secrets))

            eff_u = cur_cand.user or str(self.user or "")
            acquired, budget_err_code = tracker.try_acquire_target_attempt(
                host=str(self.host),
                port=str(self.port or ""),
                protocol=effective_protocol,
                user=eff_u,
                host_limit=max_total_auth_attempts,
                user_limit=max_global_user_attempts,
            )
            if not acquired:
                return False, str(
                    sanitize_exception(
                        None,
                        code=budget_err_code or "HOST_BUDGET_EXHAUSTED",
                        secrets=raw_secrets,
                    )
                )

            if cur_cand.is_fallback and not st["logged_fallback_this_cand"]:
                self._emit_aaa_fallback_log(
                    logger,
                    unique=str(self.unique),
                    host=str(self.host),
                    protocol=effective_protocol,
                    user=eff_u,
                    label=cur_cand.label,
                    secrets=raw_secrets,
                )
                self.last_fallback_used = True
                st["logged_fallback_this_cand"] = True

            child_obj.sendline(cur_cand.password)
            st["cand_sent_pw_this_conn"] = True
            st["target_creds_sent"] = True
            st["prompts_this_conn"] = prompts_cur + 1
            st["handshake_progressed"] = True
            st["stage"] = "auth"
            st["last_observed_bytes_len"] = 0
            return False, None

        def _commit_fast_handoff(
            child_obj,
            hop_counts: list[int],
            pre_b: bytes,
            post_b: bytes,
            *,
            preserve_alt_screen: bool = True,
        ) -> bool:
            cur_cand_now = st["cur_cand"]
            if (
                cur_cand_now is not None
                and cur_cand_now.is_fallback
                and not st["logged_fallback_this_cand"]
            ):
                self._emit_aaa_fallback_log(
                    logger,
                    unique=str(self.unique),
                    host=str(self.host),
                    protocol=effective_protocol,
                    user=str(st["cur_user"]),
                    label=cur_cand_now.label,
                    secrets=raw_secrets,
                )
                self.last_fallback_used = True
                st["logged_fallback_this_cand"] = True
            auth_answered = bool(
                int(st["prompts_this_conn"]) > 0
                or st["target_creds_sent"]
                or any(c > 0 for c in hop_counts)
            )
            self._handoff_initial_bytes = _build_sanitized_handoff_bytes(
                pre_b,
                post_b,
                protocol=effective_protocol,
                secrets=raw_secrets,
                auth_prompts_answered=auth_answered,
                preserve_alt_screen=preserve_alt_screen,
            )
            self._handoff_is_tui = True
            child_obj.before = b""
            child_obj.after = b""
            child_obj.buffer = b""
            return True

        while True:
            remaining = deadline - clock()
            if remaining <= 0:
                return _redact_known_secrets(
                    f"Connection failed code: 12\nConnection timeout (global deadline {max_total}s exceeded)",
                    raw_secrets,
                )

            cand_idx_val = int(st["cand_idx"])
            cur_cand = runtime_candidates[cand_idx_val] if cand_idx_val < len(runtime_candidates) else None
            cur_user = cur_cand.user if cur_cand is not None else str(self.user or "")
            st["cur_cand"] = cur_cand
            st["cur_user"] = cur_user
            user_override = (
                cur_user
                if (cand_idx_val > 0 or (cur_user and cur_user != str(self.user or "")))
                else None
            )

            get_cmd_kwargs: dict[str, object] = {
                "force_ssh": force_ssh,
                "allow_reverse_tunnel_port": allow_reverse_tunnel_port,
                "connect_timeout": eff_ct,
                "user_override": user_override,
            }
            if hud_active:
                get_cmd_kwargs["hud_active"] = True
            cmd = self._get_cmd(**get_cmd_kwargs)

            st["handshake_progressed"] = False
            args = shlex.split(cmd)
            pre_dd = args[: args.index("--")] if "--" in args else args
            mosh_no_init_active = effective_protocol == "mosh" and any(
                tok in ("--no-init", "--noinit") for tok in pre_dd
            )
            mosh_explicit_init = effective_protocol == "mosh" and bool(
                any(tok == "--init" for tok in pre_dd)
                or (
                    not any(tok in ("--no-init", "--noinit") for tok in pre_dd)
                    and isinstance(self.tags, dict)
                    and self.tags.get("mosh_no_init") is False
                )
            )
            if effective_protocol in ("ssh", "sftp") and args:
                has_fwd = any(a == "-A" or "forwardagent=" in a.lower() for a in args)
                injected: list[str] = []
                if not has_fwd:
                    injected.extend(["-o", "ForwardAgent=no"])
                has_ident_only = any("identitiesonly=" in a.lower() for a in args)
                uses_explicit_key = any(
                    a == "-i" or a.startswith("-i") or "identityfile=" in a.lower() for a in args
                )
                if uses_explicit_key and not has_ident_only:
                    injected.extend(["-o", "IdentitiesOnly=yes"])
                if injected:
                    args = [args[0], *injected, *args[1:]]
            child, err = self._spawn_child(
                args,
                protocol=effective_protocol,
                _secrets=raw_secrets,
                interactive=eff_interactive,
                dimensions=eff_dims,
            )
            if err:
                return _redact_known_secrets(err, raw_secrets)

            spawn_base_cls = _get_pexpect_spawn_base()
            is_real_pexpect_child = bool(
                not _is_mock_obj(child)
                and isinstance(spawn_base_cls, type)
                and isinstance(child, spawn_base_cls)
            )
            connected_ok = False
            local_mylog = None
            redacted_cmd = ""
            next_action: str | None = None
            hop_pw_idx = [0] * len(jumphost_hops)
            hop_cursor = 0
            st["prompts_this_conn"] = 0
            st["cand_sent_pw_this_conn"] = False
            st["logged_fallback_this_cand"] = False
            transport_error_seen = False
            fast_handoff_triggered = False
            mosh_initial_captured = False
            mosh_alt_seen = False
            mosh_no_init_frame_seen = False
            mosh_remote_polls = 0
            mosh_post_alt_buf = bytearray()
            mock_timeout_acc = bytearray()
            last_poll_snapshot = b""
            last_poll_growth_at = clock()
            settled_same_polls = 0
            stage_started_at = clock()

            try:
                child.logfile = None
                child.logfile_send = None
                if unattended:
                    child.logfile_read = None

                if isinstance(self.tags, dict) and self.tags.get("console"):
                    child.sendline()
                if debug:
                    if logger:
                        logger("debug", f"Command:\n{_redact_known_secrets(cmd, raw_secrets)}")
                    local_mylog = io.BytesIO()
                    self.mylog = local_mylog
                    redacted_cmd = _redact_known_secrets(cmd, raw_secrets)
                    local_mylog.write(f"[i] [DEBUG] Command:\r\n    {redacted_cmd}\r\n".encode())
                    if not unattended:
                        child.logfile_read = local_mylog

                st["stage"] = "connect"
                progress_extensions = 0
                st["last_observed_bytes_len"] = 0
                stage_started_at = clock()

                while True:
                    remaining = deadline - clock()
                    if remaining <= 0:
                        return _redact_known_secrets(
                            f"Connection failed code: 12\nConnection timeout (global deadline {max_total}s exceeded)",
                            raw_secrets,
                        )
                    stage_timeout = eff_ct if st["stage"] == "connect" else eff_at
                    use_short_poll = bool(
                        eff_interactive
                        and (
                            skip_prompt_wait
                            or (
                                effective_protocol == "mosh"
                                and (
                                    mosh_alt_seen
                                    or (mosh_no_init_active and mosh_no_init_frame_seen)
                                )
                            )
                        )
                    )
                    if use_short_poll:
                        stage_rem = stage_timeout - (clock() - stage_started_at)
                        raw_wait = min(INTERACTIVE_FAST_POLL_SECONDS, max(0.001, stage_rem), remaining)
                    else:
                        raw_wait = min(stage_timeout, remaining)
                    expect_timeout = max(0.001, raw_wait)
                    if interactive_expects is not None:
                        cur_expects = interactive_expects
                    elif mosh_pre_alt_expects is not None:
                        cur_expects = proto_expects if mosh_alt_seen else mosh_pre_alt_expects
                    else:
                        cur_expects = proto_expects
                    results = child.expect(cur_expects, timeout=expect_timeout)
                    results_value = cur_expects[results]
                    before_bytes = _to_bytes(getattr(child, "before", b""))
                    after_bytes = _to_bytes(getattr(child, "after", b""))

                    if len(mosh_post_alt_buf) + len(before_bytes) > stream_limit:
                        return _redact_known_secrets(
                            f"Connection failed code: 12\nPre-auth buffer exceeded maximum size ({stream_limit} bytes)",
                            raw_secrets,
                        )

                    if mosh_alt_idx is not None and not mosh_alt_seen and results == mosh_alt_idx:
                        if len(mosh_post_alt_buf) + len(before_bytes) + len(after_bytes) > stream_limit:
                            return _redact_known_secrets(
                                f"Connection failed code: 12\nPre-auth buffer exceeded maximum size ({stream_limit} bytes)",
                                raw_secrets,
                            )
                        mosh_alt_seen = True
                        st["handshake_progressed"] = True
                        mosh_post_alt_buf.extend(after_bytes)
                        mock_timeout_acc.clear()
                        last_poll_snapshot = b""
                        last_poll_growth_at = clock()
                        settled_same_polls = 0
                        stage_started_at = clock()
                        st["last_observed_bytes_len"] = 0
                        continue

                    if alt_screen_idx is not None and results == alt_screen_idx:
                        norm_before = (
                            before_bytes.replace(b"\r\n", b"\n").replace(b"\r", b"\n") + b"\n"
                        )
                        alt_err_matched = False
                        if effective_protocol in ("ssh", "sftp", "mosh"):
                            alt_hk_msg = _resolve_hk_changed(_to_str(norm_before))
                            if alt_hk_msg is not None:
                                return alt_hk_msg
                        for err_idx in error_indices[effective_protocol]:
                            if effective_protocol in ("ssh", "sftp", "mosh") and err_idx == 4:
                                continue
                            err_pat = proto_expects[err_idx]
                            if isinstance(err_pat, re.Pattern):
                                m_err = err_pat.search(norm_before)
                                if m_err:
                                    is_pd = (
                                        effective_protocol in ("ssh", "sftp", "mosh")
                                        and err_idx == 2
                                        and b"permission denied" in m_err.group(0).lower()
                                    )
                                    if (
                                        use_auth_chain
                                        and is_pd
                                        and (int(st["cand_idx"]) + 1) < len(runtime_candidates)
                                        and remaining > 0
                                    ):
                                        st["cand_idx"] = int(st["cand_idx"]) + 1
                                        next_action = "next_candidate"
                                        alt_err_matched = True
                                        break
                                    b_str = _to_str(norm_before[: m_err.start()])
                                    a_str = _to_str(m_err.group(0))
                                    combined_err = f"{b_str.lstrip()}{a_str}"
                                    return _redact_known_secrets(
                                        f"Connection failed code: {err_idx}\n{combined_err}".rstrip(),
                                        raw_secrets,
                                    )
                        if alt_err_matched:
                            break
                        buf_now = _to_bytes(getattr(child, "buffer", b""))
                        if len(before_bytes) + len(after_bytes) + len(buf_now) > stream_limit:
                            return _redact_known_secrets(
                                f"Connection failed code: 12\nPre-auth buffer exceeded maximum size ({stream_limit} bytes)",
                                raw_secrets,
                            )
                        budget = max(0, stream_limit - len(before_bytes) - len(after_bytes) - len(buf_now))
                        drained, saw_eof = _drain_post_alt_burst(
                            child,
                            budget_bytes=budget,
                            window_seconds=NON_MOSH_TUI_DRAIN_WINDOW_SECONDS,
                        )
                        post_match = after_bytes + buf_now + drained
                        if saw_eof or not _compute_alt_screen_active(post_match):
                            pending_after_alt = buf_now + drained
                            child.buffer = pending_after_alt
                            if is_real_pexpect_child and hasattr(child, "buffer_type"):
                                buf_obj = child.buffer_type()
                                buf_obj.write(pending_after_alt)
                                child._before = buf_obj
                            mock_timeout_acc.clear()
                            last_poll_snapshot = b""
                            last_poll_growth_at = clock()
                            settled_same_polls = 0
                            continue
                        fast_handoff_triggered = _commit_fast_handoff(
                            child, hop_pw_idx, before_bytes, post_match, preserve_alt_screen=True
                        )
                        break

                    if results in initial_indices[effective_protocol]:
                        mock_timeout_acc.clear()
                        last_poll_snapshot = b""
                        last_poll_growth_at = clock()
                        settled_same_polls = 0
                        stage_started_at = clock()
                        if effective_protocol in ["ssh", "sftp", "mosh"]:
                            child.sendline('yes')
                            st["handshake_progressed"] = True
                            st["last_observed_bytes_len"] = 0
                        elif effective_protocol in ["telnet", "kubectl", "docker", "ssm"]:
                            should_break, msg_or_action = _handle_username_prompt(child)
                            if msg_or_action == "__NEXT__:next_candidate":
                                next_action = "next_candidate"
                                break
                            if msg_or_action is not None:
                                return msg_or_action
                            if should_break:
                                break

                    elif results in error_indices[effective_protocol]:
                        if results_value == pexpect.TIMEOUT:
                            if is_real_pexpect_child:
                                timeout_pending_bytes = before_bytes
                            else:
                                if before_bytes:
                                    prev_acc = bytes(mock_timeout_acc)
                                    if not prev_acc or before_bytes.startswith(prev_acc):
                                        mock_timeout_acc[:] = before_bytes
                                    else:
                                        mock_timeout_acc.extend(before_bytes)
                                buf_extra = _to_bytes(getattr(child, "buffer", b""))
                                if buf_extra and buf_extra != before_bytes:
                                    timeout_pending_bytes = bytes(mock_timeout_acc) + buf_extra
                                else:
                                    timeout_pending_bytes = bytes(mock_timeout_acc)

                            if len(mosh_post_alt_buf) + len(timeout_pending_bytes) > stream_limit:
                                return _redact_known_secrets(
                                    f"Connection failed code: 12\nPre-auth buffer exceeded maximum size ({stream_limit} bytes)",
                                    raw_secrets,
                                )

                            now_poll = clock()
                            if timeout_pending_bytes != last_poll_snapshot:
                                last_poll_snapshot = timeout_pending_bytes
                                last_poll_growth_at = now_poll
                                settled_same_polls = 0
                            else:
                                settled_same_polls += 1
                            quiet_elapsed = max(0.0, now_poll - last_poll_growth_at)

                            if eff_interactive and effective_protocol == "mosh":
                                cand_is_no_init = False
                                if mosh_alt_seen:
                                    cand_mosh = bytes(mosh_post_alt_buf) + timeout_pending_bytes
                                elif _ALT_SCREEN_ENTER_RE.search(timeout_pending_bytes) is not None:
                                    alt_ms = list(_ALT_SCREEN_ENTER_RE.finditer(timeout_pending_bytes))
                                    cand_mosh = timeout_pending_bytes[alt_ms[-1].start() :]
                                    st["handshake_progressed"] = True
                                elif mosh_no_init_active:
                                    m_ni = _MOSH_NO_INIT_FRAME_RE.search(timeout_pending_bytes)
                                    if m_ni is not None:
                                        mosh_no_init_frame_seen = True
                                        st["handshake_progressed"] = True
                                        cand_mosh = timeout_pending_bytes[m_ni.start() :]
                                        cand_is_no_init = True
                                    else:
                                        cand_mosh = b""
                                else:
                                    cand_mosh = b""
                                if cand_mosh and (
                                    cand_is_no_init or _compute_alt_screen_active(cand_mosh)
                                ):
                                    cand_mosh_norm = (
                                        cand_mosh.replace(b"\r\n", b"\n").replace(b"\r", b"\n") + b"\n"
                                    )
                                    mosh_has_err = any(
                                        isinstance(proto_expects[e_idx], re.Pattern)
                                        and proto_expects[e_idx].search(cand_mosh_norm) is not None
                                        for e_idx in error_indices["mosh"]
                                    )
                                    cleaned_mosh = (
                                        (self._logclean(_to_str(cand_mosh), True) or "").strip()
                                        if not mosh_has_err
                                        else ""
                                    )
                                    has_remote_content = (
                                        bool(cleaned_mosh)
                                        and _MOSH_LOCAL_OVERLAY_RE.search(cleaned_mosh) is None
                                        and self._KEEPALIVE_BLOCKED_TAIL_RE.search(
                                            cleaned_mosh.split("\n")[-1]
                                        )
                                        is None
                                    )
                                    if has_remote_content:
                                        mosh_remote_polls += 1
                                        is_strong_tui = _has_mosh_strong_tui_signals(
                                            cand_mosh, pty_rows=eff_pty_rows
                                        )
                                        min_strong_polls = (
                                            1 if not is_real_pexpect_child else MOSH_STRONG_TUI_SETTLE_POLLS
                                        )
                                        if is_strong_tui and mosh_remote_polls >= min_strong_polls:
                                            fast_handoff_triggered = _commit_fast_handoff(
                                                child,
                                                hop_pw_idx,
                                                b"",
                                                cand_mosh,
                                                preserve_alt_screen=not cand_is_no_init,
                                            )
                                            break
                                        if (
                                            skip_prompt_wait
                                            and (
                                                quiet_elapsed >= SKIP_PROMPT_POSTAUTH_QUIET_SECONDS
                                                or not is_real_pexpect_child
                                            )
                                        ) or (
                                            not has_post_connect_cmds
                                            and quiet_elapsed >= MOSH_NON_TUI_QUIET_SETTLE_SECONDS
                                        ):
                                            fast_handoff_triggered = _commit_fast_handoff(
                                                child,
                                                hop_pw_idx,
                                                b"",
                                                cand_mosh,
                                                preserve_alt_screen=False,
                                            )
                                            break

                            if skip_prompt_wait and effective_protocol != "mosh":
                                cand_screen = timeout_pending_bytes
                                if cand_screen:
                                    cand_scr_norm = (
                                        cand_screen.replace(b"\r\n", b"\n").replace(b"\r", b"\n") + b"\n"
                                    )
                                    scr_has_err = any(
                                        isinstance(proto_expects[e_idx], re.Pattern)
                                        and proto_expects[e_idx].search(cand_scr_norm) is not None
                                        for e_idx in error_indices[effective_protocol]
                                    )
                                    if not scr_has_err:
                                        cleaned_scr = (
                                            self._logclean(_to_str(cand_screen), True) or ""
                                        ).strip()
                                        remote_lines = [
                                            ln
                                            for ln in cleaned_scr.splitlines()
                                            if ln.strip()
                                            and _SSH_LOCAL_PREAUTH_LINE_RE.search(ln) is None
                                        ]
                                        if (
                                            remote_lines
                                            and self._KEEPALIVE_BLOCKED_TAIL_RE.search(remote_lines[-1])
                                            is None
                                        ):
                                            pending_preauth = bool(
                                                use_auth_chain
                                                and effective_protocol in ("ssh", "telnet")
                                                and not st["target_creds_sent"]
                                            )
                                            if not is_real_pexpect_child and expect_timeout >= stage_timeout:
                                                req_quiet = 0.0
                                            elif pending_preauth:
                                                req_quiet = SKIP_PROMPT_PREAUTH_QUIET_SECONDS
                                            else:
                                                req_quiet = SKIP_PROMPT_POSTAUTH_QUIET_SECONDS
                                            if quiet_elapsed >= req_quiet or (
                                                not is_real_pexpect_child
                                                and not pending_preauth
                                                and settled_same_polls >= 1
                                            ):
                                                fast_handoff_triggered = _commit_fast_handoff(
                                                    child,
                                                    hop_pw_idx,
                                                    cand_screen,
                                                    b"",
                                                    preserve_alt_screen=True,
                                                )
                                                break

                            if use_short_poll:
                                stage_rem_now = stage_timeout - (clock() - stage_started_at)
                                remaining_now = deadline - clock()
                                if stage_rem_now > 0 and remaining_now > 0:
                                    continue

                            if mosh_post_alt_buf:
                                before_bytes = bytes(mosh_post_alt_buf) + before_bytes

                            cur_len = len(before_bytes)
                            bytes_grew = cur_len > int(st["last_observed_bytes_len"])
                            st["last_observed_bytes_len"] = cur_len
                            remaining = deadline - clock()
                            can_extend = (
                                bytes_grew
                                and progress_extensions < max_ext
                                and remaining > 0
                                and not (effective_protocol == "mosh" and st["handshake_progressed"])
                            )
                            if can_extend:
                                progress_extensions += 1
                                stage_started_at = clock()
                                if not budget_warned:
                                    budget_warned = True
                                    if logger:
                                        logger(
                                            "warning",
                                            f"Slow {effective_protocol} handshake making progress; extending connect wait (deadline {max_total}s)",
                                        )
                                continue

                            if (
                                use_auth_chain
                                and st["stage"] == "auth"
                                and st["target_creds_sent"]
                                and (int(st["cand_idx"]) + 1) < len(runtime_candidates)
                                and remaining > 0
                            ):
                                st["cand_idx"] = int(st["cand_idx"]) + 1
                                next_action = "next_candidate"
                                break

                            can_retry = (
                                not st["target_creds_sent"]
                                and (int(st["connect_retries"]) + 1) < max_attempts
                                and remaining > 0
                                and not (effective_protocol == "mosh" and st["handshake_progressed"])
                            )
                            if can_retry:
                                st["connect_retries"] = int(st["connect_retries"]) + 1
                                next_action = "retry_connect"
                                break

                            before_str = _to_str(before_bytes)
                            if effective_protocol == "mosh":
                                before_str = self._logclean(before_str, True)
                            if remaining <= 0:
                                after_str = f"Connection timeout (global deadline {max_total}s exceeded)"
                            else:
                                after_str = "Connection timeout"
                            return _redact_known_secrets(
                                f"Connection failed code: {results}\n{before_str.lstrip()}{after_str}".rstrip(),
                                raw_secrets,
                            )

                        drained_hk_rl: str | None = None
                        if effective_protocol in ("ssh", "sftp", "mosh"):
                            buf_now = _to_bytes(getattr(child, "buffer", b""))
                            pre_err_bytes = before_bytes + after_bytes + buf_now
                            if results == 4 or _SSH_HOST_KEY_CHANGED_STR_RE.search(
                                _to_str(pre_err_bytes)
                            ):
                                if is_real_pexpect_child:
                                    drained_bytes, _ = _drain_post_alt_burst(
                                        child,
                                        budget_bytes=max(0, stream_limit - len(pre_err_bytes)),
                                        window_seconds=0.30,
                                    )
                                else:
                                    rl_raw = child.readline()
                                    drained_bytes = (
                                        _to_bytes(rl_raw)
                                        if isinstance(rl_raw, (bytes, str))
                                        else b""
                                    )
                                drained_hk_rl = _to_str(drained_bytes)
                                full_err_bytes = pre_err_bytes + drained_bytes
                                hk_msg = _resolve_hk_changed(_to_str(full_err_bytes))
                                if hk_msg is not None:
                                    return hk_msg

                        is_perm_denied = (
                            effective_protocol in ("ssh", "sftp", "mosh")
                            and results == 2
                            and b"permission denied" in (before_bytes + after_bytes).lower()
                        )
                        if (
                            use_auth_chain
                            and is_perm_denied
                            and (int(st["cand_idx"]) + 1) < len(runtime_candidates)
                            and remaining > 0
                        ):
                            st["cand_idx"] = int(st["cand_idx"]) + 1
                            next_action = "next_candidate"
                            break

                        transport_error_seen = not is_perm_denied
                        raw_after = _to_str(after_bytes)
                        raw_before = _to_str(before_bytes)
                        raw_readline = (
                            drained_hk_rl
                            if drained_hk_rl is not None
                            else _to_str(child.readline())
                        )
                        if effective_protocol == "mosh":
                            after = self._logclean(raw_after, True)
                            before = self._logclean(raw_before, True)
                            if results == 18 and (
                                "Nothing received from server" in after
                                or "Nothing received from server" in before
                            ):
                                err_msg = (
                                    after.strip()
                                    if "Nothing received from server" in after
                                    else before.strip()
                                )
                                return _redact_known_secrets(
                                    f"Connection failed code: {results}\n{err_msg} — UDP traffic is blocked or unreachable. Verify firewall rules for UDP ports (60000-61000 or mosh_udp_port).",
                                    raw_secrets,
                                )
                            combined_err = self._logclean(
                                f"{raw_before.lstrip()}{raw_after}{raw_readline}",
                                True,
                            )
                        else:
                            combined_err = f"{raw_before.lstrip()}{raw_after}{raw_readline}"
                        return _redact_known_secrets(
                            f"Connection failed code: {results}\n{combined_err}".rstrip(),
                            raw_secrets,
                        )

                    elif results in eof_indices[effective_protocol]:
                        pre_eof_mock_acc = bytes(mock_timeout_acc)
                        mock_timeout_acc.clear()
                        last_poll_snapshot = b""
                        last_poll_growth_at = clock()
                        settled_same_polls = 0
                        if results == pw_prompt_idx:
                            stage_started_at = clock()
                            after_lower = after_bytes.lower()
                            if b"username" in after_lower and b"password" not in after_lower:
                                should_break, msg_or_action = _handle_username_prompt(child)
                                if msg_or_action == "__NEXT__:next_candidate":
                                    next_action = "next_candidate"
                                    break
                                if msg_or_action is not None:
                                    return msg_or_action
                                if should_break:
                                    break
                                continue

                            if jumphost_hops:
                                prompt_line = normalize_prompt_line(before_bytes, after_bytes)
                                kind, hop_idx = self._disambiguate_prompt(prompt_line)
                                if kind == "conflict":
                                    return str(
                                        sanitize_exception(None, code="JUMP_AUTH_FAILED", secrets=raw_secrets)
                                    )
                                if kind == "hop":
                                    assert hop_idx is not None
                                    if st["target_creds_sent"] or hop_idx < hop_cursor:
                                        return str(
                                            sanitize_exception(None, code="JUMP_AUTH_FAILED", secrets=raw_secrets)
                                        )
                                    hop_cursor = hop_idx
                                    hop_obj = jumphost_hops[hop_idx]
                                    hop_pws = hop_runtime_passwords[hop_idx]
                                    if hop_pw_idx[hop_idx] >= len(hop_pws):
                                        return str(
                                            sanitize_exception(None, code="JUMP_AUTH_FAILED", secrets=raw_secrets)
                                        )
                                    if not tracker.try_acquire_hop(
                                        hop_obj["host"],
                                        hop_obj["port"],
                                        hop_obj["protocol"],
                                        limit=max_hop_host_attempts,
                                    ):
                                        return str(
                                            sanitize_exception(None, code="HOST_BUDGET_EXHAUSTED", secrets=raw_secrets)
                                        )
                                    child.sendline(hop_pws[hop_pw_idx[hop_idx]])
                                    hop_pw_idx[hop_idx] += 1
                                    st["handshake_progressed"] = True
                                    st["last_observed_bytes_len"] = 0
                                    continue
                                if kind == "target":
                                    hop_cursor = len(jumphost_hops)
                                else:
                                    no_pending_hop_pws = all(
                                        hop_pw_idx[i] >= len(hop_runtime_passwords[i])
                                        for i in range(hop_cursor, len(jumphost_hops))
                                    )
                                    if (
                                        st["target_creds_sent"]
                                        or hop_cursor >= len(jumphost_hops)
                                        or no_pending_hop_pws
                                    ):
                                        hop_cursor = len(jumphost_hops)
                                    else:
                                        allow_ambig = bool(
                                            tags_dict.get("allow_ambiguous_single_hop_prompt", False)
                                        )
                                        if len(jumphost_hops) > 1 or not allow_ambig:
                                            return str(
                                                sanitize_exception(
                                                    None,
                                                    code="JUMP_AUTH_FAILED",
                                                    secrets=raw_secrets,
                                                )
                                            )
                                        hop_obj = jumphost_hops[hop_cursor]
                                        if not tracker.try_acquire_hop(
                                            hop_obj["host"],
                                            hop_obj["port"],
                                            hop_obj["protocol"],
                                            limit=max_hop_host_attempts,
                                        ):
                                            return str(
                                                sanitize_exception(
                                                    None,
                                                    code="HOST_BUDGET_EXHAUSTED",
                                                    secrets=raw_secrets,
                                                )
                                            )
                                        child.sendline(
                                            hop_runtime_passwords[hop_cursor][hop_pw_idx[hop_cursor]]
                                        )
                                        hop_pw_idx[hop_cursor] += 1
                                        st["handshake_progressed"] = True
                                        st["last_observed_bytes_len"] = 0
                                        continue

                            should_break, msg_or_action = _handle_target_password_prompt(child)
                            if msg_or_action == "__NEXT__:next_candidate":
                                next_action = "next_candidate"
                                break
                            if msg_or_action is not None:
                                return msg_or_action
                            if should_break:
                                break

                        elif suspend_idx is not None and results == suspend_idx:
                            stage_started_at = clock()
                            child.sendline("\r")
                            sleep(2)
                            st["last_observed_bytes_len"] = 0
                        elif results_value == pexpect.EOF:
                            if mosh_post_alt_buf:
                                before_bytes = bytes(mosh_post_alt_buf) + before_bytes
                            if effective_protocol in ("ssh", "sftp", "mosh"):
                                eof_buf_now = _to_bytes(getattr(child, "buffer", b""))
                                eof_hk_msg = _resolve_hk_changed(
                                    _to_str(before_bytes + eof_buf_now)
                                )
                                if eof_hk_msg is not None:
                                    return eof_hk_msg
                            norm_buf = (
                                before_bytes.replace(b"\r\n", b"\n").replace(b"\r", b"\n") + b"\n"
                            )
                            eof_perm_denied = False
                            for err_idx in error_indices[effective_protocol]:
                                if effective_protocol in ("ssh", "sftp", "mosh") and err_idx == 4:
                                    continue
                                err_pat = proto_expects[err_idx]
                                if isinstance(err_pat, re.Pattern):
                                    m = err_pat.search(norm_buf)
                                    if m:
                                        is_pd = (
                                            effective_protocol in ("ssh", "sftp", "mosh")
                                            and err_idx == 2
                                            and b"permission denied" in m.group(0).lower()
                                        )
                                        if (
                                            use_auth_chain
                                            and is_pd
                                            and (int(st["cand_idx"]) + 1) < len(runtime_candidates)
                                            and remaining > 0
                                        ):
                                            eof_perm_denied = True
                                            break
                                        transport_error_seen = not is_pd
                                        b_str = _to_str(norm_buf[: m.start()])
                                        a_str = _to_str(m.group(0))
                                        combined_err = f"{b_str.lstrip()}{a_str}"
                                        if effective_protocol == "mosh":
                                            combined_err = self._logclean(combined_err, True)
                                        return _redact_known_secrets(
                                            f"Connection failed code: {err_idx}\n{combined_err}".rstrip(),
                                            raw_secrets,
                                        )
                            if eof_perm_denied:
                                st["cand_idx"] = int(st["cand_idx"]) + 1
                                next_action = "next_candidate"
                                break

                            if use_auth_chain and not transport_error_seen:
                                if st["target_creds_sent"]:
                                    if (int(st["cand_idx"]) + 1) < len(runtime_candidates):
                                        eof_adv = int(st["eof_fallback_advances"])
                                        if eof_adv < MAX_EOF_FALLBACK_ADVANCES:
                                            st["eof_fallback_advances"] = eof_adv + 1
                                            st["cand_idx"] = int(st["cand_idx"]) + 1
                                            next_action = "next_candidate"
                                            break
                                        return str(
                                            sanitize_exception(
                                                None,
                                                code="EOF_BUDGET_EXHAUSTED",
                                                secrets=raw_secrets,
                                            )
                                        )
                                    return str(
                                        sanitize_exception(
                                            None,
                                            code="AUTH_FAILED",
                                            secrets=raw_secrets,
                                        )
                                    )
                                if effective_protocol != "local":
                                    return str(
                                        sanitize_exception(
                                            None,
                                            code="TRANSPORT_ERROR",
                                            secrets=raw_secrets,
                                        )
                                    )

                            if effective_protocol != "local":
                                before_str = _to_str(before_bytes)
                                if effective_protocol == "mosh":
                                    before_str = self._logclean(before_str, True)
                                cleaned_before = (
                                    before_str.replace("\r\n", "\n").replace("\r", "\n").strip()
                                )
                                eof_msg = "Connection closed unexpectedly (EOF before prompt)"
                                body = f"{cleaned_before}\n{eof_msg}" if cleaned_before else eof_msg
                                return _redact_known_secrets(
                                    f"Connection failed code: {results}\n{body}",
                                    raw_secrets,
                                )

                            try:
                                child.sendline()
                            except Exception as exc:  # noqa: BLE001
                                _LOGGER.debug("EOF fallback sendline ignored: %s", type(exc).__name__)
                            break
                        else:
                            if eff_interactive and effective_protocol == "mosh":
                                eff_before = before_bytes
                                if (
                                    not is_real_pexpect_child
                                    and pre_eof_mock_acc
                                    and not before_bytes.startswith(pre_eof_mock_acc)
                                ):
                                    eff_before = pre_eof_mock_acc + before_bytes
                                buf_now = _to_bytes(getattr(child, "buffer", b""))
                                base_len = (
                                    len(mosh_post_alt_buf)
                                    + len(eff_before)
                                    + len(after_bytes)
                                    + len(buf_now)
                                )
                                if base_len > stream_limit:
                                    return _redact_known_secrets(
                                        f"Connection failed code: 12\nPre-auth buffer exceeded maximum size ({stream_limit} bytes)",
                                        raw_secrets,
                                    )
                                drained, _saw_eof = _drain_post_alt_burst(
                                    child,
                                    budget_bytes=max(0, stream_limit - base_len),
                                    window_seconds=NON_MOSH_TUI_DRAIN_WINDOW_SECONDS,
                                )
                                raw_mosh_frame = (
                                    bytes(mosh_post_alt_buf)
                                    + eff_before
                                    + after_bytes
                                    + buf_now
                                    + drained
                                )
                                if _saw_eof:
                                    mosh_hk_msg = _resolve_hk_changed(_to_str(raw_mosh_frame))
                                    if mosh_hk_msg is not None:
                                        return mosh_hk_msg
                                    norm_mosh = (
                                        raw_mosh_frame.replace(b"\r\n", b"\n").replace(b"\r", b"\n")
                                        + b"\n"
                                    )
                                    mosh_eof_action = False
                                    for err_idx in error_indices["mosh"]:
                                        if err_idx == 4:
                                            continue
                                        err_pat = proto_expects[err_idx]
                                        if isinstance(err_pat, re.Pattern):
                                            m_err = err_pat.search(norm_mosh)
                                            if m_err:
                                                is_pd = (
                                                    err_idx == 2
                                                    and b"permission denied"
                                                    in m_err.group(0).lower()
                                                )
                                                if (
                                                    use_auth_chain
                                                    and is_pd
                                                    and (int(st["cand_idx"]) + 1)
                                                    < len(runtime_candidates)
                                                    and remaining > 0
                                                ):
                                                    st["cand_idx"] = int(st["cand_idx"]) + 1
                                                    next_action = "next_candidate"
                                                    mosh_eof_action = True
                                                    break
                                                if (
                                                    not is_pd
                                                    and use_auth_chain
                                                    and not st["handshake_progressed"]
                                                    and (int(st["cand_idx"]) + 1)
                                                    < len(runtime_candidates)
                                                    and remaining > 0
                                                    and (int(st["connect_retries"]) + 1)
                                                    < max_attempts
                                                ):
                                                    st["connect_retries"] = (
                                                        int(st["connect_retries"]) + 1
                                                    )
                                                    next_action = "retry_connect"
                                                    mosh_eof_action = True
                                                    break
                                                transport_error_seen = not is_pd
                                                if err_idx == 18:
                                                    m_udp_str = self._logclean(
                                                        _to_str(m_err.group(0)), True
                                                    ).strip()
                                                    b_udp_str = self._logclean(
                                                        _to_str(norm_mosh[: m_err.start()]),
                                                        True,
                                                    ).strip()
                                                    if (
                                                        "Nothing received from server" in m_udp_str
                                                        or "Nothing received from server"
                                                        in b_udp_str
                                                    ):
                                                        err_msg = (
                                                            m_udp_str
                                                            if "Nothing received from server"
                                                            in m_udp_str
                                                            else b_udp_str
                                                        )
                                                        return _redact_known_secrets(
                                                            f"Connection failed code: {err_idx}\n{err_msg} — UDP traffic is blocked or unreachable. Verify firewall rules for UDP ports (60000-61000 or mosh_udp_port).",
                                                            raw_secrets,
                                                        )
                                                b_str = _to_str(norm_mosh[: m_err.start()])
                                                a_str = _to_str(m_err.group(0))
                                                combined_err = self._logclean(
                                                    f"{b_str.lstrip()}{a_str}", True
                                                )
                                                return _redact_known_secrets(
                                                    f"Connection failed code: {err_idx}\n{combined_err}".rstrip(),
                                                    raw_secrets,
                                                )
                                    if mosh_eof_action:
                                        break
                                    has_mosh_init = bool(
                                        mosh_alt_seen
                                        or _ALT_SCREEN_ENTER_RE.search(raw_mosh_frame) is not None
                                        or (
                                            mosh_no_init_active
                                            and _MOSH_NO_INIT_FRAME_RE.search(raw_mosh_frame)
                                            is not None
                                        )
                                    )
                                    if not has_mosh_init:
                                        if use_auth_chain and not transport_error_seen:
                                            if st["target_creds_sent"]:
                                                if (int(st["cand_idx"]) + 1) < len(
                                                    runtime_candidates
                                                ):
                                                    eof_adv = int(st["eof_fallback_advances"])
                                                    if eof_adv < MAX_EOF_FALLBACK_ADVANCES:
                                                        st["eof_fallback_advances"] = eof_adv + 1
                                                        st["cand_idx"] = int(st["cand_idx"]) + 1
                                                        next_action = "next_candidate"
                                                        break
                                                    return str(
                                                        sanitize_exception(
                                                            None,
                                                            code="EOF_BUDGET_EXHAUSTED",
                                                            secrets=raw_secrets,
                                                        )
                                                    )
                                                return str(
                                                    sanitize_exception(
                                                        None,
                                                        code="AUTH_FAILED",
                                                        secrets=raw_secrets,
                                                    )
                                                )
                                            return str(
                                                sanitize_exception(
                                                    None,
                                                    code="TRANSPORT_ERROR",
                                                    secrets=raw_secrets,
                                                )
                                            )
                                        eof_code = (
                                            proto_expects.index(pexpect.EOF)
                                            if pexpect.EOF in proto_expects
                                            else 11
                                        )
                                        before_str = self._logclean(_to_str(raw_mosh_frame), True)
                                        cleaned_before = (
                                            before_str.replace("\r\n", "\n")
                                            .replace("\r", "\n")
                                            .strip()
                                        )
                                        eof_msg = (
                                            "Connection closed unexpectedly (EOF before prompt)"
                                        )
                                        body = (
                                            f"{cleaned_before}\n{eof_msg}"
                                            if cleaned_before
                                            else eof_msg
                                        )
                                        return _redact_known_secrets(
                                            f"Connection failed code: {eof_code}\n{body}",
                                            raw_secrets,
                                        )
                                cur_cand_now = st["cur_cand"]
                                if (
                                    cur_cand_now is not None
                                    and cur_cand_now.is_fallback
                                    and not st["logged_fallback_this_cand"]
                                ):
                                    self._emit_aaa_fallback_log(
                                        logger,
                                        unique=str(self.unique),
                                        host=str(self.host),
                                        protocol=effective_protocol,
                                        user=str(st["cur_user"]),
                                        label=cur_cand_now.label,
                                        secrets=raw_secrets,
                                    )
                                    self.last_fallback_used = True
                                    st["logged_fallback_this_cand"] = True
                                auth_answered = bool(
                                    int(st["prompts_this_conn"]) > 0
                                    or st["target_creds_sent"]
                                    or any(c > 0 for c in hop_pw_idx)
                                )
                                preserve_alt = bool(
                                    (not hud_active or mosh_explicit_init)
                                    and not mosh_no_init_active
                                )
                                self._mosh_initial_frame_bytes = _build_sanitized_handoff_bytes(
                                    b"",
                                    raw_mosh_frame,
                                    protocol="mosh",
                                    secrets=raw_secrets,
                                    auth_prompts_answered=auth_answered,
                                    preserve_alt_screen=preserve_alt,
                                )
                                self._mosh_hud_active = bool(hud_active)
                                self._mosh_explicit_init = mosh_explicit_init
                                self._mosh_no_init_active = mosh_no_init_active
                                mosh_initial_captured = True
                                child.before = b""
                                child.after = b""
                                child.buffer = b""
                                break
                            cur_cand_now = st["cur_cand"]
                            if (
                                cur_cand_now is not None
                                and cur_cand_now.is_fallback
                                and not st["logged_fallback_this_cand"]
                            ):
                                self._emit_aaa_fallback_log(
                                    logger,
                                    unique=str(self.unique),
                                    host=str(self.host),
                                    protocol=effective_protocol,
                                    user=str(st["cur_user"]),
                                    label=cur_cand_now.label,
                                    secrets=raw_secrets,
                                )
                                self.last_fallback_used = True
                                st["logged_fallback_this_cand"] = True
                            child.sendline()
                            break

                if next_action in ("retry_connect", "next_candidate"):
                    continue

                if (
                    isinstance(self.tags, dict)
                    and self.tags.get("post_connect_commands")
                    and not (
                        fast_handoff_triggered
                        and _ALT_SCREEN_ENTER_RE.search(
                            getattr(self, "_handoff_initial_bytes", b"") or b""
                        )
                    )
                ):
                    cmds = self.tags.get("post_connect_commands")
                    post_commands = [cmds] if isinstance(cmds, str) else cmds
                    for command in post_commands:
                        child.sendline(command)
                        sleep(1)
                    if eff_interactive and effective_protocol == "mosh":
                        self._mosh_post_cmds_ran = True
                if not fast_handoff_triggered and not mosh_initial_captured:
                    child.readline(0)
                if eff_interactive:
                    try:
                        child.logfile_read = None
                    except Exception as exc:  # noqa: BLE001
                        _LOGGER.debug("Interactive logfile_read detach failed: %s", type(exc).__name__)
                    if debug and local_mylog is not None:
                        self.mylog = self._ThreadSafeBytesIO(
                            f"[i] [DEBUG] Command:\r\n    {redacted_cmd}\r\n".encode()
                        )
                        if not getattr(local_mylog, "closed", False):
                            try:
                                local_mylog.close()
                            except Exception as exc:  # noqa: BLE001
                                _LOGGER.debug("Interactive local_mylog close failed: %s", type(exc).__name__)
                self.child = child
                from pexpect import fdpexpect

                self.raw_child = fdpexpect.fdspawn(self.child.child_fd)
                connected_ok = True
                return True
            except Exception as exc:  # noqa: BLE001
                san = sanitize_exception(
                    exc,
                    code="AUTH_FAILED",
                    secrets=raw_secrets,
                    context_label="unexpected connection error",
                )
                return str(san)
            finally:
                if not connected_ok:
                    self.__dict__.pop("_handoff_initial_bytes", None)
                    self.__dict__.pop("_handoff_is_tui", None)
                    self.__dict__.pop("_mosh_initial_frame_bytes", None)
                    self.__dict__.pop("_mosh_hud_active", None)
                    self.__dict__.pop("_mosh_explicit_init", None)
                    self.__dict__.pop("_mosh_no_init_active", None)
                    self.__dict__.pop("_mosh_post_cmds_ran", None)
                    self.__dict__.pop("_interact_debug", None)
                    try:
                        child.logfile_read = None
                    except Exception as exc:  # noqa: BLE001
                        _LOGGER.debug("Cleanup logfile_read reset failed: %s", type(exc).__name__)
                    try:
                        child.terminate(force=True)
                    except Exception as exc:  # noqa: BLE001
                        _LOGGER.debug("Cleanup terminate failed: %s", type(exc).__name__)
                    if local_mylog is not None and not getattr(local_mylog, "closed", False):
                        try:
                            local_mylog.close()
                        except Exception as exc:  # noqa: BLE001
                            _LOGGER.debug("Cleanup local_mylog close failed: %s", type(exc).__name__)

@ClassHook
class nodes:
    ''' This class generates a nodes object. Contains a list of node class objects and methods to run multiple tasks on nodes simultaneously.

    ### Attributes:  

        - nodelist (list): List of node class objects passed to the init 
                           function.  

        - output   (dict): Dictionary formed by nodes unique as keys, 
                           output of the commands you ran on the node as 
                           value. Created after running methods run or test.  

        - result   (dict): Dictionary formed by nodes unique as keys, value 
                           is True if expected value is found after running 
                           the commands, False if prompt is found before. 
                           Created after running method test.  

        - status   (dict): Dictionary formed by nodes unique as keys, value: 
                           0 if method run or test ended successfully.
                           1 if connection failed.
                           2 if expect timeouts without prompt or EOF.

        - <unique> (obj):  For each item in nodelist, there is an attribute
                           generated with the node unique.
        '''

    def __init__(self, nodes: dict, config = ''):
        ''' 
        ### Parameters:  

            - nodes (dict): Dictionary formed by node information:  
                            Keys: Unique name for each node.  
                            Mandatory Subkeys: host(str).  
                            Optional Subkeys: options(str), logs(str), password(str),
                            port(str), protocol(str), user(str).  
                            For reference on subkeys check node class.

        ### Optional Parameters:  

            - config (obj): Pass the object created with class configfile with key 
                            for decryption and extra configuration if you are using 
                            connection manager.
        '''
        self.nodelist = []
        self.config = config
        self.fallback_used = {}
        self.durations_ms: dict[str, int] = {}
        self.confirmations_sent: dict[str, int] = {}
        self.interactive_errors: dict[str, str] = {}
        for n, node_cfg in nodes.items():
            this = node(n, **node_cfg, config=config)
            self.nodelist.append(this)
            setattr(self, n, this)

    @MethodHook
    def _splitlist(self, lst, n):
        #split a list in lists of n members.
        for i in range(0, len(lst), n):
            yield lst[i:i + n]

    @MethodHook
    def run(
        self,
        commands,
        vars=None,
        *,
        folder=None,
        prompt=None,
        stdout=None,
        parallel=10,
        timeout=None,
        on_complete=None,
        logger=None,
        connect_timeout=None,
        auth_timeout=None,
        _default_cmd_timeout=10,
        unattended=True,
        attempt_tracker=None,
        confirm: bool = False,
        command_confirms=None,
        interactive_rules=None,
    ):
        '''
        Run a command or list of commands on all the nodes in nodelist.


        ### Parameters:  

            - commands (str/list): Commands to run on the nodes. Should be str or 
                                   list of str. You can use variables as {varname}
                                   and defining them in optional parameter vars.

        ### Optional Parameters:  

            - vars  (dict): Dictionary containing the definition of variables for
                            each node, used in commands parameter.
                            Keys should be formed by nodes unique names. Use
                            special key name __global__ for global variables.
                            Subkeys: Variable names.
                            Values: strings.

        ### Optional Named Parameters:  

            - folder   (str): Path where output log should be stored, leave empty 
                              to disable logging.  

            - prompt   (str): Prompt to be expected after a command is finished 
                              running. Usually linux uses  ">" or EOF while routers 
                              use ">" or "#". The default value should work for 
                              most nodes. Change it if your connection need some 
                              special symbol.  

            - stdout  (bool): Set True to send the command output to stdout. 
                              Default False.  

            - parallel (int): Number of nodes to run the commands simultaneously. 
                              Default is 10, if there are more nodes that this 
                              value, nodes are groups in groups with max this 
                              number of members.
            
            - timeout  (int): Time in seconds for expect to wait for prompt/EOF.
                              default 10.

            - on_complete (callable): Optional callback called when each node 
                                      finishes. Receives (unique, output, status).
                                      Called from the node's thread so it must
                                      be thread-safe.

        ###Returns:  

            dict: Dictionary formed by nodes unique as keys, Output of the 
                  commands you ran on the node as value.

        '''
        args = {}
        nodesargs = {}
        args["commands"] = commands
        if folder is not None:
            args["folder"] = folder
            Path(folder).mkdir(parents=True, exist_ok=True)
        if prompt is not None:
            args["prompt"] = prompt
        if stdout is not None and on_complete is None:
            args["stdout"] = stdout
        if timeout is not None:
            args["timeout"] = timeout
        if connect_timeout is not None:
            args["connect_timeout"] = connect_timeout
        if auth_timeout is not None:
            args["auth_timeout"] = auth_timeout
        if _default_cmd_timeout != 10:
            args["_default_cmd_timeout"] = _default_cmd_timeout
        if unattended is not True:
            args["unattended"] = unattended
        if confirm:
            args["confirm"] = bool(confirm)
        if command_confirms is not None:
            args["command_confirms"] = tuple(command_confirms)
        output = {}
        status = {}
        fallback_used = {}
        tasks = []

        def _run_node(node_obj, node_args, callback):
            """Wrapper that runs a node and fires the callback on completion."""
            node_obj.run(**node_args)
            if callback:
                callback(node_obj.unique, node_obj.output, node_obj.status)

        for n in self.nodelist:
            nodesargs[n.unique] = deepcopy(args)
            if interactive_rules is not None:
                nodesargs[n.unique]["interactive_rules"] = interactive_rules
            if attempt_tracker is not None:
                nodesargs[n.unique]["attempt_tracker"] = attempt_tracker
            if vars is not None:
                nodesargs[n.unique]["vars"] = {}
                if "__global__" in vars:
                    nodesargs[n.unique]["vars"].update(vars["__global__"])
                for var_key, var_val in vars.items():
                    if var_key == "__global__":
                        continue
                    try:
                        if re.search(var_key, n.unique, re.IGNORECASE):
                            nodesargs[n.unique]["vars"].update(var_val)
                    except re.error:
                        if var_key == n.unique:
                            nodesargs[n.unique]["vars"].update(var_val)
            
            # Pass the logger to the node
            nodesargs[n.unique]["logger"] = logger

            if on_complete:
                tasks.append(threading.Thread(target=_run_node, args=(n, nodesargs[n.unique], on_complete)))
            else:
                tasks.append(threading.Thread(target=n.run, kwargs=nodesargs[n.unique]))

        taskslist = list(self._splitlist(tasks, parallel))

        for t in taskslist:
            for i in t:
                i.start()
            for i in t:
                i.join()
        durations_ms = {}
        confirmations_sent = {}
        interactive_errors = {}
        for i in self.nodelist:
            output[i.unique] = i.output
            status[i.unique] = i.status
            fallback_used[i.unique] = bool(getattr(i, "last_fallback_used", False))
            raw_dur = getattr(i, "duration_ms", 0)
            durations_ms[i.unique] = (
                int(raw_dur) if isinstance(raw_dur, (int, float)) and type(raw_dur) is not bool else 0
            )
            confirmations_sent[i.unique] = int(getattr(i, "confirmations_sent", 0) or 0)
            interactive_errors[i.unique] = str(getattr(i, "interactive_error", "") or "")
        self.output = output
        self.status = status
        self.fallback_used = fallback_used
        self.durations_ms = durations_ms
        self.confirmations_sent = confirmations_sent
        self.interactive_errors = interactive_errors
        return output

    @MethodHook
    def test(
        self,
        commands,
        expected,
        vars=None,
        *,
        folder=None,
        prompt=None,
        parallel=10,
        timeout=None,
        on_complete=None,
        logger=None,
        connect_timeout=None,
        auth_timeout=None,
        _default_cmd_timeout=10,
        unattended=True,
        attempt_tracker=None,
        confirm: bool = False,
        command_confirms=None,
        interactive_rules=None,
    ):
        '''
        Run a command or list of commands on all the nodes in nodelist, then check if expected value appears on the output after the last command.


        ### Parameters:  

            - commands (str/list): Commands to run on the node. Should be str or 
                                   list of str.  

            - expected (str)     : Expected text to appear after running all the 
                                   commands on the node.

        ### Optional Parameters:  

            - vars  (dict): Dictionary containing the definition of variables for
                            each node, used in commands and expected parameters.
                            Keys should be formed by nodes unique names. Use
                            special key name __global__ for global variables.
                            Subkeys: Variable names.
                            Values: strings.

        ### Optional Named Parameters:  

            - prompt   (str): Prompt to be expected after a command is finished 
                              running. Usually linux uses  ">" or EOF while 
                              routers use ">" or "#". The default value should 
                              work for most nodes. Change it if your connection 
                              need some special symbol.


            - parallel (int): Number of nodes to run the commands simultaneously. 
                              Default is 10, if there are more nodes that this 
                              value, nodes are groups in groups with max this 
                              number of members.

            - timeout  (int): Time in seconds for expect to wait for prompt/EOF.
                              default 10.

            - on_complete (callable): Optional callback called when each node 
                                      finishes. Receives (unique, output, status).
                                      Called from the node's thread so it must
                                      be thread-safe.

        ### Returns:  

            dict: Dictionary formed by nodes unique as keys, value is True if 
                  expected value is found after running the commands, False 
                  if prompt is found before.

        '''
        args = {}
        nodesargs = {}
        args["commands"] = commands
        args["expected"] = expected
        if folder is not None:
            args["folder"] = folder
            Path(folder).mkdir(parents=True, exist_ok=True)
        if prompt is not None:
            args["prompt"] = prompt
        if timeout is not None:
            args["timeout"] = timeout
        if connect_timeout is not None:
            args["connect_timeout"] = connect_timeout
        if auth_timeout is not None:
            args["auth_timeout"] = auth_timeout
        if _default_cmd_timeout != 10:
            args["_default_cmd_timeout"] = _default_cmd_timeout
        if unattended is not True:
            args["unattended"] = unattended
        if confirm:
            args["confirm"] = bool(confirm)
        if command_confirms is not None:
            args["command_confirms"] = tuple(command_confirms)
        output = {}
        result = {}
        status = {}
        fallback_used = {}
        tasks = []

        def _test_node(node_obj, node_args, callback):
            """Wrapper that runs a node test and fires the callback on completion."""
            node_obj.test(**node_args)
            if callback:
                callback(node_obj.unique, node_obj.output, node_obj.status, node_obj.result)

        for n in self.nodelist:
            nodesargs[n.unique] = deepcopy(args)
            if interactive_rules is not None:
                nodesargs[n.unique]["interactive_rules"] = interactive_rules
            if attempt_tracker is not None:
                nodesargs[n.unique]["attempt_tracker"] = attempt_tracker
            if vars is not None:
                nodesargs[n.unique]["vars"] = {}
                if "__global__" in vars:
                    nodesargs[n.unique]["vars"].update(vars["__global__"])
                for var_key, var_val in vars.items():
                    if var_key == "__global__":
                        continue
                    try:
                        if re.search(var_key, n.unique, re.IGNORECASE):
                            nodesargs[n.unique]["vars"].update(var_val)
                    except re.error:
                        if var_key == n.unique:
                            nodesargs[n.unique]["vars"].update(var_val)
            nodesargs[n.unique]["logger"] = logger
            
            if on_complete:
                tasks.append(threading.Thread(target=_test_node, args=(n, nodesargs[n.unique], on_complete)))
            else:
                tasks.append(threading.Thread(target=n.test, kwargs=nodesargs[n.unique]))

        taskslist = list(self._splitlist(tasks, parallel))
        for t in taskslist:
            for i in t:
                i.start()
            for i in t:
                i.join()
        durations_ms = {}
        confirmations_sent = {}
        interactive_errors = {}
        for i in self.nodelist:
            result[i.unique] = i.result
            output[i.unique] = i.output
            status[i.unique] = i.status
            fallback_used[i.unique] = bool(getattr(i, "last_fallback_used", False))
            raw_dur = getattr(i, "duration_ms", 0)
            durations_ms[i.unique] = (
                int(raw_dur) if isinstance(raw_dur, (int, float)) and type(raw_dur) is not bool else 0
            )
            confirmations_sent[i.unique] = int(getattr(i, "confirmations_sent", 0) or 0)
            interactive_errors[i.unique] = str(getattr(i, "interactive_error", "") or "")
        self.output = output
        self.result = result
        self.status = status
        self.fallback_used = fallback_used
        self.durations_ms = durations_ms
        self.confirmations_sent = confirmations_sent
        self.interactive_errors = interactive_errors
        return result

# script
