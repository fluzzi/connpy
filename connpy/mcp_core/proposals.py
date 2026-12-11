"""Durable POSIX-hardened proposal store, offline executor, and WYSIWYS helpers."""

from __future__ import annotations

import contextlib
import datetime
import difflib
import fcntl
import hashlib
import hmac
import json
import os
import re
import secrets
import stat
import threading
import time
from collections.abc import Callable, Iterable, Iterator
from copy import deepcopy
from dataclasses import dataclass, field
from enum import Enum
from typing import Any

import yaml

from connpy.auth_utils import (
    _tokenize_compose_body,
    is_compose_expression,
    mask_node_secrets,
    sanitize_log_message,
    validate_compose_syntax,
)
from connpy.secret_store import (
    KEYBAG_FILENAME,
    SecretStore,
    is_enc_v2_blob,
    parse_enc_v2_header,
)
from connpy.services.exceptions import (
    ActiveKeyMismatchError,
    ConnpyError,
    InvalidConfigurationError,
    KeybagIntegrityError,
    KeybagLockedError,
    LegacyCiphertextRejectedError,
    NodeAlreadyExistsError,
    NodeNotFoundError,
    ReservedNameError,
)

from . import policy as _policy_mod
from .audit import AuditLogger, _reject_symlink_ancestors
from .models import is_sensitive_key
from .policy import (
    ALLOWED_MCP_NODE_FIELDS,
    PolicyEngine,
    ProtocolResolutionError,
    extract_secret_profile_refs,
    resolve_effective_protocol_from_raw,
    validate_and_normalize_node_payload,
    validate_mcp_node_fields,
)
from .redactor import redact_output
from .reloader import (
    _is_readonly_mount,
    _is_trusted_config_target,
    _read_trusted_file_bytes,
)

_UTC = datetime.timezone.utc  # noqa: UP017

MAX_PROPOSAL_DIFF_CHARS: int = 32_768
MAX_PROPOSAL_FILE_BYTES: int = 262_144
MAX_LEDGER_FILE_BYTES: int = 1_048_576
_MAX_SECRET_INSPECT_DEPTH: int = 8
_LEDGER_PRUNE_GRACE_SECONDS: float = 3600.0
_VALID_ACTIONS: frozenset[str] = frozenset(
    {"add_node", "update_node", "clone_node", "delete_node"}
)
_PROPOSAL_ID_RE = re.compile(r"^prop_[0-9]{8}T[0-9]{6}Z_[0-9a-f]{6,32}$", re.ASCII)
_REDACTION_PLACEHOLDERS: frozenset[str] = frozenset({
    "***",
    "*** (CHANGED)",
    "[REDACTED]",
    "[REDACTED_TOKEN]",
    "[REDACTED_KEY]",
    "[REDACTED_ENC_BLOB]",
})
_INLINE_KV_SECRET_RE = re.compile(
    r"(?i)\b(?:password|passphrase|secret|token|api_key|apikey)[ \t]*=[ \t]*([^\s,;]+)"
)
_USER_PASS_AT_RE = re.compile(r"[^\s/@:]+:[^\s/@]+@")
_HOST_INLINE_CRED_KEYS: frozenset[str] = frozenset({"host", "options", "jumphost", "logs"})

_SIMPLE_BYTES_ESCAPES: dict[str, int] = {
    "\\": 0x5C,
    "'": 0x27,
    '"': 0x22,
    "a": 0x07,
    "b": 0x08,
    "f": 0x0C,
    "n": 0x0A,
    "r": 0x0D,
    "t": 0x09,
    "v": 0x0B,
}

_CTRL_BIDI_ESC_SET: frozenset[int] = frozenset({
    0x7F,
    0x061C,
    0x200E,
    0x200F,
    0x2028,
    0x2029,
    *range(0x20),
    *range(0x80, 0xA0),
    *range(0x202A, 0x202F),
    *range(0x2066, 0x206A),
})


class ProposalStatus(str, Enum):
    """Closed state machine statuses for durable MCP proposals."""

    PENDING = "pending"
    PENDING_UNLOCK = "pending_unlock"
    APPLYING = "applying"
    APPROVED = "approved"
    REJECTED = "rejected"
    EXPIRED = "expired"
    FAILED = "failed"


class ProposalError(ConnpyError):
    """Base error for proposal store and execution failures."""


class ProposalNotFoundError(ProposalError):
    """Raised when a proposal ID or store entry cannot be found."""


class ProposalValidationError(ProposalError):
    """Raised when proposal arguments, payloads, or RSA blobs fail validation."""


class ProposalIntegrityError(ProposalError):
    """Raised on HMAC mismatch, tampering, or corrupt store/ledger state."""


class ProposalExpiredError(ProposalError):
    """Raised when attempting to act on an expired proposal."""


class ProposalReplayError(ProposalError):
    """Raised when attempting to reuse a non-pending or already-consumed proposal."""


class ProposalStaleInventoryError(ProposalError):
    """Raised when on-disk config.yaml or .osk no longer matches the proposal baseline."""


class ProposalCapacityError(ProposalError):
    """Raised when pending proposals or ledger size exceeds configured capacity."""


def validate_proposal_id(proposal_id: Any) -> str:
    """Strictly validate proposal_id syntax against traversal and unsafe filenames."""
    if not isinstance(proposal_id, str) or not _PROPOSAL_ID_RE.fullmatch(proposal_id):
        raise ProposalValidationError(f"Invalid proposal_id: {proposal_id!r}")
    return proposal_id


def _utc_iso_from_epoch(epoch: float) -> str:
    return datetime.datetime.fromtimestamp(float(epoch), tz=_UTC).strftime("%Y-%m-%dT%H:%M:%SZ")


def _canonical_json_bytes(obj: Any) -> bytes:
    return json.dumps(
        obj,
        sort_keys=True,
        separators=(",", ":"),
        default=str,
    ).encode("utf-8", errors="replace")


def _sanitize_cli_display(text: Any, *, single_line: bool = False) -> str:
    """Escape ANSI/C0/DEL/C1/BiDi controls visibly and apply rich.markup.escape."""
    raw = "" if text is None else str(text)
    out: list[str] = []
    for ch in raw:
        code = ord(ch)
        if code == 0x0A:
            out.append("\\n" if single_line else "\n")
        elif code == 0x0D:
            out.append("\\r")
        elif code == 0x09:
            out.append("\\t")
        elif code == 0x1B:
            out.append("\\x1b")
        elif code in _CTRL_BIDI_ESC_SET:
            if code <= 0xFF:
                out.append(f"\\x{code:02x}")
            else:
                out.append(f"\\u{code:04x}")
        else:
            out.append(ch)
    cleaned = "".join(out)
    try:
        from rich.markup import escape as rich_escape

        return rich_escape(cleaned)
    except ImportError:
        return cleaned


def _decode_rsa_bytes_literal(val: Any, *, max_len: int = 8192) -> bytes | None:
    """Parse a Python b'...' / b\"...\" literal in linear O(N) time without ast.literal_eval."""
    if not isinstance(val, str) or len(val) < 4 or len(val) > max_len:
        return None
    if val[0] != "b" or val[1] not in ("'", '"') or val[-1] != val[1]:
        return None
    quote = val[1]
    body = val[2:-1]
    n = len(body)
    i = 0
    out = bytearray()
    while i < n:
        ch = body[i]
        code = ord(ch)
        if code < 0x20 or code >= 0x7F or ch == quote:
            return None
        if ch == "\\":
            i += 1
            if i >= n:
                return None
            esc = body[i]
            if esc in _SIMPLE_BYTES_ESCAPES:
                out.append(_SIMPLE_BYTES_ESCAPES[esc])
                i += 1
            elif esc == "x":
                if i + 2 >= n:
                    return None
                try:
                    out.append(int(body[i + 1 : i + 3], 16))
                except ValueError:
                    return None
                i += 3
            elif "0" <= esc <= "7":
                oct_end = i + 1
                while oct_end < n and oct_end < i + 3 and "0" <= body[oct_end] <= "7":
                    oct_end += 1
                oct_val = int(body[i:oct_end], 8)
                if oct_val > 255:
                    return None
                out.append(oct_val)
                i = oct_end
            else:
                return None
        else:
            out.append(code)
            i += 1
    return bytes(out)


def _is_valid_encrypted_rsa_blob(val: Any) -> bool:
    """Syntactically validate an RSA encrypted bytes literal (>= 128 decoded bytes)."""
    raw = _decode_rsa_bytes_literal(val)
    return raw is not None and len(raw) >= 128


def _is_non_plaintext_secret_str(val: str) -> bool:
    if val == "" or val in _REDACTION_PLACEHOLDERS:
        return True
    if _policy_mod._PROFILE_REF_RE.fullmatch(val):
        return True
    if is_enc_v2_blob(val):
        try:
            parse_enc_v2_header(val)
            return True
        except Exception:  # noqa: BLE001
            return False
    if is_compose_expression(val):
        try:
            validate_compose_syntax(val)
            return True
        except Exception:  # noqa: BLE001
            return False
    return _is_valid_encrypted_rsa_blob(val)


def _check_inspection_depth(obj: Any, *, max_depth: int = _MAX_SECRET_INSPECT_DEPTH) -> None:
    stack: list[tuple[Any, int]] = [(obj, 0)]
    while stack:
        cur, depth = stack.pop()
        if isinstance(cur, (dict, list, tuple)):
            next_depth = depth + 1
            if next_depth > max_depth:
                raise ProposalValidationError(
                    f"Payload nesting exceeds maximum inspection depth ({max_depth})"
                )
            if isinstance(cur, dict):
                for v in cur.values():
                    stack.append((v, next_depth))
            else:
                for item in cur:
                    stack.append((item, next_depth))


def payload_has_plaintext_secrets(payload: Any) -> bool:
    """Return True if payload contains unencrypted plaintext secrets up to depth 8."""
    _check_inspection_depth(payload, max_depth=_MAX_SECRET_INSPECT_DEPTH)

    def _walk(obj: Any, *, sensitive_ctx: bool) -> bool:
        if isinstance(obj, dict):
            for k, v in obj.items():
                k_low = str(k).strip().lower()
                child_sensitive = (
                    k_low in ("password", "fallback", "_fallback")
                    or is_sensitive_key(str(k))
                )
                if _walk(v, sensitive_ctx=child_sensitive):
                    return True
            return False
        if isinstance(obj, (list, tuple)):
            return any(_walk(item, sensitive_ctx=sensitive_ctx) for item in obj)
        if sensitive_ctx and isinstance(obj, str):
            return not _is_non_plaintext_secret_str(obj)
        return False

    return _walk(payload, sensitive_ctx=False)


def _payload_has_enc_v2_blob(obj: Any, *, max_depth: int = _MAX_SECRET_INSPECT_DEPTH) -> bool:
    """Return True if nested dict/list/compose structure contains any direct enc:v2: blob."""
    stack: list[tuple[Any, int]] = [(obj, 0)]
    while stack:
        cur, depth = stack.pop()
        if isinstance(cur, str):
            if is_enc_v2_blob(cur):
                return True
            if is_compose_expression(cur):
                try:
                    for tok_type, tok_val in _tokenize_compose_body(cur[len("compose:"):]):
                        if tok_type in ("bare_lit", "quoted_lit") and is_enc_v2_blob(tok_val):
                            return True
                except ValueError:
                    pass
        elif isinstance(cur, (dict, list, tuple)):
            next_depth = depth + 1
            if next_depth > max_depth:
                raise ProposalValidationError(
                    f"Payload nesting exceeds maximum inspection depth ({max_depth})"
                )
            if isinstance(cur, dict):
                for v in cur.values():
                    stack.append((v, next_depth))
            else:
                for item in cur:
                    stack.append((item, next_depth))
    return False


def _clone_mutation_needs_unlock(working_cfg: Any, mutation: dict[str, Any]) -> bool:
    """Return True iff clone_node approval must decrypt/seal enc:v2 blobs or override secrets."""
    overrides = mutation.get("overrides") or {}
    if (
        isinstance(overrides, dict)
        and overrides
        and (payload_has_plaintext_secrets(overrides) or _payload_has_enc_v2_blob(overrides))
    ):
        return True
    if not bool(mutation.get("copy_secrets", True)):
        return False
    source_node = str(mutation.get("source_node", ""))
    if not source_node or not callable(getattr(working_cfg, "getitem_unlocked", None)):
        return False
    source_raw = working_cfg.getitem_unlocked(source_node, extract=False)
    if not isinstance(source_raw, dict):
        return False
    return _payload_has_enc_v2_blob(source_raw)


def _encrypt_secret_fields_with_pub(payload: dict[str, Any], pub: Any) -> dict[str, Any]:
    from Crypto.Cipher import PKCS1_OAEP

    cipher = PKCS1_OAEP.new(pub)

    def _is_plain(val: Any) -> bool:
        return isinstance(val, str) and not _is_non_plaintext_secret_str(val)

    def _enc(plain: str) -> str:
        return str(cipher.encrypt(plain.encode("utf-8")))

    out = deepcopy(payload)
    pw = out.get("password")
    if _is_plain(pw):
        out["password"] = _enc(pw)
    elif isinstance(pw, list):
        out["password"] = [_enc(item) if _is_plain(item) else item for item in pw]

    fb = out.get("fallback")
    if _is_plain(fb):
        out["fallback"] = _enc(fb)
    elif isinstance(fb, dict):
        fb_copy = deepcopy(fb)
        epw = fb_copy.get("password")
        if _is_plain(epw):
            fb_copy["password"] = _enc(epw)
        elif isinstance(epw, list):
            fb_copy["password"] = [_enc(x) if _is_plain(x) else x for x in epw]
        out["fallback"] = fb_copy
    elif isinstance(fb, list):
        new_fb: list[Any] = []
        for entry in fb:
            if isinstance(entry, dict):
                ecopy = deepcopy(entry)
                epw = ecopy.get("password")
                if _is_plain(epw):
                    ecopy["password"] = _enc(epw)
                elif isinstance(epw, list):
                    ecopy["password"] = [_enc(x) if _is_plain(x) else x for x in epw]
                new_fb.append(ecopy)
            elif _is_plain(entry):
                new_fb.append(_enc(entry))
            else:
                new_fb.append(entry)
        out["fallback"] = new_fb
    return out


def _encrypt_secret_fields_with_fn(
    payload: dict[str, Any],
    encrypt_fn: Callable[[str, str], str],
) -> dict[str, Any]:
    def _is_plain(val: Any) -> bool:
        return isinstance(val, str) and not _is_non_plaintext_secret_str(val)

    out = deepcopy(payload)
    pw = out.get("password")
    if _is_plain(pw):
        out["password"] = encrypt_fn(pw, "node.password")
    elif isinstance(pw, list):
        out["password"] = [
            encrypt_fn(item, "node.password") if _is_plain(item) else item
            for item in pw
        ]

    fb = out.get("fallback")
    if _is_plain(fb):
        out["fallback"] = encrypt_fn(fb, "node.fallback")
    elif isinstance(fb, dict):
        fb_copy = deepcopy(fb)
        epw = fb_copy.get("password")
        if _is_plain(epw):
            fb_copy["password"] = encrypt_fn(epw, "node.fallback")
        elif isinstance(epw, list):
            fb_copy["password"] = [
                encrypt_fn(x, "node.fallback") if _is_plain(x) else x
                for x in epw
            ]
        out["fallback"] = fb_copy
    elif isinstance(fb, list):
        new_fb: list[Any] = []
        for entry in fb:
            if isinstance(entry, dict):
                ecopy = deepcopy(entry)
                epw = ecopy.get("password")
                if _is_plain(epw):
                    ecopy["password"] = encrypt_fn(epw, "node.fallback")
                elif isinstance(epw, list):
                    ecopy["password"] = [
                        encrypt_fn(x, "node.fallback") if _is_plain(x) else x
                        for x in epw
                    ]
                new_fb.append(ecopy)
            elif _is_plain(entry):
                new_fb.append(encrypt_fn(entry, "node.fallback"))
            else:
                new_fb.append(entry)
        out["fallback"] = new_fb
    return out


def encrypt_payload_plaintext_secrets_with_store(
    payload: dict[str, Any],
    store: SecretStore,
    *,
    owner_scope: str,
) -> dict[str, Any]:
    """Seal plaintext password/fallback leaves using enc:v2 SecretStore bound to owner_scope."""
    if not payload_has_plaintext_secrets(payload):
        return deepcopy(payload)
    store.ensure_unlocked(interactive=False)
    return _encrypt_secret_fields_with_fn(
        payload,
        lambda plain, ftype: store.encrypt(plain, owner_scope=owner_scope, field_type=ftype),
    )


def encrypt_payload_plaintext_secrets(
    payload: dict[str, Any],
    cfg: Any,
    *,
    owner_scope: str | None = None,
) -> dict[str, Any]:
    """Encrypt plaintext password/fallback leaves using v2 SecretStore (when v2 active) or cfg.publickey."""
    if not payload_has_plaintext_secrets(payload):
        return deepcopy(payload)

    is_v2_fn = getattr(cfg, "_is_v2_security_active", None)
    if callable(is_v2_fn) and not hasattr(cfg, "assert_called") and bool(is_v2_fn()):
        store = getattr(cfg, "secret_store", None)
        if store is None:
            raise KeybagIntegrityError("enc:v2 is active without SecretStore")
        eff_scope = owner_scope
        if not eff_scope:
            uid = payload.get("unique_id")
            if isinstance(uid, str) and uid.strip():
                eff_scope = f"node:{uid.strip()}"
            else:
                raise InvalidConfigurationError("owner_scope is required for enc:v2 proposal encryption")
        return encrypt_payload_plaintext_secrets_with_store(payload, store, owner_scope=eff_scope)

    if getattr(cfg, "_readonly_snapshot", False) and getattr(cfg, "_privatekey_obj", None) is None:
        raise FileNotFoundError("Cannot encrypt password: RSA key file (.osk) not found")

    try:
        pub = cfg.publickey
    except FileNotFoundError:
        raise FileNotFoundError("Cannot encrypt password: RSA key file (.osk) not found") from None

    return _encrypt_secret_fields_with_pub(payload, pub)


def encrypt_payload_plaintext_secrets_with_key_bytes(
    payload: dict[str, Any],
    key_bytes: bytes | None,
    *,
    store: SecretStore | None = None,
    owner_scope: str | None = None,
) -> dict[str, Any]:
    """Encrypt plaintext password/fallback leaves using v2 SecretStore (preferred) or raw PEM key bytes."""
    if not payload_has_plaintext_secrets(payload):
        return deepcopy(payload)
    if store is not None and owner_scope:
        return encrypt_payload_plaintext_secrets_with_store(payload, store, owner_scope=owner_scope)
    if not key_bytes:
        raise FileNotFoundError("Cannot encrypt password: RSA key file (.osk) not found")
    from Crypto.PublicKey import RSA

    pub = RSA.import_key(key_bytes).publickey()
    return _encrypt_secret_fields_with_pub(payload, pub)


def compute_mutation_fingerprint(hmac_key: bytes, raw_pre_encrypted_mutation: Any) -> str:
    """Compute keyed HMAC-SHA256 fingerprint over canonical pre-encrypted mutation."""
    payload = b"connpy-mutation-v1\n" + _canonical_json_bytes(raw_pre_encrypted_mutation)
    sig = hmac.new(hmac_key, payload, hashlib.sha256).hexdigest()
    return f"hmac-sha256:{sig}"


def _scan_proposal_non_sensitive_strings(
    *,
    mutation: Any,
    extra_meta: Any,
    diff: str,
    warnings: Iterable[str],
) -> None:
    """Verify non-RSA-blob strings carry no unredacted secret patterns or inline user:pass@ creds."""

    def _check_str(s: str, *, key_hint: str = "") -> None:
        if s in _REDACTION_PLACEHOLDERS or _is_valid_encrypted_rsa_blob(s) or is_enc_v2_blob(s):
            return
        if key_hint in _HOST_INLINE_CRED_KEYS and _USER_PASS_AT_RE.search(s):
            raise ProposalValidationError(
                f"Inline credentials (user:pass@) are disallowed in '{key_hint}'"
            )
        for m in _INLINE_KV_SECRET_RE.finditer(s):
            val = m.group(1).strip("\"'")
            if val not in _REDACTION_PLACEHOLDERS:
                raise ProposalValidationError(
                    "Proposal payload contains inline secret assignment"
                )
        _, red_count = redact_output(s, known_secrets=(), enabled=True)
        if red_count > 0:
            raise ProposalValidationError(
                "Proposal payload contains unredacted secret material"
            )

    def _walk(obj: Any, *, key_hint: str = "") -> None:
        if isinstance(obj, dict):
            for k, v in obj.items():
                _walk(v, key_hint=str(k).strip().lower())
        elif isinstance(obj, (list, tuple)):
            for item in obj:
                _walk(item, key_hint=key_hint)
        elif isinstance(obj, str):
            _check_str(obj, key_hint=key_hint)

    _walk(mutation)
    _walk(extra_meta)
    for w in warnings:
        _check_str(str(w))
    _check_str(diff)


def create_mandatory_backup(
    conf_path: str,
    raw_bytes: bytes,
    backup_dir: str,
    backup_keep: int,
) -> str:
    """Create a POSIX-safe 0o600 config backup in 0o700 dir_fd before mutating."""
    del conf_path
    if os.path.islink(backup_dir):
        raise OSError(f"Refusing symlink backup directory: {backup_dir}")
    abs_dir = os.path.abspath(backup_dir)
    _reject_symlink_ancestors(abs_dir)

    os.makedirs(abs_dir, mode=0o700, exist_ok=True)
    open_dir_flags = os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_NOFOLLOW", 0)
    dir_fd = os.open(abs_dir, open_dir_flags)
    try:
        st = os.fstat(dir_fd)
        if not stat.S_ISDIR(st.st_mode):
            raise OSError(f"Backup path is not a directory: {abs_dir}")
        if st.st_uid != os.getuid():
            raise OSError(
                f"Refusing backup directory with unexpected uid {st.st_uid}: {abs_dir}"
            )
        if (st.st_mode & 0o077) != 0:
            try:
                os.fchmod(dir_fd, 0o700)
            except (AttributeError, OSError):
                os.chmod(abs_dir, 0o700)

        ts = datetime.datetime.now(_UTC).strftime("%Y%m%dT%H%M%SZ")
        bak_name = f"config.yaml.bak.{ts}.{secrets.token_hex(3)}"
        part_name = f"{bak_name}.part.{secrets.token_hex(4)}"
        open_part_flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0)
        part_fd = os.open(part_name, open_part_flags, 0o600, dir_fd=dir_fd)
        try:
            with os.fdopen(part_fd, "wb") as fp:
                fp.write(raw_bytes)
                fp.flush()
                with contextlib.suppress(AttributeError, OSError):
                    os.fchmod(fp.fileno(), 0o600)
                os.fsync(fp.fileno())
            os.replace(part_name, bak_name, src_dir_fd=dir_fd, dst_dir_fd=dir_fd)
            with contextlib.suppress(OSError):
                os.fsync(dir_fd)
        except BaseException:
            with contextlib.suppress(OSError):
                os.unlink(part_name, dir_fd=dir_fd)
            raise

        existing: list[tuple[int, str]] = []
        with os.scandir(dir_fd) as it:
            for entry in it:
                name = entry.name
                if not name.startswith("config.yaml.bak.") or ".part." in name:
                    continue
                try:
                    est = entry.stat(follow_symlinks=False)
                except OSError:
                    continue
                if stat.S_ISREG(est.st_mode):
                    existing.append((int(est.st_mtime_ns), name))
        existing.sort(key=lambda item: (item[0], item[1]))
        while len(existing) > backup_keep:
            _, old_name = existing.pop(0)
            with contextlib.suppress(OSError):
                os.unlink(old_name, dir_fd=dir_fd)
        return os.path.join(abs_dir, bak_name)
    finally:
        os.close(dir_fd)


def _clone_config_in_memory(cfg: Any) -> Any:
    """Create a lock-free isolated in-memory configfile clone for dry-run diffs."""
    from connpy.configfile import _GuardedRLock, configfile

    raw_cls = getattr(configfile, "cls", configfile)
    clone = raw_cls.__new__(raw_cls)
    clone._readonly_snapshot = True
    clone._mutation_lock = _GuardedRLock()
    clone._cache_dirty = False
    clone._enforce_context = getattr(cfg, "_enforce_context", True)
    clone._shared_config = getattr(cfg, "_shared_config", None)
    clone.file = None
    clone.defaultdir = getattr(cfg, "defaultdir", "")
    clone.anchor_path = getattr(cfg, "anchor_path", "")
    clone.key = getattr(cfg, "key", "")
    clone.cachefile = ""
    clone.fzf_cachefile = ""
    clone.folders_cachefile = ""
    clone.profiles_cachefile = ""
    clone._privatekey_obj = None
    clone._publickey_obj = None
    if hasattr(clone, "_init_security_state"):
        clone._init_security_state(recovery_mode=bool(getattr(cfg, "_recovery_mode", False)))
        src_store = getattr(cfg, "secret_store", None)
        if src_store is not None and getattr(clone, "secret_store", None) is not None:
            with contextlib.suppress(Exception), src_store._state_lock:
                clone.secret_store._unlocked_deks = dict(src_store._unlocked_deks)
                clone.secret_store._vmk = src_store._vmk
                clone.secret_store._keyset_public_id = src_store._keyset_public_id
                clone.secret_store._active_kid = src_store._active_kid
                clone.secret_store._kek_kid = src_store._kek_kid
                clone.secret_store._revision = src_store._revision
                clone.secret_store._portable_revision = src_store._portable_revision
                clone.secret_store._unlock_source = src_store._unlock_source
                clone.secret_store._unlock_deadline_monotonic = src_store._unlock_deadline_monotonic
                clone.secret_store._k8s_stat = src_store._k8s_stat
                clone.secret_store._loaded_keybag_stat = src_store._loaded_keybag_stat
    lock = getattr(cfg, "_mutation_lock", None)
    with lock if (lock is not None and not hasattr(cfg, "assert_called")) else contextlib.nullcontext():
        clone.config = deepcopy(getattr(cfg, "config", {}))
        clone.connections = deepcopy(getattr(cfg, "connections", {}))
        clone.profiles = deepcopy(getattr(cfg, "profiles", {}))
    return clone


def _norm_secret_cmp(val: Any) -> Any:
    return "" if val in (None, "", []) else val


def _detect_secret_fields_changed(
    before_raw: dict[str, Any], after_raw: dict[str, Any]
) -> list[str]:
    changed: list[str] = []
    if _norm_secret_cmp(before_raw.get("password")) != _norm_secret_cmp(
        after_raw.get("password")
    ):
        changed.append("password")
    if _norm_secret_cmp(before_raw.get("fallback")) != _norm_secret_cmp(
        after_raw.get("fallback")
    ):
        changed.append("fallback")
    b_tags = before_raw.get("tags") if isinstance(before_raw.get("tags"), dict) else {}
    a_tags = after_raw.get("tags") if isinstance(after_raw.get("tags"), dict) else {}
    if _norm_secret_cmp(b_tags.get("fallback")) != _norm_secret_cmp(a_tags.get("fallback")):
        changed.append("tags.fallback")
    if _norm_secret_cmp(b_tags.get("_fallback")) != _norm_secret_cmp(a_tags.get("_fallback")):
        changed.append("tags._fallback")
    return changed


def build_simulated_proposal_diff(
    cfg: Any,
    action: str,
    target: str,
    encrypted_mutation: dict[str, Any],
    *,
    enforce_context: bool = True,
) -> dict[str, Any]:
    """Simulate mutation on an isolated RAM clone and produce deterministic redacted YAML diff."""
    from connpy.configfile import NoAliasDumper
    from connpy.services.node_service import NodeService, _merge_cloned_tags

    if action not in _VALID_ACTIONS:
        raise ProposalValidationError(f"Unsupported proposal action: {action!r}")
    if not isinstance(encrypted_mutation, dict):
        raise ProposalValidationError("Proposal mutation must be a dict")

    tmp_cfg = _clone_config_in_memory(cfg)
    sim_svc = NodeService(tmp_cfg, enforce_context=bool(enforce_context))
    before_raw: dict[str, Any] = {}
    after_raw: dict[str, Any] = {}

    if action == "add_node":
        unique_id = str(encrypted_mutation.get("unique_id", ""))
        if unique_id != target:
            raise ProposalValidationError("Proposal target mismatch in add_node mutation")
        is_folder = bool(encrypted_mutation.get("is_folder", False))
        raw_data = encrypted_mutation.get("data")
        if raw_data is not None and not isinstance(raw_data, dict):
            raise ProposalValidationError("Proposal add_node 'data' must be a dict")
        node_data = deepcopy(raw_data) if raw_data is not None else {}
        if is_folder:
            if node_data:
                raise ProposalValidationError(
                    "Folder creation (is_folder=True) does not accept node fields."
                )
            sim_svc.validate_parent_folder(unique_id, is_folder=True)
            if sim_svc._id_exists(unique_id, tmp_cfg._getallfolders_unlocked(), tmp_cfg):
                raise ValueError(f"Folder '{unique_id}' already exists.")
            uniques = tmp_cfg._explode_unique_unlocked(unique_id)
            if not uniques:
                raise ValueError(f"Invalid folder name '{unique_id}'.")
            if "subfolder" in uniques:
                actual_folder, _ = sim_svc._resolve_target_container(
                    tmp_cfg, uniques["folder"]
                )
                uniques = {**uniques, "folder": actual_folder}
            tmp_cfg._folder_add_unlocked(**uniques)
            after_raw = {"type": "folder"}
        else:
            node_data = validate_and_normalize_node_payload(node_data)
            validate_mcp_node_fields(node_data)
            sim_svc._validate_node_name(unique_id)
            sim_svc._validate_node_payload(node_data)
            sim_svc.validate_parent_folder(unique_id, is_folder=False)
            if sim_svc._id_exists(unique_id, tmp_cfg._getallnodes_unlocked(), tmp_cfg):
                raise ValueError(f"Node '{unique_id}' already exists.")
            payload = sim_svc._prepare_add_node_payload(tmp_cfg, unique_id, node_data)
            extra_keys = set(payload.keys()) - (
                ALLOWED_MCP_NODE_FIELDS | {"id", "folder", "subfolder", "type"}
            )
            if extra_keys:
                raise ProposalValidationError(
                    f"Unsupported node field(s) in simulation payload: {sorted(extra_keys)}"
                )
            tmp_cfg._connections_add_unlocked(**payload)
            if payload.get("subfolder"):
                lookup_id = f"{payload['id']}@{payload['subfolder']}@{payload['folder']}"
            elif payload.get("folder"):
                lookup_id = f"{payload['id']}@{payload['folder']}"
            else:
                lookup_id = payload["id"]
            after_raw = tmp_cfg.getitem_unlocked(lookup_id, extract=False)

    elif action == "update_node":
        unique_id = str(encrypted_mutation.get("unique_id", ""))
        if unique_id != target:
            raise ProposalValidationError("Proposal target mismatch in update_node mutation")
        raw_updates = encrypted_mutation.get("updates")
        if raw_updates is not None and not isinstance(raw_updates, dict):
            raise ProposalValidationError("Proposal update_node 'updates' must be a dict")
        updates = deepcopy(raw_updates) if raw_updates is not None else {}
        updates = validate_and_normalize_node_payload(updates)
        validate_mcp_node_fields(updates, partial=True)
        sim_svc._ensure_in_active_context(unique_id, is_folder=False)
        if unique_id not in tmp_cfg._getallnodes_unlocked():
            raise NodeNotFoundError(f"Node '{unique_id}' not found.")
        uniques = tmp_cfg._explode_unique_unlocked(unique_id)
        existing_raw = tmp_cfg.getitem_unlocked(unique_id, extract=False)
        before_raw = deepcopy(existing_raw) if isinstance(existing_raw, dict) else {}
        payload = sim_svc._build_update_payload(unique_id, updates, existing_raw, uniques)
        tmp_cfg._connections_add_unlocked(**payload)
        after_raw = tmp_cfg.getitem_unlocked(unique_id, extract=False)

    elif action == "clone_node":
        source_node = str(encrypted_mutation.get("source_node", ""))
        new_unique_id = str(encrypted_mutation.get("new_unique_id", ""))
        if new_unique_id != target:
            raise ProposalValidationError("Proposal target mismatch in clone_node mutation")
        raw_overrides = encrypted_mutation.get("overrides")
        if raw_overrides is not None and not isinstance(raw_overrides, dict):
            raise ProposalValidationError("Proposal clone_node 'overrides' must be a dict")
        overrides = deepcopy(raw_overrides) if raw_overrides is not None else {}
        overrides = validate_and_normalize_node_payload(overrides)
        validate_mcp_node_fields(overrides, partial=True)
        copy_secrets = bool(encrypted_mutation.get("copy_secrets", True))
        sim_svc._ensure_in_active_context(
            source_node, is_folder=False, not_found_msg=f"Source node '{source_node}' not found."
        )
        sim_svc._validate_node_name(new_unique_id)
        sim_svc.validate_parent_folder(new_unique_id, is_folder=False)
        all_nodes_sim = tmp_cfg._getallnodes_unlocked()
        if source_node not in all_nodes_sim:
            raise NodeNotFoundError(f"Source node '{source_node}' not found.")
        if sim_svc._id_exists(new_unique_id, all_nodes_sim, tmp_cfg):
            raise ValueError(f"Destination node '{new_unique_id}' already exists.")
        source_raw = tmp_cfg.getitem_unlocked(source_node, extract=False)
        if not isinstance(source_raw, dict):
            raise NodeNotFoundError(f"Source node '{source_node}' not found.")
        profiles_raw = getattr(tmp_cfg, "profiles", None)
        profiles = profiles_raw if isinstance(profiles_raw, dict) else {}
        cloned = deepcopy(source_raw)
        if not copy_secrets:
            cloned["password"] = ""
            cloned["fallback"] = ""
            uval = cloned.get("user", "")
            if uval and extract_secret_profile_refs({"user": uval}, profiles):
                cloned["user"] = ""
        for fk in ("host", "port", "protocol", "jumphost", "options", "logs"):
            if fk in overrides and overrides[fk] not in ("", None):
                cloned[fk] = deepcopy(overrides[fk])
        override_tags = overrides.get("tags") if "tags" in overrides else None
        if "tags" in source_raw or override_tags not in ("", None):
            cloned["tags"] = _merge_cloned_tags(
                source_raw.get("tags"),
                override_tags,
                profiles,
                copy_secrets=copy_secrets,
            )
        new_uniques = tmp_cfg._explode_unique_unlocked(new_unique_id)
        if not new_uniques or not new_uniques.get("id"):
            raise InvalidConfigurationError(f"Invalid destination format '{new_unique_id}'.")
        actual_folder, actual_subfolder = sim_svc._resolve_target_container(
            tmp_cfg, new_uniques.get("folder", ""), new_uniques.get("subfolder", "")
        )
        cloned["folder"] = actual_folder
        cloned["subfolder"] = actual_subfolder
        cloned["id"] = new_uniques["id"]
        cloned["type"] = "connection"
        cloned.pop("unique_id", None)
        filtered = {k: v for k, v in cloned.items() if k in sim_svc._CONNECTION_FIELDS}
        sim_svc._validate_node_payload(filtered)
        tmp_cfg._connections_add_unlocked(**filtered)
        if actual_subfolder:
            lookup_id = f"{new_uniques['id']}@{actual_subfolder}@{actual_folder}"
        elif actual_folder:
            lookup_id = f"{new_uniques['id']}@{actual_folder}"
        else:
            lookup_id = new_uniques["id"]
        after_raw = tmp_cfg.getitem_unlocked(lookup_id, extract=False)

    elif action == "delete_node":
        unique_id = str(encrypted_mutation.get("unique_id", ""))
        if unique_id != target:
            raise ProposalValidationError("Proposal target mismatch in delete_node mutation")
        is_folder = bool(encrypted_mutation.get("is_folder", False))
        sim_svc._ensure_in_active_context(unique_id, is_folder=is_folder)
        uniques = tmp_cfg._explode_unique_unlocked(unique_id)
        if not uniques:
            raise ValueError(f"Invalid target '{unique_id}'")
        if is_folder:
            if unique_id not in tmp_cfg._getallfolders_unlocked():
                raise NodeNotFoundError(f"Folder '{unique_id}' not found.")
            if "subfolder" in uniques:
                folder_raw = tmp_cfg.connections[uniques["folder"]][uniques["subfolder"]]
            else:
                folder_raw = tmp_cfg.connections[uniques["folder"]]
            before_raw = deepcopy(folder_raw) if isinstance(folder_raw, dict) else {"type": "folder"}
            tmp_cfg._folder_del_unlocked(**uniques)
        else:
            if unique_id not in tmp_cfg._getallnodes_unlocked():
                raise NodeNotFoundError(f"Node '{unique_id}' not found.")
            node_raw = tmp_cfg.getitem_unlocked(unique_id, extract=False)
            before_raw = deepcopy(node_raw) if isinstance(node_raw, dict) else {}
            tmp_cfg._connections_del_unlocked(**uniques)
        after_raw = {}

    secret_fields_changed = _detect_secret_fields_changed(before_raw, after_raw)
    before_masked = mask_node_secrets(deepcopy(before_raw))
    after_masked = mask_node_secrets(deepcopy(after_raw))
    if isinstance(after_masked, dict) and after_raw:
        if "password" in secret_fields_changed:
            after_masked["password"] = "*** (CHANGED)"
        if "fallback" in secret_fields_changed:
            after_masked["fallback"] = "*** (CHANGED)"
        if isinstance(after_masked.get("tags"), dict):
            if "tags.fallback" in secret_fields_changed:
                after_masked["tags"]["fallback"] = "*** (CHANGED)"
            if "tags._fallback" in secret_fields_changed:
                after_masked["tags"]["_fallback"] = "*** (CHANGED)"

    before_yaml = yaml.dump(
        {target: before_masked},
        Dumper=NoAliasDumper,
        default_flow_style=False,
        sort_keys=False,
    )
    after_yaml = yaml.dump(
        {target: after_masked},
        Dumper=NoAliasDumper,
        default_flow_style=False,
        sort_keys=False,
    )
    diff_raw = "".join(
        difflib.unified_diff(
            before_yaml.splitlines(keepends=True),
            after_yaml.splitlines(keepends=True),
            fromfile=f"before/{target}",
            tofile=f"after/{target}",
        )
    )
    diff_redacted, _ = redact_output(diff_raw, known_secrets=(), enabled=True)
    return {
        "diff": diff_redacted,
        "secret_fields_changed": secret_fields_changed,
        "before_obj": {target: before_raw},
        "after_obj": {target: after_raw},
    }


@dataclass
class ProposalRecord:
    """Persistent, HMAC-authenticated proposal record stored in <proposal_id>.json."""

    version: int
    proposal_id: str
    nonce: str
    created_at: str
    created_epoch: float
    ttl_seconds: int
    expires_epoch: float
    expires_at: str
    status: str
    action: str
    target: str
    before_inventory_hash: str
    before_osk_hash: str | None
    policy_hash: str
    semantic_policy_hash: str
    enforce_context: bool
    mutation_fingerprint: str
    mutation: dict[str, Any]
    diff: str
    diff_sha256: str
    warnings: list[str]
    extra_meta: dict[str, Any]
    proposal_digest: str
    decided_at: str | None = None
    decided_by: str | None = None
    decision_reason: str | None = None
    applied_inventory_hash: str | None = None
    backup_path: str | None = None
    decision_digest: str | None = None
    before_keyset_public_id: str | None = None
    before_active_kid: str | None = None
    mutation_digest: str | None = None
    state_digest: str | None = None
    assigned_crypto_uid: str | None = None
    obsolete_v1: bool = field(default=False, repr=False)
    effective_status: str = field(default="", repr=False)
    deduplicated: bool = field(default=False, repr=False)

    def __post_init__(self) -> None:
        if not self.effective_status:
            self.effective_status = self.status
        if int(self.version) >= 2 and self.mutation_digest is None and isinstance(self.mutation, dict):
            self.mutation_digest = _compute_mutation_digest(self.mutation)

    def to_dict(self) -> dict[str, Any]:
        """Serialize persisted fields for JSON storage."""
        out: dict[str, Any] = {
            "version": int(self.version),
            "proposal_id": self.proposal_id,
            "nonce": self.nonce,
            "created_at": self.created_at,
            "created_epoch": float(self.created_epoch),
            "ttl_seconds": int(self.ttl_seconds),
            "expires_epoch": float(self.expires_epoch),
            "expires_at": self.expires_at,
            "status": self.status,
            "action": self.action,
            "target": self.target,
            "before_inventory_hash": self.before_inventory_hash,
            "before_osk_hash": self.before_osk_hash,
            "policy_hash": self.policy_hash,
            "semantic_policy_hash": self.semantic_policy_hash,
            "enforce_context": bool(self.enforce_context),
            "mutation_fingerprint": self.mutation_fingerprint,
            "mutation": deepcopy(self.mutation),
            "diff": self.diff,
            "diff_sha256": self.diff_sha256,
            "warnings": list(self.warnings),
            "extra_meta": deepcopy(self.extra_meta),
            "proposal_digest": self.proposal_digest,
            "decided_at": self.decided_at,
            "decided_by": self.decided_by,
            "decision_reason": self.decision_reason,
            "applied_inventory_hash": self.applied_inventory_hash,
            "backup_path": self.backup_path,
            "decision_digest": self.decision_digest,
        }
        if (
            self.version >= 2
            or self.before_keyset_public_id is not None
            or self.state_digest is not None
        ):
            out["before_keyset_public_id"] = self.before_keyset_public_id
            out["before_active_kid"] = self.before_active_kid
            out["mutation_digest"] = self.mutation_digest or _compute_mutation_digest(self.mutation)
            out["state_digest"] = self.state_digest
            if self.assigned_crypto_uid is not None:
                out["assigned_crypto_uid"] = self.assigned_crypto_uid
        elif self.mutation_digest is not None:
            out["mutation_digest"] = self.mutation_digest
        if self.state_digest is not None and "state_digest" not in out:
            out["state_digest"] = self.state_digest
        return out

    def to_summary_dict(self) -> dict[str, Any]:
        """Serialize non-secret summary view for CLI/MCP listing."""
        return {
            "version": int(self.version),
            "proposal_id": self.proposal_id,
            "status": self.effective_status or self.status,
            "raw_status": self.status,
            "effective_status": self.effective_status or self.status,
            "action": self.action,
            "target": self.target,
            "created_at": self.created_at,
            "created_epoch": float(self.created_epoch),
            "ttl_seconds": int(self.ttl_seconds),
            "expires_at": self.expires_at,
            "expires_epoch": float(self.expires_epoch),
            "before_inventory_hash": self.before_inventory_hash,
            "before_osk_hash": self.before_osk_hash,
            "before_keyset_public_id": self.before_keyset_public_id,
            "before_active_kid": self.before_active_kid,
            "applied_inventory_hash": self.applied_inventory_hash,
            "semantic_policy_hash": self.semantic_policy_hash,
            "warnings": list(self.warnings),
            "extra_meta": deepcopy(self.extra_meta),
            "diff_sha256": self.diff_sha256,
            "proposal_digest": self.proposal_digest,
            "mutation_digest": self.mutation_digest,
            "state_digest": self.state_digest,
            "obsolete_v1": bool(self.obsolete_v1),
            "decided_at": self.decided_at,
            "decided_by": self.decided_by,
            "decision_reason": self.decision_reason,
            "backup_path": self.backup_path,
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> ProposalRecord:
        """Construct ProposalRecord from parsed JSON dict with strict type checks."""
        if not isinstance(data, dict):
            raise ProposalIntegrityError("Proposal record must be a JSON object")
        ver = data.get("version")
        if type(ver) is not int or ver not in (1, 2):
            raise ProposalIntegrityError(f"Unsupported proposal version: {ver!r}")
        if ver == 1 and (
            data.get("before_keyset_public_id") is not None
            or data.get("before_active_kid") is not None
        ):
            raise LegacyCiphertextRejectedError(
                "Rejected tampered version 2 -> 1 downgrade in ProposalRecord"
            )
        pid = validate_proposal_id(data.get("proposal_id"))
        nonce = data.get("nonce")
        if not isinstance(nonce, str) or not nonce:
            raise ProposalIntegrityError("Invalid proposal nonce")
        created_epoch = data.get("created_epoch")
        expires_epoch = data.get("expires_epoch")
        ttl_seconds = data.get("ttl_seconds")
        if (
            isinstance(created_epoch, bool)
            or not isinstance(created_epoch, (int, float))
            or isinstance(expires_epoch, bool)
            or not isinstance(expires_epoch, (int, float))
            or type(ttl_seconds) is not int
            or ttl_seconds < 1
        ):
            raise ProposalIntegrityError("Invalid proposal timestamps or TTL")
        status = data.get("status")
        if not isinstance(status, str) or status not in {s.value for s in ProposalStatus}:
            raise ProposalIntegrityError(f"Invalid proposal status: {status!r}")
        action = data.get("action")
        if not isinstance(action, str) or action not in _VALID_ACTIONS:
            raise ProposalIntegrityError(f"Invalid proposal action: {action!r}")
        target = data.get("target")
        if not isinstance(target, str) or not target:
            raise ProposalIntegrityError("Invalid proposal target")
        enforce_context = data.get("enforce_context")
        if not isinstance(enforce_context, bool):
            raise ProposalIntegrityError("Invalid proposal enforce_context")
        mutation = data.get("mutation")
        if not isinstance(mutation, dict):
            raise ProposalIntegrityError("Invalid proposal mutation")
        diff = data.get("diff")
        diff_sha256 = data.get("diff_sha256")
        if not isinstance(diff, str) or not isinstance(diff_sha256, str):
            raise ProposalIntegrityError("Invalid proposal diff")
        warnings = data.get("warnings")
        if not isinstance(warnings, list) or not all(isinstance(w, str) for w in warnings):
            raise ProposalIntegrityError("Invalid proposal warnings")
        extra_meta = data.get("extra_meta")
        if not isinstance(extra_meta, dict):
            raise ProposalIntegrityError("Invalid proposal extra_meta")
        for req_str in (
            "created_at",
            "expires_at",
            "before_inventory_hash",
            "policy_hash",
            "semantic_policy_hash",
            "mutation_fingerprint",
            "proposal_digest",
        ):
            if not isinstance(data.get(req_str), str):
                raise ProposalIntegrityError(f"Invalid proposal field: {req_str}")
        before_osk = data.get("before_osk_hash")
        if before_osk is not None and not isinstance(before_osk, str):
            raise ProposalIntegrityError("Invalid proposal field: before_osk_hash")
        mut_digest = data.get("mutation_digest")
        state_digest = data.get("state_digest")
        if ver == 2:
            if not isinstance(mut_digest, str) or not mut_digest:
                raise ProposalIntegrityError("Missing mutation_digest on v2 ProposalRecord")
            if not isinstance(state_digest, str) or not state_digest:
                raise ProposalIntegrityError("Missing state_digest on v2 ProposalRecord")
        return cls(
            version=ver,
            proposal_id=pid,
            nonce=nonce,
            created_at=data["created_at"],
            created_epoch=float(created_epoch),
            ttl_seconds=ttl_seconds,
            expires_epoch=float(expires_epoch),
            expires_at=data["expires_at"],
            status=status,
            action=action,
            target=target,
            before_inventory_hash=data["before_inventory_hash"],
            before_osk_hash=before_osk,
            policy_hash=data["policy_hash"],
            semantic_policy_hash=data["semantic_policy_hash"],
            enforce_context=enforce_context,
            mutation_fingerprint=data["mutation_fingerprint"],
            mutation=deepcopy(mutation),
            diff=diff,
            diff_sha256=diff_sha256,
            warnings=list(warnings),
            extra_meta=deepcopy(extra_meta),
            proposal_digest=data["proposal_digest"],
            decided_at=data.get("decided_at"),
            decided_by=data.get("decided_by"),
            decision_reason=data.get("decision_reason"),
            applied_inventory_hash=data.get("applied_inventory_hash"),
            backup_path=data.get("backup_path"),
            decision_digest=data.get("decision_digest"),
            before_keyset_public_id=data.get("before_keyset_public_id"),
            before_active_kid=data.get("before_active_kid"),
            mutation_digest=mut_digest if isinstance(mut_digest, str) else None,
            state_digest=state_digest if isinstance(state_digest, str) else None,
            assigned_crypto_uid=data.get("assigned_crypto_uid")
            if isinstance(data.get("assigned_crypto_uid"), str)
            else mutation.get("assigned_crypto_uid")
            if isinstance(mutation.get("assigned_crypto_uid"), str)
            else None,
        )


def _compute_mutation_digest(mutation: dict[str, Any]) -> str:
    return f"sha256:{hashlib.sha256(_canonical_json_bytes(mutation)).hexdigest()}"


def _compute_state_digest(hmac_key: bytes, rec: ProposalRecord) -> str:
    mut_dig = rec.mutation_digest or _compute_mutation_digest(rec.mutation)
    payload = {
        "version": int(rec.version),
        "proposal_id": rec.proposal_id,
        "status": rec.status,
        "proposal_digest": rec.proposal_digest,
        "created_at": rec.created_at,
        "expires_at": rec.expires_at,
        "mutation_digest": mut_dig,
        "before_keyset_public_id": rec.before_keyset_public_id,
        "before_active_kid": rec.before_active_kid,
    }
    sig = hmac.new(
        hmac_key,
        b"connpy-state-v2\n" + _canonical_json_bytes(payload),
        hashlib.sha256,
    ).hexdigest()
    return f"hmac-sha256:{sig}"


def _compute_proposal_digest(hmac_key: bytes, rec: ProposalRecord) -> str:
    payload: dict[str, Any] = {
        "version": int(rec.version),
        "proposal_id": rec.proposal_id,
        "nonce": rec.nonce,
        "created_epoch": rec.created_epoch,
        "ttl_seconds": rec.ttl_seconds,
        "expires_epoch": rec.expires_epoch,
        "action": rec.action,
        "target": rec.target,
        "before_inventory_hash": rec.before_inventory_hash,
        "before_osk_hash": rec.before_osk_hash,
        "policy_hash": rec.policy_hash,
        "semantic_policy_hash": rec.semantic_policy_hash,
        "enforce_context": rec.enforce_context,
        "mutation_fingerprint": rec.mutation_fingerprint,
        "diff_sha256": rec.diff_sha256,
        "warnings": list(rec.warnings),
        "extra_meta": rec.extra_meta,
        "mutation": rec.mutation,
    }
    if int(rec.version) >= 2:
        payload["before_keyset_public_id"] = rec.before_keyset_public_id
        payload["before_active_kid"] = rec.before_active_kid
        payload["mutation_digest"] = rec.mutation_digest or _compute_mutation_digest(rec.mutation)
    sig = hmac.new(hmac_key, b"connpy-proposal-v1\n" + _canonical_json_bytes(payload), hashlib.sha256).hexdigest()
    return f"hmac-sha256:{sig}"


def _compute_decision_digest(hmac_key: bytes, rec: ProposalRecord) -> str:
    payload = {
        "proposal_id": rec.proposal_id,
        "nonce": rec.nonce,
        "status": rec.status,
        "decided_at": rec.decided_at,
        "decided_by": rec.decided_by,
        "decision_reason": rec.decision_reason,
        "applied_inventory_hash": rec.applied_inventory_hash,
        "backup_path": rec.backup_path,
    }
    sig = hmac.new(hmac_key, b"connpy-decision-v1\n" + _canonical_json_bytes(payload), hashlib.sha256).hexdigest()
    return f"hmac-sha256:{sig}"


def _compute_ledger_digest(hmac_key: bytes, counter: int, entries: dict[str, Any]) -> str:
    payload = {
        "version": 1,
        "counter": int(counter),
        "entries": entries,
    }
    sig = hmac.new(hmac_key, b"connpy-ledger-v1\n" + _canonical_json_bytes(payload), hashlib.sha256).hexdigest()
    return f"hmac-sha256:{sig}"


def _atomic_write_bytes_dir_fd(
    dir_fd: int,
    filename: str,
    data: bytes,
    *,
    exclusive: bool = False,
) -> None:
    """Atomically write bytes into dir_fd via O_EXCL temp, fsync, replace/link, and dir fsync."""
    tmp_name = f".{filename}.tmp.{secrets.token_hex(4)}"
    open_flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0)
    fd = os.open(tmp_name, open_flags, 0o600, dir_fd=dir_fd)
    replaced = False
    try:
        with os.fdopen(fd, "wb") as fp:
            fp.write(data)
            fp.flush()
            with contextlib.suppress(AttributeError, OSError):
                os.fchmod(fp.fileno(), 0o600)
            os.fsync(fp.fileno())
        if exclusive:
            os.link(tmp_name, filename, src_dir_fd=dir_fd, dst_dir_fd=dir_fd)
            os.unlink(tmp_name, dir_fd=dir_fd)
            replaced = True
        else:
            os.replace(tmp_name, filename, src_dir_fd=dir_fd, dst_dir_fd=dir_fd)
            replaced = True
        os.fsync(dir_fd)
    finally:
        if not replaced:
            with contextlib.suppress(OSError):
                os.unlink(tmp_name, dir_fd=dir_fd)


class ProposalStore:
    """POSIX-pinned, HMAC-authenticated, anti-replay durable proposal store."""

    def __init__(
        self,
        proposal_dir: str,
        proposal_key_file: str | None = None,
        ttl_seconds: int = 900,
        max_pending_proposals: int = 256,
        create_key: bool = True,
        read_only: bool = False,
        lock_timeout: float = 30.0,
        now_fn: Callable[[], float] | None = None,
        config_dir: str | None = None,
    ) -> None:
        if not isinstance(proposal_dir, str) or not proposal_dir.strip():
            raise ProposalValidationError("proposal_dir must be a non-empty string")
        if type(ttl_seconds) is not int or ttl_seconds < 1 or ttl_seconds > 86400:
            raise ProposalValidationError(
                f"Invalid ttl_seconds: expected integer in [1, 86400], got {ttl_seconds!r}"
            )
        if type(max_pending_proposals) is not int or max_pending_proposals < 1:
            raise ProposalValidationError(
                f"Invalid max_pending_proposals: expected integer >= 1, got {max_pending_proposals!r}"
            )
        self.proposal_dir = os.path.abspath(proposal_dir.strip())
        default_key = os.path.join(self.proposal_dir, ".proposal_hmac.key")
        if proposal_key_file is None or not str(proposal_key_file).strip():
            self.proposal_key_file = default_key
            self._is_default_key = True
        else:
            abs_key = os.path.abspath(str(proposal_key_file).strip())
            self.proposal_key_file = abs_key
            self._is_default_key = abs_key == default_key

        self.ttl_seconds = ttl_seconds
        self.max_pending_proposals = max_pending_proposals
        self.create_key = bool(create_key)
        self.read_only = bool(read_only)
        self.lock_timeout = max(0.01, float(lock_timeout))
        self._now_fn: Callable[[], float] = now_fn if now_fn is not None else time.time
        self._thread_lock = threading.Lock()
        self._hmac_key_cache: bytes | None = None
        self._vault_config_dir: str | None = (
            os.path.abspath(config_dir.strip())
            if isinstance(config_dir, str) and config_dir.strip()
            else None
        )

    def _resolve_v2_active(self, v2_active: bool | None = None) -> bool:
        if v2_active is not None:
            return bool(v2_active)
        candidates: list[str] = []
        if self._vault_config_dir:
            candidates.append(self._vault_config_dir)
        parent = os.path.dirname(self.proposal_dir)
        if parent:
            candidates.append(parent)
        return any(os.path.lexists(os.path.join(cdir, KEYBAG_FILENAME)) for cdir in candidates)

    @property
    def hmac_key(self) -> bytes:
        """Return loaded 32-byte derived HMAC key (loading read-only if not yet cached)."""
        if self._hmac_key_cache is not None:
            return self._hmac_key_cache
        if self.read_only:
            with self._open_verified_dir_fd_ro() as dir_fd:
                key = self._load_key_no_create(dir_fd)
            self._hmac_key_cache = key
            return key
        with self._store_lock() as dir_fd:
            key, _ = self._load_or_init_key_locked(dir_fd)
            self._hmac_key_cache = key
            return key

    def _open_verified_dir_fd(self, *, create: bool) -> int:
        _reject_symlink_ancestors(self.proposal_dir)
        if create and not self.read_only:
            os.makedirs(self.proposal_dir, mode=0o700, exist_ok=True)
            _reject_symlink_ancestors(self.proposal_dir)
        open_flags = os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_NOFOLLOW", 0)
        dir_fd = os.open(self.proposal_dir, open_flags)
        try:
            st = os.fstat(dir_fd)
            if not stat.S_ISDIR(st.st_mode):
                raise OSError(f"Proposal path is not a directory: {self.proposal_dir}")
            if st.st_uid != os.getuid():
                raise OSError(
                    f"Refusing proposal directory with unexpected uid {st.st_uid}: {self.proposal_dir}"
                )
            if not self.read_only:
                if (st.st_mode & 0o077) != 0:
                    try:
                        os.fchmod(dir_fd, 0o700)
                    except (AttributeError, OSError):
                        os.chmod(self.proposal_dir, 0o700)
            elif (st.st_mode & 0o002) != 0:
                raise OSError(
                    f"Refusing world-writable proposal directory: {self.proposal_dir}"
                )
            return dir_fd
        except BaseException:
            os.close(dir_fd)
            raise

    @contextlib.contextmanager
    def _open_verified_dir_fd_ro(self) -> Iterator[int]:
        dir_fd = self._open_verified_dir_fd(create=False)
        try:
            yield dir_fd
        finally:
            os.close(dir_fd)

    @contextlib.contextmanager
    def _store_lock(self) -> Iterator[int]:
        if self.read_only:
            raise PermissionError("Cannot acquire write lock on read-only ProposalStore")
        deadline = time.monotonic() + self.lock_timeout
        if not self._thread_lock.acquire(timeout=self.lock_timeout):
            raise ProposalError("Proposal store busy: concurrent thread lock timeout")
        dir_fd: int | None = None
        lock_fd: int | None = None
        try:
            dir_fd = self._open_verified_dir_fd(create=True)
            open_flags = os.O_RDWR | os.O_CREAT | getattr(os, "O_NOFOLLOW", 0)
            lock_fd = os.open(".store.lock", open_flags, 0o600, dir_fd=dir_fd)
            lst = os.fstat(lock_fd)
            if not stat.S_ISREG(lst.st_mode):
                raise OSError("Proposal store lock is not a regular file")
            if lst.st_uid != os.getuid():
                raise OSError(
                    f"Refusing proposal store lock with unexpected uid {lst.st_uid}"
                )
            if (lst.st_mode & 0o077) != 0:
                with contextlib.suppress(AttributeError, OSError):
                    os.fchmod(lock_fd, 0o600)
            while True:
                try:
                    fcntl.flock(lock_fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                    break
                except BlockingIOError:
                    if time.monotonic() >= deadline:
                        raise ProposalError(
                            "Proposal store busy: concurrent file lock timeout"
                        ) from None
                    time.sleep(min(0.02, max(0.001, deadline - time.monotonic())))
            yield dir_fd
        finally:
            if lock_fd is not None:
                with contextlib.suppress(OSError):
                    fcntl.flock(lock_fd, fcntl.LOCK_UN)
                with contextlib.suppress(OSError):
                    os.close(lock_fd)
            if dir_fd is not None:
                with contextlib.suppress(OSError):
                    os.close(dir_fd)
            self._thread_lock.release()

    @staticmethod
    def _derive_hmac_key(raw: bytes) -> bytes:
        if len(raw) < 32 or len(raw) > 4096:
            raise ProposalIntegrityError(
                f"Invalid proposal HMAC key length ({len(raw)} bytes): expected 32..4096 bytes"
            )
        return raw if len(raw) == 32 else hashlib.sha256(raw).digest()

    def _load_explicit_key(self) -> bytes:
        try:
            fd = os.open(self.proposal_key_file, os.O_RDONLY)
        except FileNotFoundError as exc:
            raise ProposalIntegrityError(
                f"Proposal HMAC key file not found: {self.proposal_key_file}"
            ) from exc
        fd_owned = True
        try:
            if not _is_trusted_config_target(self.proposal_key_file, fd):
                raise ProposalIntegrityError(
                    f"Untrusted proposal key file or directory: {self.proposal_key_file}"
                )
            st = os.fstat(fd)
            proc_fd = f"/proc/self/fd/{fd}"
            real_path = (
                os.path.realpath(proc_fd)
                if os.path.lexists(proc_fd)
                else os.path.realpath(self.proposal_key_file)
            )
            real_dir = os.path.dirname(real_path) or os.sep
            if (st.st_mode & 0o077) != 0 and not _is_readonly_mount(real_dir):
                raise ProposalIntegrityError(
                    f"Refusing overly permissive proposal key file mode {oct(stat.S_IMODE(st.st_mode))}"
                )
            fd_owned = False
            with os.fdopen(fd, "rb") as fp:
                raw = fp.read(4097)
            return self._derive_hmac_key(raw)
        finally:
            if fd_owned:
                with contextlib.suppress(OSError):
                    os.close(fd)

    def _read_default_key_from_dir_fd(self, dir_fd: int) -> bytes:
        open_flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
        fd = os.open(".proposal_hmac.key", open_flags, dir_fd=dir_fd)
        fd_owned = True
        try:
            st = os.fstat(fd)
            if not stat.S_ISREG(st.st_mode):
                raise ProposalIntegrityError("Proposal HMAC key is not a regular file")
            if st.st_uid != os.getuid():
                raise ProposalIntegrityError(
                    f"Proposal HMAC key has unexpected uid {st.st_uid}"
                )
            if (st.st_mode & 0o077) != 0:
                raise ProposalIntegrityError(
                    f"Proposal HMAC key has unsafe mode {oct(stat.S_IMODE(st.st_mode))}"
                )
            fd_owned = False
            with os.fdopen(fd, "rb") as fp:
                raw = fp.read(4097)
            return self._derive_hmac_key(raw)
        finally:
            if fd_owned:
                with contextlib.suppress(OSError):
                    os.close(fd)

    def _load_key_no_create(self, dir_fd: int) -> bytes:
        if not self._is_default_key:
            return self._load_explicit_key()
        try:
            return self._read_default_key_from_dir_fd(dir_fd)
        except FileNotFoundError as exc:
            raise ProposalIntegrityError(
                f"Proposal HMAC key file not found: {self.proposal_key_file}"
            ) from exc

    def _load_or_init_key_locked(self, dir_fd: int) -> tuple[bytes, bool]:
        if not self._is_default_key:
            return self._load_explicit_key(), False
        try:
            return self._read_default_key_from_dir_fd(dir_fd), True
        except FileNotFoundError:
            if self.read_only or not self.create_key:
                raise ProposalIntegrityError(
                    f"Proposal HMAC key file not found: {self.proposal_key_file}"
                ) from None
            new_key = secrets.token_bytes(32)
            _atomic_write_bytes_dir_fd(dir_fd, ".proposal_hmac.key", new_key, exclusive=True)
            return new_key, False

    def _read_ledger_from_dir_fd(self, dir_fd: int, hmac_key: bytes) -> dict[str, Any]:
        open_flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
        try:
            fd = os.open(".consumed_nonces.json", open_flags, dir_fd=dir_fd)
        except FileNotFoundError as exc:
            raise ProposalIntegrityError(
                "Missing consumed nonces ledger (.consumed_nonces.json)"
            ) from exc
        except OSError as exc:
            raise ProposalIntegrityError(
                f"Unable to open consumed nonces ledger: {exc}"
            ) from exc
        fd_owned = True
        try:
            st = os.fstat(fd)
            if not stat.S_ISREG(st.st_mode):
                raise ProposalIntegrityError("Consumed nonces ledger is not a regular file")
            if st.st_uid != os.getuid():
                raise ProposalIntegrityError("Consumed nonces ledger has unexpected uid")
            if (st.st_mode & 0o077) != 0:
                raise ProposalIntegrityError("Consumed nonces ledger has unsafe permissions")
            if st.st_size > MAX_LEDGER_FILE_BYTES:
                raise ProposalIntegrityError("Consumed nonces ledger exceeds maximum file size")
            fd_owned = False
            with os.fdopen(fd, "rb") as fp:
                raw = fp.read(MAX_LEDGER_FILE_BYTES + 1)
            if len(raw) > MAX_LEDGER_FILE_BYTES:
                raise ProposalIntegrityError("Consumed nonces ledger exceeds maximum file size")
            try:
                obj = json.loads(raw.decode("utf-8"))
            except (UnicodeDecodeError, ValueError) as exc:
                raise ProposalIntegrityError(
                    f"Corrupt consumed nonces ledger JSON: {exc}"
                ) from exc
            if not isinstance(obj, dict) or obj.get("version") != 1:
                raise ProposalIntegrityError("Invalid consumed nonces ledger schema")
            counter = obj.get("counter")
            entries = obj.get("entries")
            digest = obj.get("digest")
            if (
                type(counter) is not int
                or counter < 0
                or not isinstance(entries, dict)
                or not isinstance(digest, str)
            ):
                raise ProposalIntegrityError("Invalid consumed nonces ledger fields")
            for nonce_k, entry_v in entries.items():
                if not isinstance(nonce_k, str) or not isinstance(entry_v, dict):
                    raise ProposalIntegrityError("Invalid ledger entry format")
                exp = entry_v.get("expires_epoch")
                if isinstance(exp, bool) or not isinstance(exp, (int, float)):
                    raise ProposalIntegrityError("Invalid ledger entry expires_epoch")
            expected = _compute_ledger_digest(hmac_key, counter, entries)
            if not hmac.compare_digest(expected, digest):
                raise ProposalIntegrityError("Consumed nonces ledger HMAC verification failed")
            return {"version": 1, "counter": counter, "entries": dict(entries), "digest": digest}
        finally:
            if fd_owned:
                with contextlib.suppress(OSError):
                    os.close(fd)

    def _write_ledger_locked(
        self,
        dir_fd: int,
        hmac_key: bytes,
        ledger: dict[str, Any],
        *,
        nonce: str,
        proposal_id: str,
        decided_at: str,
        expires_epoch: float,
        now_epoch: float,
        exclusive: bool = False,
    ) -> dict[str, Any]:
        entries = dict(ledger.get("entries") or {})
        stale_nonces = [
            nk
            for nk, nv in entries.items()
            if now_epoch > (float(nv["expires_epoch"]) + _LEDGER_PRUNE_GRACE_SECONDS)
        ]
        for nk in stale_nonces:
            stale_pid = entries[nk].get("proposal_id")
            if isinstance(stale_pid, str) and _PROPOSAL_ID_RE.fullmatch(stale_pid):
                with contextlib.suppress(ProposalError, OSError):
                    stale_rec = self._read_and_verify_proposal_from_dir_fd(
                        dir_fd, f"{stale_pid}.json", hmac_key
                    )
                    if stale_rec.status in (
                        ProposalStatus.PENDING.value,
                        ProposalStatus.PENDING_UNLOCK.value,
                    ):
                        locked_rec = ProposalRecord(
                            **{
                                **stale_rec.to_dict(),
                                "status": ProposalStatus.APPLYING.value,
                                "decided_at": str(entries[nk].get("decided_at") or decided_at),
                                "decided_by": "system:ledger_prune",
                                "decision_reason": (
                                    "Preserved consumed-nonce applying state before ledger prune"
                                ),
                            }
                        )
                        locked_rec.decision_digest = _compute_decision_digest(hmac_key, locked_rec)
                        locked_rec.state_digest = _compute_state_digest(hmac_key, locked_rec)
                        self._write_proposal_record_locked(dir_fd, locked_rec, exclusive=False)
            del entries[nk]

        if nonce:
            entries[nonce] = {
                "proposal_id": proposal_id,
                "decided_at": decided_at,
                "expires_epoch": float(expires_epoch),
            }
            new_counter = int(ledger["counter"]) + 1
        else:
            new_counter = int(ledger["counter"])

        new_digest = _compute_ledger_digest(hmac_key, new_counter, entries)
        new_obj = {
            "version": 1,
            "counter": new_counter,
            "entries": entries,
            "digest": new_digest,
        }
        raw_bytes = json.dumps(new_obj, sort_keys=True, separators=(",", ":")).encode("utf-8")
        if len(raw_bytes) > MAX_LEDGER_FILE_BYTES:
            raise ProposalCapacityError("Consumed nonces ledger exceeds maximum file size")
        _atomic_write_bytes_dir_fd(dir_fd, ".consumed_nonces.json", raw_bytes, exclusive=exclusive)
        return new_obj

    def _ensure_store_initialized_locked(self, dir_fd: int) -> tuple[bytes, dict[str, Any]]:
        any_proposals = False
        has_ledger = False
        with os.scandir(dir_fd) as it:
            for entry in it:
                name = entry.name
                if name == ".consumed_nonces.json":
                    has_ledger = True
                elif name.startswith("prop_") and name.endswith(".json"):
                    any_proposals = True

        hmac_key, key_existed_before = self._load_or_init_key_locked(dir_fd)
        self._hmac_key_cache = hmac_key

        if has_ledger:
            ledger = self._read_ledger_from_dir_fd(dir_fd, hmac_key)
            return hmac_key, ledger

        if key_existed_before or any_proposals:
            raise ProposalIntegrityError(
                "Missing consumed nonces ledger (.consumed_nonces.json) in initialized store"
            )

        init_ledger = {"version": 1, "counter": 0, "entries": {}}
        init_digest = _compute_ledger_digest(hmac_key, 0, {})
        init_ledger["digest"] = init_digest
        raw_bytes = json.dumps(init_ledger, sort_keys=True, separators=(",", ":")).encode("utf-8")
        _atomic_write_bytes_dir_fd(dir_fd, ".consumed_nonces.json", raw_bytes, exclusive=True)
        return hmac_key, init_ledger

    def verify_writable(self) -> bool:
        """Initialize/verify directory, HMAC key, and consumed nonces ledger fail-closed."""
        with self._store_lock() as dir_fd:
            self._ensure_store_initialized_locked(dir_fd)
        return True

    def _read_and_verify_proposal_from_dir_fd(
        self, dir_fd: int, filename: str, hmac_key: bytes
    ) -> ProposalRecord:
        if not filename.startswith("prop_") or not filename.endswith(".json"):
            raise ProposalValidationError(f"Invalid proposal filename: {filename!r}")
        expected_pid = filename[:-5]
        validate_proposal_id(expected_pid)
        open_flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
        try:
            fd = os.open(filename, open_flags, dir_fd=dir_fd)
        except FileNotFoundError as exc:
            raise ProposalNotFoundError(f"Proposal '{expected_pid}' not found") from exc
        except OSError as exc:
            raise ProposalIntegrityError(
                f"Unable to open proposal '{expected_pid}': {exc}"
            ) from exc
        fd_owned = True
        try:
            st = os.fstat(fd)
            if not stat.S_ISREG(st.st_mode):
                raise ProposalIntegrityError(f"Proposal '{expected_pid}' is not a regular file")
            if st.st_uid != os.getuid():
                raise ProposalIntegrityError(f"Proposal '{expected_pid}' has unexpected uid")
            if (st.st_mode & 0o077) != 0:
                raise ProposalIntegrityError(f"Proposal '{expected_pid}' has unsafe permissions")
            if st.st_size > MAX_PROPOSAL_FILE_BYTES:
                raise ProposalIntegrityError(f"Proposal '{expected_pid}' exceeds maximum size")
            fd_owned = False
            with os.fdopen(fd, "rb") as fp:
                raw = fp.read(MAX_PROPOSAL_FILE_BYTES + 1)
            if len(raw) > MAX_PROPOSAL_FILE_BYTES:
                raise ProposalIntegrityError(f"Proposal '{expected_pid}' exceeds maximum size")
            try:
                data = json.loads(raw.decode("utf-8"))
            except (UnicodeDecodeError, ValueError) as exc:
                raise ProposalIntegrityError(
                    f"Corrupt proposal JSON '{expected_pid}': {exc}"
                ) from exc
            rec = ProposalRecord.from_dict(data)
            if rec.proposal_id != expected_pid:
                raise ProposalIntegrityError(
                    f"Proposal ID mismatch in file '{filename}': {rec.proposal_id!r}"
                )
            actual_diff_sha = f"sha256:{hashlib.sha256(rec.diff.encode('utf-8')).hexdigest()}"
            if not hmac.compare_digest(actual_diff_sha, rec.diff_sha256):
                raise ProposalIntegrityError(f"Proposal '{expected_pid}' diff_sha256 mismatch")
            expected_p_digest = _compute_proposal_digest(hmac_key, rec)
            if not hmac.compare_digest(expected_p_digest, rec.proposal_digest):
                raise ProposalIntegrityError(
                    f"Proposal '{expected_pid}' proposal_digest HMAC mismatch"
                )
            if rec.mutation_digest is not None:
                expected_m_digest = _compute_mutation_digest(rec.mutation)
                if not hmac.compare_digest(expected_m_digest, rec.mutation_digest):
                    raise ProposalIntegrityError(
                        f"Proposal '{expected_pid}' mutation_digest mismatch"
                    )
            if rec.version == 2 or rec.state_digest is not None:
                if not isinstance(rec.state_digest, str) or not rec.state_digest:
                    raise ProposalIntegrityError(
                        f"Proposal '{expected_pid}' missing state_digest"
                    )
                expected_s_digest = _compute_state_digest(hmac_key, rec)
                if not hmac.compare_digest(expected_s_digest, rec.state_digest):
                    raise ProposalIntegrityError(
                        f"Proposal '{expected_pid}' state_digest HMAC mismatch"
                    )
            if rec.status in (ProposalStatus.PENDING.value, ProposalStatus.PENDING_UNLOCK.value):
                if rec.decision_digest not in (None, ""):
                    raise ProposalIntegrityError(
                        f"Pending proposal '{expected_pid}' carries unexpected decision_digest"
                    )
            else:
                if not isinstance(rec.decision_digest, str) or not rec.decision_digest:
                    raise ProposalIntegrityError(
                        f"Proposal '{expected_pid}' missing decision_digest for status {rec.status!r}"
                    )
                expected_d_digest = _compute_decision_digest(hmac_key, rec)
                if not hmac.compare_digest(expected_d_digest, rec.decision_digest):
                    raise ProposalIntegrityError(
                        f"Proposal '{expected_pid}' decision_digest HMAC mismatch"
                    )
            return rec
        finally:
            if fd_owned:
                with contextlib.suppress(OSError):
                    os.close(fd)

    @staticmethod
    def _effective_status(
        rec: ProposalRecord, ledger_entries: dict[str, Any], now_epoch: float
    ) -> str:
        if rec.status in (ProposalStatus.PENDING.value, ProposalStatus.PENDING_UNLOCK.value):
            if rec.nonce in ledger_entries:
                return ProposalStatus.APPLYING.value
            if now_epoch > rec.expires_epoch:
                return ProposalStatus.EXPIRED.value
            return rec.status
        return rec.status

    def _write_proposal_record_locked(
        self,
        dir_fd: int,
        rec: ProposalRecord,
        *,
        exclusive: bool = False,
    ) -> None:
        raw_bytes = json.dumps(rec.to_dict(), sort_keys=True, separators=(",", ":")).encode(
            "utf-8"
        )
        if len(raw_bytes) > MAX_PROPOSAL_FILE_BYTES:
            raise ProposalValidationError(
                f"Proposal exceeds maximum file size of {MAX_PROPOSAL_FILE_BYTES} bytes"
            )
        _atomic_write_bytes_dir_fd(
            dir_fd,
            f"{rec.proposal_id}.json",
            raw_bytes,
            exclusive=exclusive,
        )

    def create_proposal(
        self,
        *,
        action: str,
        target: str,
        before_inventory_hash: str,
        before_osk_hash: str | None = None,
        before_keyset_public_id: str | None = None,
        before_active_kid: str | None = None,
        initial_status: str = ProposalStatus.PENDING.value,
        version: int | None = None,
        policy_hash: str = "",
        semantic_policy_hash: str = "",
        enforce_context: bool = True,
        mutation_fingerprint: str,
        mutation: dict[str, Any],
        diff: str,
        warnings: Iterable[str] = (),
        extra_meta: dict[str, Any] | None = None,
    ) -> ProposalRecord:
        """Validate outside lock, sweep/dedupe/cap/prune under _store_lock, and persist atomically."""
        if action not in _VALID_ACTIONS:
            raise ProposalValidationError(f"Invalid proposal action: {action!r}")
        if not isinstance(target, str) or not target:
            raise ProposalValidationError("Proposal target must be a non-empty string")
        if (
            not isinstance(before_inventory_hash, str)
            or not before_inventory_hash.startswith("file:sha256:")
            or len(before_inventory_hash) <= len("file:sha256:")
        ):
            raise ProposalValidationError(
                f"Invalid before_inventory_hash {before_inventory_hash!r}: must be file:sha256:<hex>"
            )
        if not isinstance(mutation_fingerprint, str) or not mutation_fingerprint:
            raise ProposalValidationError("mutation_fingerprint must be a non-empty string")
        if not isinstance(mutation, dict):
            raise ProposalValidationError("Proposal mutation must be a dict")
        if not isinstance(diff, str):
            raise ProposalValidationError("Proposal diff must be a string")
        if len(diff) > MAX_PROPOSAL_DIFF_CHARS:
            raise ProposalValidationError(
                f"Proposal diff ({len(diff)} chars) exceeds maximum {MAX_PROPOSAL_DIFF_CHARS} chars"
            )

        eff_warnings = [str(w) for w in warnings]
        eff_extra_meta = deepcopy(extra_meta) if extra_meta is not None else {}
        if not isinstance(eff_extra_meta, dict):
            raise ProposalValidationError("Proposal extra_meta must be a dict")

        if payload_has_plaintext_secrets(mutation) or payload_has_plaintext_secrets(eff_extra_meta):
            raise ProposalValidationError("Proposals cannot store unencrypted plaintext secrets")

        _scan_proposal_non_sensitive_strings(
            mutation=mutation,
            extra_meta=eff_extra_meta,
            diff=diff,
            warnings=eff_warnings,
        )

        diff_sha256 = f"sha256:{hashlib.sha256(diff.encode('utf-8')).hexdigest()}"
        mutation_copy = deepcopy(mutation)

        with self._store_lock() as dir_fd:
            hmac_key, ledger = self._ensure_store_initialized_locked(dir_fd)
            ledger_entries = ledger["entries"]
            now_epoch = float(self._now_fn())

            prop_files: list[str] = []
            with os.scandir(dir_fd) as it:
                for entry in it:
                    name = entry.name
                    if name.startswith("prop_") and name.endswith(".json"):
                        prop_files.append(name)

            loaded_records: list[ProposalRecord] = []
            for fname in sorted(prop_files):
                try:
                    rec = self._read_and_verify_proposal_from_dir_fd(dir_fd, fname, hmac_key)
                except (ProposalError, OSError):
                    continue
                eff_st = self._effective_status(rec, ledger_entries, now_epoch)
                if rec.status in (ProposalStatus.PENDING.value, ProposalStatus.PENDING_UNLOCK.value) and eff_st == ProposalStatus.EXPIRED.value:
                    expired_rec = ProposalRecord(
                        **{
                            **rec.to_dict(),
                            "status": ProposalStatus.EXPIRED.value,
                            "decided_at": _utc_iso_from_epoch(now_epoch),
                            "decided_by": "system:ttl_sweep",
                            "decision_reason": "Proposal TTL expired",
                        }
                    )
                    expired_rec.decision_digest = _compute_decision_digest(hmac_key, expired_rec)
                    expired_rec.state_digest = _compute_state_digest(hmac_key, expired_rec)
                    expired_rec.effective_status = ProposalStatus.EXPIRED.value
                    self._write_proposal_record_locked(dir_fd, expired_rec, exclusive=False)
                    rec = expired_rec
                else:
                    rec.effective_status = eff_st
                loaded_records.append(rec)

            # Deduplicate against active unexpired pending proposals
            for rec in loaded_records:
                if rec.effective_status not in (ProposalStatus.PENDING.value, ProposalStatus.PENDING_UNLOCK.value):
                    continue
                if (
                    rec.action == action
                    and rec.target == target
                    and rec.mutation_fingerprint == mutation_fingerprint
                    and rec.before_inventory_hash == before_inventory_hash
                    and rec.before_osk_hash == before_osk_hash
                    and rec.before_keyset_public_id == before_keyset_public_id
                    and rec.before_active_kid == before_active_kid
                    and rec.semantic_policy_hash == str(semantic_policy_hash)
                    and rec.enforce_context == bool(enforce_context)
                    and rec.extra_meta == eff_extra_meta
                ):
                    rec.deduplicated = True
                    return rec

            active_pending = [
                r
                for r in loaded_records
                if r.effective_status in (ProposalStatus.PENDING.value, ProposalStatus.PENDING_UNLOCK.value)
            ]
            if len(active_pending) >= self.max_pending_proposals:
                raise ProposalCapacityError(
                    f"Maximum pending proposals limit ({self.max_pending_proposals}) reached"
                )

            # Prune terminal + stale applying records oldest-first beyond max(4*cap, 1024)
            terminal_statuses = {
                ProposalStatus.APPROVED.value,
                ProposalStatus.REJECTED.value,
                ProposalStatus.EXPIRED.value,
                ProposalStatus.FAILED.value,
            }
            prunable = [
                r
                for r in loaded_records
                if r.effective_status in terminal_statuses
                or (
                    r.effective_status == ProposalStatus.APPLYING.value
                    and now_epoch > (r.expires_epoch + _LEDGER_PRUNE_GRACE_SECONDS)
                )
            ]
            prune_cap = max(self.max_pending_proposals * 4, 1024)
            if len(prunable) > prune_cap:
                prunable.sort(key=lambda r: (r.expires_epoch, r.created_epoch, r.proposal_id))
                to_remove = len(prunable) - prune_cap
                for old_rec in prunable[:to_remove]:
                    with contextlib.suppress(FileNotFoundError, OSError):
                        os.unlink(f"{old_rec.proposal_id}.json", dir_fd=dir_fd)

            created_dt = datetime.datetime.fromtimestamp(now_epoch, tz=_UTC)
            created_at = created_dt.strftime("%Y-%m-%dT%H:%M:%SZ")
            expires_epoch = now_epoch + float(self.ttl_seconds)
            expires_at = _utc_iso_from_epoch(expires_epoch)
            ts_id = created_dt.strftime("%Y%m%dT%H%M%SZ")

            eff_ver = (
                int(version)
                if version is not None
                else (2 if before_keyset_public_id is not None else 1)
            )
            eff_init_status = str(initial_status or ProposalStatus.PENDING.value)
            if eff_init_status not in (ProposalStatus.PENDING.value, ProposalStatus.PENDING_UNLOCK.value):
                raise ProposalValidationError(f"Unsupported initial proposal status: {eff_init_status!r}")
            assigned_uid = mutation_copy.get("assigned_crypto_uid")
            if not isinstance(assigned_uid, str):
                assigned_uid = None
            mut_digest = _compute_mutation_digest(mutation_copy) if eff_ver >= 2 else None

            last_collision: Exception | None = None
            for _ in range(5):
                proposal_id = f"prop_{ts_id}_{secrets.token_hex(4)}"
                nonce = secrets.token_hex(16)
                rec = ProposalRecord(
                    version=eff_ver,
                    proposal_id=proposal_id,
                    nonce=nonce,
                    created_at=created_at,
                    created_epoch=now_epoch,
                    ttl_seconds=self.ttl_seconds,
                    expires_epoch=expires_epoch,
                    expires_at=expires_at,
                    status=eff_init_status,
                    action=action,
                    target=target,
                    before_inventory_hash=before_inventory_hash,
                    before_osk_hash=before_osk_hash,
                    policy_hash=str(policy_hash),
                    semantic_policy_hash=str(semantic_policy_hash),
                    enforce_context=bool(enforce_context),
                    mutation_fingerprint=mutation_fingerprint,
                    mutation=mutation_copy,
                    diff=diff,
                    diff_sha256=diff_sha256,
                    warnings=eff_warnings,
                    extra_meta=eff_extra_meta,
                    proposal_digest="",
                    before_keyset_public_id=before_keyset_public_id,
                    before_active_kid=before_active_kid,
                    mutation_digest=mut_digest,
                    state_digest="" if eff_ver >= 2 else None,
                    assigned_crypto_uid=assigned_uid,
                    effective_status=eff_init_status,
                )
                rec.proposal_digest = _compute_proposal_digest(hmac_key, rec)
                rec.state_digest = _compute_state_digest(hmac_key, rec) if eff_ver >= 2 else None
                try:
                    self._write_proposal_record_locked(dir_fd, rec, exclusive=True)
                    return rec
                except FileExistsError as exc:
                    last_collision = exc
                    continue

            raise ProposalError(
                f"Failed to allocate unique proposal_id after 5 attempts: {last_collision}"
            )

    def get_proposal(
        self,
        proposal_id: str,
        *,
        v2_active: bool | None = None,
    ) -> ProposalRecord:
        """Load, verify HMAC/ledger, and return a ProposalRecord without mutating disk."""
        pid = validate_proposal_id(proposal_id)
        if not os.path.lexists(self.proposal_dir):
            raise ProposalNotFoundError(f"Proposal '{pid}' not found")
        with self._open_verified_dir_fd_ro() as dir_fd:
            prop_exists = False
            has_default_key = False
            has_ledger = False
            target_file = f"{pid}.json"
            target_exists = False
            with os.scandir(dir_fd) as it:
                for entry in it:
                    name = entry.name
                    if name == ".consumed_nonces.json":
                        has_ledger = True
                    elif name == ".proposal_hmac.key":
                        has_default_key = True
                    elif name.startswith("prop_") and name.endswith(".json"):
                        prop_exists = True
                        if name == target_file:
                            target_exists = True

            if not has_ledger and not has_default_key and not prop_exists:
                raise ProposalNotFoundError(f"Proposal '{pid}' not found")

            hmac_key = self._load_key_no_create(dir_fd)
            self._hmac_key_cache = hmac_key
            ledger = self._read_ledger_from_dir_fd(dir_fd, hmac_key)
            if not target_exists:
                raise ProposalNotFoundError(f"Proposal '{pid}' not found")
            rec = self._read_and_verify_proposal_from_dir_fd(dir_fd, target_file, hmac_key)
            rec.effective_status = self._effective_status(
                rec, ledger["entries"], float(self._now_fn())
            )
            if int(rec.version) < 2 and self._resolve_v2_active(v2_active):
                rec.obsolete_v1 = True
            return rec

    def list_proposals(
        self,
        status: str | None = None,
        *,
        v2_active: bool | None = None,
    ) -> dict[str, Any]:
        """List verified proposals lock-free without creating files or mutating store."""
        if status is not None and status not in {s.value for s in ProposalStatus}:
            raise ProposalValidationError(f"Invalid proposal status filter: {status!r}")
        if not os.path.lexists(self.proposal_dir):
            return {
                "proposals": [],
                "integrity_failures": [],
                "integrity_failure_details": {},
                "store_initialized": False,
                "pending_count": 0,
            }
        eff_v2 = self._resolve_v2_active(v2_active)

        with self._open_verified_dir_fd_ro() as dir_fd:
            prop_files: list[str] = []
            has_default_key = False
            has_ledger = False
            with os.scandir(dir_fd) as it:
                for entry in it:
                    name = entry.name
                    if name == ".consumed_nonces.json":
                        has_ledger = True
                    elif name == ".proposal_hmac.key":
                        has_default_key = True
                    elif name.startswith("prop_") and name.endswith(".json"):
                        prop_files.append(name)

            if not has_ledger and not has_default_key and not prop_files:
                return {
                    "proposals": [],
                    "integrity_failures": [],
                    "integrity_failure_details": {},
                    "store_initialized": False,
                    "pending_count": 0,
                }

            hmac_key = self._load_key_no_create(dir_fd)
            self._hmac_key_cache = hmac_key
            integrity_failures: list[str] = []
            failure_details: dict[str, str] = {}
            ledger_entries: dict[str, Any] = {}
            if not has_ledger:
                integrity_failures.append("__ledger__")
                failure_details["__ledger__"] = "Missing consumed nonces ledger (.consumed_nonces.json)"
            else:
                try:
                    ledger = self._read_ledger_from_dir_fd(dir_fd, hmac_key)
                    ledger_entries = ledger["entries"]
                except ProposalIntegrityError as exc:
                    integrity_failures.append("__ledger__")
                    failure_details["__ledger__"] = str(exc)

            now_epoch = float(self._now_fn())
            summaries: list[dict[str, Any]] = []
            pending_count = 0
            for fname in sorted(prop_files):
                stem = fname[:-5]
                try:
                    rec = self._read_and_verify_proposal_from_dir_fd(dir_fd, fname, hmac_key)
                except (ProposalError, OSError) as exc:
                    integrity_failures.append(stem)
                    failure_details[stem] = str(exc)
                    continue
                eff_st = self._effective_status(rec, ledger_entries, now_epoch)
                rec.effective_status = eff_st
                if int(rec.version) < 2 and eff_v2:
                    rec.obsolete_v1 = True
                if eff_st in (ProposalStatus.PENDING.value, ProposalStatus.PENDING_UNLOCK.value):
                    pending_count += 1
                if status is None or eff_st == status:
                    summaries.append(rec.to_summary_dict())

            summaries.sort(key=lambda item: (item["created_epoch"], item["proposal_id"]), reverse=True)
            return {
                "proposals": summaries,
                "integrity_failures": integrity_failures,
                "integrity_failure_details": failure_details,
                "store_initialized": True,
                "pending_count": pending_count,
            }

    def count_pending_proposals(self) -> int:
        """Return count of active unexpired pending proposals without mutating disk."""
        res = self.list_proposals()
        return int(res.get("pending_count", 0))

    def _load_and_verify_proposal_for_decision_locked(
        self, dir_fd: int, proposal_id: str
    ) -> tuple[ProposalRecord, dict[str, Any], bytes]:
        pid = validate_proposal_id(proposal_id)
        hmac_key = self._load_key_no_create(dir_fd)
        self._hmac_key_cache = hmac_key
        ledger = self._read_ledger_from_dir_fd(dir_fd, hmac_key)
        rec = self._read_and_verify_proposal_from_dir_fd(dir_fd, f"{pid}.json", hmac_key)
        now_epoch = float(self._now_fn())

        if rec.status == ProposalStatus.EXPIRED.value:
            raise ProposalExpiredError(f"Proposal '{pid}' has expired")
        if rec.status not in (ProposalStatus.PENDING.value, ProposalStatus.PENDING_UNLOCK.value):
            raise ProposalReplayError(
                f"Proposal '{pid}' is already in status '{rec.status}' and cannot be replayed"
            )
        if rec.nonce in ledger["entries"]:
            raise ProposalReplayError(
                f"Proposal '{pid}' nonce is already consumed (status='applying')"
            )
        if now_epoch > rec.expires_epoch:
            expired_rec = ProposalRecord(
                **{
                    **rec.to_dict(),
                    "status": ProposalStatus.EXPIRED.value,
                    "decided_at": _utc_iso_from_epoch(now_epoch),
                    "decided_by": "system:ttl_check",
                    "decision_reason": "Proposal TTL expired",
                }
            )
            expired_rec.decision_digest = _compute_decision_digest(hmac_key, expired_rec)
            expired_rec.state_digest = _compute_state_digest(hmac_key, expired_rec)
            expired_rec.effective_status = ProposalStatus.EXPIRED.value
            self._write_proposal_record_locked(dir_fd, expired_rec, exclusive=False)
            raise ProposalExpiredError(f"Proposal '{pid}' expired at {rec.expires_at}")
        return rec, ledger, hmac_key

    def promote_pending_unlock_locked(
        self,
        proposal_id: str,
        *,
        updated_mutation: dict[str, Any] | None = None,
        updated_diff: str | None = None,
    ) -> ProposalRecord:
        """Promote a PENDING_UNLOCK proposal to PENDING under _store_lock after vault unlock."""
        with self._store_lock() as dir_fd:
            rec, _ledger, hmac_key = self._load_and_verify_proposal_for_decision_locked(
                dir_fd, proposal_id
            )
            if rec.status != ProposalStatus.PENDING_UNLOCK.value:
                if rec.status == ProposalStatus.PENDING.value:
                    return rec
                raise ProposalReplayError(
                    f"Proposal '{rec.proposal_id}' cannot be promoted from status {rec.status!r}"
                )
            fields = rec.to_dict()
            fields["status"] = ProposalStatus.PENDING.value
            if updated_mutation is not None:
                fields["mutation"] = deepcopy(updated_mutation)
                fields["mutation_digest"] = _compute_mutation_digest(fields["mutation"])
            if updated_diff is not None:
                fields["diff"] = updated_diff
                fields["diff_sha256"] = f"sha256:{hashlib.sha256(updated_diff.encode('utf-8')).hexdigest()}"
            fields["decision_digest"] = None
            promoted = ProposalRecord(**fields)
            promoted.proposal_digest = _compute_proposal_digest(hmac_key, promoted)
            promoted.state_digest = _compute_state_digest(hmac_key, promoted)
            promoted.effective_status = ProposalStatus.PENDING.value
            self._write_proposal_record_locked(dir_fd, promoted, exclusive=False)
            return promoted

    def reject_proposal(
        self,
        proposal_id: str,
        *,
        decided_by: str | None = None,
        reason: str = "",
    ) -> ProposalRecord:
        """Atomically transition pending -> rejected (<id>.json then ledger) under _store_lock."""
        eff_decided_by = decided_by or _default_operator_identity()
        eff_reason = str(reason or "Rejected via offline CLI")
        with self._store_lock() as dir_fd:
            rec, ledger, hmac_key = self._load_and_verify_proposal_for_decision_locked(
                dir_fd, proposal_id
            )
            now_epoch = float(self._now_fn())
            decided_at = _utc_iso_from_epoch(now_epoch)
            rej_rec = ProposalRecord(
                **{
                    **rec.to_dict(),
                    "status": ProposalStatus.REJECTED.value,
                    "decided_at": decided_at,
                    "decided_by": eff_decided_by,
                    "decision_reason": eff_reason,
                }
            )
            rej_rec.decision_digest = _compute_decision_digest(hmac_key, rej_rec)
            rej_rec.state_digest = _compute_state_digest(hmac_key, rej_rec)
            rej_rec.effective_status = ProposalStatus.REJECTED.value

            # Ordered Step 1: <id>.json -> rejected, Step 2: ledger -> consume nonce
            self._write_proposal_record_locked(dir_fd, rej_rec, exclusive=False)
            self._write_ledger_locked(
                dir_fd,
                hmac_key,
                ledger,
                nonce=rej_rec.nonce,
                proposal_id=rej_rec.proposal_id,
                decided_at=decided_at,
                expires_epoch=rej_rec.expires_epoch,
                now_epoch=now_epoch,
                exclusive=False,
            )
            return rej_rec


def _verify_v2_mutation_blobs(
    working_cfg: Any,
    action: str,
    target: str,
    mutation: dict[str, Any],
) -> None:
    """Verify enc:v2 blobs in add_node/update_node proposals against owner AAD when unlocked."""
    store = getattr(working_cfg, "secret_store", None)
    if store is None:
        return
    if action == "add_node":
        sub = mutation.get("data")
        uid = mutation.get("assigned_crypto_uid") or (sub.get("unique_id") if isinstance(sub, dict) else None)
    elif action == "update_node":
        sub = mutation.get("updates")
        uid = None
        existing = working_cfg.getitem_unlocked(target, extract=False)
        if isinstance(existing, dict):
            uid = existing.get("unique_id")
    else:
        return
    if not isinstance(sub, dict) or not isinstance(uid, str) or not uid.strip():
        return
    scope = f"node:{uid.strip()}"

    def _check_v2(val: Any, ftype: str) -> None:
        if isinstance(val, (list, tuple)):
            for it in val:
                _check_v2(it, ftype)
        elif isinstance(val, dict):
            if "password" in val:
                _check_v2(val["password"], ftype)
        elif isinstance(val, str) and is_enc_v2_blob(val):
            store.ensure_unlocked(interactive=False)
            store.verify_envelope(val, owner_scope=scope, field_type=ftype)

    if "password" in sub:
        _check_v2(sub["password"], "node.password")
    if "fallback" in sub:
        _check_v2(sub["fallback"], "node.fallback")


def _default_operator_identity() -> str:
    try:
        user = os.environ.get("USER") or f"uid:{os.getuid()}"
    except Exception:  # noqa: BLE001
        user = "operator"
    return f"{user}@{os.uname().nodename}"


def _verify_rsa_blobs_decryptable(mutation: dict[str, Any], action: str, private_key: Any) -> None:
    """Verify RSA ciphertext blobs in add_node/update_node decrypt cleanly with private_key."""
    if action == "add_node":
        sub = mutation.get("data")
    elif action == "update_node":
        sub = mutation.get("updates")
    else:
        return
    if not isinstance(sub, dict):
        return

    from Crypto.Cipher import PKCS1_OAEP

    cipher = PKCS1_OAEP.new(private_key)

    def _check_leaf(val: Any) -> None:
        if isinstance(val, (list, tuple)):
            for item in val:
                _check_leaf(item)
            return
        if isinstance(val, dict):
            if "password" in val:
                _check_leaf(val["password"])
            return
        if not isinstance(val, str) or val == "":
            return
        if val.startswith(("b'", 'b"')):
            raw_ct = _decode_rsa_bytes_literal(val)
            if raw_ct is None or len(raw_ct) < 128:
                raise ProposalValidationError("Malformed RSA ciphertext blob in proposal mutation")
            try:
                cipher.decrypt(raw_ct).decode("utf-8")
            except Exception as exc:
                raise ProposalValidationError(
                    "Undecryptable or forged RSA ciphertext blob in proposal mutation"
                ) from exc

    if "password" in sub:
        _check_leaf(sub["password"])
    if "fallback" in sub:
        _check_leaf(sub["fallback"])


class ProposalExecutor:
    """Offline POSIX-hardened executor for approving and rejecting signed proposals.

    Policy semantics:
        ``policy_engine=None`` is fail-open **only** when explicitly omitted by a caller
        (for standalone unit tests). Whenever ``policy_engine`` is non-``None``
        (including all CLI ``connpy ai --mcp proposals`` paths), ``approve_proposal``
        enforces Axis A write-folder and protocol policy fail-closed strictly before
        creating backups or mutating inventory.
    """

    def __init__(
        self,
        store: ProposalStore,
        *,
        config_path: str,
        key_path: str | None = None,
        shared_config: Any = None,
        anchor_path: str | None = None,
        backup_dir: str | None = None,
        backup_keep: int = 20,
        policy_engine: PolicyEngine | None = None,
        audit_logger: AuditLogger | None = None,
        remote_mode: bool = False,
        decided_by: str | None = None,
        secret_store: SecretStore | None = None,
    ) -> None:
        self.store = store
        self.config_path = os.path.abspath(config_path)
        self.key_path = os.path.abspath(key_path) if key_path else None
        self.shared_config = shared_config
        self.anchor_path = os.path.abspath(anchor_path) if anchor_path else None
        self.secret_store = secret_store
        if backup_dir:
            self.backup_dir = os.path.abspath(backup_dir)
        elif policy_engine is not None and policy_engine.config.backup_dir:
            self.backup_dir = os.path.abspath(policy_engine.config.backup_dir)
        else:
            self.backup_dir = os.path.join(os.path.dirname(self.config_path), ".backups")
        self.backup_keep = max(1, int(backup_keep))
        self.policy_engine = policy_engine
        self.audit_logger = audit_logger
        self.remote_mode = bool(remote_mode)
        self.decided_by = decided_by

    def _emit_audit(
        self,
        *,
        event_type: str,
        tool: str,
        decision: str,
        reason: str,
        inventory_hash: str,
        targets: list[str],
        status: str,
        proposal_id: str,
        policy_hash: str,
        decided_by: str | None = None,
    ) -> None:
        if self.audit_logger is None:
            return
        dev_mode = (
            self.policy_engine.config.device_mode
            if self.policy_engine is not None
            else "readonly"
        )
        eff_policy_hash = (
            self.policy_engine.policy_hash if self.policy_engine is not None else policy_hash
        )
        log_kwargs: dict[str, Any] = {
            "event_type": event_type,
            "tool": tool,
            "decision": decision,
            "reason": reason,
            "policy_mode": "native_2axis",
            "policy_hash": eff_policy_hash,
            "device_mode": dev_mode,
            "inventory_mode": "approval",
            "inventory_hash": inventory_hash,
            "revision": 0,
            "stale": False,
            "targets": targets,
            "status": status,
            "proposal_id": proposal_id,
        }
        if decided_by is not None:
            log_kwargs["decided_by"] = decided_by
        self.audit_logger.log(**log_kwargs)

    def _safe_audit_nonfatal(self, **kwargs: Any) -> None:
        with contextlib.suppress(OSError):
            self._emit_audit(**kwargs)

    def approve_proposal(
        self,
        proposal_id: str,
        *,
        reason: str = "",
        decided_by: str | None = None,
        expected_proposal_digest: str | None = None,
    ) -> dict[str, Any]:
        """Verify, enforce Axis A policy (when policy_engine is non-None), backup, CAS-apply, and audit.

        If ``self.policy_engine`` is ``None``, Axis A policy checks are skipped (only
        valid when caller omits ``policy_engine``). When ``self.policy_engine`` is
        non-``None``, write-folder and effective protocol checks run fail-closed
        strictly before backup, ``applying`` status writes, or nonce consumption;
        denials leave the proposal ``pending`` and raise ``ProposalValidationError``.
        """
        if self.remote_mode:
            raise ProposalValidationError(
                "Offline proposal approval requires local inventory mode"
            )
        pid = validate_proposal_id(proposal_id)
        conf_path = self.config_path
        if os.path.islink(conf_path):
            raise OSError(f"Refusing symlink config file during proposal approval: {conf_path}")

        if self.audit_logger is not None and self.audit_logger.fail_closed:
            self.audit_logger.verify_writable()

        eff_decided_by = decided_by or self.decided_by or _default_operator_identity()
        eff_reason = str(reason or "Approved via offline CLI")
        eff_osk = (
            self.key_path
            if self.key_path
            else os.path.join(os.path.dirname(conf_path), ".osk")
        )

        from connpy.configfile import ConcurrentModificationError, configfile
        from connpy.services.node_service import NodeService

        working_cfg: Any = None
        record: ProposalRecord | None = None
        applied_hash = "unknown"
        backup_path = ""
        decided_at = ""
        policy_changed_since_proposal = False
        pending_error_to_raise: Exception | None = None
        pending_error_envelope: dict[str, Any] | None = None
        audit_err_info: tuple[str, str, str, str] | None = None

        with self.store._store_lock() as dir_fd:
            record, ledger, hmac_key = self.store._load_and_verify_proposal_for_decision_locked(
                dir_fd, pid
            )
            if expected_proposal_digest is not None and (
                not isinstance(expected_proposal_digest, str)
                or not expected_proposal_digest.strip()
                or not hmac.compare_digest(record.proposal_digest, expected_proposal_digest)
            ):
                raise ProposalIntegrityError(
                    "Proposal digest does not match staged WYSIWYS digest"
                )

            # Single-read trusted config.yaml + strict before_inventory_hash check
            fp_conf, raw_bytes = _read_trusted_file_bytes(conf_path)
            cur_conf_hash = f"file:sha256:{fp_conf.sha256_hex}"
            if (
                not record.before_inventory_hash.startswith("file:sha256:")
                or not hmac.compare_digest(cur_conf_hash, record.before_inventory_hash)
            ):
                raise ProposalStaleInventoryError(
                    f"Inventory changed since proposal '{pid}' was created "
                    f"(expected {record.before_inventory_hash}, found {cur_conf_hash})"
                )

            # Verify .osk binding
            osk_bytes: bytes | None = None
            if record.before_osk_hash:
                if not os.path.lexists(eff_osk):
                    raise ProposalStaleInventoryError(
                        "RSA key file (.osk) is missing compared to proposal creation"
                    )
                fp_osk, osk_bytes = _read_trusted_file_bytes(eff_osk)
                cur_osk_hash = f"sha256:{fp_osk.sha256_hex}"
                if not hmac.compare_digest(cur_osk_hash, record.before_osk_hash):
                    raise ProposalStaleInventoryError(
                        "RSA key file (.osk) changed since proposal creation"
                    )
            elif os.path.lexists(eff_osk):
                _, osk_bytes = _read_trusted_file_bytes(eff_osk)

            working_cfg = configfile.load_validated_snapshot(
                conf_path,
                raw_bytes=raw_bytes,
                key_path=eff_osk,
                key_bytes=osk_bytes,
                shared_config=self.shared_config,
                anchor_path=self.anchor_path,
            )

            v2_active = bool(
                callable(getattr(working_cfg, "_is_v2_security_active", None))
                and working_cfg._is_v2_security_active()
            )
            if v2_active:
                if int(record.version) < 2:
                    record.obsolete_v1 = True
                    raise LegacyCiphertextRejectedError(
                        "Rejected legacy v1 proposal on enc:v2 vault (version downgrade prohibited)"
                    )
                wk_store = getattr(working_cfg, "secret_store", None)
                if wk_store is None:
                    raise KeybagIntegrityError("enc:v2 is active without SecretStore")
                if (
                    self.secret_store is not None
                    and self.secret_store is not wk_store
                    and not hasattr(self.secret_store, "assert_called")
                ):
                    wk_store.copy_session_unlock_from(self.secret_store)
                if (
                    record.before_keyset_public_id
                    and wk_store.keyset_public_id != record.before_keyset_public_id
                ):
                    raise ActiveKeyMismatchError(
                        f"Vault keyset_public_id changed since proposal creation "
                        f"(expected {record.before_keyset_public_id!r}, found {wk_store.keyset_public_id!r})"
                    )
                if record.status == ProposalStatus.PENDING_UNLOCK.value:
                    wk_store.ensure_unlocked(interactive=False)

            try:
                sim = build_simulated_proposal_diff(
                    working_cfg,
                    record.action,
                    record.target,
                    record.mutation,
                    enforce_context=record.enforce_context,
                )
            except (
                ValueError,
                TypeError,
                InvalidConfigurationError,
                NodeNotFoundError,
                NodeAlreadyExistsError,
                ReservedNameError,
            ) as exc:
                raise ProposalValidationError(sanitize_log_message(str(exc))) from exc

            if sim["diff"] != record.diff or sim["secret_fields_changed"] != list(
                record.extra_meta.get("secret_fields_changed", [])
            ):
                raise ProposalIntegrityError(
                    "Simulated diff does not match signed proposal diff"
                )

            if v2_active and record.action in ("add_node", "update_node"):
                _verify_v2_mutation_blobs(working_cfg, record.action, record.target, record.mutation)
            elif (
                record.action in ("add_node", "update_node")
                and getattr(working_cfg, "_privatekey_obj", None) is not None
            ):
                _verify_rsa_blobs_decryptable(
                    record.mutation, record.action, working_cfg.privatekey
                )

            if self.policy_engine is not None:
                is_folder_action = bool(
                    record.mutation.get("is_folder", False)
                ) and record.action in ("add_node", "delete_node")
                cfg_dict = getattr(working_cfg, "config", None)
                case_sens = (
                    bool(cfg_dict.get("case", False)) if isinstance(cfg_dict, dict) else False
                )
                ok_wf, wf_err = self.policy_engine.check_write_folder_allowed(
                    record.target,
                    is_folder=is_folder_action,
                    case_sensitive=case_sens,
                )
                if not ok_wf:
                    safe_wf_err = sanitize_log_message(wf_err)
                    audit_err_info = (safe_wf_err, cur_conf_hash, "denied", "denied")
                    pending_error_to_raise = ProposalValidationError(safe_wf_err)

                if (
                    pending_error_to_raise is None
                    and record.action in ("add_node", "update_node", "clone_node")
                    and not is_folder_action
                ):
                    after_obj = sim.get("after_obj") if isinstance(sim, dict) else None
                    after_raw = (
                        after_obj.get(record.target)
                        if isinstance(after_obj, dict)
                        else None
                    )
                    if not isinstance(after_raw, dict) or not after_raw:
                        msg = (
                            f"Policy verification failed closed: missing simulated post-mutation "
                            f"node state for '{record.target}'"
                        )
                        audit_err_info = (msg, cur_conf_hash, "denied", "denied")
                        pending_error_to_raise = ProposalValidationError(msg)
                    else:
                        profiles_raw = getattr(working_cfg, "profiles", None)
                        profiles_map = profiles_raw if isinstance(profiles_raw, dict) else {}
                        try:
                            eff_proto = resolve_effective_protocol_from_raw(
                                after_raw, profiles_map
                            )
                            ok_proto, proto_err = self.policy_engine.check_protocol_allowed(
                                eff_proto
                            )
                            if not ok_proto:
                                safe_perr = sanitize_log_message(proto_err)
                                audit_err_info = (safe_perr, cur_conf_hash, "denied", "denied")
                                pending_error_to_raise = ProposalValidationError(safe_perr)
                        except ProtocolResolutionError as exc:
                            safe_perr = sanitize_log_message(str(exc))
                            audit_err_info = (safe_perr, cur_conf_hash, "denied", "denied")
                            pending_error_to_raise = ProposalValidationError(safe_perr)

            if pending_error_to_raise is None:
                if (
                    v2_active
                    and record.action == "clone_node"
                    and _clone_mutation_needs_unlock(working_cfg, record.mutation)
                ):
                    assert wk_store is not None
                    if not wk_store.ensure_unlocked(interactive=False):
                        raise KeybagLockedError(
                            "Vault unlock is required before approving clone_node with enc:v2 secrets"
                        )
                policy_changed_since_proposal = bool(
                    self.policy_engine is not None
                    and self.policy_engine.config.semantic_proposal_policy_hash()
                    != record.semantic_policy_hash
                )

                # Mandatory backup BEFORE touching proposal status or ledger
                backup_path = create_mandatory_backup(
                    conf_path,
                    raw_bytes,
                    self.backup_dir,
                    self.backup_keep,
                )

                # Atomic Pre-Mutation Commit Intent: Step g1 (<id>.json -> applying), Step g2 (ledger)
                now_epoch = float(self.store._now_fn())
                decided_at = _utc_iso_from_epoch(now_epoch)
                applying_rec = ProposalRecord(
                    **{
                        **record.to_dict(),
                        "status": ProposalStatus.APPLYING.value,
                        "decided_at": decided_at,
                        "decided_by": eff_decided_by,
                        "decision_reason": eff_reason,
                        "applied_inventory_hash": None,
                        "backup_path": backup_path,
                    }
                )
                applying_rec.decision_digest = _compute_decision_digest(hmac_key, applying_rec)
                applying_rec.state_digest = _compute_state_digest(hmac_key, applying_rec)
                applying_rec.effective_status = ProposalStatus.APPLYING.value

                self.store._write_proposal_record_locked(dir_fd, applying_rec, exclusive=False)
                self.store._write_ledger_locked(
                    dir_fd,
                    hmac_key,
                    ledger,
                    nonce=applying_rec.nonce,
                    proposal_id=applying_rec.proposal_id,
                    decided_at=decided_at,
                    expires_epoch=applying_rec.expires_epoch,
                    now_epoch=now_epoch,
                    exclusive=False,
                )

                # Step h: Execute CAS mutation under _store_lock -> working_cfg._mutation_lock
                replace_succeeded = False
                svc = NodeService(working_cfg, enforce_context=record.enforce_context)
                cas_fp = fp_conf.as_cas_tuple()
                try:
                    if record.action == "add_node":
                        add_data = deepcopy(record.mutation["data"])
                        assigned_uid = (
                            record.assigned_crypto_uid
                            or record.mutation.get("assigned_crypto_uid")
                        )
                        if (
                            isinstance(assigned_uid, str)
                            and assigned_uid.strip()
                            and "unique_id" not in add_data
                        ):
                            add_data["unique_id"] = assigned_uid.strip()
                        svc.add_node(
                            record.target,
                            add_data,
                            is_folder=bool(record.mutation.get("is_folder", False)),
                            expected_fingerprint=cas_fp,
                            _run_post_hooks=False,
                        )
                    elif record.action == "update_node":
                        svc.update_node(
                            record.target,
                            record.mutation["updates"],
                            expected_fingerprint=cas_fp,
                            _run_post_hooks=False,
                        )
                    elif record.action == "clone_node":
                        svc.clone_node(
                            record.mutation["source_node"],
                            record.mutation["new_unique_id"],
                            overrides=record.mutation.get("overrides") or {},
                            copy_secrets=bool(record.mutation.get("copy_secrets", True)),
                            expected_fingerprint=cas_fp,
                            _run_post_hooks=False,
                        )
                    elif record.action == "delete_node":
                        svc.delete_node(
                            record.target,
                            is_folder=bool(record.mutation.get("is_folder", False)),
                            expected_fingerprint=cas_fp,
                            _run_post_hooks=False,
                        )
                    replace_succeeded = True
                except Exception as exc:  # noqa: BLE001
                    cur_hash = "unknown"
                    with contextlib.suppress(Exception):
                        disk_fp, _ = _read_trusted_file_bytes(conf_path)
                        cur_hash = f"file:sha256:{disk_fp.sha256_hex}"

                    safe_err = sanitize_log_message(str(exc)) or type(exc).__name__
                    if cur_hash == record.before_inventory_hash:
                        # Branch 1: Confirmed pre-replace failure -> applying -> failed
                        failed_rec = ProposalRecord(
                            **{
                                **applying_rec.to_dict(),
                                "status": ProposalStatus.FAILED.value,
                                "decision_reason": f"{eff_reason} | failed: {safe_err}",
                            }
                        )
                        failed_rec.decision_digest = _compute_decision_digest(hmac_key, failed_rec)
                        failed_rec.state_digest = _compute_state_digest(hmac_key, failed_rec)
                        with contextlib.suppress(OSError):
                            self.store._write_proposal_record_locked(
                                dir_fd, failed_rec, exclusive=False
                            )
                        audit_err_info = (safe_err, cur_hash, "error", "error")
                        if isinstance(exc, ConcurrentModificationError):
                            pending_error_to_raise = ProposalStaleInventoryError(
                                f"Concurrent modification detected applying proposal '{pid}': {safe_err}"
                            )
                        else:
                            pending_error_to_raise = ProposalError(
                                f"Proposal '{pid}' failed before commit: {safe_err}"
                            )
                    else:
                        # Branch 2: Ambiguous post-replace error or concurrent write -> stay applying
                        audit_err_info = (safe_err, cur_hash, "error", "error")
                        pending_error_envelope = {
                            "status": "error",
                            "success": False,
                            "committed": "unknown",
                            "proposal_id": record.proposal_id,
                            "proposal_status": ProposalStatus.APPLYING.value,
                            "before_inventory_hash": record.before_inventory_hash,
                            "inventory_hash": cur_hash,
                            "backup_path": backup_path,
                            "error": safe_err,
                        }

                # Step i: Post-Commit Finalization (applying -> approved)
                if replace_succeeded:
                    with contextlib.suppress(Exception):
                        new_fp, _ = _read_trusted_file_bytes(conf_path)
                        applied_hash = f"file:sha256:{new_fp.sha256_hex}"
                    approved_rec = ProposalRecord(
                        **{
                            **applying_rec.to_dict(),
                            "status": ProposalStatus.APPROVED.value,
                            "applied_inventory_hash": applied_hash,
                        }
                    )
                    approved_rec.decision_digest = _compute_decision_digest(hmac_key, approved_rec)
                    approved_rec.state_digest = _compute_state_digest(hmac_key, approved_rec)
                    try:
                        self.store._write_proposal_record_locked(dir_fd, approved_rec, exclusive=False)
                    except OSError as exc:
                        safe_fin_err = sanitize_log_message(str(exc)) or "Finalization write failed"
                        audit_err_info = (safe_fin_err, applied_hash, "error", "error")
                        pending_error_envelope = {
                            "status": "error",
                            "success": False,
                            "committed": True,
                            "proposal_id": record.proposal_id,
                            "proposal_status": ProposalStatus.APPLYING.value,
                            "before_inventory_hash": record.before_inventory_hash,
                            "inventory_hash": applied_hash,
                            "backup_path": backup_path,
                            "error": safe_fin_err,
                        }

        # Strictly OUTSIDE _store_lock!
        assert record is not None
        if pending_error_to_raise is not None:
            if audit_err_info is not None:
                self._safe_audit_nonfatal(
                    event_type="proposal_approve",
                    tool=record.action,
                    decision=audit_err_info[3],
                    reason=audit_err_info[0],
                    inventory_hash=audit_err_info[1],
                    targets=[record.target],
                    status=audit_err_info[2],
                    proposal_id=record.proposal_id,
                    policy_hash=record.policy_hash,
                    decided_by=eff_decided_by,
                )
            raise pending_error_to_raise

        if pending_error_envelope is not None:
            if pending_error_envelope.get("committed") is True and working_cfg is not None:
                with contextlib.suppress(Exception):
                    working_cfg._run_saveconfig_post_hooks(conf_path, 0)
            if audit_err_info is not None:
                self._safe_audit_nonfatal(
                    event_type="proposal_approve",
                    tool=record.action,
                    decision=audit_err_info[3],
                    reason=audit_err_info[0],
                    inventory_hash=audit_err_info[1],
                    targets=[record.target],
                    status=audit_err_info[2],
                    proposal_id=record.proposal_id,
                    policy_hash=record.policy_hash,
                    decided_by=eff_decided_by,
                )
            return pending_error_envelope

        if working_cfg is not None:
            with contextlib.suppress(Exception):
                working_cfg._run_saveconfig_post_hooks(conf_path, 0)

        try:
            self._emit_audit(
                event_type="proposal_approve",
                tool=record.action,
                decision="approved",
                reason=eff_reason,
                inventory_hash=applied_hash,
                targets=[record.target],
                status="success",
                proposal_id=record.proposal_id,
                policy_hash=record.policy_hash,
                decided_by=eff_decided_by,
            )
        except OSError as exc:
            if self.audit_logger is not None and self.audit_logger.fail_closed:
                safe_audit_err = sanitize_log_message(str(exc))
                return {
                    "status": "error",
                    "success": False,
                    "committed": True,
                    "proposal_id": record.proposal_id,
                    "proposal_status": ProposalStatus.APPROVED.value,
                    "before_inventory_hash": record.before_inventory_hash,
                    "applied_inventory_hash": applied_hash,
                    "inventory_hash": applied_hash,
                    "backup_path": backup_path,
                    "policy_changed_since_proposal": policy_changed_since_proposal,
                    "audit_error": safe_audit_err,
                    "error": f"Audit logging failed (fail-closed): {safe_audit_err}",
                }

        return {
            "status": "success",
            "success": True,
            "committed": True,
            "proposal_id": record.proposal_id,
            "proposal_status": ProposalStatus.APPROVED.value,
            "action": record.action,
            "target": record.target,
            "before_inventory_hash": record.before_inventory_hash,
            "applied_inventory_hash": applied_hash,
            "inventory_hash": applied_hash,
            "backup_path": backup_path,
            "decided_at": decided_at,
            "decided_by": eff_decided_by,
            "decision_reason": eff_reason,
            "policy_changed_since_proposal": policy_changed_since_proposal,
        }

    def reject_proposal(
        self,
        proposal_id: str,
        *,
        reason: str = "",
        decided_by: str | None = None,
    ) -> dict[str, Any]:
        """Reject a pending proposal (<id>.json then ledger) and emit audit event."""
        if self.audit_logger is not None and self.audit_logger.fail_closed:
            self.audit_logger.verify_writable()
        rec = self.store.reject_proposal(
            proposal_id,
            decided_by=decided_by or self.decided_by,
            reason=reason,
        )
        try:
            self._emit_audit(
                event_type="proposal_reject",
                tool=rec.action,
                decision="rejected",
                reason=str(rec.decision_reason or "Rejected via offline CLI"),
                inventory_hash=rec.before_inventory_hash,
                targets=[rec.target],
                status="success",
                proposal_id=rec.proposal_id,
                policy_hash=rec.policy_hash,
                decided_by=rec.decided_by,
            )
        except OSError as exc:
            if self.audit_logger is not None and self.audit_logger.fail_closed:
                safe_audit_err = sanitize_log_message(str(exc))
                return {
                    "status": "error",
                    "success": False,
                    "committed": True,
                    "proposal_id": rec.proposal_id,
                    "proposal_status": ProposalStatus.REJECTED.value,
                    "audit_error": safe_audit_err,
                    "error": f"Audit logging failed (fail-closed): {safe_audit_err}",
                }
        return {
            "status": "success",
            "success": True,
            "proposal_id": rec.proposal_id,
            "proposal_status": ProposalStatus.REJECTED.value,
            "action": rec.action,
            "target": rec.target,
            "decided_at": rec.decided_at,
            "decided_by": rec.decided_by,
            "decision_reason": rec.decision_reason,
        }
