"""Two-layer linear-time secret redactor and PEM/PGP private key block scanner."""

from __future__ import annotations

import datetime
import os
import re
from collections.abc import Callable, Iterable
from contextlib import suppress
from typing import Any

from connpy.auth_utils import (
    MAX_PROFILE_DEPTH,
    _tokenize_compose_body,
    is_compose_expression,
    is_rsa_blob,
    parse_compose_expression,
    resolve_fallback_entries,
)
from connpy.secret_store import (
    decode_legacy_rsa_bytes_literal,
    is_enc_v2_blob,
    unwrap_scoped_secret,
    wrap_scoped_secret,
)

_UTC = datetime.timezone.utc  # noqa: UP017

_REDACTED_MARKER_RE = re.compile(r"^\[REDACTED(?:_[A-Z_]+)?\]$")
_KEEP_REDACTED_RE_SRC = r"\[REDACTED(?:_[A-Z_]+)?\]"
_ARMOR_HEADER_RE = re.compile(r"^[A-Za-z][A-Za-z0-9-]*:[ \t]*.*$")

_GUARD = r"\[REDACTED(?:_[A-Z_]+)?\](?=$|[ \t\r\n\"';,])"

_HintType = str | tuple[str, ...] | None

_LINE_RULES: tuple[tuple[re.Pattern[str], str, _HintType], ...] = (
    # Cisco / IOS / IOS-XE / IOS-XR / NX-OS
    (
        re.compile(
            rf"(?im)^([ \t]*(?:enable[ \t]+(?:secret|password)|password|secret)[ \t]+"
            rf"(?!(?:(?:10|0|4|5|6|7|8|9|encrypted)[ \t]+)?{_GUARD})"
            rf"(?:(?:10|0|4|5|6|7|8|9|encrypted)[ \t]+)?)(\S+)"
        ),
        r"\1[REDACTED]",
        ("password", "secret"),
    ),
    (
        re.compile(
            rf"(?im)^([ \t]*username[ \t]+\S+[^\r\n]{{0,120}}?[ \t]+(?:secret|password)[ \t]+"
            rf"(?!(?:(?:10|0|4|5|6|7|8|9|encrypted)[ \t]+)?{_GUARD})"
            rf"(?:(?:10|0|4|5|6|7|8|9|encrypted)[ \t]+)?)(\S+)"
        ),
        r"\1[REDACTED]",
        "username",
    ),
    (
        re.compile(
            rf"(?im)^([ \t]*(?:tacacs|radius)-server[ \t]+host[ \t]+\S+[^\r\n]{{0,120}}?[ \t]+key[ \t]+"
            rf"(?!(?:[067][ \t]+)?{_GUARD})(?:[067][ \t]+)?)(\S+)"
        ),
        r"\1[REDACTED]",
        "-server",
    ),
    (
        re.compile(
            rf"(?im)^([ \t]*(?:tacacs|radius)-server[ \t]+key[ \t]+"
            rf"(?!(?:[067][ \t]+)?{_GUARD})(?:[067][ \t]+)?)(\S+)"
        ),
        r"\1[REDACTED]",
        "-server",
    ),
    (
        re.compile(
            rf"(?im)^([ \t]*snmp-server[ \t]+community[ \t]+)(?!{_GUARD})(\S+)"
        ),
        r"\1[REDACTED]",
        "snmp-server",
    ),
    (
        re.compile(
            rf"(?im)^([ \t]*snmp-server[ \t]+user[ \t]+\S+[ \t]+\S+[^\r\n]{{0,120}}?[ \t]+auth[ \t]+"
            rf"(?:md5|sha|sha-256|sha-384|sha-512)[ \t]+)(?!{_GUARD})(\S+)"
        ),
        r"\1[REDACTED]",
        "snmp-server",
    ),
    (
        re.compile(
            rf"(?im)^([ \t]*snmp-server[ \t]+user[ \t]+\S+[ \t]+\S+[^\r\n]{{0,160}}?[ \t]+priv[ \t]+"
            rf"(?:(?:des|3des)[ \t]+(?!{_GUARD})|"
            rf"aes[ \t]+(?!(?:(?:128|192|256)[ \t]+)?{_GUARD})(?:(?:128|192|256)[ \t]+)?))(\S+)"
        ),
        r"\1[REDACTED]",
        "snmp-server",
    ),
    (
        re.compile(
            rf"(?im)^([ \t]*neighbor[ \t]+\S+[ \t]+password[ \t]+"
            rf"(?!(?:[07][ \t]+)?{_GUARD})(?:[07][ \t]+)?)(\S+)"
        ),
        r"\1[REDACTED]",
        "neighbor",
    ),
    (
        re.compile(
            rf"(?im)^([ \t]*key-string[ \t]+(?!(?:[07][ \t]+)?{_GUARD})(?:[07][ \t]+)?)(\S+)"
        ),
        r"\1[REDACTED]",
        "key-string",
    ),
    (
        re.compile(
            rf"(?im)^([ \t]*crypto[ \t]+isakmp[ \t]+key[ \t]+"
            rf"(?!(?:[06][ \t]+)?{_GUARD})(?:[06][ \t]+)?)(\S+)"
        ),
        r"\1[REDACTED]",
        "isakmp",
    ),
    (
        re.compile(
            rf"(?im)^([ \t]*(?:ip[ \t]+ospf[ \t]+message-digest-key[ \t]+\d+[ \t]+md5|"
            rf"message-digest-key[ \t]+\d+[ \t]+md5|"
            rf"ntp[ \t]+authentication-key[ \t]+\d+[ \t]+\S+|"
            rf"ip[ \t]+ospf[ \t]+authentication-key)[ \t]+"
            rf"(?!(?:[07][ \t]+)?{_GUARD})(?:[07][ \t]+)?)(\S+)"
        ),
        r"\1[REDACTED]",
        "-key",
    ),
    (
        re.compile(
            rf"(?im)^([ \t]*standby[ \t]+\d+[ \t]+authentication[ \t]+"
            rf"(?!(?:(?:md5[ \t]+key-string[ \t]+)?(?:[07][ \t]+)?)?{_GUARD})"
            rf"(?:md5[ \t]+key-string[ \t]+)?(?:[07][ \t]+)?)(\S+)"
        ),
        r"\1[REDACTED]",
        "standby",
    ),
    (
        re.compile(
            rf"(?im)^([ \t]*ppp[ \t]+chap[ \t]+password[ \t]+"
            rf"(?!(?:[07][ \t]+)?{_GUARD})(?:[07][ \t]+)?)(\S+)"
        ),
        r"\1[REDACTED]",
        "ppp",
    ),
    (
        re.compile(
            rf"(?im)^([ \t]*ppp[ \t]+pap[ \t]+sent-username[ \t]+\S+[ \t]+password[ \t]+"
            rf"(?!(?:[07][ \t]+)?{_GUARD})(?:[07][ \t]+)?)(\S+)"
        ),
        r"\1[REDACTED]",
        "ppp",
    ),
    (
        re.compile(
            rf"(?im)^([ \t]*wpa-psk[ \t]+(?:ascii|hex)[ \t]+"
            rf"(?!(?:[07][ \t]+)?{_GUARD})(?:[07][ \t]+)?)(\S+)"
        ),
        r"\1[REDACTED]",
        "wpa-psk",
    ),
    # Junos / 6WIND (strictly bounded and scoped)
    (
        re.compile(
            rf"""(?im)^([ \t]*(?:set[ \t]+[^\r\n]{{0,120}}?[ \t]+)?pre-shared-key[ \t]+"""
            rf"""(?!(?:(?:ascii-text|hexadecimal)[ \t]+)?["']?{_GUARD})"""
            rf"""(?:(?:ascii-text|hexadecimal)[ \t]+)?)"""
            rf"""(?:"[^"\r\n]{{1,512}}"|'[^'\r\n]{{1,512}}'|\S+)"""
        ),
        r'\1"[REDACTED]"',
        "pre-shared-key",
    ),
    (
        re.compile(
            rf"""(?im)^([ \t]*(?:set[ \t]+[^\r\n]{{0,120}}?[ \t]+)?"""
            rf"""(?:encrypted-password|auth-password|priv-password|shared-secret)[ \t]+"""
            rf"""(?!["']?{_GUARD}))"""
            rf"""(?:"[^"\r\n]{{1,512}}"|'[^'\r\n]{{1,512}}'|\S+)"""
        ),
        r'\1"[REDACTED]"',
        ("password", "shared-secret"),
    ),
    (
        re.compile(
            rf"""(?im)^([ \t]*(?:set[ \t]+[^\r\n]{{0,80}}?\b)?snmp\b[^\r\n]{{0,80}}?[ \t]+community[ \t]+"""
            rf"""(?!["']?{_GUARD}))"""
            rf"""(?:"[^"\r\n]{{1,256}}"|'[^'\r\n]{{1,256}}'|\S+)"""
        ),
        r'\1"[REDACTED]"',
        "community",
    ),
)

_TOKEN_RULES: tuple[tuple[re.Pattern[str], str, _HintType], ...] = (
    (re.compile(r"\bcnp_pat_[A-Za-z0-9_-]{8,128}\b"), "[REDACTED_CONNPY_PAT]", "cnp_pat_"),
    (
        re.compile(
            rf"(?i)\b(Bearer[ \t]+)(?!{_GUARD})[A-Za-z0-9._~+/=-]{{12,1024}}"
        ),
        r"\1[REDACTED_TOKEN]",
        "bearer",
    ),
    (re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b"), "[REDACTED_AWS_KEY]", ("akia", "asia")),
    (
        re.compile(
            r"""\bb(?:"[^"\r\n]{0,2048}?\\x[0-9a-fA-F]{2}[^"\r\n]{8,2048}"|"""
            r"""'[^'\r\n]{0,2048}?\\x[0-9a-fA-F]{2}[^'\r\n]{8,2048}')"""
        ),
        "[REDACTED_RSA_BLOB]",
        "\\x",
    ),
    (
        re.compile(
            r"\benc:v2:[A-Za-z0-9_=-]{4,64}:[A-Za-z0-9_-]{8,128}:[A-Za-z0-9_-]{4,65536}:[A-Za-z0-9_-]{16,64}\b"
        ),
        "[REDACTED_ENC_BLOB]",
        "enc:v2:",
    ),
)


def _redact_private_key_blocks(text: str) -> tuple[str, int]:
    """Scan linearly for PEM and PGP private key blocks (complete or truncated)."""
    if "-----BEGIN " not in text:
        return text, 0

    parts: list[str] = []
    pos = 0
    count = 0
    n = len(text)

    while pos < n:
        begin_idx = text.find("-----BEGIN ", pos)
        if begin_idx == -1:
            parts.append(text[pos:])
            break

        header_close = text.find("-----", begin_idx + len("-----BEGIN "))
        if header_close == -1 or (header_close - begin_idx) > 64:
            parts.append(text[pos : begin_idx + len("-----BEGIN ")])
            pos = begin_idx + len("-----BEGIN ")
            continue

        header_segment = text[begin_idx : header_close + 5]
        if "\n" in header_segment or "\r" in header_segment:
            parts.append(text[pos : begin_idx + len("-----BEGIN ")])
            pos = begin_idx + len("-----BEGIN ")
            continue

        is_pgp = header_segment == "-----BEGIN PGP PRIVATE KEY BLOCK-----"
        is_pem_priv = header_segment.endswith("PRIVATE KEY-----")
        if not (is_pgp or is_pem_priv):
            parts.append(text[pos : header_close + 5])
            pos = header_close + 5
            continue

        parts.append(text[pos:begin_idx])

        expected_end = "-----END " + header_segment[len("-----BEGIN ") :]
        end_idx = text.find(expected_end, header_close + 5)
        if end_idx != -1:
            end_marker_finish = end_idx + len(expected_end)
            nl_after_end = text.find("\n", end_marker_finish)
            if nl_after_end == -1:
                block_end = n
            elif nl_after_end > 0 and text[nl_after_end - 1] == "\r":
                block_end = nl_after_end - 1
            else:
                block_end = nl_after_end
            parts.append("[REDACTED_PRIVATE_KEY]")
            count += 1
            pos = block_end
            continue

        # Truncated private key block (fail-closed)
        nl_after_begin = text.find("\n", header_close + 5)
        if nl_after_begin == -1:
            parts.append("[REDACTED_TRUNCATED_PRIVATE_KEY]")
            count += 1
            pos = n
            break

        cur = nl_after_begin + 1
        saw_armor_header = False
        while cur < n:
            line_nl = text.find("\n", cur)
            line_end = line_nl if line_nl != -1 else n
            line_raw = text[cur:line_end].removesuffix("\r")
            if line_raw and _ARMOR_HEADER_RE.match(line_raw):
                saw_armor_header = True
                cur = (line_nl + 1) if line_nl != -1 else n
                continue
            break

        if (is_pgp or saw_armor_header) and cur < n:
            if text.startswith("\r\n", cur):
                cur += 2
            elif text.startswith("\n", cur):
                cur += 1

        scan_from = max(begin_idx, cur - 2)
        lf_blank = text.find("\n\n", max(begin_idx, cur - 1))
        crlf_blank = text.find("\r\n\r\n", scan_from)

        candidates = [idx for idx in (lf_blank, crlf_blank) if idx != -1]
        trunc_end = min(candidates) if candidates else n

        parts.append("[REDACTED_TRUNCATED_PRIVATE_KEY]")
        count += 1
        pos = trunc_end

    return "".join(parts), count


def _redact_known_secrets_layer(text: str, known_secrets: Iterable[str]) -> tuple[str, int]:
    """Redact known secrets in one pass while skipping already-redacted markers."""
    cleaned: list[str] = []
    seen: set[str] = set()
    for sec in known_secrets:
        if not isinstance(sec, str) or len(sec) < 4:
            continue
        if _REDACTED_MARKER_RE.match(sec):
            continue
        if sec not in seen:
            seen.add(sec)
            cleaned.append(sec)

    if not cleaned:
        return text, 0

    cleaned.sort(key=len, reverse=True)
    sec_branches: list[str] = []
    for sec in cleaned:
        escaped = re.escape(sec)
        if len(sec) in (4, 5) and sec.isalnum():
            sec_branches.append(rf"(?<!\w){escaped}(?!\w)")
        else:
            sec_branches.append(escaped)

    combined = re.compile(
        rf"(?:(?P<keep>{_KEEP_REDACTED_RE_SRC})|(?P<sec>{'|'.join(sec_branches)}))"
    )
    count = 0

    def _replace(match: re.Match[str]) -> str:
        nonlocal count
        if match.group("keep") is not None:
            return match.group(0)
        count += 1
        return "[REDACTED_SECRET]"

    return combined.sub(_replace, text), count


def _matches_any_hint(low_text: str, hint: _HintType) -> bool:
    if hint is None:
        return True
    if isinstance(hint, str):
        return hint in low_text
    return any(h in low_text for h in hint)


def _apply_line_rule_fast(
    text: str,
    pattern: re.Pattern[str],
    replacement: str,
    keyword_hint: _HintType,
    *,
    text_lower: str | None = None,
) -> tuple[str, int]:
    """Apply an anchored line rule with O(n) keyword pre-filtering for huge inputs."""
    if keyword_hint is not None:
        low = text.lower() if text_lower is None else text_lower
        if not _matches_any_hint(low, keyword_hint):
            return text, 0
        if len(text) > 16384:
            lines = text.split("\n")
            total = 0
            changed = False
            for idx, line in enumerate(lines):
                if _matches_any_hint(line.lower(), keyword_hint):
                    new_line, n = pattern.subn(replacement, line)
                    if n:
                        lines[idx] = new_line
                        total += n
                        changed = True
            return ("\n".join(lines), total) if changed else (text, 0)
    return pattern.subn(replacement, text)


def _collect_password_spec(
    spec: Any,
    profiles_map: dict[str, Any],
    decrypt_fn: Callable[[str], str] | None,
    out: set[str],
    *,
    visited: frozenset[str] = frozenset(),
    depth: int = 0,
    owner_scope: str = "",
    field_type: str = "node.password",
) -> None:
    """Recursively gather secret strings from a password/fallback entry without raising."""
    if depth > MAX_PROFILE_DEPTH or spec in (None, "", []):
        return
    if isinstance(spec, (list, tuple)):
        for item in spec:
            _collect_password_spec(
                item,
                profiles_map,
                decrypt_fn,
                out,
                visited=visited,
                depth=depth,
                owner_scope=owner_scope,
                field_type=field_type,
            )
        return
    if isinstance(spec, dict):
        if "password" in spec:
            _collect_password_spec(
                spec["password"],
                profiles_map,
                decrypt_fn,
                out,
                visited=visited,
                depth=depth,
                owner_scope=owner_scope,
                field_type=field_type,
            )
        return
    if not isinstance(spec, str):
        return

    raw_spec, scoped_owner, scoped_ft = unwrap_scoped_secret(spec)
    if raw_spec == "":
        return
    eff_scope = scoped_owner or owner_scope
    eff_ft = scoped_ft or field_type

    if raw_spec.startswith("@@"):
        out.add(raw_spec)
        unescaped = raw_spec[1:]
        if unescaped:
            out.add(unescaped)
        return

    if is_compose_expression(raw_spec):
        out.add(raw_spec)
        with suppress(Exception):
            for tok_type, tok_val in _tokenize_compose_body(
                raw_spec.removeprefix("compose:")
            ):
                if tok_type == "profile_ref" and tok_val in profiles_map:
                    _collect_password_spec(
                        f"@{tok_val}",
                        profiles_map,
                        decrypt_fn,
                        out,
                        visited=visited,
                        depth=depth,
                        owner_scope=f"profile:{tok_val}",
                        field_type="node.password",
                    )
                elif tok_type in ("rsa_blob", "bare_lit", "quoted_lit") and (
                    is_enc_v2_blob(tok_val) or is_rsa_blob(tok_val)
                ):
                    out.add(tok_val)
        compose_arg = (
            wrap_scoped_secret(raw_spec, owner_scope=eff_scope, field_type="compose")
            if eff_scope
            else raw_spec
        )
        compose_decrypt = None
        if decrypt_fn is not None:

            def _compose_decrypt(blob_str: str) -> str:
                raw_leaf, _, _ = unwrap_scoped_secret(blob_str)
                if raw_leaf:
                    out.add(raw_leaf)
                dec_val = decrypt_fn(blob_str)
                if isinstance(dec_val, str) and dec_val:
                    out.add(dec_val)
                return dec_val

            compose_decrypt = _compose_decrypt
        with suppress(Exception):
            variants = parse_compose_expression(
                compose_arg,
                profiles=profiles_map,
                decrypt_fn=compose_decrypt,
            )
            for v in variants:
                if isinstance(v, str) and v:
                    out.add(v)
        return

    if is_enc_v2_blob(raw_spec):
        out.add(raw_spec)
        if decrypt_fn is not None:
            decrypt_arg = (
                wrap_scoped_secret(raw_spec, owner_scope=eff_scope, field_type=eff_ft)
                if eff_scope
                else raw_spec
            )
            with suppress(Exception):
                dec = decrypt_fn(decrypt_arg)
                if isinstance(dec, str) and dec:
                    out.add(dec)
        return

    if is_rsa_blob(raw_spec):
        out.add(raw_spec)
        if decrypt_fn is not None:
            with suppress(Exception):
                dec = decrypt_fn(raw_spec)
                if isinstance(dec, str) and dec:
                    out.add(dec)
        return

    if raw_spec.startswith("@") and raw_spec[1:] in profiles_map:
        ref_name = raw_spec[1:]
        if ref_name in visited or depth >= MAX_PROFILE_DEPTH:
            return
        prof = profiles_map.get(ref_name)
        if isinstance(prof, dict):
            prof_scope = f"profile:{ref_name}"
            _collect_password_spec(
                prof.get("password"),
                profiles_map,
                decrypt_fn,
                out,
                visited=visited | {ref_name},
                depth=depth + 1,
                owner_scope=prof_scope,
                field_type="node.password",
            )
            _collect_fallback_spec(
                prof.get("fallback"),
                profiles_map,
                decrypt_fn,
                out,
                visited=visited | {ref_name},
                depth=depth + 1,
                owner_scope=prof_scope,
                field_type="node.fallback",
            )
        return

    out.add(raw_spec)


def _collect_fallback_spec(
    raw_fb: Any,
    profiles_map: dict[str, Any],
    decrypt_fn: Callable[[str], str] | None,
    out: set[str],
    *,
    visited: frozenset[str] = frozenset(),
    depth: int = 0,
    owner_scope: str = "",
    field_type: str = "node.fallback",
) -> None:
    """Gather secret strings from fallback definitions without failing on missing keys."""
    if depth > MAX_PROFILE_DEPTH or raw_fb in (None, "", []):
        return
    if isinstance(raw_fb, str):
        raw_fb_plain, _, _ = unwrap_scoped_secret(raw_fb)
        if not raw_fb_plain.strip().startswith(("[", "{")):
            _collect_password_spec(
                raw_fb,
                profiles_map,
                decrypt_fn,
                out,
                visited=visited,
                depth=depth,
                owner_scope=owner_scope,
                field_type=field_type,
            )
    resolved_ok = False
    with suppress(Exception):
        resolved = resolve_fallback_entries(raw_fb, profiles_map)
        resolved_ok = True
        for entry in resolved:
            if isinstance(entry, dict) and "password" in entry:
                _collect_password_spec(
                    entry["password"],
                    profiles_map,
                    decrypt_fn,
                    out,
                    visited=visited,
                    depth=depth,
                    owner_scope=owner_scope,
                    field_type=field_type,
                )
    if not resolved_ok and isinstance(raw_fb, (list, tuple, dict)):
        _collect_password_spec(
            raw_fb,
            profiles_map,
            decrypt_fn,
            out,
            visited=visited,
            depth=depth,
            owner_scope=owner_scope,
            field_type=field_type,
        )


def collect_node_known_secrets(
    node_id: str,
    config_obj: Any,
    *,
    decrypt_secrets: bool = True,
) -> set[str]:
    """Collect known password and fallback secrets for a node in RAM without raising."""
    if config_obj is None or not isinstance(node_id, str) or not node_id:
        return set()

    secrets_out: set[str] = set()
    priv_key: Any = None
    cipher: Any = None
    decrypt_fn: Callable[[str], str] | None = None

    try:
        node_data: Any = None
        if callable(getattr(config_obj, "getitem", None)):
            with suppress(Exception):
                node_data = config_obj.getitem(node_id, extract=False)
        if not isinstance(node_data, dict):
            return set()

        profiles_raw = getattr(config_obj, "profiles", None)
        profiles_map = profiles_raw if isinstance(profiles_raw, dict) else {}

        node_uid = node_data.get("unique_id") if isinstance(node_data, dict) else None
        owner_scope = (
            f"node:{node_uid}"
            if isinstance(node_uid, str) and node_uid.strip()
            else f"node:{node_id}"
        )

        if decrypt_secrets:
            store = getattr(config_obj, "secret_store", None)
            with suppress(Exception):
                from Crypto.Cipher import PKCS1_OAEP
                from Crypto.PublicKey import RSA

                priv_key = getattr(config_obj, "_privatekey_obj", None)
                if priv_key is None:
                    key_path = getattr(config_obj, "key", None)
                    if isinstance(key_path, str) and key_path and os.path.exists(key_path):
                        with open(key_path, encoding="utf-8") as kf:
                            priv_key = RSA.import_key(kf.read())
                if priv_key is not None:
                    cipher = PKCS1_OAEP.new(priv_key)

            def _decrypt_blob(blob_str: str) -> str:
                raw_blob, scoped_owner, scoped_ft = unwrap_scoped_secret(blob_str)
                eff_scope = scoped_owner or owner_scope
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
            node_data.get("password"),
            profiles_map,
            decrypt_fn if decrypt_secrets else None,
            secrets_out,
            owner_scope=owner_scope,
            field_type="node.password",
        )
        _collect_fallback_spec(
            node_data.get("fallback"),
            profiles_map,
            decrypt_fn if decrypt_secrets else None,
            secrets_out,
            owner_scope=owner_scope,
            field_type="node.fallback",
        )

        tags_val = node_data.get("tags")
        if isinstance(tags_val, dict):
            _collect_fallback_spec(
                tags_val.get("fallback"),
                profiles_map,
                decrypt_fn if decrypt_secrets else None,
                secrets_out,
                owner_scope=owner_scope,
                field_type="node.fallback",
            )
            _collect_fallback_spec(
                tags_val.get("_fallback"),
                profiles_map,
                decrypt_fn if decrypt_secrets else None,
                secrets_out,
                owner_scope=owner_scope,
                field_type="node.fallback",
            )

        user_val = node_data.get("user")
        if isinstance(user_val, str) and user_val.startswith("@") and user_val[1:] in profiles_map:
            user_prof = profiles_map.get(user_val[1:])
            if isinstance(user_prof, dict):
                user_scope = f"profile:{user_val[1:]}"
                _collect_password_spec(
                    user_prof.get("password"),
                    profiles_map,
                    decrypt_fn if decrypt_secrets else None,
                    secrets_out,
                    visited=frozenset({user_val[1:]}),
                    depth=1,
                    owner_scope=user_scope,
                    field_type="node.password",
                )
                _collect_fallback_spec(
                    user_prof.get("fallback"),
                    profiles_map,
                    decrypt_fn if decrypt_secrets else None,
                    secrets_out,
                    visited=frozenset({user_val[1:]}),
                    depth=1,
                    owner_scope=user_scope,
                    field_type="node.fallback",
                )

        return {s for s in secrets_out if isinstance(s, str) and s}
    finally:
        decrypt_fn = None
        cipher = None
        priv_key = None


class ScopedSessionRedactor:
    """JIT per-execution redactor clearing decrypted secrets strictly on exit (0 decryptions when decrypt_secrets=False)."""

    def __init__(
        self,
        *,
        config_obj: Any = None,
        targets: Iterable[str] = (),
        enabled: bool = True,
        decrypt_secrets: bool = True,
        extra_secrets: Iterable[str] = (),
    ) -> None:
        self._config_obj = config_obj
        self._targets = tuple(targets)
        self._enabled = bool(enabled)
        self._decrypt_secrets = bool(decrypt_secrets)
        self._extra_secrets = [s for s in extra_secrets if isinstance(s, str) and s]
        self._secrets: set[str] = set()
        self._active = False

    @property
    def known_secrets(self) -> set[str]:
        return set(self._secrets)

    def __enter__(self) -> ScopedSessionRedactor:  # noqa: PYI034
        self._secrets.clear()
        if self._enabled and self._config_obj is not None:
            for nid in self._targets:
                self._secrets.update(
                    collect_node_known_secrets(
                        nid,
                        self._config_obj,
                        decrypt_secrets=self._decrypt_secrets,
                    )
                )
        if self._enabled and self._extra_secrets:
            self._secrets.update(self._extra_secrets)
        self._active = True
        return self

    def redact(self, text: str) -> tuple[str, int]:
        return redact_output(text, known_secrets=self._secrets, enabled=self._enabled)

    def __exit__(self, *_exc: object) -> None:
        self._secrets.clear()
        self._extra_secrets.clear()
        self._active = False


def redact_output(
    text: str,
    *,
    known_secrets: Iterable[str] = (),
    enabled: bool = True,
) -> tuple[str, int]:
    """Apply two-layer linear-time redaction (known secrets + private keys + NOS patterns)."""
    if not enabled or not text:
        return (text or "", 0)

    out = str(text)
    total_count = 0

    out, known_count = _redact_known_secrets_layer(out, known_secrets)
    total_count += known_count

    out, key_count = _redact_private_key_blocks(out)
    total_count += key_count

    out_lower: str | None = out.lower()
    for pattern, repl, hint in _TOKEN_RULES:
        if hint is not None:
            if out_lower is None:
                out_lower = out.lower()
            if not _matches_any_hint(out_lower, hint):
                continue
        out, n = pattern.subn(repl, out)
        if n:
            total_count += n
            out_lower = None

    for pattern, repl, hint in _LINE_RULES:
        if out_lower is None:
            out_lower = out.lower()
        out, n = _apply_line_rule_fast(out, pattern, repl, hint, text_lower=out_lower)
        if n:
            total_count += n
            out_lower = None

    return out, total_count
