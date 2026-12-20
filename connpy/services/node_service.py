import contextlib
import datetime
import hashlib
import inspect
import json
import re
import string
import sys
from collections.abc import Mapping
from copy import deepcopy
from typing import Any, ClassVar

_UTC = datetime.timezone.utc  # noqa: UP017


def _canonicalize_for_json(obj: Any) -> Any:
    if isinstance(obj, Mapping):
        return {str(k): _canonicalize_for_json(v) for k, v in obj.items()}
    if isinstance(obj, list):
        return [_canonicalize_for_json(x) for x in obj]
    if isinstance(obj, tuple):
        return [_canonicalize_for_json(x) for x in obj]
    if isinstance(obj, str):
        return str(obj)
    return obj


def canonical_inventory_sha256(connections: Any, profiles: Any) -> str:
    """Compute deterministic canonical SHA-256 hex digest of (connections, profiles)."""
    payload = {
        "connections": _canonicalize_for_json(connections or {}),
        "profiles": _canonicalize_for_json(profiles or {}),
    }
    raw = json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("utf-8")
    return hashlib.sha256(raw).hexdigest()

from ..auth_token_store import _is_mock_obj
from ..auth_utils import (
    _tokenize_compose_body,
    is_compose_expression,
    is_rsa_blob,
    sanitize_log_message,
    validate_fallback_entries,
)
from ..secret_store import (
    _PROFILE_REF_BODY_RE,
    generate_node_unique_id,
    is_enc_v2_blob,
    validate_client_aad_pair,
    validate_locked_vault_write_post_cas,
)
from .base import BaseService
from .exceptions import (
    AADOwnerMismatchError,
    InvalidConfigurationError,
    KeybagLockedError,
    NodeAlreadyExistsError,
    NodeNotFoundError,
    ReservedNameError,
)

_ALLOWED_FORMAT_LOWER: frozenset[str] = frozenset({
    "name",
    "location",
    "id",
    "folder",
    "subfolder",
    "host",
    "port",
    "protocol",
    "user",
    "jumphost",
    "os",
})
_ALLOWED_FORMAT_FIELDS: frozenset[str] = _ALLOWED_FORMAT_LOWER | frozenset(
    k.upper() for k in _ALLOWED_FORMAT_LOWER
)
_SAFE_FORMAT_SPEC_RE = re.compile(r"^[<>^]?[0-9]{0,3}$", re.ASCII)


def validate_safe_format_str(format_str: str) -> None:
    """Validate format_str strictly against _ALLOWED_FORMAT_FIELDS before evaluating."""
    allowed_msg = ", ".join(sorted(_ALLOWED_FORMAT_LOWER))
    if not isinstance(format_str, str) or len(format_str) > 256:
        raise InvalidConfigurationError(
            f"Invalid format_str (max 256 chars). Allowed fields: {allowed_msg}"
        )

    try:
        parsed = list(string.Formatter().parse(format_str))
    except ValueError:
        raise InvalidConfigurationError(
            f"Malformed format_str syntax. Allowed fields: {allowed_msg}"
        ) from None

    for _, field_name, format_spec, conversion in parsed:
        if field_name is None:
            continue
        if conversion is not None:
            raise InvalidConfigurationError(
                f"Format conversions (!{conversion}) are disallowed. Allowed fields: {allowed_msg}"
            )
        if (
            field_name == ""
            or "." in field_name
            or "[" in field_name
            or "]" in field_name
            or field_name not in _ALLOWED_FORMAT_FIELDS
        ):
            raise InvalidConfigurationError(
                f"Disallowed format field '{field_name}'. Allowed fields: {allowed_msg}"
            )
        if format_spec:
            if "{" in format_spec or "}" in format_spec or not _SAFE_FORMAT_SPEC_RE.fullmatch(
                format_spec
            ):
                raise InvalidConfigurationError(
                    f"Disallowed format specification '{format_spec}'. Allowed fields: {allowed_msg}"
                )
            width_digits = format_spec.lstrip("<>^")
            if width_digits and int(width_digits) > 256:
                raise InvalidConfigurationError(
                    f"Format width '{width_digits}' exceeds maximum 256. Allowed fields: {allowed_msg}"
                )


def _scrub_public_field(val: Any) -> str:
    """Convert public metadata value to a sanitized single-line string, redacting leaked secrets."""
    if val is None:
        return ""
    s = str(val)[:1024]
    s = s.replace("\t", " ").replace("\r", " ").replace("\n", " ")
    if (
        is_enc_v2_blob(s)
        or is_compose_expression(s)
        or is_rsa_blob(s)
        or s.startswith("ENC:")
    ):
        return "[REDACTED]"
    return sanitize_log_message(s)[:1024]


def format_host_port_display(host: str, port: str) -> str:
    """Format host and port for display (IPv6-safe; '-' when host is empty)."""
    h = str(host or "").strip()
    p = str(port or "").strip()
    if not h:
        return "-"
    if not p:
        return h
    if ":" in h and not (h.startswith("[") and h.endswith("]")):
        return f"[{h}]:{p}"
    return f"{h}:{p}"


def _supports_transactional_update(cfg):
    return (
        cfg is not None
        and not hasattr(cfg, "assert_called")
        and callable(getattr(cfg, "transactional_update", None))
    )


def _resolve_tags_profile_chain(
    raw_tags: str,
    profiles: dict[str, Any],
) -> Any:
    """Resolve @profile references on tags up to MAX_PROFILE_DEPTH, failing closed on missing refs."""
    from ..auth_utils import MAX_PROFILE_DEPTH

    cur: Any = raw_tags
    visited: set[str] = set()
    depth = 0
    while isinstance(cur, str) and cur.startswith("@"):
        if depth >= MAX_PROFILE_DEPTH:
            raise InvalidConfigurationError(
                f"Circular or overly deep profile reference involving '{cur[1:]}'."
            )
        pname = cur[1:]
        if not pname or pname in visited:
            raise InvalidConfigurationError(
                f"Circular or invalid tags profile reference '{cur}'."
            )
        visited.add(pname)
        if pname not in profiles or not isinstance(profiles[pname], dict):
            raise InvalidConfigurationError(
                f"Referenced tags profile '{cur}' not found."
            )
        cur = profiles[pname].get("tags", "")
        depth += 1
    return cur


def _merge_cloned_tags(
    source_tags: Any,
    override_tags: Any,
    profiles: dict[str, Any] | None,
    *,
    copy_secrets: bool,
) -> Any:
    """Merge cloned node tags while preserving @profile refs and legacy scalars unless flattening is required."""
    prof_map = profiles if isinstance(profiles, dict) else {}
    has_override = override_tags not in ("", None)

    if has_override:
        if isinstance(override_tags, dict):
            if source_tags in ("", None):
                base_dict: dict[str, Any] = {}
            elif isinstance(source_tags, dict):
                base_dict = deepcopy(source_tags)
            elif isinstance(source_tags, str) and source_tags.startswith("@"):
                resolved_src = _resolve_tags_profile_chain(source_tags, prof_map)
                if resolved_src in ("", None):
                    base_dict = {}
                elif isinstance(resolved_src, dict):
                    base_dict = deepcopy(resolved_src)
                else:
                    raise InvalidConfigurationError(
                        "Cannot merge dict tags override onto non-dict profile tags."
                    )
            else:
                raise InvalidConfigurationError(
                    "Cannot merge dict tags override onto non-dict scalar source tags."
                )

            if not copy_secrets:
                base_dict.pop("fallback", None)
                base_dict.pop("_fallback", None)
            base_dict.update(deepcopy(override_tags))
            return base_dict

        if isinstance(override_tags, str) and override_tags.startswith("@"):
            resolved_ovr = _resolve_tags_profile_chain(override_tags, prof_map)
            if (
                not copy_secrets
                and isinstance(resolved_ovr, dict)
                and ("fallback" in resolved_ovr or "_fallback" in resolved_ovr)
            ):
                stripped_ovr = deepcopy(resolved_ovr)
                stripped_ovr.pop("fallback", None)
                stripped_ovr.pop("_fallback", None)
                return stripped_ovr
            return override_tags

        return deepcopy(override_tags)

    if source_tags in ("", None):
        return deepcopy(source_tags)

    if isinstance(source_tags, dict):
        out = deepcopy(source_tags)
        if not copy_secrets:
            out.pop("fallback", None)
            out.pop("_fallback", None)
        return out

    if isinstance(source_tags, str) and source_tags.startswith("@"):
        resolved_src = _resolve_tags_profile_chain(source_tags, prof_map)
        if (
            not copy_secrets
            and isinstance(resolved_src, dict)
            and ("fallback" in resolved_src or "_fallback" in resolved_src)
        ):
            stripped = deepcopy(resolved_src)
            stripped.pop("fallback", None)
            stripped.pop("_fallback", None)
            return stripped
        return source_tags

    return deepcopy(source_tags)


class NodeService(BaseService):
    _CONNECTION_FIELDS: ClassVar[frozenset[str]] = frozenset({
        "id",
        "host",
        "folder",
        "subfolder",
        "options",
        "logs",
        "password",
        "port",
        "protocol",
        "user",
        "tags",
        "jumphost",
        "fallback",
        "type",
        "unique_id",
    })

    def __init__(self, config=None, enforce_context: bool = True):
        super().__init__(config)
        self.enforce_context = bool(enforce_context)
        self._assigned_crypto_uid: str = ""

    @staticmethod
    def _is_v2_active(cfg) -> bool:
        if cfg is None or _is_mock_obj(cfg):
            return False
        fn = getattr(cfg, "_is_v2_security_active", None)
        if callable(fn) and not _is_mock_obj(fn):
            res = fn()
            if isinstance(res, bool):
                return res
        return False

    def _assign_and_enforce_v2_new_node(
        self,
        cfg,
        payload: dict[str, Any],
        *,
        existing_entry: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        payload.pop("_deferred_secrets", None)
        if not self._is_v2_active(cfg):
            return {k: v for k, v in payload.items() if k in self._CONNECTION_FIELDS}

        if existing_entry is not None and isinstance(existing_entry.get("unique_id"), str) and existing_entry["unique_id"]:
            uid = existing_entry["unique_id"]
            supplied = payload.get("unique_id")
            if isinstance(supplied, str) and supplied and supplied != uid:
                raise AADOwnerMismatchError(
                    f"Cannot change existing node unique_id from {uid!r} to {supplied!r}"
                )
        else:
            supplied = payload.get("unique_id")
            if isinstance(supplied, str) and supplied:
                validate_client_aad_pair(f"node:{supplied}", "node.password")
                if callable(getattr(cfg, "_get_coherent_uid_index_unlocked", None)):
                    idx = cfg._get_coherent_uid_index_unlocked()
                    coord = (payload.get("folder", ""), payload.get("subfolder", ""), payload["id"])
                    owner = idx.get(supplied)
                    if owner is not None and owner != coord:
                        raise AADOwnerMismatchError(
                            f"Node unique_id {supplied!r} is already owned by {owner}"
                        )
                uid = supplied
            else:
                uid = generate_node_unique_id()

        payload["unique_id"] = uid
        self._assigned_crypto_uid = uid
        sealed = validate_locked_vault_write_post_cas(
            cfg,
            payload,
            owner_scope=f"node:{uid}",
            existing_entry=existing_entry,
        )
        return {k: v for k, v in sealed.items() if k in self._CONNECTION_FIELDS}

    @staticmethod
    def _rekey_cloned_entry_for_new_uid(
        cfg,
        cloned: dict[str, Any],
        *,
        src_uid: str,
        new_uid: str,
    ) -> dict[str, Any]:
        """If vault is unlocked, decrypt node-bound tokens under src_uid and re-seal under new_uid."""
        store = getattr(cfg, "secret_store", None)
        if store is None or not src_uid:
            return cloned
        try:
            unlocked = store.ensure_unlocked(interactive=False)
        except KeybagLockedError:
            return cloned
        if not unlocked:
            return cloned

        src_scope = f"node:{src_uid}"
        new_scope = f"node:{new_uid}"
        out = deepcopy(cloned)

        def _is_pref(val: Any) -> bool:
            return (
                isinstance(val, str)
                and not is_compose_expression(val)
                and val.startswith("@")
                and not val.startswith("@@")
                and bool(_PROFILE_REF_BODY_RE.fullmatch(val[1:]))
            )

        def _rekey_scalar(val: Any, ftype: str) -> Any:
            if not isinstance(val, str) or val == "" or _is_pref(val):
                return val
            if is_compose_expression(val):
                tokens = _tokenize_compose_body(val[len("compose:"):])
                rebuilt: list[str] = []
                for tok_type, tok_val in tokens:
                    if tok_type in ("escaped_lit", "profile_ref"):
                        rebuilt.append("@" + tok_val)
                    elif tok_type in ("bare_lit", "quoted_lit") and is_enc_v2_blob(tok_val):
                        pt = store.decrypt(tok_val, owner_scope=src_scope, field_type="compose")
                        rebuilt.append(store.encrypt(pt, owner_scope=new_scope, field_type="compose"))
                    elif tok_type == "quoted_lit":
                        escaped = tok_val.replace("\\", "\\\\").replace('"', '\\"')
                        rebuilt.append(f'"{escaped}"')
                    else:
                        rebuilt.append(tok_val)
                return "compose:" + " + ".join(rebuilt)
            if is_enc_v2_blob(val):
                pt = store.decrypt(val, owner_scope=src_scope, field_type=ftype)
                return store.encrypt(pt, owner_scope=new_scope, field_type=ftype)
            return val

        pw = out.get("password")
        if isinstance(pw, list):
            out["password"] = [_rekey_scalar(it, "node.password") for it in pw]
        elif pw not in (None, ""):
            out["password"] = _rekey_scalar(pw, "node.password")

        def _rekey_fb(raw_fb: Any) -> Any:
            if raw_fb in (None, "", []):
                return raw_fb
            if isinstance(raw_fb, str):
                st = raw_fb.strip()
                if not st or _is_pref(st) or (
                    st.startswith("@") and not st.startswith("@@") and "," in st and all(_is_pref(x.strip()) for x in st.split(","))
                ):
                    return raw_fb
                if is_compose_expression(st) or not st.startswith(("[", "{")):
                    return _rekey_scalar(st, "node.fallback")
            entries = validate_fallback_entries(raw_fb)
            rebuilt_fb: list[Any] = []
            for item in entries:
                if isinstance(item, str):
                    rebuilt_fb.append(_rekey_scalar(item, "node.fallback"))
                elif isinstance(item, dict):
                    cp = deepcopy(item)
                    fpw = cp.get("password")
                    if isinstance(fpw, list):
                        cp["password"] = [_rekey_scalar(p, "node.fallback") for p in fpw]
                    elif fpw not in (None, ""):
                        cp["password"] = _rekey_scalar(fpw, "node.fallback")
                    rebuilt_fb.append(cp)
            return rebuilt_fb

        if "fallback" in out and out["fallback"] not in (None, "", []):
            out["fallback"] = _rekey_fb(out["fallback"])
        if isinstance(out.get("tags"), dict):
            for fk in ("fallback", "_fallback"):
                if fk in out["tags"] and out["tags"][fk] not in (None, "", []):
                    out["tags"][fk] = _rekey_fb(out["tags"][fk])
        return out

    def _get_context_service(self, cfg=None):
        target_cfg = cfg or self.config
        if (
            not getattr(self, "enforce_context", True)
            or not getattr(target_cfg, "_enforce_context", True)
            or (len(sys.argv) > 1 and sys.argv[1] == "api")
            or not isinstance(getattr(target_cfg, "config", None), dict)
        ):
            return None
        from .context_service import ContextService

        return ContextService(target_cfg)

    def _get_raw_folders(self, cfg=None) -> list[str]:
        target_cfg = cfg or self.config
        if target_cfg is None:
            return []
        if (
            not hasattr(target_cfg, "assert_called")
            and callable(getattr(target_cfg, "_getallfolders_unlocked", None))
            and hasattr(target_cfg, "_mutation_lock")
        ):
            with target_cfg._mutation_lock:
                return target_cfg._getallfolders_unlocked()
        return target_cfg._getallfolders()

    def _get_raw_nodes(self, cfg=None) -> list[str]:
        target_cfg = cfg or self.config
        if target_cfg is None:
            return []
        if (
            not hasattr(target_cfg, "assert_called")
            and callable(getattr(target_cfg, "_getallnodes_unlocked", None))
            and hasattr(target_cfg, "_mutation_lock")
        ):
            with target_cfg._mutation_lock:
                return target_cfg._getallnodes_unlocked()
        return target_cfg._getallnodes()

    def _derive_parent_folder(self, cfg, unique_id: str, is_folder: bool) -> str | None:
        explode_fn = (
            cfg._explode_unique_unlocked
            if (
                not hasattr(cfg, "assert_called")
                and callable(getattr(cfg, "_explode_unique_unlocked", None))
            )
            else cfg._explode_unique
        )
        uniques = explode_fn(unique_id)
        if is_folder:
            if (
                not isinstance(unique_id, str)
                or not unique_id.startswith("@")
                or not isinstance(uniques, dict)
                or "folder" not in uniques
            ):
                raise InvalidConfigurationError(f"Invalid folder name '{unique_id}'.")
            if "subfolder" in uniques:
                return f"@{uniques['folder']}"
            return None
        if (
            not isinstance(unique_id, str)
            or unique_id.startswith("@")
            or not isinstance(uniques, dict)
            or not uniques.get("id")
        ):
            raise InvalidConfigurationError(f"Invalid node name '{unique_id}'.")
        if "subfolder" in uniques and "folder" in uniques:
            return f"@{uniques['subfolder']}@{uniques['folder']}"
        if "folder" in uniques:
            return f"@{uniques['folder']}"
        return None

    def _folder_exists(self, parent_folder: str, raw_folders: list[str], cfg=None) -> bool:
        target_cfg = cfg or self.config
        cfg_dict = getattr(target_cfg, "config", None)
        case = cfg_dict.get("case", False) if isinstance(cfg_dict, dict) else False
        if case:
            return parent_folder in raw_folders
        return parent_folder.lower() in {f.lower() for f in raw_folders}

    def _id_exists(self, target_id: str, raw_items: list[str], cfg=None) -> bool:
        target_cfg = cfg or self.config
        cfg_dict = getattr(target_cfg, "config", None)
        case = cfg_dict.get("case", False) if isinstance(cfg_dict, dict) else False
        if case:
            return target_id in raw_items
        tl = str(target_id).lower()
        return any(str(item).lower() == tl for item in raw_items)

    def _resolve_target_container(
        self, cfg, folder: str, subfolder: str = ""
    ) -> tuple[str, str]:
        """Resolve actual folder/subfolder keys in cfg.connections respecting `case` setting."""
        if not folder:
            return "", ""
        conns = getattr(cfg, "connections", None)
        if not isinstance(conns, dict):
            if hasattr(cfg, "assert_called"):
                return folder, subfolder
            raise InvalidConfigurationError("Connections container must be a dict.")

        cfg_dict = getattr(cfg, "config", None)
        case_sens = bool(cfg_dict.get("case", False)) if isinstance(cfg_dict, dict) else False
        parent_label = f"@{subfolder}@{folder}" if subfolder else f"@{folder}"

        actual_folder: str | None = None
        if case_sens:
            f_entry = conns.get(folder)
            if isinstance(f_entry, dict) and f_entry.get("type") == "folder":
                actual_folder = folder
        else:
            folder_low = folder.lower()
            for fk, fv in conns.items():
                if (
                    fk != "type"
                    and isinstance(fv, dict)
                    and fv.get("type") == "folder"
                    and str(fk).lower() == folder_low
                ):
                    actual_folder = str(fk)
                    break

        if actual_folder is None:
            raise NodeNotFoundError(f"Folder '{parent_label}' not found.")

        if not subfolder:
            return actual_folder, ""

        folder_dict = conns[actual_folder]
        actual_subfolder: str | None = None
        if case_sens:
            s_entry = folder_dict.get(subfolder)
            if isinstance(s_entry, dict) and s_entry.get("type") == "subfolder":
                actual_subfolder = subfolder
        else:
            sub_low = subfolder.lower()
            for sk, sv in folder_dict.items():
                if (
                    sk != "type"
                    and isinstance(sv, dict)
                    and sv.get("type") == "subfolder"
                    and str(sk).lower() == sub_low
                ):
                    actual_subfolder = str(sk)
                    break

        if actual_subfolder is None:
            raise NodeNotFoundError(f"Folder '{parent_label}' not found.")

        return actual_folder, actual_subfolder

    def _prepare_add_node_payload(
        self, cfg, unique_id: str, data: dict[str, Any]
    ) -> dict[str, Any]:
        """Derive structural placement from unique_id, reject conflicts, and verify parent container."""
        if not isinstance(data, dict):
            raise InvalidConfigurationError("Node data must be a dict.")
        explode_fn = (
            cfg._explode_unique_unlocked
            if (
                not hasattr(cfg, "assert_called")
                and callable(getattr(cfg, "_explode_unique_unlocked", None))
            )
            else cfg._explode_unique
        )
        uniques = explode_fn(unique_id)
        if (
            not isinstance(unique_id, str)
            or unique_id.startswith("@")
            or not isinstance(uniques, dict)
            or not uniques.get("id")
        ):
            raise InvalidConfigurationError(f"Invalid node name '{unique_id}'.")

        payload = deepcopy(data)
        for struct_key in ("id", "folder", "subfolder"):
            expected_val = uniques.get(struct_key, "")
            if (
                struct_key in payload
                and payload[struct_key] not in ("", None)
                and str(payload[struct_key]) != str(expected_val)
            ):
                raise InvalidConfigurationError(
                    f"Conflicting '{struct_key}' for target '{unique_id}'"
                )

        if "host" not in payload or payload["host"] is None:
            raise InvalidConfigurationError(
                f"Missing required 'host' field for node '{unique_id}'."
            )

        actual_folder, actual_subfolder = self._resolve_target_container(
            cfg, uniques.get("folder", ""), uniques.get("subfolder", "")
        )
        payload["id"] = uniques["id"]
        payload["folder"] = actual_folder
        payload["subfolder"] = actual_subfolder
        return payload

    def _ensure_in_active_context(
        self, unique_id: str, *, is_folder: bool = False, not_found_msg: str | None = None
    ) -> None:
        ctx_svc = self._get_context_service()
        if (
            ctx_svc is not None
            and not ctx_svc.is_default_all_context()
            and not ctx_svc.matches_active_context(unique_id)
        ):
            if not_found_msg is not None:
                raise NodeNotFoundError(not_found_msg)
            label = "Folder" if is_folder else "Node"
            raise NodeNotFoundError(f"{label} '{unique_id}' not found.")

    @staticmethod
    def _validate_node_payload(data):
        if not isinstance(data, dict):
            return
        from ..auth_utils import (
            SanitizedAuthError,
            is_compose_expression,
            validate_auth_budget_tags,
            validate_compose_syntax,
            validate_fallback_entries,
        )

        try:
            if "tags" in data and data["tags"] not in ("", None):
                validate_auth_budget_tags(data["tags"])
            if "fallback" in data and data["fallback"] not in (None, "", []):
                validate_fallback_entries(data["fallback"])
            pw = data.get("password")
            if is_compose_expression(pw):
                validate_compose_syntax(pw)
            elif isinstance(pw, (list, tuple)):
                for item in pw:
                    if is_compose_expression(item):
                        validate_compose_syntax(item)
        except (ValueError, TypeError, SanitizedAuthError) as exc:
            raise InvalidConfigurationError(str(exc)) from None


    def resolve_public_node_metadata(self, unique_id: str) -> dict[str, Any]:
        """Resolve public node metadata without reading, resolving, or decrypting secrets."""
        try:
            details = self.config.getitem(unique_id, extract=False)
        except (KeyError, TypeError):
            details = None
        if not details:
            raise NodeNotFoundError(f"Node '{unique_id}' not found.")

        from .profile_service import ProfileService

        profile_service = ProfileService(self.config)
        resolved = profile_service.resolve_node_metadata(details)
        raw_tags = resolved.get("tags")
        public_tags = raw_tags if isinstance(raw_tags, dict) else {}
        os_name = str(public_tags.get("os") or "unknown").lower()

        return {
            "host": resolved.get("host", ""),
            "port": resolved.get("port", ""),
            "protocol": resolved.get("protocol", "ssh") or "ssh",
            "user": resolved.get("user", ""),
            "jumphost": resolved.get("jumphost", ""),
            "tags": public_tags,
            "os": os_name,
        }

    def list_nodes(self, filter_str=None, format_str=None):
        """Return a list of nodes filtered by regex or tag match and formatted if needed."""
        if format_str:
            validate_safe_format_str(format_str)

        nodes = self.config._getallnodes()
        cfg_dict = getattr(self.config, "config", None)
        case_sensitive = bool(cfg_dict.get("case", False)) if isinstance(cfg_dict, dict) else False

        ctx_svc = self._get_context_service()
        if ctx_svc is not None and not ctx_svc.is_default_all_context():
            nodes = ctx_svc.filter_node_list(result=nodes)

        if filter_str:
            f_str = str(filter_str)
            f_strip = f_str.strip()
            if f_strip.lower().startswith("tag:"):
                expr = f_strip[4:]
                if not expr:
                    raise InvalidConfigurationError(
                        "Invalid tag filter 'tag:': expected 'tag:<key>' or 'tag:<key>=<value>'"
                    )
                raw_key, sep, raw_val = expr.partition("=")
                tag_key = raw_key.strip()
                from ..mcp_core.models import is_sensitive_key
                from ..mcp_core.policy import normalize_os_alias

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
                for n_id in nodes:
                    try:
                        public_meta = self.resolve_public_node_metadata(n_id)
                    except NodeNotFoundError:
                        continue
                    public_tags = public_meta.get("tags")
                    if not isinstance(public_tags, dict):
                        continue
                    key_found = False
                    found_val = None
                    if case_sensitive:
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
                    elif case_sensitive:
                        if val_str == raw_val:
                            matched_nodes.append(n_id)
                    elif val_str.lower() == raw_val.lower():
                        matched_nodes.append(n_id)
                nodes = matched_nodes
            else:
                flags = re.IGNORECASE if not case_sensitive else 0
                try:
                    pat = re.compile(f_str, flags)
                except re.error as exc:
                    raise InvalidConfigurationError(f"Invalid filter regex: {exc}") from None
                nodes = [n for n in nodes if pat.search(n)]

        if not format_str:
            return nodes

        formatted_nodes = []
        for n_id in nodes:
            try:
                public_meta = self.resolve_public_node_metadata(n_id)
            except NodeNotFoundError:
                continue

            name = n_id.split("@")[0]
            location = n_id.partition("@")[2] or "root"

            safe_context: dict[str, str] = {k: "" for k in _ALLOWED_FORMAT_LOWER}
            for key in ("host", "port", "protocol", "user", "jumphost"):
                safe_context[key] = _scrub_public_field(public_meta.get(key, ""))
            if not safe_context["protocol"]:
                safe_context["protocol"] = "ssh"

            safe_context["name"] = name.replace("\t", " ").replace("\r", " ").replace("\n", " ")[:1024]
            safe_context["location"] = location.replace("\t", " ").replace("\r", " ").replace("\n", " ")[:1024]
            safe_context["os"] = _scrub_public_field(public_meta.get("os") or "unknown") or "unknown"

            uniques = self.config._explode_unique(n_id)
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
                formatted_nodes.append(format_str.format_map(safe_context))
            except (KeyError, IndexError, ValueError):
                formatted_nodes.append(n_id)
        return formatted_nodes

    def list_nodes_wide(self, filter_str: str | None = None) -> list[dict[str, str]]:
        """Return extended sanitized public node metadata dicts without unlocking secrets."""
        matched_ids = self.list_nodes(filter_str=filter_str)
        rows: list[dict[str, str]] = []
        for n_id in matched_ids:
            try:
                public_meta = self.resolve_public_node_metadata(n_id)
            except NodeNotFoundError:
                continue
            host_s = _scrub_public_field(public_meta.get("host", ""))
            port_s = _scrub_public_field(public_meta.get("port", ""))
            proto_s = _scrub_public_field(public_meta.get("protocol", "ssh") or "ssh") or "ssh"
            user_s = _scrub_public_field(public_meta.get("user", ""))
            os_s = _scrub_public_field(public_meta.get("os", "unknown") or "unknown") or "unknown"
            jh_s = _scrub_public_field(public_meta.get("jumphost", ""))
            rows.append({
                "node": n_id,
                "host": host_s,
                "port": port_s,
                "host_port": format_host_port_display(host_s, port_s),
                "protocol": proto_s,
                "user": user_s,
                "os": os_s,
                "jumphost": jh_s,
            })
        return rows

    def list_folders(self, filter_str=None):
        """Return all unique folders, optionally filtered by regex."""
        folders = self.config._getallfolders()
        cfg_dict = getattr(self.config, "config", None)
        case_sensitive = bool(cfg_dict.get("case", False)) if isinstance(cfg_dict, dict) else False

        if filter_str:
            if filter_str.startswith("@"):
                if not case_sensitive:
                    folders = [f for f in folders if f.lower() == filter_str.lower()]
                else:
                    folders = [f for f in folders if f == filter_str]
            else:
                flags = re.IGNORECASE if not case_sensitive else 0
                try:
                    pat = re.compile(filter_str, flags)
                except re.error as exc:
                    raise InvalidConfigurationError(f"Invalid filter regex: {exc}") from None
                folders = [f for f in folders if pat.search(f)]
        ctx_svc = self._get_context_service()
        if ctx_svc is not None and not ctx_svc.is_default_all_context():
            folders = ctx_svc.filter_node_list(result=folders)
        return folders

    def get_node_details(self, unique_id):
        """Return full configuration dictionary for a specific node."""
        self._ensure_in_active_context(unique_id, is_folder=False)
        try:
            details = self.config.getitem(unique_id)
            if not details:
                raise NodeNotFoundError(f"Node '{unique_id}' not found.")
            return details
        except (KeyError, TypeError):
            raise NodeNotFoundError(f"Node '{unique_id}' not found.") from None

    def explode_unique(self, unique_id):
        """Explode a unique ID into a dictionary of its parts."""
        return self.config._explode_unique(unique_id)

    def generate_cache(self, nodes=None, folders=None, profiles=None):
        """Generate and update the internal nodes cache."""
        self.config._generate_nodes_cache(nodes=nodes, folders=folders, profiles=profiles)

    def validate_parent_folder(self, unique_id, is_folder=False):
        """Check if unique_id is in active context and its parent folder exists."""
        parent_folder = self._derive_parent_folder(self.config, unique_id, is_folder=is_folder)
        ctx_svc = self._get_context_service()
        if ctx_svc is not None:
            ctx_svc.validate_in_active_context(unique_id, is_folder=is_folder)
        if parent_folder is not None and not self._folder_exists(
            parent_folder, self._get_raw_folders(), self.config
        ):
            raise NodeNotFoundError(f"Folder '{parent_folder}' not found.")

    def add_node(
        self,
        unique_id,
        data,
        is_folder=False,
        *,
        expected_fingerprint=None,
        _run_post_hooks=True,
    ):
        """Logic for adding a new node or folder to configuration."""
        if not is_folder:
            self._validate_node_name(unique_id)
            self._validate_node_payload(data)
        self.validate_parent_folder(unique_id, is_folder=is_folder)

        if _supports_transactional_update(self.config):
            def _mut(cfg):
                all_nodes = cfg._getallnodes_unlocked()
                all_folders = cfg._getallfolders_unlocked()
                parent_folder = self._derive_parent_folder(cfg, unique_id, is_folder=is_folder)
                ctx_svc = self._get_context_service(cfg)
                if ctx_svc is not None:
                    ctx_svc.validate_in_active_context(unique_id, is_folder=is_folder)
                if parent_folder is not None and not self._folder_exists(
                    parent_folder, all_folders, cfg
                ):
                    raise NodeNotFoundError(f"Folder '{parent_folder}' not found.")
                if is_folder:
                    if self._id_exists(unique_id, all_folders, cfg):
                        raise NodeAlreadyExistsError(f"Folder '{unique_id}' already exists.")
                    uniques = cfg._explode_unique_unlocked(unique_id)
                    if not uniques:
                        raise InvalidConfigurationError(f"Invalid folder name '{unique_id}'.")
                    if "subfolder" in uniques:
                        actual_folder, _ = self._resolve_target_container(
                            cfg, uniques["folder"]
                        )
                        uniques = {**uniques, "folder": actual_folder}
                    cfg._folder_add_unlocked(**uniques)
                else:
                    if self._id_exists(unique_id, all_nodes, cfg):
                        raise NodeAlreadyExistsError(f"Node '{unique_id}' already exists.")
                    payload = self._prepare_add_node_payload(cfg, unique_id, data)
                    payload = self._assign_and_enforce_v2_new_node(cfg, payload, existing_entry=None)
                    cfg._connections_add_unlocked(**payload)

            self.config.transactional_update(
                _mut,
                expected_fingerprint=expected_fingerprint,
                _run_post_hooks=_run_post_hooks,
            )
            return

        all_nodes = self.config._getallnodes()
        all_folders = self.config._getallfolders()

        if is_folder:
            if self._id_exists(unique_id, all_folders, self.config):
                raise NodeAlreadyExistsError(f"Folder '{unique_id}' already exists.")
            uniques = self.config._explode_unique(unique_id)
            if not uniques:
                raise InvalidConfigurationError(f"Invalid folder name '{unique_id}'.")

            if "subfolder" in uniques:
                self.validate_parent_folder(unique_id, is_folder=True)
                actual_folder, _ = self._resolve_target_container(
                    self.config, uniques["folder"]
                )
                uniques = {**uniques, "folder": actual_folder}

            self.config._folder_add(**uniques)
            self.config._saveconfig(self.config.file)
        else:
            if self._id_exists(unique_id, all_nodes, self.config):
                raise NodeAlreadyExistsError(f"Node '{unique_id}' already exists.")

            self.validate_parent_folder(unique_id)

            payload = self._prepare_add_node_payload(self.config, unique_id, data)
            payload = self._assign_and_enforce_v2_new_node(self.config, payload, existing_entry=None)

            self.config._connections_add(**payload)
            self.config._saveconfig(self.config.file)

    def _build_update_payload(self, unique_id, data, existing, uniques):
        clean_data = deepcopy(data) if isinstance(data, dict) else {}
        clean_data.pop("_deferred_secrets", None)
        if isinstance(existing, dict):
            existing_uid = existing.get("unique_id")
            if (
                isinstance(existing_uid, str)
                and existing_uid
                and isinstance(clean_data.get("unique_id"), str)
                and clean_data["unique_id"]
                and clean_data["unique_id"] != existing_uid
            ):
                raise AADOwnerMismatchError(
                    f"Cannot overwrite existing node unique_id {existing_uid!r} with {clean_data['unique_id']!r}"
                )
            merged = deepcopy(existing)
            if isinstance(uniques, dict):
                merged.update({k: v for k, v in uniques.items() if v})
            merged.update(clean_data)
            filtered = {k: v for k, v in merged.items() if k in self._CONNECTION_FIELDS}
        else:
            filtered = clean_data
            if "id" not in filtered and isinstance(uniques, dict) and "id" in uniques:
                filtered["id"] = uniques["id"]
        self._validate_node_payload(filtered)
        return filtered

    def update_node(
        self,
        unique_id,
        data,
        save=True,
        *,
        expected_fingerprint=None,
        _run_post_hooks=True,
    ):
        """Explicitly update an existing node."""
        self._ensure_in_active_context(unique_id, is_folder=False)
        if _supports_transactional_update(self.config) and save:
            def _mut(cfg):
                all_nodes = cfg._getallnodes_unlocked()
                if unique_id not in all_nodes:
                    raise NodeNotFoundError(f"Node '{unique_id}' not found.")
                uniques = cfg._explode_unique_unlocked(unique_id)
                existing = cfg.getitem_unlocked(unique_id, extract=False)
                payload = self._build_update_payload(unique_id, data, existing, uniques)
                payload = self._assign_and_enforce_v2_new_node(cfg, payload, existing_entry=existing)
                cfg._connections_add_unlocked(**payload)

            self.config.transactional_update(
                _mut,
                expected_fingerprint=expected_fingerprint,
                _run_post_hooks=_run_post_hooks,
            )
            return

        all_nodes = self.config._getallnodes()
        if unique_id not in all_nodes:
            raise NodeNotFoundError(f"Node '{unique_id}' not found.")

        uniques = self.config._explode_unique(unique_id)
        existing = self.config.getitem(unique_id, extract=False)
        payload = self._build_update_payload(unique_id, data, existing, uniques)
        payload = self._assign_and_enforce_v2_new_node(self.config, payload, existing_entry=existing)
        self.config._connections_add(**payload)
        if save:
            self.config._saveconfig(self.config.file)

    def delete_node(
        self,
        unique_id,
        is_folder=False,
        save=True,
        *,
        expected_fingerprint=None,
        _run_post_hooks=True,
    ):
        """Logic for deleting a node or folder."""
        self._ensure_in_active_context(unique_id, is_folder=is_folder)
        if _supports_transactional_update(self.config) and save:
            def _mut(cfg):
                uniques = cfg._explode_unique_unlocked(unique_id)
                if not uniques:
                    label = "Folder" if is_folder else "Node"
                    raise NodeNotFoundError(f"{label} '{unique_id}' not found or invalid.")
                if is_folder:
                    if unique_id not in cfg._getallfolders_unlocked():
                        raise NodeNotFoundError(f"Folder '{unique_id}' not found.")
                    try:
                        cfg._folder_del_unlocked(**uniques)
                    except KeyError:
                        raise NodeNotFoundError(f"Folder '{unique_id}' not found.") from None
                else:
                    if unique_id not in cfg._getallnodes_unlocked():
                        raise NodeNotFoundError(f"Node '{unique_id}' not found.")
                    try:
                        cfg._connections_del_unlocked(**uniques)
                    except KeyError:
                        raise NodeNotFoundError(f"Node '{unique_id}' not found.") from None

            self.config.transactional_update(
                _mut,
                expected_fingerprint=expected_fingerprint,
                _run_post_hooks=_run_post_hooks,
            )
            return

        if is_folder:
            uniques = self.config._explode_unique(unique_id)
            if not uniques or unique_id not in self.config._getallfolders():
                raise NodeNotFoundError(f"Folder '{unique_id}' not found or invalid.")
            try:
                self.config._folder_del(**uniques)
            except KeyError:
                raise NodeNotFoundError(f"Folder '{unique_id}' not found.") from None
        else:
            uniques = self.config._explode_unique(unique_id)
            if not uniques or unique_id not in self.config._getallnodes():
                raise NodeNotFoundError(f"Node '{unique_id}' not found or invalid.")
            try:
                self.config._connections_del(**uniques)
            except KeyError:
                raise NodeNotFoundError(f"Node '{unique_id}' not found.") from None

        if save:
            self.config._saveconfig(self.config.file)

    def clone_node(
        self,
        source_id: str,
        new_unique_id: str,
        overrides: dict[str, Any] | None = None,
        *,
        copy_secrets: bool = True,
        expected_fingerprint=None,
        _run_post_hooks: bool = True,
    ) -> dict[str, Any]:
        """Clone an existing node without decrypting RSA secrets (secret-blind)."""
        from ..mcp_core.policy import extract_secret_profile_refs, has_stored_secrets

        self._ensure_in_active_context(
            source_id, is_folder=False, not_found_msg=f"Source node '{source_id}' not found."
        )
        self._validate_node_name(new_unique_id)
        self.validate_parent_folder(new_unique_id, is_folder=False)
        clean_overrides = deepcopy(overrides) if isinstance(overrides, dict) else {}
        if clean_overrides:
            self._validate_node_payload(clean_overrides)

        def _apply_clone(cfg, source_raw: dict[str, Any], new_uniques: dict[str, Any]) -> tuple[dict[str, Any], dict[str, bool]]:
            profiles_map = getattr(cfg, "profiles", None)
            profiles = profiles_map if isinstance(profiles_map, dict) else {}
            had_secrets = has_stored_secrets(source_raw, profiles)
            cloned = deepcopy(source_raw)
            if copy_secrets:
                secrets_copied = had_secrets
                secrets_stripped = False
            else:
                cloned["password"] = ""
                cloned["fallback"] = ""
                if isinstance(cloned.get("tags"), dict):
                    cloned["tags"].pop("fallback", None)
                    cloned["tags"].pop("_fallback", None)
                user_val = cloned.get("user", "")
                if user_val and extract_secret_profile_refs({"user": user_val}, profiles):
                    cloned["user"] = ""
                secrets_copied = False
                secrets_stripped = had_secrets

            for field_key in ("host", "port", "protocol", "jumphost", "options", "logs"):
                if field_key in clean_overrides and clean_overrides[field_key] not in ("", None):
                    cloned[field_key] = deepcopy(clean_overrides[field_key])

            override_tags = clean_overrides.get("tags") if "tags" in clean_overrides else None
            orig_tags = source_raw.get("tags")
            if "tags" in source_raw or override_tags not in ("", None):
                merged_tags = _merge_cloned_tags(
                    orig_tags,
                    override_tags,
                    profiles,
                    copy_secrets=bool(copy_secrets),
                )
                cloned["tags"] = merged_tags
                if (
                    not copy_secrets
                    and isinstance(orig_tags, str)
                    and orig_tags.startswith("@")
                    and isinstance(merged_tags, dict)
                ):
                    secrets_stripped = True

            cloned["folder"] = new_uniques.get("folder", "")
            cloned["subfolder"] = new_uniques.get("subfolder", "")
            cloned["id"] = new_uniques["id"]
            cloned["type"] = "connection"
            if self._is_v2_active(cfg):
                src_uid = str(source_raw.get("unique_id") or "")
                new_uid = generate_node_unique_id()
                while src_uid and new_uid == src_uid:
                    new_uid = generate_node_unique_id()
                cloned["unique_id"] = new_uid
                self._assigned_crypto_uid = new_uid
                if copy_secrets and src_uid:
                    cloned = self._rekey_cloned_entry_for_new_uid(
                        cfg,
                        cloned,
                        src_uid=src_uid,
                        new_uid=new_uid,
                    )
                filtered = {k: v for k, v in cloned.items() if k in self._CONNECTION_FIELDS}
                filtered = validate_locked_vault_write_post_cas(
                    cfg,
                    filtered,
                    owner_scope=f"node:{new_uid}",
                    existing_entry=None,
                )
            else:
                cloned.pop("unique_id", None)
                filtered = {k: v for k, v in cloned.items() if k in self._CONNECTION_FIELDS}
            self._validate_node_payload(filtered)
            return filtered, {
                "secrets_copied": bool(secrets_copied),
                "secrets_stripped": bool(secrets_stripped),
            }

        if _supports_transactional_update(self.config):
            def _mut(cfg):
                ctx_svc = self._get_context_service(cfg)
                if (
                    ctx_svc is not None
                    and not ctx_svc.is_default_all_context()
                    and not ctx_svc.matches_active_context(source_id)
                ):
                    raise NodeNotFoundError(f"Source node '{source_id}' not found.")
                parent_folder = self._derive_parent_folder(cfg, new_unique_id, is_folder=False)
                if ctx_svc is not None:
                    ctx_svc.validate_in_active_context(new_unique_id, is_folder=False)
                if parent_folder is not None and not self._folder_exists(
                    parent_folder, cfg._getallfolders_unlocked(), cfg
                ):
                    raise NodeNotFoundError(f"Folder '{parent_folder}' not found.")
                if source_id not in cfg._getallnodes_unlocked():
                    raise NodeNotFoundError(f"Source node '{source_id}' not found.")
                source_raw = cfg.getitem_unlocked(source_id, extract=False)
                if not isinstance(source_raw, dict):
                    raise NodeNotFoundError(f"Source node '{source_id}' not found.")
                if self._id_exists(new_unique_id, cfg._getallnodes_unlocked(), cfg):
                    raise NodeAlreadyExistsError(
                        f"Destination node '{new_unique_id}' already exists."
                    )
                new_uniques = cfg._explode_unique_unlocked(new_unique_id)
                if not new_uniques or not new_uniques.get("id"):
                    raise InvalidConfigurationError(
                        f"Invalid destination format '{new_unique_id}'."
                    )
                actual_folder, actual_subfolder = self._resolve_target_container(
                    cfg, new_uniques.get("folder", ""), new_uniques.get("subfolder", "")
                )
                resolved_uniques = {
                    "id": new_uniques["id"],
                    "folder": actual_folder,
                    "subfolder": actual_subfolder,
                }
                filtered, meta = _apply_clone(cfg, source_raw, resolved_uniques)
                cfg._connections_add_unlocked(**filtered)
                return meta

            return self.config.transactional_update(
                _mut,
                expected_fingerprint=expected_fingerprint,
                _run_post_hooks=_run_post_hooks,
            )

        if source_id not in self.config._getallnodes():
            raise NodeNotFoundError(f"Source node '{source_id}' not found.")
        source_raw = self.config.getitem(source_id, extract=False)
        if not isinstance(source_raw, dict):
            raise NodeNotFoundError(f"Source node '{source_id}' not found.")
        if self._id_exists(new_unique_id, self.config._getallnodes(), self.config):
            raise NodeAlreadyExistsError(f"Destination node '{new_unique_id}' already exists.")
        new_uniques = self.config._explode_unique(new_unique_id)
        if not new_uniques or not new_uniques.get("id"):
            raise InvalidConfigurationError(f"Invalid destination format '{new_unique_id}'.")
        actual_folder, actual_subfolder = self._resolve_target_container(
            self.config, new_uniques.get("folder", ""), new_uniques.get("subfolder", "")
        )
        resolved_uniques = {
            "id": new_uniques["id"],
            "folder": actual_folder,
            "subfolder": actual_subfolder,
        }
        filtered, meta = _apply_clone(self.config, source_raw, resolved_uniques)
        self.config._connections_add(**filtered)
        self.config._saveconfig(self.config.file)
        return meta

    def connect_node(self, unique_id, sftp=False, debug=False, logger=None, incognito: bool = False, hud: bool | None = None):
        """Interact with a node directly."""
        self._ensure_in_active_context(unique_id, is_folder=False)
        from connpy.core import node

        from ..auth_utils import resolve_fallback_entries
        from .profile_service import ProfileService

        node_data = self.config.getitem(unique_id, extract=False)
        if not node_data:
            raise NodeNotFoundError(f"Node '{unique_id}' not found.")

        profile_service = ProfileService(self.config)
        resolved_data = profile_service.resolve_node_data(node_data)

        node_params = inspect.signature(node.__init__).parameters
        if "fallback" not in node_params and "fallback" in resolved_data:
            raw_fb = resolved_data.pop("fallback", None)
            if raw_fb not in (None, "", []):
                resolved_fb = resolve_fallback_entries(raw_fb, self.config.profiles)
                if resolved_fb:
                    tags_val = resolved_data.get("tags", "")
                    if isinstance(tags_val, dict):
                        tags_copy = deepcopy(tags_val)
                        tags_copy["_fallback"] = resolved_fb
                        resolved_data["tags"] = tags_copy
                    elif tags_val in ("", None):
                        resolved_data["tags"] = {"_fallback": resolved_fb}
                    else:
                        resolved_data["tags"] = {"_raw": tags_val, "_fallback": resolved_fb}

        node_kwargs: dict[str, Any] = {"config": self.config}
        node_init_params = inspect.signature(getattr(node, "cls", node).__init__).parameters
        if "incognito" in node_init_params:
            node_kwargs["incognito"] = bool(incognito)
        n = node(unique_id, **resolved_data, **node_kwargs)
        if sftp:
            n.protocol = "sftp"

        interact_params = inspect.signature(n.interact).parameters
        interact_kwargs: dict[str, Any] = {"debug": debug, "logger": logger}
        if "incognito" in interact_params:
            interact_kwargs["incognito"] = bool(incognito)
        if type(hud) is bool and "hud" in interact_params:
            interact_kwargs["hud"] = hud
        n.interact(**interact_kwargs)

    def move_node(self, src_id, dst_id, copy=False, strip_secrets=False):
        """Move or copy a node (copy=True delegates to clone_node)."""
        if copy:
            return self.clone_node(src_id, dst_id, copy_secrets=(not strip_secrets))

        self._ensure_in_active_context(
            src_id, is_folder=False, not_found_msg=f"Source node '{src_id}' not found."
        )
        self._validate_node_name(dst_id)
        self.validate_parent_folder(dst_id, is_folder=False)

        if _supports_transactional_update(self.config):
            def _mut(cfg):
                ctx_svc = self._get_context_service(cfg)
                if (
                    ctx_svc is not None
                    and not ctx_svc.is_default_all_context()
                    and not ctx_svc.matches_active_context(src_id)
                ):
                    raise NodeNotFoundError(f"Source node '{src_id}' not found.")
                parent_folder = self._derive_parent_folder(cfg, dst_id, is_folder=False)
                if ctx_svc is not None:
                    ctx_svc.validate_in_active_context(dst_id, is_folder=False)
                if parent_folder is not None and not self._folder_exists(
                    parent_folder, cfg._getallfolders_unlocked(), cfg
                ):
                    raise NodeNotFoundError(f"Folder '{parent_folder}' not found.")
                try:
                    node_data = cfg.getitem_unlocked(src_id, extract=False)
                except (KeyError, TypeError):
                    node_data = None
                if not node_data:
                    raise NodeNotFoundError(f"Source node '{src_id}' not found.")
                if dst_id in cfg._getallnodes_unlocked():
                    raise NodeAlreadyExistsError(f"Destination node '{dst_id}' already exists.")
                new_uniques = cfg._explode_unique_unlocked(dst_id)
                if not new_uniques:
                    raise InvalidConfigurationError(f"Invalid destination format '{dst_id}'.")
                new_node_data = deepcopy(node_data)
                new_node_data.update(new_uniques)
                new_node_data["folder"] = new_uniques.get("folder", "")
                new_node_data["subfolder"] = new_uniques.get("subfolder", "")
                if self._is_v2_active(cfg):
                    uid = str(new_node_data.get("unique_id") or "")
                    if not uid:
                        uid = generate_node_unique_id()
                        new_node_data["unique_id"] = uid
                    new_node_data = validate_locked_vault_write_post_cas(
                        cfg,
                        new_node_data,
                        owner_scope=f"node:{uid}",
                        existing_entry=node_data,
                    )
                src_uniques = cfg._explode_unique_unlocked(src_id)
                cfg._connections_del_unlocked(**src_uniques)
                cfg._connections_add_unlocked(**new_node_data)

            self.config.transactional_update(_mut)
            return

        # Non-transactional fallback: single RAM-mutate + single _saveconfig with full rollback
        mut_lock = getattr(self.config, "_mutation_lock", None)
        use_lock = mut_lock is not None and not _is_mock_obj(self.config)

        def _non_tx_move():
            node_data = self.config.getitem(src_id, extract=False)
            if not node_data:
                raise NodeNotFoundError(f"Source node '{src_id}' not found.")

            if dst_id in self.config._getallnodes():
                raise NodeAlreadyExistsError(f"Destination node '{dst_id}' already exists.")

            new_uniques = self.config._explode_unique(dst_id)
            if not new_uniques:
                raise InvalidConfigurationError(f"Invalid destination format '{dst_id}'.")

            new_node_data = deepcopy(node_data)
            new_node_data.update(new_uniques)
            new_node_data["folder"] = new_uniques.get("folder", "")
            new_node_data["subfolder"] = new_uniques.get("subfolder", "")

            if self._is_v2_active(self.config):
                uid = str(new_node_data.get("unique_id") or "")
                if not uid:
                    uid = generate_node_unique_id()
                    new_node_data["unique_id"] = uid
                new_node_data = validate_locked_vault_write_post_cas(
                    self.config,
                    new_node_data,
                    owner_scope=f"node:{uid}",
                    existing_entry=node_data,
                )

            snap_connections = deepcopy(self.config.connections)
            try:
                src_uniques = self.config._explode_unique(src_id)
                self.config._connections_del(**src_uniques)
                self.config._connections_add(**new_node_data)
                rc = self.config._saveconfig(self.config.file)
                if isinstance(rc, int) and not isinstance(rc, bool) and rc != 0:
                    raise InvalidConfigurationError("Failed to save moved node")
            except BaseException:
                self.config.connections.clear()
                self.config.connections.update(snap_connections)
                inv_fn = getattr(self.config, "_invalidate_connections_index_unlocked", None)
                if callable(inv_fn) and not _is_mock_obj(self.config):
                    inv_fn()
                raise

        if use_lock:
            with mut_lock:
                _non_tx_move()
        else:
            _non_tx_move()

    def bulk_add(self, ids, hosts, common_data):
        """Add multiple nodes with shared common configuration."""
        clean_common = deepcopy(common_data) if isinstance(common_data, dict) else {}
        clean_common.pop("_deferred_secrets", None)
        self._validate_node_payload(clean_common)
        for uid in ids:
            self.validate_parent_folder(uid, is_folder=False)

        if _supports_transactional_update(self.config):
            def _build_entries(cfg):
                all_nodes = cfg._getallnodes_unlocked()
                all_folders = cfg._getallfolders_unlocked()
                ctx_svc = self._get_context_service(cfg)
                planned = []
                for i, uid in enumerate(ids):
                    parent_folder = self._derive_parent_folder(cfg, uid, is_folder=False)
                    if ctx_svc is not None:
                        ctx_svc.validate_in_active_context(uid, is_folder=False)
                    if parent_folder is not None and not self._folder_exists(
                        parent_folder, all_folders, cfg
                    ):
                        raise NodeNotFoundError(f"Folder '{parent_folder}' not found.")
                    if uid in all_nodes:
                        continue
                    try:
                        self._validate_node_name(uid)
                    except ReservedNameError:
                        continue
                    host = hosts[i] if i < len(hosts) else hosts[0]
                    uniques = cfg._explode_unique_unlocked(uid)
                    if not uniques:
                        continue
                    node_data = deepcopy(clean_common)
                    node_data.pop("ids", None)
                    node_data.pop("location", None)
                    node_data.update(uniques)
                    node_data["host"] = host
                    node_data["type"] = "connection"
                    planned.append(node_data)
                return planned

            with self.config._mutation_lock:
                if not _build_entries(self.config):
                    return 0

            def _mut(cfg):
                entries = _build_entries(cfg)
                v2_active = self._is_v2_active(cfg)
                for node_data in entries:
                    if v2_active:
                        node_data = self._assign_and_enforce_v2_new_node(
                            cfg,
                            node_data,
                            existing_entry=None,
                        )
                    cfg._connections_add_unlocked(**node_data)
                return len(entries)

            return self.config.transactional_update(_mut)

        count = 0
        all_nodes = self.config._getallnodes()
        v2_active = self._is_v2_active(self.config)
        snap_connections = deepcopy(self.config.connections) if v2_active else None
        try:
            for i, uid in enumerate(ids):
                if uid in all_nodes:
                    continue

                try:
                    self._validate_node_name(uid)
                except ReservedNameError:
                    continue

                host = hosts[i] if i < len(hosts) else hosts[0]
                uniques = self.config._explode_unique(uid)
                if not uniques:
                    continue

                node_data = deepcopy(clean_common)
                node_data.pop("ids", None)
                node_data.pop("location", None)
                node_data.update(uniques)
                node_data["host"] = host
                node_data["type"] = "connection"
                if v2_active:
                    node_data = self._assign_and_enforce_v2_new_node(
                        self.config,
                        node_data,
                        existing_entry=None,
                    )

                self.config._connections_add(**node_data)
                count += 1

            if count > 0:
                self.config._saveconfig(self.config.file)
        except BaseException:
            if snap_connections is not None:
                self.config.connections.clear()
                self.config.connections.update(snap_connections)
                inv_fn = getattr(self.config, "_invalidate_connections_index_unlocked", None)
                if callable(inv_fn) and not _is_mock_obj(self.config):
                    inv_fn()
            raise
        return count

    def full_replace(
        self,
        connections,
        profiles,
        *,
        expected_inventory_sha256: str | None = None,
        merge: bool = False,
    ):
        """Replace (or merge when merge=True) all connections and profiles with optional CAS check."""
        from ..auth_utils import SanitizedAuthError
        from ..secret_store import validate_profile_name

        def _merge_connections_tree(dst: Any, incoming: Any) -> dict[str, Any]:
            out = deepcopy(dst) if isinstance(dst, dict) else {}
            if not isinstance(incoming, dict):
                return out
            for k, v in incoming.items():
                if k == "type":
                    out["type"] = v
                    continue
                if (
                    isinstance(v, dict)
                    and v.get("type") in ("folder", "subfolder")
                    and isinstance(out.get(k), dict)
                    and out[k].get("type") == v.get("type")
                ):
                    out[k] = _merge_connections_tree(out[k], v)
                else:
                    out[k] = deepcopy(v)
            return out

        def _collect_by_uid(conns_dict: dict[str, Any]) -> dict[str, dict[str, Any]]:
            by_uid: dict[str, dict[str, Any]] = {}
            if not isinstance(conns_dict, dict):
                return by_uid
            for k1, v1 in conns_dict.items():
                if k1 == "type" or not isinstance(v1, dict):
                    continue
                t1 = v1.get("type")
                if t1 == "folder":
                    for k2, v2 in v1.items():
                        if k2 == "type" or not isinstance(v2, dict):
                            continue
                        if v2.get("type") == "subfolder":
                            for k3, v3 in v2.items():
                                if k3 == "type" or not isinstance(v3, dict):
                                    continue
                                if isinstance(v3.get("unique_id"), str) and v3["unique_id"]:
                                    by_uid[v3["unique_id"]] = v3
                        else:
                            if isinstance(v2.get("unique_id"), str) and v2["unique_id"]:
                                by_uid[v2["unique_id"]] = v2
                elif (
                    t1 != "subfolder"
                    and isinstance(v1.get("unique_id"), str)
                    and v1["unique_id"]
                ):
                    by_uid[v1["unique_id"]] = v1
            return by_uid

        def _enforce_replace(cfg, new_conns, new_profs):
            if merge:
                merged_conns = _merge_connections_tree(cfg.connections, new_conns)
                merged_profs = deepcopy(cfg.profiles) if isinstance(cfg.profiles, dict) else {}
                if isinstance(new_profs, dict):
                    merged_profs.update(deepcopy(new_profs))
                new_conns = merged_conns
                new_profs = merged_profs

            if not self._is_v2_active(cfg):
                return new_conns, new_profs
            old_by_uid = _collect_by_uid(cfg.connections)
            old_profs = cfg.profiles if isinstance(cfg.profiles, dict) else {}

            seen_uids: set[str] = set()

            def _walk_conns(container):
                for k, v in list(container.items()):
                    if k == "type" or not isinstance(v, dict):
                        continue
                    t = v.get("type")
                    if t in ("folder", "subfolder"):
                        _walk_conns(v)
                    else:
                        uid = v.get("unique_id")
                        if isinstance(uid, str) and uid:
                            if uid in seen_uids:
                                raise InvalidConfigurationError(
                                    f"Duplicate node unique_id in full_replace: {uid!r}"
                                )
                            seen_uids.add(uid)
                            old_entry = old_by_uid.get(uid)
                        else:
                            uid = generate_node_unique_id()
                            while uid in seen_uids:
                                uid = generate_node_unique_id()
                            seen_uids.add(uid)
                            v["unique_id"] = uid
                            old_entry = None
                        sealed = validate_locked_vault_write_post_cas(
                            cfg,
                            v,
                            owner_scope=f"node:{uid}",
                            existing_entry=old_entry,
                        )
                        container[k] = sealed

            _walk_conns(new_conns)
            for pname, pval in list(new_profs.items()):
                validate_profile_name(pname)
                if isinstance(pval, dict):
                    new_profs[pname] = validate_locked_vault_write_post_cas(
                        cfg,
                        pval,
                        owner_scope=f"profile:{pname}",
                        existing_entry=old_profs.get(pname),
                    )
            return new_conns, new_profs

        if _supports_transactional_update(self.config):
            def _mut(cfg):
                if expected_inventory_sha256:
                    cur_sha = canonical_inventory_sha256(cfg.connections, cfg.profiles)
                    if cur_sha != expected_inventory_sha256:
                        raise InvalidConfigurationError(
                            "Target inventory changed concurrently (expected_inventory_sha256 CAS mismatch)"
                        )
                new_c, new_p = _enforce_replace(cfg, deepcopy(connections), deepcopy(profiles))
                cfg.connections.clear()
                cfg.connections.update(new_c)
                cfg.profiles.clear()
                cfg.profiles.update(new_p)
                cfg._invalidate_connections_index_unlocked()
                cfg._rebuild_uid_index_unlocked(allow_dup_diag=False)

            try:
                self.config.transactional_update(_mut)
            except (ValueError, TypeError, SanitizedAuthError) as exc:
                raise InvalidConfigurationError(str(exc)) from None
            return

        if expected_inventory_sha256:
            cur_sha = canonical_inventory_sha256(self.config.connections, self.config.profiles)
            if cur_sha != expected_inventory_sha256:
                raise InvalidConfigurationError(
                    "Target inventory changed concurrently (expected_inventory_sha256 CAS mismatch)"
                )
        new_c, new_p = _enforce_replace(self.config, deepcopy(connections), deepcopy(profiles))
        self.config.connections = new_c
        self.config.profiles = new_p
        self.config._saveconfig(self.config.file)

    def get_inventory(self):
        """Return a full snapshot of connections, profiles, and canonical inventory_sha256."""
        cfg = self.config
        lock = (
            getattr(cfg, "_mutation_lock", None)
            if (cfg is not None and not _is_mock_obj(cfg) and hasattr(cfg, "_mutation_lock"))
            else None
        )
        ctx = lock if lock is not None else contextlib.nullcontext()
        with ctx:
            conns = deepcopy(cfg.connections)
            profs = deepcopy(cfg.profiles)
        return {
            "connections": conns,
            "profiles": profs,
            "inventory_sha256": canonical_inventory_sha256(conns, profs),
        }
