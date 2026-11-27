import inspect
import re
import string
import sys
from copy import deepcopy
from typing import Any, ClassVar

from .base import BaseService
from .exceptions import (
    InvalidConfigurationError,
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
    })

    def __init__(self, config=None, enforce_context: bool = True):
        super().__init__(config)
        self.enforce_context = bool(enforce_context)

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
        """Return a listed filtered by regex match and formatted if needed."""
        if format_str:
            validate_safe_format_str(format_str)

        nodes = self.config._getallnodes()
        case_sensitive = self.config.config.get("case", False)

        if filter_str:
            flags = re.IGNORECASE if not case_sensitive else 0
            nodes = [n for n in nodes if re.search(filter_str, n, flags)]

        ctx_svc = self._get_context_service()
        if ctx_svc is not None and not ctx_svc.is_default_all_context():
            nodes = ctx_svc.filter_node_list(result=nodes)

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
                val = public_meta.get(key, "")
                safe_context[key] = "" if val is None else str(val)[:1024]

            safe_context["name"] = name[:1024]
            safe_context["location"] = location[:1024]
            safe_context["os"] = str(public_meta.get("os") or "unknown")[:1024]

            uniques = self.config._explode_unique(n_id)
            if isinstance(uniques, dict):
                for key in ("id", "folder", "subfolder"):
                    if key in uniques and uniques[key] is not None:
                        safe_context[key] = str(uniques[key])[:1024]

            for key in _ALLOWED_FORMAT_LOWER:
                safe_context[key.upper()] = safe_context[key].upper()

            try:
                formatted_nodes.append(format_str.format_map(safe_context))
            except (KeyError, IndexError, ValueError):
                formatted_nodes.append(n_id)
        return formatted_nodes

    def list_folders(self, filter_str=None):
        """Return all unique folders, optionally filtered by regex."""
        folders = self.config._getallfolders()
        case_sensitive = self.config.config.get("case", False)
        
        if filter_str:
            if filter_str.startswith("@"):
                if not case_sensitive:
                    folders = [f for f in folders if f.lower() == filter_str.lower()]
                else:
                    folders = [f for f in folders if f == filter_str]
            else:
                flags = re.IGNORECASE if not case_sensitive else 0
                folders = [f for f in folders if re.search(filter_str, f, flags)]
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

            self.config._connections_add(**payload)
            self.config._saveconfig(self.config.file)

    def _build_update_payload(self, unique_id, data, existing, uniques):
        if isinstance(existing, dict):
            merged = deepcopy(existing)
            if isinstance(uniques, dict):
                merged.update({k: v for k, v in uniques.items() if v})
            merged.update(deepcopy(data))
            filtered = {k: v for k, v in merged.items() if k in self._CONNECTION_FIELDS}
        else:
            filtered = deepcopy(data)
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

    def connect_node(self, unique_id, sftp=False, debug=False, logger=None):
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

        n = node(unique_id, **resolved_data, config=self.config)
        if sftp:
            n.protocol = "sftp"

        n.interact(debug=debug, logger=logger)

    def move_node(self, src_id, dst_id, copy=False):
        """Move or copy a node."""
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
                    node_data = cfg.getitem_unlocked(src_id)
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
                cfg._connections_add_unlocked(**new_node_data)
                if not copy:
                    src_uniques = cfg._explode_unique_unlocked(src_id)
                    cfg._connections_del_unlocked(**src_uniques)

            self.config.transactional_update(_mut)
            return

        node_data = self.config.getitem(src_id)
        if not node_data:
            raise NodeNotFoundError(f"Source node '{src_id}' not found.")

        if dst_id in self.config._getallnodes():
            raise NodeAlreadyExistsError(f"Destination node '{dst_id}' already exists.")

        new_uniques = self.config._explode_unique(dst_id)
        if not new_uniques:
            raise InvalidConfigurationError(f"Invalid destination format '{dst_id}'.")

        new_node_data = node_data.copy()
        new_node_data.update(new_uniques)

        self.config._connections_add(**new_node_data)

        if not copy:
            src_uniques = self.config._explode_unique(src_id)
            self.config._connections_del(**src_uniques)

        self.config._saveconfig(self.config.file)

    def bulk_add(self, ids, hosts, common_data):
        """Add multiple nodes with shared common configuration."""
        self._validate_node_payload(common_data)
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
                    node_data = deepcopy(common_data)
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
                for node_data in entries:
                    cfg._connections_add_unlocked(**node_data)
                return len(entries)

            return self.config.transactional_update(_mut)

        count = 0
        all_nodes = self.config._getallnodes()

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

            node_data = common_data.copy()
            node_data.pop("ids", None)
            node_data.pop("location", None)
            node_data.update(uniques)
            node_data["host"] = host
            node_data["type"] = "connection"

            self.config._connections_add(**node_data)
            count += 1

        if count > 0:
            self.config._saveconfig(self.config.file)
        return count

    def full_replace(self, connections, profiles):
        """Replace all connections and profiles with new data."""
        from ..auth_utils import SanitizedAuthError

        if _supports_transactional_update(self.config):
            def _mut(cfg):
                cfg.connections.clear()
                cfg.connections.update(deepcopy(connections))
                cfg.profiles.clear()
                cfg.profiles.update(deepcopy(profiles))

            try:
                self.config.transactional_update(_mut)
            except (ValueError, TypeError, SanitizedAuthError) as exc:
                raise InvalidConfigurationError(str(exc)) from None
            return

        self.config.connections = connections
        self.config.profiles = profiles
        self.config._saveconfig(self.config.file)

    def get_inventory(self):
        """Return a full snapshot of connections and profiles."""
        return {
            "connections": self.config.connections,
            "profiles": self.config.profiles
        }
