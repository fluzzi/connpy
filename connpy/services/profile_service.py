from contextlib import suppress
from copy import deepcopy
from typing import Any, ClassVar

from ..auth_token_store import _is_mock_obj
from ..secret_store import (
    validate_locked_vault_write_post_cas,
    validate_profile_name,
    wrap_scoped_secret,
)
from .base import BaseService
from .exceptions import (
    InvalidConfigurationError,
    ProfileAlreadyExistsError,
    ProfileNotFoundError,
)

MAX_PROFILE_DEPTH = 5
_PUBLIC_META_KEYS: frozenset[str] = frozenset({
    "host",
    "port",
    "protocol",
    "user",
    "jumphost",
    "tags",
})


def _sanitize_public_tags(
    value: Any,
    *,
    depth: int = 0,
    visiting: set[int] | None = None,
) -> Any:
    """Recursively strip private/secret keys from tags up to depth 4 and cap leaf strings."""
    from ..mcp_core.models import is_sensitive_key

    if visiting is None:
        visiting = set()

    if isinstance(value, dict):
        if depth >= 4:
            return "[TRUNCATED_DEPTH]"
        obj_id = id(value)
        if obj_id in visiting:
            return "[TRUNCATED_DEPTH]"
        visiting.add(obj_id)
        try:
            clean_dict: dict[str, Any] = {}
            for k, v in value.items():
                k_str = str(k)
                if k_str.startswith("_") or is_sensitive_key(k_str):
                    continue
                clean_dict[k_str] = _sanitize_public_tags(
                    v,
                    depth=depth + 1,
                    visiting=visiting,
                )
            return clean_dict
        finally:
            visiting.discard(obj_id)

    if isinstance(value, (list, tuple)):
        if depth >= 4:
            return "[TRUNCATED_DEPTH]"
        obj_id = id(value)
        if obj_id in visiting:
            return "[TRUNCATED_DEPTH]"
        visiting.add(obj_id)
        try:
            return [
                _sanitize_public_tags(item, depth=depth + 1, visiting=visiting)
                for item in value
            ]
        finally:
            visiting.discard(obj_id)

    if isinstance(value, str):
        return value[:4096]
    if isinstance(value, (bool, int, float)) or value is None:
        return value
    return str(value)[:4096]


def _supports_transactional_update(cfg):
    return (
        cfg is not None
        and not hasattr(cfg, "assert_called")
        and callable(getattr(cfg, "transactional_update", None))
    )


class ProfileService(BaseService):
    """Business logic for node profiles management."""

    _ALLOWED_KEYS: ClassVar[frozenset[str]] = frozenset({
        "host",
        "options",
        "logs",
        "password",
        "port",
        "protocol",
        "user",
        "tags",
        "jumphost",
        "fallback",
    })

    @staticmethod
    def _validate_profile_payload(data):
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

    def _get_profiles_snapshot(self):
        lock = getattr(self.config, "_mutation_lock", None)
        if lock is not None and not hasattr(self.config, "assert_called"):
            with lock:
                return deepcopy(self.config.profiles)
        return deepcopy(self.config.profiles)

    def list_profiles(self, filter_str=None):
        """List all profile names, optionally filtered."""
        profiles = list(self._get_profiles_snapshot().keys())
        case_sensitive = self.config.config.get("case", False)

        if filter_str:
            if not case_sensitive:
                f_str = filter_str.lower()
                return [p for p in profiles if f_str in p.lower()]
            return [p for p in profiles if filter_str in p]
        return profiles

    def get_profile(self, name, resolve=True, *, _visited=frozenset(), _depth=0):
        """Get the profile dictionary, optionally resolved."""
        if _depth >= MAX_PROFILE_DEPTH or name in _visited:
            raise InvalidConfigurationError(
                f"Circular or overly deep profile reference involving '{name}'."
            )
        profiles = self._get_profiles_snapshot()
        profile = profiles.get(name)
        if not profile:
            raise ProfileNotFoundError(f"Profile '{name}' not found.")

        if resolve:
            return self.resolve_node_data(
                profile,
                _visited=_visited | {name},
                _depth=_depth + 1,
                _profiles_snapshot=profiles,
                _current_profile=name,
            )
        return profile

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

    def add_profile(self, name, data):
        """Add a new profile."""
        validate_profile_name(name)
        filtered_data = {k: deepcopy(v) for k, v in data.items() if k in self._ALLOWED_KEYS}
        self._validate_profile_payload(filtered_data)

        if _supports_transactional_update(self.config):
            def _mut(cfg):
                if name in cfg.profiles:
                    raise ProfileAlreadyExistsError(f"Profile '{name}' already exists.")
                payload = deepcopy(filtered_data)
                if self._is_v2_active(cfg):
                    payload = validate_locked_vault_write_post_cas(
                        cfg,
                        payload,
                        owner_scope=f"profile:{name}",
                        existing_entry=None,
                    )
                cfg._profiles_add_unlocked(id=name, **payload)

            self.config.transactional_update(_mut)
            return

        if name in self.config.profiles:
            raise ProfileAlreadyExistsError(f"Profile '{name}' already exists.")
        payload = deepcopy(filtered_data)
        if self._is_v2_active(self.config):
            payload = validate_locked_vault_write_post_cas(
                self.config,
                payload,
                owner_scope=f"profile:{name}",
                existing_entry=None,
            )
        self.config._profiles_add(id=name, **payload)
        self.config._saveconfig(self.config.file)

    def resolve_node_data(
        self,
        node_data,
        *,
        _visited=frozenset(),
        _depth=0,
        _profiles_snapshot=None,
        _current_profile="",
    ):
        """Resolve profile references (@profile) in node data while preserving ScopedSecretStr provenance."""
        from ..auth_utils import is_compose_expression

        if _depth > MAX_PROFILE_DEPTH:
            raise InvalidConfigurationError("Profile inheritance exceeds maximum depth.")

        profiles = (
            _profiles_snapshot
            if _profiles_snapshot is not None
            else self._get_profiles_snapshot()
        )
        resolved = deepcopy(node_data)
        own_uid = str(resolved.get("unique_id") or "")
        own_scope = f"profile:{_current_profile}" if _current_profile else (f"node:{own_uid}" if own_uid else "")

        def _wrap_direct_pw(val: Any) -> Any:
            if not own_scope or not isinstance(val, str) or val == "":
                return val
            ft = "compose" if is_compose_expression(val) else "node.password"
            return wrap_scoped_secret(val, owner_scope=own_scope, field_type=ft)

        auth_referenced_profiles = []
        for key in ("user", "password"):
            value = resolved.get(key)
            if isinstance(value, str):
                if not is_compose_expression(value) and value.startswith("@"):
                    ref = value[1:]
                    if key != "password" or ref in profiles:
                        auth_referenced_profiles.append(ref)
            elif isinstance(value, (list, tuple)):
                for item in value:
                    if (
                        isinstance(item, str)
                        and not is_compose_expression(item)
                        and item.startswith("@")
                    ):
                        ref = item[1:]
                        if key != "password" or ref in profiles:
                            auth_referenced_profiles.append(ref)

        def _get_resolved_ref(prof_name):
            if prof_name in _visited or _depth >= MAX_PROFILE_DEPTH:
                raise InvalidConfigurationError(
                    f"Circular or overly deep profile reference involving '{prof_name}'."
                )
            prof_raw = profiles.get(prof_name)
            if not prof_raw:
                raise ProfileNotFoundError(f"Profile '{prof_name}' not found.")
            return self.resolve_node_data(
                prof_raw,
                _visited=_visited | {prof_name},
                _depth=_depth + 1,
                _profiles_snapshot=profiles,
                _current_profile=prof_name,
            )

        wrap_fb_fn = (
            getattr(self.config, "_wrap_fallback_provenance_unlocked", None)
            if (self.config is not None and not _is_mock_obj(self.config))
            else None
        )
        if own_scope and callable(wrap_fb_fn) and not _is_mock_obj(wrap_fb_fn):
            if resolved.get("fallback") not in (None, "", []):
                resolved["fallback"] = wrap_fb_fn(resolved["fallback"], owner_scope=own_scope)
            if isinstance(resolved.get("tags"), dict) and resolved["tags"].get("fallback") not in (None, "", []):
                resolved["tags"]["fallback"] = wrap_fb_fn(resolved["tags"]["fallback"], owner_scope=own_scope)

        for key, value in list(resolved.items()):
            if key in ("fallback", "unique_id"):
                continue
            if key == "password":
                if isinstance(value, str):
                    if is_compose_expression(value):
                        resolved["password"] = _wrap_direct_pw(value)
                        continue
                    if value.startswith("@") and value[1:] in profiles:
                        prof_obj = _get_resolved_ref(value[1:])
                        resolved["password"] = prof_obj.get("password", "")
                    else:
                        resolved["password"] = _wrap_direct_pw(value)
                elif isinstance(value, list):
                    resolved_list = []
                    for item in value:
                        if (
                            isinstance(item, str)
                            and not is_compose_expression(item)
                            and item.startswith("@")
                            and item[1:] in profiles
                        ):
                            with suppress(ProfileNotFoundError):
                                prof_obj = _get_resolved_ref(item[1:])
                                if "password" in prof_obj:
                                    resolved_list.append(prof_obj["password"])
                        else:
                            resolved_list.append(_wrap_direct_pw(item))
                    resolved["password"] = resolved_list
                continue

            if isinstance(value, str) and value.startswith("@"):
                profile_name = value[1:]
                try:
                    profile = _get_resolved_ref(profile_name)
                    resolved[key] = profile.get(key, "")
                except ProfileNotFoundError:
                    resolved[key] = ""
            elif isinstance(value, list):
                resolved_list = []
                for item in value:
                    if isinstance(item, str) and item.startswith("@"):
                        profile_name = item[1:]
                        with suppress(ProfileNotFoundError):
                            profile = _get_resolved_ref(profile_name)
                            if "password" in profile:
                                resolved_list.append(profile["password"])
                    else:
                        resolved_list.append(item)
                resolved[key] = resolved_list

        dedup_auth_profiles = list(dict.fromkeys(auth_referenced_profiles))
        for base_profile_name in dedup_auth_profiles:
            with suppress(ProfileNotFoundError):
                base_profile = _get_resolved_ref(base_profile_name)
                for key in ("user", "password", "fallback"):
                    if key == "fallback":
                        has_direct_fb = resolved.get("fallback") not in ("", [], None) or (
                            isinstance(resolved.get("tags"), dict)
                            and resolved["tags"].get("fallback") not in ("", [], None)
                        )
                        if has_direct_fb:
                            continue
                        val = base_profile.get("fallback")
                        if val in ("", [], None) and isinstance(base_profile.get("tags"), dict):
                            val = base_profile["tags"].get("fallback")
                        if val not in ("", [], None):
                            resolved["fallback"] = deepcopy(val)
                        continue
                    val = base_profile.get(key)
                    if (
                        key not in resolved or resolved[key] in ("", [], None)
                    ) and val not in ("", [], None):
                        resolved[key] = deepcopy(val)

        if resolved.get("protocol") in ("", None):
            try:
                default_profile = _get_resolved_ref("default")
                resolved["protocol"] = default_profile.get("protocol", "ssh") or "ssh"
            except ProfileNotFoundError:
                resolved["protocol"] = "ssh"

        return resolved

    def resolve_node_metadata(
        self,
        node_data: dict[str, Any],
        *,
        _visited: frozenset[str] = frozenset(),
        _depth: int = 0,
        _profiles_snapshot: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        """Resolve @profile inheritance exclusively for public non-secret metadata fields."""
        if _depth > MAX_PROFILE_DEPTH:
            raise InvalidConfigurationError("Profile inheritance exceeds maximum depth.")

        profiles = (
            _profiles_snapshot
            if _profiles_snapshot is not None
            else self._get_profiles_snapshot()
        )
        src = node_data if isinstance(node_data, dict) else {}
        resolved: dict[str, Any] = {}

        def _get_public_ref(prof_name: str) -> dict[str, Any]:
            if prof_name in _visited or _depth >= MAX_PROFILE_DEPTH:
                raise InvalidConfigurationError(
                    f"Circular or overly deep profile reference involving '{prof_name}'."
                )
            prof_raw = profiles.get(prof_name)
            if not prof_raw:
                raise ProfileNotFoundError(f"Profile '{prof_name}' not found.")
            return self.resolve_node_metadata(
                prof_raw,
                _visited=_visited | {prof_name},
                _depth=_depth + 1,
                _profiles_snapshot=profiles,
            )

        for key in _PUBLIC_META_KEYS:
            if key not in src:
                continue
            value = deepcopy(src[key])
            if isinstance(value, str) and value.startswith("@"):
                prof_name = value[1:]
                try:
                    profile = _get_public_ref(prof_name)
                    resolved[key] = profile.get(key, "" if key != "tags" else {})
                except ProfileNotFoundError:
                    resolved[key] = {} if key == "tags" else ""
            else:
                resolved[key] = value

        raw_user = src.get("user")
        if isinstance(raw_user, str) and raw_user.startswith("@"):
            with suppress(ProfileNotFoundError):
                base_prof = _get_public_ref(raw_user[1:])
                if (
                    "user" not in resolved or resolved["user"] in ("", None)
                ) and base_prof.get("user") not in ("", None):
                    resolved["user"] = deepcopy(base_prof["user"])

        if resolved.get("protocol") in ("", None):
            if "default" in _visited:
                resolved["protocol"] = "ssh"
            else:
                try:
                    default_profile = _get_public_ref("default")
                    resolved["protocol"] = default_profile.get("protocol", "ssh") or "ssh"
                except ProfileNotFoundError:
                    resolved["protocol"] = "ssh"

        if "tags" in resolved:
            raw_tags = resolved["tags"]
            if raw_tags in ("", None):
                resolved["tags"] = {}
            else:
                resolved["tags"] = _sanitize_public_tags(raw_tags, depth=0)
        else:
            resolved["tags"] = {}

        return resolved

    def delete_profile(self, name):
        """Delete an existing profile, with safety checks."""
        if _supports_transactional_update(self.config):
            def _mut(cfg):
                if name not in cfg.profiles:
                    raise ProfileNotFoundError(f"Profile '{name}' not found.")
                if name == "default":
                    raise InvalidConfigurationError("Cannot delete the 'default' profile.")
                used_by = cfg._profileused_unlocked(name)
                if used_by:
                    raise InvalidConfigurationError(
                        f"Profile '{name}' is used by nodes: {', '.join(used_by)}"
                    )
                cfg._profiles_del_unlocked(id=name)

            self.config.transactional_update(_mut)
            return

        if name not in self.config.profiles:
            raise ProfileNotFoundError(f"Profile '{name}' not found.")
        if name == "default":
            raise InvalidConfigurationError("Cannot delete the 'default' profile.")
        used_by = self.config._profileused(name)
        if used_by:
            raise InvalidConfigurationError(
                f"Profile '{name}' is used by nodes: {', '.join(used_by)}"
            )
        self.config._profiles_del(id=name)
        self.config._saveconfig(self.config.file)

    def update_profile(self, name, data):
        """Update an existing profile."""
        validate_profile_name(name)
        if _supports_transactional_update(self.config):
            def _mut(cfg):
                if name not in cfg.profiles:
                    raise ProfileNotFoundError(f"Profile '{name}' not found.")
                existing_entry = cfg.profiles[name]
                updated_data = deepcopy(existing_entry)
                updated_data.update(deepcopy(data))
                filtered_data = {
                    k: v for k, v in updated_data.items() if k in self._ALLOWED_KEYS
                }
                self._validate_profile_payload(filtered_data)
                if self._is_v2_active(cfg):
                    filtered_data = validate_locked_vault_write_post_cas(
                        cfg,
                        filtered_data,
                        owner_scope=f"profile:{name}",
                        existing_entry=existing_entry,
                    )
                cfg._profiles_add_unlocked(id=name, **filtered_data)

            self.config.transactional_update(_mut)
            return

        if name not in self.config.profiles:
            raise ProfileNotFoundError(f"Profile '{name}' not found.")
        existing = self.get_profile(name, resolve=False)
        updated_data = deepcopy(existing)
        updated_data.update(data)
        filtered_data = {k: v for k, v in updated_data.items() if k in self._ALLOWED_KEYS}
        self._validate_profile_payload(filtered_data)
        if self._is_v2_active(self.config):
            filtered_data = validate_locked_vault_write_post_cas(
                self.config,
                filtered_data,
                owner_scope=f"profile:{name}",
                existing_entry=existing,
            )
        self.config._profiles_add(id=name, **filtered_data)
        self.config._saveconfig(self.config.file)

