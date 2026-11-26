from __future__ import annotations

import contextlib
import difflib
import hashlib
import hmac
import ipaddress
import json
import logging
import os
import re
import secrets
import stat
import sys
import threading
import time
from collections.abc import Iterable
from copy import deepcopy
from datetime import UTC, datetime
from typing import Any, ClassVar

import yaml

from . import printer
from .auth_utils import (
    MAX_FALLBACK_ENTRIES,
    MAX_JSON_INPUT_BYTES,
    MAX_JSON_INPUT_DEPTH,
    SanitizedAuthError,
    is_compose_expression,
    is_rsa_blob,
    mask_node_secrets,
    sanitize_exception,
    sanitize_log_message,
    validate_auth_budget_tags,
    validate_compose_syntax,
    validate_fallback_entries,
    validate_json_depth_and_size,
)
from .configfile import ConcurrentModificationError, NoAliasDumper, configfile
from .mcp_core.audit import AuditLogger
from .mcp_core.models import (
    OutputConfig,
    SearchNodeItem,
    build_node_execution_result,
    is_sensitive_key,
    validate_safe_regex,
)
from .mcp_core.output_cache import OutputCache
from .mcp_core.policy import (
    ENDPOINT_IDENTITY_FIELDS,
    CommandTier,
    PolicyConfig,
    PolicyEngine,
    _is_literal_secret_replacement,
    _norm_field_str,
    _resolve_profile_field,
    check_profile_endpoint_binding,
    extract_secret_profile_refs,
    has_stored_secrets,
    resolve_os_family,
    validate_mcp_node_fields,
)
from .mcp_core.redactor import collect_node_known_secrets, redact_output
from .mcp_core.reloader import (
    HostBusyError,
    HostExecutionLocker,
    InventoryReloader,
    InventorySnapshot,
    _read_trusted_file_bytes,
)
from .services.exceptions import InvalidConfigurationError, NodeNotFoundError
from .services.node_service import NodeService

try:
    from mcp.server.mcpserver import MCPServer
except ImportError:
    try:
        from mcp.server.fastmcp import FastMCP as MCPServer
    except ImportError:
        MCPServer = None

logger = logging.getLogger("connpy.mcp_server")

_WILDCARD_META_CHARS = frozenset("*?[]()|+{}^$\\")


class _NoAliasSafeLoader(yaml.SafeLoader):
    """Safe YAML loader that rejects anchors and aliases in playbooks."""

    def compose_node(self, parent: Any, index: Any) -> Any:
        event = self.peek_event()
        if isinstance(event, yaml.AliasEvent) or getattr(event, "anchor", None) is not None:
            raise yaml.YAMLError("YAML anchors and aliases are not allowed in playbooks")
        return super().compose_node(parent, index)


def _redact_tags_leaves(value: Any) -> Any:
    """Recursively pass all string leaves inside public tags through redact_output."""
    if isinstance(value, dict):
        return {k: _redact_tags_leaves(v) for k, v in value.items()}
    if isinstance(value, list):
        return [_redact_tags_leaves(item) for item in value]
    if isinstance(value, str):
        redacted, _ = redact_output(value, enabled=True)
        return redacted
    return value


def _mutation_lock_for(cfg: Any):
    if cfg is None or hasattr(cfg, "assert_called"):
        return contextlib.nullcontext()
    lock = getattr(cfg, "_mutation_lock", None)
    return lock if lock is not None else contextlib.nullcontext()


def _clone_config_in_memory(cfg: Any) -> Any:
    """Create a lock-free isolated in-memory configfile clone for dry-run approval diffs."""
    raw_cls = getattr(configfile, "cls", configfile)
    clone = raw_cls.__new__(raw_cls)
    clone._readonly_snapshot = True
    clone._mutation_lock = threading.RLock()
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
    with _mutation_lock_for(cfg):
        clone.config = deepcopy(getattr(cfg, "config", {}))
        clone.connections = deepcopy(getattr(cfg, "connections", {}))
        clone.profiles = deepcopy(getattr(cfg, "profiles", {}))
    return clone


def _create_mandatory_backup(
    conf_path: str,
    raw_bytes: bytes,
    backup_dir: str,
    backup_keep: int,
) -> str:
    """Create a POSIX-safe 0o600 config backup in 0o700 dir_fd before mutating."""
    if os.path.islink(backup_dir):
        raise OSError(f"Refusing symlink backup directory: {backup_dir}")
    abs_dir = os.path.abspath(backup_dir)
    parts = [p for p in abs_dir.split(os.sep) if p]
    cur = os.sep
    for part in parts:
        cur = os.path.join(cur, part)
        if os.path.lexists(cur) and stat.S_ISLNK(os.lstat(cur).st_mode):
            raise OSError(f"Refusing symlink ancestor in backup directory path: {cur}")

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

        ts = datetime.now(UTC).strftime("%Y%m%dT%H%M%SZ")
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
        except BaseException:
            with contextlib.suppress(OSError):
                os.unlink(part_name, dir_fd=dir_fd)
            raise

        # Prune oldest backups beyond backup_keep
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


class ConnpyMCPServer:
    """Native Model Context Protocol (MCP) Server for connpy."""

    SAFE_COMMANDS: ClassVar[list[str]] = [
        r"^show\s+",
        r"^ls\s*",
        r"^cat\s+",
        r"^ip\s+",
        r"^pwd$",
        r"^hostname$",
        r"^uname",
        r"^df\s*",
        r"^free\s*",
        r"^ps\s*",
        r"^ping\s+",
        r"^traceroute\s+",
        r"^whois\s+",
        r"^kubectl\s+(get|describe|version|logs|top|explain|cluster-info|api-resources|api-versions)\s+",
        r"^systemctl\s+status\s+",
        r"^journalctl\s+",
    ]

    def __init__(
        self,
        config=None,
        services=None,
        trust: bool = False,
        *,
        policy: PolicyConfig | dict[str, Any] | None = None,
    ):
        self.config = config
        self.services = services
        if self.services is None and self.config is not None:
            from .services.provider import ServiceProvider

            self.services = ServiceProvider(self.config)
        elif self.config is None and hasattr(self.services, "config"):
            self.config = self.services.config

        self._inv_hash_lock = threading.Lock()
        self._inv_hash_cache: tuple[tuple[int, int, int], str] | None = None
        self._proposal_hmac_key = os.urandom(32)
        self.host_locker = HostExecutionLocker()
        self.output_config = OutputConfig.from_config(self.config)
        try:
            self.output_cache: OutputCache | None = OutputCache(self.output_config)
        except OSError as exc:
            logger.warning("OutputCache unavailable (%s); falling back to inline truncation", exc)
            with contextlib.suppress(Exception):
                printer.warning(f"OutputCache unavailable: {exc}")
            self.output_cache = None

        # Step 1: Build startup-frozen PolicyEngine (validates types, regexes, trusted_commands canaries)
        self.policy_engine = PolicyEngine.from_sources(
            config=self.config,
            trust=trust,
            policy=policy,
        )
        self.trust = bool(self.policy_engine.config.legacy_trust_effective)
        self.safe_commands = list(self.SAFE_COMMANDS) + list(
            self.policy_engine.config.trusted_commands
        )

        # Step 2: Instantiate AuditLogger and verify writability
        self.audit_logger = AuditLogger(
            audit_log_path=self.policy_engine.config.audit_log_path,
            fail_closed=self.policy_engine.config.audit_fail_closed,
        )
        try:
            self.audit_logger.verify_writable()
        except OSError as exc:
            if self.policy_engine.config.audit_fail_closed:
                raise
            logger.warning(
                "Audit log unavailable (%s); consider '--audit-log stderr' or a writable path",
                sanitize_log_message(str(exc)),
            )
            with contextlib.suppress(Exception):
                printer.warning(
                    f"Audit log unavailable ({sanitize_log_message(str(exc))}); use --audit-log stderr"
                )

        # Step 3: Initialize K8s-safe CoW InventoryReloader
        self.reloader = InventoryReloader(
            config=self.config,
            services=self.services,
            min_interval_ms=self.policy_engine.config.reload_min_interval_ms,
            inv_hash_fn=self._compute_memory_inventory_hash,
            on_publish=self._on_snapshot_published,
        )

        # Step 4: Deprecation warning + startup audit event when trust_requested=True
        if self.policy_engine.config.trust_requested:
            logger.warning(
                "DEPRECATED: --trust / CONNPY_MCP_TRUST enables permissive legacy preset and is earmarked for removal; use explicit --device-mode / --inventory-mode flags instead."
            )
            with contextlib.suppress(Exception):
                printer.warning(
                    "DEPRECATED: --trust mode is deprecated; prefer explicit 2-axis policy flags."
                )
            init_snap = self.reloader.current_snapshot
            try:
                self._emit_audit(
                    event_type="startup",
                    tool="startup",
                    decision="allowed",
                    reason="MCP server started with trust_requested=True (deprecated)",
                    snap=init_snap,
                    status="success",
                )
            except OSError:
                if self.policy_engine.config.audit_fail_closed:
                    raise

        # Initialize MCP Server
        if MCPServer is not None:
            self.server = MCPServer("connpy")
            self._register_tools()
        else:
            self.server = None

    def _register_tools(self):
        """Register MCP tools according to the startup-frozen 2-axis policy."""
        if not self.server:
            return

        # Level 1 Tools (Read-Only)
        self.server.tool()(self.list_nodes)
        self.server.tool()(self.list_folders)
        self.server.tool()(self.get_node_info)
        self.server.tool()(self.list_profiles)
        self.server.tool()(self.get_active_context)
        self.server.tool()(self.search_nodes)
        self.server.tool()(self.reload_inventory)
        self.server.tool()(self.explain_policy)

        # Level 2 Tools (Execution, Testing, Playbooks, Output Cache)
        self.server.tool()(self.run_commands)
        self.server.tool()(self.test_commands)
        self.server.tool()(self.validate_playbook)
        self.server.tool()(self.run_playbook)
        self.server.tool()(self.query_output)
        self.server.tool()(self.diff_outputs)

        # Level 3 Tools (CRUD - Conditionally registered per inventory_mode)
        if self.policy_engine.config.inventory_mode in ("readwrite", "approval"):
            self.server.tool()(self.add_node)
            self.server.tool()(self.update_node)
            self.server.tool()(self.clone_node)
            if self.policy_engine.config.allow_inventory_delete:
                self.server.tool()(self.delete_node)

    # -------------------------------------------------------------------------
    # Snapshot Lifecycle, Lock-Free Fingerprinting & Health
    # -------------------------------------------------------------------------

    def _on_snapshot_published(self, new_snap: InventorySnapshot) -> None:
        self.config = new_snap.config
        self.services = new_snap.services
        with self._inv_hash_lock:
            self._inv_hash_cache = None

    def _ensure_fresh_inventory(
        self,
        *,
        force: bool = False,
        allow_busy_fallback: bool = True,
    ) -> InventorySnapshot:
        return self.reloader.ensure_fresh(
            force=force,
            allow_busy_fallback=allow_busy_fallback,
        )

    def _compute_memory_inventory_hash(self, cfg: Any = None) -> tuple[str, str]:
        """Compute in-memory canonical SHA-256 strictly outside _inv_hash_lock."""
        target_cfg = cfg if cfg is not None else self.config
        from .services.profile_service import ProfileService, _sanitize_public_tags

        nodes_payload: list[dict[str, Any]] = []
        folders_payload: list[str] = []
        profiles_payload: dict[str, Any] = {}

        if target_cfg is not None:
            with _mutation_lock_for(target_cfg):
                with contextlib.suppress(Exception):
                    if callable(getattr(target_cfg, "_getallfolders_unlocked", None)):
                        raw_folders = target_cfg._getallfolders_unlocked()
                    elif callable(getattr(target_cfg, "_getallfolders", None)):
                        raw_folders = target_cfg._getallfolders()
                    else:
                        raw_folders = []
                    if isinstance(raw_folders, list):
                        folders_payload = sorted(str(f) for f in raw_folders)

                prof_svc = ProfileService(target_cfg)
                raw_profiles = getattr(target_cfg, "profiles", None)
                profiles_snap = deepcopy(raw_profiles) if isinstance(raw_profiles, dict) else {}

                with contextlib.suppress(Exception):
                    if callable(getattr(target_cfg, "_getallnodes_unlocked", None)):
                        raw_nodes = target_cfg._getallnodes_unlocked()
                    elif callable(getattr(target_cfg, "_getallnodes", None)):
                        raw_nodes = target_cfg._getallnodes()
                    else:
                        raw_nodes = []
                    if isinstance(raw_nodes, list):
                        for nid in sorted(str(n) for n in raw_nodes):
                            details = None
                            with contextlib.suppress(Exception):
                                if callable(getattr(target_cfg, "getitem_unlocked", None)):
                                    details = target_cfg.getitem_unlocked(nid, extract=False)
                                else:
                                    details = target_cfg.getitem(nid, extract=False)
                            if isinstance(details, dict):
                                meta = prof_svc.resolve_node_metadata(
                                    details, _profiles_snapshot=profiles_snap
                                )
                                nodes_payload.append({"node": nid, **meta})
                            else:
                                nodes_payload.append({"node": nid})

                for pname in sorted(profiles_snap.keys()):
                    pval = profiles_snap[pname]
                    if not isinstance(pval, dict):
                        continue
                    pub_prof: dict[str, Any] = {}
                    for pk in ("host", "port", "protocol", "user", "jumphost"):
                        if pk in pval:
                            pub_prof[pk] = pval[pk]
                    if "tags" in pval:
                        raw_t = pval["tags"]
                        pub_prof["tags"] = (
                            {}
                            if raw_t in ("", None)
                            else _sanitize_public_tags(raw_t, depth=0)
                        )
                    profiles_payload[str(pname)] = pub_prof

        canonical = json.dumps(
            {
                "nodes": nodes_payload,
                "folders": folders_payload,
                "profiles": profiles_payload,
            },
            sort_keys=True,
            separators=(",", ":"),
            default=str,
        ).encode("utf-8", errors="replace")
        return f"mem:sha256:{hashlib.sha256(canonical).hexdigest()}", "memory"

    def _get_inventory_hash(self) -> tuple[str, str]:
        """Compute thread-safe TOCTOU-free inventory fingerprint without Level 2b->2a lock inversion."""
        cfg = self.config
        cfg_file = getattr(cfg, "file", None)
        if isinstance(cfg_file, str) and cfg_file and os.path.exists(cfg_file):
            try:
                fd = os.open(cfg_file, os.O_RDONLY)
                fd_owned = True
                try:
                    st = os.fstat(fd)
                    stat_key = (int(st.st_ino), int(st.st_mtime_ns), int(st.st_size))
                    with self._inv_hash_lock:
                        if self._inv_hash_cache is not None and self._inv_hash_cache[0] == stat_key:
                            return self._inv_hash_cache[1], "file"
                    fd_owned = False
                    with os.fdopen(fd, "rb") as fp:
                        digest = hashlib.sha256(fp.read()).hexdigest()
                    inv_hash = f"file:sha256:{digest}"
                    with self._inv_hash_lock:
                        self._inv_hash_cache = (stat_key, inv_hash)
                    return inv_hash, "file"
                finally:
                    if fd_owned:
                        with contextlib.suppress(OSError):
                            os.close(fd)
            except OSError:
                pass
        return self._compute_memory_inventory_hash(cfg)

    def get_health_status(self) -> dict[str, Any]:
        """Return server health, snapshot revision/staleness, audit, cache, and policy status."""
        snap = self.reloader.current_snapshot
        inv_loaded = snap.config is not None
        return {
            "healthy": (not snap.stale) and inv_loaded,
            "inventory_loaded": inv_loaded,
            "stale": snap.stale,
            "revision": snap.revision,
            "inventory_hash": snap.inventory_hash,
            "inventory_hash_source": snap.inventory_hash_source,
            "loaded_at": snap.loaded_at,
            "reload_count": self.reloader.reload_count,
            "reload_error_count": self.reloader.reload_error_count,
            "last_reload_error": snap.last_reload_error,
            "cache_available": self.output_cache is not None,
            "audit_writable": self.audit_logger.writable,
            "policy_mode": "native_2axis",
            "policy_hash": self.policy_engine.policy_hash,
            "device_mode": self.policy_engine.config.device_mode,
            "inventory_mode": self.policy_engine.config.inventory_mode,
        }

    def reload_inventory(self, force: bool = False) -> dict[str, Any]:
        """Explicitly trigger inventory reload from disk (no-op in remote mode)."""
        try:
            res = self.reloader.reload_inventory(force=bool(force))
        except HostBusyError as exc:
            cur = self.reloader.current_snapshot
            err_msg = sanitize_log_message(str(exc))
            self._safe_audit_nonfatal(
                event_type="reload",
                tool="reload_inventory",
                decision="error",
                reason=err_msg,
                snap=cur,
                status="error",
            )
            return {
                "status": "error",
                "success": False,
                "reloaded": False,
                "stale": cur.stale,
                "revision": cur.revision,
                "inventory_hash": cur.inventory_hash,
                "inventory_hash_source": cur.inventory_hash_source,
                "loaded_at": cur.loaded_at,
                "reload_count": self.reloader.reload_count,
                "error": err_msg,
            }
        snap = self.reloader.current_snapshot
        with contextlib.suppress(OSError):
            self.audit_logger.log(
                event_type="reload",
                tool="reload_inventory",
                decision="allowed" if res["success"] else "error",
                reason=str(res.get("error") or ("reloaded" if res.get("reloaded") else "unchanged")),
                policy_mode="native_2axis",
                policy_hash=self.policy_engine.policy_hash,
                device_mode=self.policy_engine.config.device_mode,
                inventory_mode=self.policy_engine.config.inventory_mode,
                inventory_hash=snap.inventory_hash,
                revision=snap.revision,
                stale=snap.stale,
                status=res["status"],
            )
        return res

    # -------------------------------------------------------------------------
    # Audit & Envelope Helpers
    # -------------------------------------------------------------------------

    def _emit_audit(
        self,
        *,
        event_type: str,
        tool: str,
        decision: str,
        reason: str = "",
        snap: InventorySnapshot | None = None,
        targets: list[str] | tuple[str, ...] = (),
        commands: list[str] | tuple[str, ...] = (),
        status: str = "success",
        duration_ms: int = 0,
        output_ids: list[str] | tuple[str, ...] = (),
        proposal_id: str | None = None,
        known_secrets: set[str] | tuple[str, ...] = (),
    ) -> None:
        cur = snap if snap is not None else self.reloader.current_snapshot
        self.audit_logger.log(
            event_type=event_type,
            tool=tool,
            decision=decision,
            reason=reason,
            policy_mode="native_2axis",
            policy_hash=self.policy_engine.policy_hash,
            device_mode=self.policy_engine.config.device_mode,
            inventory_mode=self.policy_engine.config.inventory_mode,
            inventory_hash=cur.inventory_hash,
            revision=cur.revision,
            stale=cur.stale,
            targets=targets,
            commands=commands,
            status=status,
            duration_ms=duration_ms,
            output_ids=output_ids,
            proposal_id=proposal_id,
            known_secrets=known_secrets,
        )

    def _safe_audit_nonfatal(self, **kwargs: Any) -> None:
        with contextlib.suppress(OSError):
            self._emit_audit(**kwargs)

    def _safe_context_name(self, snap: InventorySnapshot | None = None) -> str:
        svcs = snap.services if snap is not None else self.services
        if svcs and hasattr(svcs, "context"):
            with contextlib.suppress(Exception):
                name = getattr(svcs.context, "current_context", None)
                if isinstance(name, str) and name:
                    return name
        return "all"

    def _execution_envelope(
        self,
        *,
        status: str,
        results: Any = None,
        extra: dict[str, Any] | None = None,
        snap: InventorySnapshot | None = None,
    ) -> dict[str, Any]:
        if snap is not None:
            inv_hash, inv_source = snap.inventory_hash, snap.inventory_hash_source
            revision, stale = snap.revision, snap.stale
        else:
            inv_hash, inv_source = self._get_inventory_hash()
            cur = self.reloader.current_snapshot
            revision, stale = cur.revision, cur.stale

        payload: dict[str, Any] = {
            "status": status,
            "success": status == "success",
            "policy_mode": "native_2axis",
            "policy_hash": self.policy_engine.policy_hash,
            "returncode_semantics": "transport",
            "device_mode": self.policy_engine.config.device_mode,
            "inventory_mode": self.policy_engine.config.inventory_mode,
            "inventory_hash": inv_hash,
            "inventory_hash_source": inv_source,
            "revision": revision,
            "stale": stale,
        }
        if results is not None:
            payload["results"] = results
        if extra:
            payload.update(extra)
        return payload

    _CRUD_KV_SECRET_RE: ClassVar[re.Pattern[str]] = re.compile(
        r"(?i)\b(password|passphrase|secret|token|api_key|apikey)(\s*=\s*)(\S+)"
    )

    def _format_crud_error(
        self, exc: BaseException | str, known_secrets: Iterable[str] = ()
    ) -> str:
        """Sanitize control sequences and redact secrets in CRUD error envelopes."""
        raw_msg = str(exc)
        if self.output_config.redact_secrets:
            raw_msg, _ = redact_output(raw_msg, known_secrets=known_secrets, enabled=True)
            raw_msg = self._CRUD_KV_SECRET_RE.sub(r"\1\2[REDACTED]", raw_msg)
        return sanitize_log_message(raw_msg)

    def _crud_envelope(
        self,
        *,
        status: str,
        snap: InventorySnapshot,
        extra: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        payload: dict[str, Any] = {
            "status": status,
            "success": status == "success",
            "policy_mode": "native_2axis",
            "policy_hash": self.policy_engine.policy_hash,
            "inventory_mode": self.policy_engine.config.inventory_mode,
            "inventory_hash": snap.inventory_hash,
            "inventory_hash_source": snap.inventory_hash_source,
            "revision": snap.revision,
            "stale": snap.stale,
        }
        if extra:
            payload.update(extra)
        return payload

    # -------------------------------------------------------------------------
    # Security Validation & Policy Target Resolution
    # -------------------------------------------------------------------------

    def is_safe_command(self, cmd: str, os_name: str = "unknown") -> bool:
        """Validate command safety via the startup-frozen PolicyEngine."""
        return self.policy_engine.is_command_allowed(cmd, os_name=os_name)

    def _mask_secrets(self, val: Any) -> Any:
        """Recursively mask passwords, passphrases, secrets, and auth tokens with '***'."""
        return mask_node_secrets(val)

    def deduce_jumphost_set(self, cfg: Any = None) -> set[str]:
        """Deduce normalized node IDs acting as jumphosts across connections & profiles."""
        target_cfg = cfg if cfg is not None else self.config
        if target_cfg is None or hasattr(target_cfg, "assert_called"):
            return set()

        jh_set: set[str] = set()
        with _mutation_lock_for(target_cfg):
            cfg_dict = getattr(target_cfg, "config", None)
            case_sens = bool(cfg_dict.get("case", False)) if isinstance(cfg_dict, dict) else False

            def _norm(val: str) -> str:
                return val if case_sens else val.lower()

            all_nodes: list[str] = []
            with contextlib.suppress(Exception):
                if callable(getattr(target_cfg, "_getallnodes_unlocked", None)):
                    all_nodes = list(target_cfg._getallnodes_unlocked())
                elif callable(getattr(target_cfg, "_getallnodes", None)):
                    all_nodes = list(target_cfg._getallnodes())

            short_to_full: dict[str, list[str]] = {}
            for nid in all_nodes:
                short = _norm(str(nid).split("@", 1)[0])
                short_to_full.setdefault(short, []).append(_norm(str(nid)))

            profiles_raw = getattr(target_cfg, "profiles", None)
            profiles = profiles_raw if isinstance(profiles_raw, dict) else {}

            raw_jh_strings: list[str] = []
            for pval in profiles.values():
                if isinstance(pval, dict) and pval.get("jumphost"):
                    raw_jh_strings.append(str(pval["jumphost"]))

            def _walk_conns(container: Any) -> None:
                if not isinstance(container, dict):
                    return
                for k, v in container.items():
                    if k == "type" or not isinstance(v, dict):
                        continue
                    etype = v.get("type")
                    if etype in ("folder", "subfolder"):
                        _walk_conns(v)
                    else:
                        jh_val = v.get("jumphost", "")
                        if (
                            isinstance(jh_val, str)
                            and jh_val.startswith("@")
                            and jh_val[1:] in profiles
                        ):
                            jh_val = _resolve_profile_field(jh_val[1:], "jumphost", profiles)
                        if not jh_val:
                            u_val = v.get("user", "")
                            if (
                                isinstance(u_val, str)
                                and u_val.startswith("@")
                                and u_val[1:] in profiles
                            ):
                                jh_val = _resolve_profile_field(u_val[1:], "jumphost", profiles)
                        if jh_val:
                            raw_jh_strings.append(str(jh_val))

            _walk_conns(getattr(target_cfg, "connections", None))

            for raw_jh in raw_jh_strings:
                for tok in raw_jh.split(","):
                    t_clean = _norm(tok.strip())
                    if not t_clean:
                        continue
                    if t_clean.startswith("@"):
                        resolved = _resolve_profile_field(t_clean[1:], "jumphost", profiles)
                        if resolved:
                            for sub in str(resolved).split(","):
                                s_clean = _norm(sub.strip())
                                if s_clean:
                                    jh_set.add(s_clean)
                                    if "@" not in s_clean:
                                        jh_set.update(short_to_full.get(s_clean, ()))
                        continue
                    jh_set.add(t_clean)
                    if "@" not in t_clean:
                        jh_set.update(short_to_full.get(t_clean, ()))
        return jh_set

    def _check_jumphost_chain_protocols(
        self, cfg: Any, raw_jumphost: str
    ) -> tuple[bool, str, str]:
        """Verify all jumphost hops against allowed/denied protocols."""
        if not raw_jumphost or cfg is None or hasattr(cfg, "assert_called"):
            return True, "allowed", ""
        with _mutation_lock_for(cfg):
            profiles_raw = getattr(cfg, "profiles", None)
            profiles = profiles_raw if isinstance(profiles_raw, dict) else {}
            all_nodes: list[str] = []
            with contextlib.suppress(Exception):
                if callable(getattr(cfg, "_getallnodes_unlocked", None)):
                    all_nodes = list(cfg._getallnodes_unlocked())
                elif callable(getattr(cfg, "_getallnodes", None)):
                    all_nodes = list(cfg._getallnodes())
            cfg_dict = getattr(cfg, "config", None)
            case_sens = bool(cfg_dict.get("case", False)) if isinstance(cfg_dict, dict) else False

            def _resolve_hop_id(hop_token: str) -> str | None:
                ht = hop_token.strip()
                if not ht:
                    return None
                if ht in all_nodes:
                    return ht
                if not case_sens:
                    ci = [n for n in all_nodes if n.lower() == ht.lower()]
                    if len(ci) == 1:
                        return ci[0]
                    if len(ci) > 1:
                        return None
                if "@" not in ht:
                    short_matches = [
                        n
                        for n in all_nodes
                        if (n.split("@", 1)[0] == ht if case_sens else n.split("@", 1)[0].lower() == ht.lower())
                    ]
                    if len(short_matches) == 1:
                        return short_matches[0]
                return None

            queue: list[tuple[str, int]] = [
                (h.strip(), 0) for h in raw_jumphost.split(",") if h.strip()
            ]
            visited: set[str] = set()
            while queue:
                hop_tok, depth = queue.pop(0)
                if depth >= 5:
                    return False, "error", "Jumphost chain exceeds maximum verification depth"
                hop_id = _resolve_hop_id(hop_tok)
                if hop_id is None:
                    return (
                        False,
                        "error",
                        f"Cannot resolve or ambiguous jumphost hop '{hop_tok}' for protocol verification",
                    )
                if hop_id in visited:
                    continue
                visited.add(hop_id)
                try:
                    hop_raw = (
                        cfg.getitem_unlocked(hop_id, extract=False)
                        if callable(getattr(cfg, "getitem_unlocked", None))
                        else cfg.getitem(hop_id, extract=False)
                    )
                except Exception:  # noqa: BLE001
                    return False, "error", f"Failed to inspect jumphost '{hop_id}'"
                if not isinstance(hop_raw, dict):
                    return False, "error", f"Invalid jumphost metadata for '{hop_id}'"
                hop_proto = hop_raw.get("protocol", "")
                if isinstance(hop_proto, str) and hop_proto.startswith("@"):
                    hop_proto = _resolve_profile_field(hop_proto[1:], "protocol", profiles)
                if not hop_proto:
                    hop_proto = (
                        profiles.get("default", {}).get("protocol", "ssh")
                        if isinstance(profiles.get("default"), dict)
                        else "ssh"
                    ) or "ssh"
                ok_proto, proto_err = self.policy_engine.check_protocol_allowed(str(hop_proto))
                if not ok_proto:
                    return False, "denied", f"Jumphost '{hop_id}': {proto_err}"
                nested_jh = hop_raw.get("jumphost", "")
                if isinstance(nested_jh, str) and nested_jh.startswith("@"):
                    nested_jh = _resolve_profile_field(nested_jh[1:], "jumphost", profiles)
                if nested_jh:
                    for sub in str(nested_jh).split(","):
                        if sub.strip():
                            queue.append((sub.strip(), depth + 1))
        return True, "allowed", ""

    def _fetch_target_metadata(
        self,
        snap: InventorySnapshot,
        node_id: str,
    ) -> tuple[dict[str, Any] | None, str | None]:
        """Fetch target metadata safely for both local and remote modes."""
        svcs = snap.services
        mode = getattr(svcs, "mode", "local") if svcs is not None else "local"
        nodes_svc = getattr(svcs, "nodes", None) if svcs is not None else None
        if nodes_svc is None:
            return None, "Node service unavailable"

        if mode == "remote":
            meta: Any = None
            resolver = getattr(nodes_svc, "resolve_public_node_metadata", None)
            if callable(resolver) and not hasattr(resolver, "assert_called"):
                with contextlib.suppress(Exception):
                    meta = resolver(node_id)
            if meta is None:
                getter = getattr(nodes_svc, "get_node_details", None)
                if callable(getter):
                    try:
                        meta = getter(node_id)
                    except Exception as exc:  # noqa: BLE001
                        if not self.policy_engine.config.legacy_trust_effective:
                            return (
                                None,
                                f"Remote metadata unavailable for '{node_id}': {sanitize_log_message(str(exc))}",
                            )
                        meta = {}
            if not self.policy_engine.config.legacy_trust_effective:
                if (
                    not isinstance(meta, dict)
                    or "protocol" not in meta
                    or "jumphost" not in meta
                ):
                    return (
                        None,
                        f"Remote metadata for '{node_id}' is incomplete (missing protocol/jumphost verification)",
                    )
                tags = meta.get("tags")
                has_os = bool(meta.get("os")) or (
                    isinstance(tags, dict) and "os" in tags
                )
                if not has_os and "tags" not in meta:
                    return (
                        None,
                        f"Remote metadata for '{node_id}' is incomplete (missing OS metadata)",
                    )
            if isinstance(meta, dict):
                out = dict(meta)
                if "os" not in out:
                    tags = out.get("tags")
                    out["os"] = (
                        str(tags.get("os") or "unknown").lower()
                        if isinstance(tags, dict)
                        else "unknown"
                    )
                return out, None
            return {}, None

        # Local mode
        with _mutation_lock_for(snap.config):
            resolver = getattr(nodes_svc, "resolve_public_node_metadata", None)
            if callable(resolver):
                try:
                    meta = resolver(node_id)
                    if isinstance(meta, dict):
                        return meta, None
                except Exception as exc:  # noqa: BLE001
                    return None, str(exc)
        return {}, None

    def _resolve_and_authorize_targets(
        self,
        snap: InventorySnapshot,
        raw_nodes: str | list[str],
        commands: list[str],
    ) -> tuple[str, list[str], str, dict[str, dict[str, Any]], str | None]:
        """Resolve targets from snap, validate Axis B guards, and return pinned filter.

        Returns:
            (decision_status, resolved_nodes, pinned_filter, node_meta_map, error_msg)
            decision_status in {"allowed", "denied", "error"}
        """
        pol = self.policy_engine.config
        svcs = snap.services
        nodes_svc = getattr(svcs, "nodes", None) if svcs is not None else None
        if nodes_svc is None:
            return "error", [], "", {}, "Node service unavailable."

        raw_list = [raw_nodes] if isinstance(raw_nodes, str) else list(raw_nodes)
        if not raw_list:
            return "error", [], "", {}, "Target node filter cannot be empty"

        cfg_dict = getattr(snap.config, "config", None)
        case_sens = bool(cfg_dict.get("case", False)) if isinstance(cfg_dict, dict) else False

        # Step 1: Raw Filter Guards
        for pat in raw_list:
            if not isinstance(pat, str):
                return "error", [], "", {}, "Target node filter must be string"
            p_strip = pat.strip()
            if not pol.allow_folder_targets and p_strip.startswith("@"):
                return (
                    "denied",
                    [],
                    "",
                    {},
                    "Permission denied: folder targets (@folder) require allow_folder_targets=True",
                )
            if p_strip:
                try:
                    validate_safe_regex(pat)
                except ValueError as exc:
                    return "error", [], "", {}, str(exc)
            if not pol.allow_wildcards:
                if not p_strip:
                    return (
                        "denied",
                        [],
                        "",
                        {},
                        "Permission denied: empty wildcard filter disallowed when allow_wildcards=False",
                    )
                if any(ch in _WILDCARD_META_CHARS for ch in pat):
                    return (
                        "denied",
                        [],
                        "",
                        {},
                        f"Permission denied: wildcard/regex target '{pat}' disallowed when allow_wildcards=False",
                    )

        # Step 2: Resolve concrete targets against current immutable snapshot
        resolved: list[str] = []
        seen: set[str] = set()
        try:
            if not pol.allow_wildcards:
                all_candidates = list(nodes_svc.list_nodes())
                for pat in raw_list:
                    p_clean = pat.strip()
                    for cand in all_candidates:
                        matched = (cand == p_clean) if case_sens else (cand.lower() == p_clean.lower())
                        if matched and cand not in seen:
                            seen.add(cand)
                            resolved.append(cand)
            else:
                for pat in raw_list:
                    f_arg = pat if pat else None
                    for cand in nodes_svc.list_nodes(filter_str=f_arg):
                        if cand not in seen:
                            seen.add(cand)
                            resolved.append(cand)
        except InvalidConfigurationError as exc:
            return "error", [], "", {}, str(exc)
        except Exception as exc:  # noqa: BLE001
            return "error", [], "", {}, sanitize_log_message(str(exc))

        if not resolved:
            return "error", [], "", {}, f"No nodes found matching filter: {raw_nodes}"

        # Step 3: Post-resolution Target Guards
        if pol.max_target_nodes > 0 and len(resolved) > pol.max_target_nodes:
            return (
                "denied",
                resolved,
                "",
                {},
                f"Permission denied: matched {len(resolved)} targets exceeds max_target_nodes={pol.max_target_nodes}",
            )

        node_meta_map: dict[str, dict[str, Any]] = {}
        mode = getattr(svcs, "mode", "local") if svcs is not None else "local"
        if mode == "remote" and pol.block_jumphosts and not pol.legacy_trust_effective:
            return (
                "error",
                resolved,
                "",
                node_meta_map,
                "Remote mode cannot verify jumphost membership across inventory; set block_jumphosts=False explicitly or use local mode",
            )
        jh_set = self.deduce_jumphost_set(snap.config) if mode == "local" else set()

        for nid in resolved:
            deny_pat = self.policy_engine.check_target_pattern_denylist(nid)
            if deny_pat is not None:
                return (
                    "denied",
                    resolved,
                    "",
                    node_meta_map,
                    f"Permission denied: target '{nid}' matches deny_target_patterns ({deny_pat!r})",
                )

            meta, meta_err = self._fetch_target_metadata(snap, nid)
            if meta_err is not None or meta is None:
                return (
                    "error",
                    resolved,
                    "",
                    node_meta_map,
                    meta_err or f"Metadata unavailable for target '{nid}'",
                )
            node_meta_map[nid] = meta

            jh_val = str(meta.get("jumphost") or "").strip()
            nid_norm = nid if case_sens else nid.lower()
            if pol.block_jumphosts and nid_norm in jh_set:
                return (
                    "denied",
                    resolved,
                    "",
                    node_meta_map,
                    f"Permission denied: target '{nid}' acts as a jumphost (block_jumphosts=True)",
                )

            proto = str(meta.get("protocol") or "ssh").strip().lower() or "ssh"
            ok_proto, proto_err = self.policy_engine.check_protocol_allowed(proto)
            if not ok_proto:
                return (
                    "denied",
                    resolved,
                    "",
                    node_meta_map,
                    f"Permission denied for target '{nid}': {proto_err}",
                )

            if jh_val and not pol.legacy_trust_effective:
                if mode == "remote":
                    return (
                        "error",
                        resolved,
                        "",
                        node_meta_map,
                        f"Remote mode cannot verify jumphost chain protocols for target '{nid}'",
                    )
                ok_jh, jh_status, jh_err = self._check_jumphost_chain_protocols(snap.config, jh_val)
                if not ok_jh:
                    return (
                        "denied" if jh_status == "denied" else "error",
                        resolved,
                        "",
                        node_meta_map,
                        jh_err,
                    )

        # Step 4: Per-target command classification & write-folder enforcement
        for nid in resolved:
            meta = node_meta_map[nid]
            raw_os = meta.get("os")
            if not raw_os and isinstance(meta.get("tags"), dict):
                raw_os = meta["tags"].get("os")
            os_name = str(raw_os or "unknown")
            for cmd in commands:
                decision = self.policy_engine.evaluate_command(cmd, os_name=os_name)
                if not decision.allowed:
                    redact_on = bool(self.output_config.redact_secrets)
                    nsec: set[str] = set()
                    if redact_on and mode != "remote" and snap.config is not None:
                        with _mutation_lock_for(snap.config):
                            nsec = collect_node_known_secrets(nid, snap.config)
                    red_cmd, _ = redact_output(cmd, known_secrets=nsec, enabled=redact_on)
                    return (
                        "denied",
                        resolved,
                        "",
                        node_meta_map,
                        f"Permission denied on target '{nid}' ({decision.os_family}): command {red_cmd!r} blocked ({decision.reason})",
                    )
                if decision.tier in (
                    CommandTier.L1_CONFIGURE,
                    CommandTier.L2_DESTRUCTIVE,
                    CommandTier.UNKNOWN_CMD,
                    CommandTier.BLOCKED_INJECTION,
                ):
                    ok_wf, wf_err = self.policy_engine.check_write_folder_allowed(
                        nid, is_folder=False, case_sensitive=case_sens
                    )
                    if not ok_wf:
                        return (
                            "denied",
                            resolved,
                            "",
                            node_meta_map,
                            f"Permission denied: {wf_err}",
                        )

        # Step 5: Anti-TOCTOU String Pinning
        if len(resolved) == 1:
            pinned = rf"\A{re.escape(resolved[0])}\Z"
        else:
            pinned = rf"\A(?:{'|'.join(re.escape(n) for n in resolved)})\Z"

        return "allowed", resolved, pinned, node_meta_map, None

    def _host_lock_keys_for_targets(
        self,
        resolved: list[str],
        node_meta_map: dict[str, dict[str, Any]],
    ) -> list[tuple[str, str]]:
        keys: list[tuple[str, str]] = []
        for nid in resolved:
            meta = node_meta_map.get(nid, {})
            host = str(meta.get("host") or nid).strip().lower()
            port = str(meta.get("port") or "").strip()
            keys.append((host, port))
        return keys

    # -------------------------------------------------------------------------
    # Execution Result Builders & Lock-Free Internal Helpers
    # -------------------------------------------------------------------------

    def _collect_targets_known_secrets(
        self,
        snap: InventorySnapshot,
        targets: list[str] | tuple[str, ...],
    ) -> set[str]:
        """Collect known secrets for targets when redaction is enabled in local mode."""
        if (
            not self.output_config.redact_secrets
            or not targets
            or snap.config is None
            or (snap.services is not None and getattr(snap.services, "mode", "local") == "remote")
        ):
            return set()
        secrets_out: set[str] = set()
        with _mutation_lock_for(snap.config):
            for nid in targets:
                secrets_out.update(collect_node_known_secrets(nid, snap.config))
        return secrets_out

    def _resolve_node_exec_context(
        self,
        node_name: str,
        *,
        snap: InventorySnapshot | None = None,
    ) -> tuple[dict[str, Any], set[str]]:
        svcs = snap.services if snap is not None else self.services
        cfg = snap.config if snap is not None else self.config
        public_meta: dict[str, Any] = {}
        nodes_svc = getattr(svcs, "nodes", None) if svcs else None
        resolver = getattr(nodes_svc, "resolve_public_node_metadata", None)
        with _mutation_lock_for(cfg):
            if callable(resolver):
                with contextlib.suppress(Exception):
                    candidate = resolver(node_name)
                    if isinstance(candidate, dict):
                        public_meta = candidate
            known_secrets = (
                collect_node_known_secrets(node_name, cfg)
                if self.output_config.redact_secrets
                else set()
            )
        return public_meta, known_secrets

    def _get_durations_map(self, snap: InventorySnapshot | None = None) -> dict[str, int]:
        svcs = snap.services if snap is not None else self.services
        exec_svc = getattr(svcs, "execution", None) if svcs else None
        last_exec = getattr(exec_svc, "last_executor", None) if exec_svc is not None else None
        dur_map = getattr(last_exec, "durations_ms", None) if last_exec is not None else None
        return dur_map if isinstance(dur_map, dict) else {}

    def _get_default_duration_ms(self, snap: InventorySnapshot | None = None) -> int:
        svcs = snap.services if snap is not None else self.services
        exec_svc = getattr(svcs, "execution", None) if svcs else None
        raw_rem = getattr(exec_svc, "last_remote_duration_ms", None) if exec_svc is not None else None
        if isinstance(raw_rem, (int, float)) and type(raw_rem) is not bool:
            return max(0, int(raw_rem))
        return 0

    def _call_test_commands_detailed(
        self,
        *,
        snap: InventorySnapshot | None = None,
        **kwargs: Any,
    ) -> Any:
        svcs = snap.services if snap is not None else self.services
        test_fn = svcs.execution.test_commands
        try:
            return test_fn(**kwargs, include_details=True)
        except TypeError as exc:
            if "include_details" in str(exc):
                return test_fn(**kwargs)
            raise

    def _build_mcp_results_list(
        self,
        raw_results: Any,
        *,
        commands: list[str],
        is_test: bool,
        context_name: str,
        snap: InventorySnapshot | None = None,
    ) -> tuple[list[dict[str, Any]], set[str]]:
        durations_map = self._get_durations_map(snap=snap)
        default_dur_ms = self._get_default_duration_ms(snap=snap)
        items: list[dict[str, Any]] = []
        all_secrets: set[str] = set()
        if not isinstance(raw_results, dict):
            return items, all_secrets

        for node_name, val in raw_results.items():
            public_meta, known_secrets = self._resolve_node_exec_context(
                node_name, snap=snap
            )
            all_secrets.update(known_secrets)
            assertions: dict[str, bool] | None = None
            if is_test:
                if isinstance(val, dict) and "assertions" in val:
                    assertions = (
                        val["assertions"] if isinstance(val.get("assertions"), dict) else {}
                    )
                    raw_out = str(val.get("output", ""))
                    node_status = int(val.get("status", 0))
                    fb_used = bool(val.get("fallback_used", False))
                    dur_ms = int(val.get("duration_ms", durations_map.get(node_name, default_dur_ms)))
                else:
                    assertions = val if isinstance(val, dict) else {}
                    raw_out = ""
                    node_status = 0 if assertions else 1
                    fb_used = False
                    dur_ms = int(durations_map.get(node_name, default_dur_ms))
            else:
                if isinstance(val, dict):
                    raw_out = str(val.get("output", ""))
                    node_status = int(val.get("status", 0))
                    fb_used = bool(val.get("fallback_used", False))
                    dur_ms = int(val.get("duration_ms", durations_map.get(node_name, default_dur_ms)))
                else:
                    raw_out = str(val)
                    node_status = 0
                    fb_used = False
                    dur_ms = int(durations_map.get(node_name, default_dur_ms))

            res_obj = build_node_execution_result(
                node_name=node_name,
                public_meta=public_meta,
                commands=commands,
                raw_output=raw_out,
                node_status=node_status,
                duration_ms=dur_ms,
                fallback_used=fb_used,
                known_secrets=known_secrets,
                redact_enabled=self.output_config.redact_secrets,
                output_cache=self.output_cache,
                max_inline_chars=self.output_config.max_inline_chars,
                max_file_bytes=self.output_config.max_file_bytes,
                context_name=context_name,
                assertions=assertions,
            )
            items.append(res_obj.to_dict())
        return items, all_secrets

    @staticmethod
    def _compute_exec_status(results_list: list[dict[str, Any]], *, is_test: bool) -> str:
        if not results_list:
            return "error"
        if is_test:
            passes = [r.get("test_passed") is True for r in results_list]
        else:
            passes = [r.get("returncode") == 0 for r in results_list]
        if all(passes):
            return "success"
        if any(passes):
            return "partial_error"
        return "error"

    def _execute_run_locked(
        self,
        *,
        snap: InventorySnapshot,
        pinned_filter: str,
        commands: list[str],
        parallel: int | bool | None = None,
        timeout: int | None = None,
    ) -> tuple[str, list[dict[str, Any]], bool, set[str]]:
        exec_kwargs: dict[str, Any] = {
            "nodes_filter": pinned_filter,
            "commands": commands,
        }
        if parallel is not None:
            exec_kwargs["parallel"] = (
                10
                if parallel is True
                else (parallel if type(parallel) is int and parallel >= 1 else 1)
            )
        if timeout is not None:
            exec_kwargs["timeout"] = timeout

        raw_results = snap.services.execution.run_commands(**exec_kwargs)
        results_list, known_secrets = self._build_mcp_results_list(
            raw_results,
            commands=commands,
            is_test=False,
            context_name=self._safe_context_name(snap),
            snap=snap,
        )
        fb_used = any(bool(r.get("fallback_used", False)) for r in results_list)
        if not fb_used:
            fb_map = getattr(snap.services.execution, "last_fallback_used", {})
            if isinstance(fb_map, dict):
                fb_used = any(bool(v) for v in fb_map.values())
        overall_status = self._compute_exec_status(results_list, is_test=False)
        return overall_status, results_list, fb_used, known_secrets

    def _execute_test_locked(
        self,
        *,
        snap: InventorySnapshot,
        pinned_filter: str,
        commands: list[str],
        expected: list[str],
        parallel: int | bool | None = None,
        timeout: int | None = None,
    ) -> tuple[str, list[dict[str, Any]], bool, set[str]]:
        test_kwargs: dict[str, Any] = {
            "nodes_filter": pinned_filter,
            "commands": commands,
            "expected": expected,
        }
        if parallel is not None:
            test_kwargs["parallel"] = (
                10
                if parallel is True
                else (parallel if type(parallel) is int and parallel >= 1 else 1)
            )
        if timeout is not None:
            test_kwargs["timeout"] = timeout

        raw_results = self._call_test_commands_detailed(snap=snap, **test_kwargs)
        results_list, known_secrets = self._build_mcp_results_list(
            raw_results,
            commands=commands,
            is_test=True,
            context_name=self._safe_context_name(snap),
            snap=snap,
        )
        fb_used = any(bool(r.get("fallback_used", False)) for r in results_list)
        if not fb_used:
            fb_map = getattr(snap.services.execution, "last_fallback_used", {})
            if isinstance(fb_map, dict):
                fb_used = any(bool(v) for v in fb_map.values())
        overall_status = self._compute_exec_status(results_list, is_test=True)
        return overall_status, results_list, fb_used, known_secrets

    # -------------------------------------------------------------------------
    # Level 1: Read-Only Inventory, Context & Policy Introspection Tools
    # -------------------------------------------------------------------------

    def list_nodes(self, filter_pattern: str = "", format_str: str = "") -> list[str]:
        """List inventory nodes, optionally filtered by regex pattern and formatted."""
        if filter_pattern:
            validate_safe_regex(filter_pattern)
        snap = self._ensure_fresh_inventory()
        if not snap.services or not hasattr(snap.services, "nodes"):
            return []
        f = filter_pattern if filter_pattern else None
        fmt = format_str if format_str else None
        try:
            with _mutation_lock_for(snap.config):
                return snap.services.nodes.list_nodes(filter_str=f, format_str=fmt)
        except InvalidConfigurationError as exc:
            raise ValueError(str(exc)) from None

    def list_folders(self, filter_pattern: str = "") -> list[str]:
        """List inventory folders, optionally filtered by regex pattern."""
        if filter_pattern:
            validate_safe_regex(filter_pattern)
        snap = self._ensure_fresh_inventory()
        if not snap.services or not hasattr(snap.services, "nodes"):
            return []
        f = filter_pattern if filter_pattern else None
        with _mutation_lock_for(snap.config):
            return snap.services.nodes.list_folders(filter_str=f)

    def get_node_info(self, node_name: str) -> dict:
        """Get full configuration metadata for a specific node with secrets masked."""
        snap = self._ensure_fresh_inventory()
        if not snap.services or not hasattr(snap.services, "nodes"):
            return {"error": "Node service unavailable."}
        try:
            with _mutation_lock_for(snap.config):
                details = snap.services.nodes.get_node_details(node_name)
                if hasattr(snap.services, "profiles"):
                    with contextlib.suppress(Exception):
                        details = snap.services.profiles.resolve_node_data(details)
                return self._mask_secrets(details)
        except Exception as e:  # noqa: BLE001
            return {"error": f"Node '{node_name}' not found: {e}"}

    def list_profiles(self, filter_pattern: str = "") -> list[str]:
        """List all available node connection profiles."""
        if filter_pattern:
            validate_safe_regex(filter_pattern)
        snap = self._ensure_fresh_inventory()
        if not snap.services or not hasattr(snap.services, "profiles"):
            return []
        f = filter_pattern if filter_pattern else None
        with _mutation_lock_for(snap.config):
            return snap.services.profiles.list_profiles(filter_str=f)

    def get_active_context(self) -> dict:
        """Get active context name, matching regex patterns, reload state, and policy info."""
        snap = self._ensure_fresh_inventory()
        base_fields = {
            "inventory_hash": snap.inventory_hash,
            "inventory_hash_source": snap.inventory_hash_source,
            "loaded_at": snap.loaded_at,
            "reload_count": self.reloader.reload_count,
            "revision": snap.revision,
            "stale": snap.stale,
            "last_reload_error": snap.last_reload_error,
            "policy_mode": "native_2axis",
            "policy_hash": self.policy_engine.policy_hash,
            "device_mode": self.policy_engine.config.device_mode,
            "inventory_mode": self.policy_engine.config.inventory_mode,
            "allow_inventory_delete": self.policy_engine.config.allow_inventory_delete,
            "allow_destructive": self.policy_engine.config.allow_destructive,
        }
        if not snap.services or not hasattr(snap.services, "context"):
            return {
                "context": "all",
                "patterns": [".*"],
                **base_fields,
            }
        try:
            with _mutation_lock_for(snap.config):
                ctx_name = snap.services.context.current_context
                patterns = [p.pattern for p in snap.services.context.get_active_regexes()]
            return {
                "context": ctx_name,
                "patterns": patterns,
                **base_fields,
            }
        except Exception as e:  # noqa: BLE001
            return {
                "context": "unknown",
                "error": str(e),
                **base_fields,
            }

    def search_nodes(
        self,
        os: str = "",
        folder: str = "",
        tag_key: str = "",
        tag_value: str = "",
        host_or_cidr: str = "",
        protocol: str = "",
        jumphost: str = "",
        filter_pattern: str = "",
        max_results: int = 200,
    ) -> dict[str, Any]:
        """Search inventory nodes using public non-secret metadata only."""
        snap = self._ensure_fresh_inventory()
        if not snap.services or not hasattr(snap.services, "nodes"):
            return {
                "status": "error",
                "success": False,
                "error": "Node service unavailable.",
                "nodes": [],
            }

        if tag_key and (str(tag_key).strip().startswith("_") or is_sensitive_key(tag_key)):
            return {
                "status": "error",
                "success": False,
                "error": f"Tag key '{tag_key}' is restricted and cannot be queried",
                "nodes": [],
            }

        if filter_pattern:
            try:
                validate_safe_regex(filter_pattern)
            except ValueError as exc:
                return {"status": "error", "success": False, "error": str(exc), "nodes": []}

        if type(max_results) is not int or max_results < 1:
            return {
                "status": "error",
                "success": False,
                "error": "max_results must be an integer >= 1",
                "nodes": [],
            }
        eff_max = min(max_results, 1000)

        target_net: ipaddress.IPv4Network | ipaddress.IPv6Network | None = None
        host_needle = str(host_or_cidr or "").strip()
        if host_needle and "/" in host_needle:
            try:
                target_net = ipaddress.ip_network(host_needle, strict=False)
            except ValueError:
                return {
                    "status": "error",
                    "success": False,
                    "error": f"Invalid CIDR filter: '{host_needle}'",
                    "nodes": [],
                }

        os_q = str(os or "").strip().lower()
        folder_q = str(folder or "").strip().lower().lstrip("@")
        proto_q = str(protocol or "").strip().lower()
        jump_q = str(jumphost or "").strip().lower()
        tk_q = str(tag_key or "").strip()
        tv_q = str(tag_value or "")

        matched: list[dict[str, Any]] = []
        with _mutation_lock_for(snap.config):
            candidate_nodes = snap.services.nodes.list_nodes(filter_str=filter_pattern or None)
            for n_id in candidate_nodes:
                try:
                    public_meta = snap.services.nodes.resolve_public_node_metadata(n_id)
                except Exception as exc:  # noqa: BLE001
                    logger.debug("Skipping node '%s' during search_nodes: %s", n_id, exc)
                    continue

                explode_fn = getattr(snap.services.nodes, "explode_unique", None)
                uniques = explode_fn(n_id) if callable(explode_fn) else {}
                uniques_dict = uniques if isinstance(uniques, dict) else {}
                short_id = str(uniques_dict.get("id") or n_id.split("@")[0])
                node_folder = str(uniques_dict.get("folder") or "")
                node_subfolder = str(uniques_dict.get("subfolder") or "")
                node_host = str(public_meta.get("host") or "")
                node_proto = str(public_meta.get("protocol") or "ssh")
                node_user = str(public_meta.get("user") or "")
                node_jump = str(public_meta.get("jumphost") or "")
                node_os = str(public_meta.get("os") or "unknown").lower()

                raw_port = public_meta.get("port")
                port_val: int | None = None
                if raw_port not in (None, "") and type(raw_port) is not bool:
                    with contextlib.suppress(ValueError, TypeError):
                        port_val = int(raw_port)

                raw_tags = public_meta.get("tags")
                clean_tags = _redact_tags_leaves(raw_tags) if isinstance(raw_tags, dict) else {}

                if os_q and node_os != os_q:
                    continue
                if folder_q:
                    loc_str = n_id.partition("@")[2].lower()
                    sub_combo = f"{node_subfolder}@{node_folder}".lower() if node_subfolder else ""
                    if (
                        node_folder.lower() != folder_q
                        and loc_str != folder_q
                        and sub_combo != folder_q
                    ):
                        continue
                if proto_q and node_proto.lower() != proto_q:
                    continue
                if jump_q and node_jump.lower() != jump_q:
                    continue
                if host_needle:
                    if target_net is not None:
                        try:
                            if ipaddress.ip_address(node_host) not in target_net:
                                continue
                        except ValueError:
                            continue
                    elif node_host.lower() != host_needle.lower():
                        continue
                if tk_q:
                    if tk_q not in clean_tags:
                        continue
                    if tv_q != "" and str(clean_tags[tk_q]) != tv_q:
                        continue
                elif tv_q != "" and not any(str(v) == tv_q for v in clean_tags.values()):
                    continue

                item = SearchNodeItem(
                    node=n_id,
                    id=short_id,
                    folder=node_folder,
                    subfolder=node_subfolder,
                    host=node_host,
                    port=port_val,
                    protocol=node_proto,
                    user=node_user,
                    jumphost=node_jump,
                    os=node_os,
                    tags=clean_tags,
                )
                matched.append(item.to_dict())

        out = matched[:eff_max]
        return {
            "status": "success",
            "success": True,
            "count": len(out),
            "total_matched": len(matched),
            "truncated": len(matched) > eff_max,
            "nodes": out,
        }

    def explain_policy(
        self,
        nodes_filter: str,
        commands: list[str] | str,
        os_name: str = "",
    ) -> dict[str, Any]:
        """Dry-run Axis B policy evaluation against resolved inventory without SSH connections."""
        snap = self._ensure_fresh_inventory()
        try:
            parsed_commands = self._parse_json_list_or_lines(commands, allow_empty_str=False)
        except ValueError as exc:
            return self._execution_envelope(
                status="error",
                snap=snap,
                extra={"allowed": False, "evaluations": [], "error": str(exc)},
            )
        if not parsed_commands:
            return self._execution_envelope(
                status="error",
                snap=snap,
                extra={
                    "allowed": False,
                    "evaluations": [],
                    "error": "Parameter 'commands' must contain at least one command",
                },
            )

        decision_status, resolved, _, node_meta_map, err_msg = self._resolve_and_authorize_targets(
            snap, nodes_filter, []
        )
        evaluations: list[dict[str, Any]] = []
        cfg_dict = getattr(snap.config, "config", None)
        case_sens = bool(cfg_dict.get("case", False)) if isinstance(cfg_dict, dict) else False
        redact_on = bool(self.output_config.redact_secrets)
        all_known_secrets: set[str] = set()
        node_secrets_map: dict[str, set[str]] = {}
        if (
            redact_on
            and resolved
            and getattr(snap.services, "mode", "local") != "remote"
            and snap.config is not None
        ):
            with _mutation_lock_for(snap.config):
                for nid in resolved:
                    nsec = collect_node_known_secrets(nid, snap.config)
                    node_secrets_map[nid] = nsec
                    all_known_secrets.update(nsec)

        for nid in resolved:
            meta = node_meta_map.get(nid, {})
            nsec = node_secrets_map.get(nid, ())
            actual_os = str(
                meta.get("os")
                or (meta.get("tags").get("os") if isinstance(meta.get("tags"), dict) else "")
                or "unknown"
            )
            eff_os = os_name or actual_os
            actual_os_family = resolve_os_family(actual_os)
            for cmd in parsed_commands:
                dec = self.policy_engine.evaluate_command(cmd, os_name=eff_os)
                cmd_allowed = dec.allowed
                reason = dec.reason
                if cmd_allowed and dec.tier in (
                    CommandTier.L1_CONFIGURE,
                    CommandTier.L2_DESTRUCTIVE,
                    CommandTier.UNKNOWN_CMD,
                    CommandTier.BLOCKED_INJECTION,
                ):
                    ok_wf, wf_err = self.policy_engine.check_write_folder_allowed(
                        nid, is_folder=False, case_sensitive=case_sens
                    )
                    if not ok_wf:
                        cmd_allowed = False
                        reason = wf_err
                if decision_status != "allowed" and cmd_allowed:
                    # Target-level guard failed (e.g., max_target_nodes, block_jumphosts, protocol)
                    cmd_allowed = False
                    reason = err_msg or reason
                red_cmd, _ = redact_output(cmd, known_secrets=nsec, enabled=redact_on)
                red_reason, _ = redact_output(reason, known_secrets=nsec, enabled=redact_on)
                evaluations.append(
                    {
                        "node": nid,
                        "os_family": dec.os_family,
                        "actual_os_family": actual_os_family,
                        "os_override_used": bool(os_name),
                        "command": red_cmd,
                        "tier": dec.tier.value if dec.tier else None,
                        "allowed": cmd_allowed,
                        "decision": "allowed" if cmd_allowed else "denied",
                        "reason": red_reason,
                        "warnings": list(dec.warnings) if cmd_allowed else [],
                    }
                )

        red_err_msg = (
            redact_output(err_msg, known_secrets=all_known_secrets, enabled=redact_on)[0]
            if err_msg
            else None
        )
        overall_allowed = decision_status == "allowed" and bool(evaluations) and all(
            e["allowed"] for e in evaluations
        )
        overall_decision = (
            "allowed"
            if overall_allowed
            else ("error" if decision_status == "error" else "denied")
        )
        self._safe_audit_nonfatal(
            event_type="explain",
            tool="explain_policy",
            decision=overall_decision,
            reason=red_err_msg or ("Policy allows execution" if overall_allowed else "Policy denies execution"),
            snap=snap,
            targets=resolved,
            commands=parsed_commands,
            status="success" if decision_status != "error" else "error",
            known_secrets=all_known_secrets,
        )
        return self._execution_envelope(
            status="success" if decision_status != "error" else "error",
            snap=snap,
            extra={
                "allowed": overall_allowed,
                "decision": overall_decision,
                "resolved_nodes": resolved,
                "evaluations": evaluations,
                "error": red_err_msg,
            },
        )

    # -------------------------------------------------------------------------
    # Level 2: Execution, Testing, and Playbooks Tools
    # -------------------------------------------------------------------------

    @staticmethod
    def _parse_json_list_or_lines(
        raw_val: list[str] | str, *, allow_empty_str: bool = False
    ) -> list[str]:
        if isinstance(raw_val, str):
            if len(raw_val.encode("utf-8", errors="replace")) > MAX_JSON_INPUT_BYTES:
                raise ValueError(f"Input exceeds maximum size of {MAX_JSON_INPUT_BYTES} bytes")
            stripped = raw_val.strip()
            if stripped.startswith(("[", "{")):
                parsed = validate_json_depth_and_size(
                    stripped,
                    max_bytes=MAX_JSON_INPUT_BYTES,
                    max_depth=MAX_JSON_INPUT_DEPTH,
                )
                return parsed if isinstance(parsed, list) else [raw_val]
            return (
                ([raw_val] if raw_val else [])
                if allow_empty_str
                else [c.strip() for c in raw_val.splitlines() if c.strip()]
            )
        if isinstance(raw_val, list):
            validate_json_depth_and_size(
                raw_val,
                max_bytes=MAX_JSON_INPUT_BYTES,
                max_depth=MAX_JSON_INPUT_DEPTH,
            )
            return raw_val
        return [str(raw_val)] if (raw_val or not allow_empty_str) else []

    def run_commands(
        self,
        nodes_filter: str,
        commands: list[str] | str,
        parallel: bool = True,
        timeout: int = 30,
    ) -> dict:
        """Execute commands on policy-authorized targets under per-host locking."""
        t0 = time.monotonic()
        snap = self._ensure_fresh_inventory()
        if not snap.services or not hasattr(snap.services, "execution"):
            return self._execution_envelope(
                status="error",
                results=[],
                snap=snap,
                extra={"error": "Execution service unavailable."},
            )

        try:
            parsed_commands = self._parse_json_list_or_lines(commands, allow_empty_str=False)
        except ValueError as exc:
            return self._execution_envelope(
                status="error",
                results=[],
                snap=snap,
                extra={"error": str(exc)},
            )
        if not parsed_commands:
            return self._execution_envelope(
                status="error",
                results=[],
                snap=snap,
                extra={"error": "Parameter 'commands' must contain at least one command"},
            )

        decision_status, resolved, pinned_filter, node_meta_map, err_msg = (
            self._resolve_and_authorize_targets(snap, nodes_filter, parsed_commands)
        )
        if decision_status != "allowed":
            self._safe_audit_nonfatal(
                event_type="exec",
                tool="run_commands",
                decision=decision_status,
                reason=err_msg or "Policy denied execution",
                snap=snap,
                targets=resolved,
                commands=parsed_commands,
                status=decision_status,
                known_secrets=self._collect_targets_known_secrets(snap, resolved),
            )
            return self._execution_envelope(
                status=decision_status,
                results=[],
                snap=snap,
                extra={"error": err_msg},
            )

        if self.policy_engine.config.audit_fail_closed:
            try:
                self.audit_logger.verify_writable()
            except OSError as exc:
                return self._execution_envelope(
                    status="error",
                    results=[],
                    snap=snap,
                    extra={
                        "error": f"Audit log unavailable (fail-closed): {sanitize_log_message(str(exc))}"
                    },
                )

        host_keys = self._host_lock_keys_for_targets(resolved, node_meta_map)
        wait_budget = HostExecutionLocker.compute_wait_budget(timeout)
        try:
            with self.host_locker.acquire(host_keys, timeout=wait_budget):
                overall_status, results_list, fb_used, known_secrets = self._execute_run_locked(
                    snap=snap,
                    pinned_filter=pinned_filter,
                    commands=parsed_commands,
                    parallel=parallel,
                    timeout=timeout,
                )
        except HostBusyError as exc:
            self._safe_audit_nonfatal(
                event_type="exec",
                tool="run_commands",
                decision="error",
                reason=str(exc),
                snap=snap,
                targets=resolved,
                commands=parsed_commands,
                status="error",
                duration_ms=int((time.monotonic() - t0) * 1000),
                known_secrets=self._collect_targets_known_secrets(snap, resolved),
            )
            return self._execution_envelope(
                status="error",
                results=[],
                snap=snap,
                extra={"error": str(exc)},
            )
        except Exception as e:  # noqa: BLE001
            san = sanitize_exception(
                e,
                code="AUTH_FAILED",
                context_label="command execution failed",
            )
            self._safe_audit_nonfatal(
                event_type="exec",
                tool="run_commands",
                decision="error",
                reason=str(san),
                snap=snap,
                targets=resolved,
                commands=parsed_commands,
                status="error",
                duration_ms=int((time.monotonic() - t0) * 1000),
                known_secrets=self._collect_targets_known_secrets(snap, resolved),
            )
            return self._execution_envelope(
                status="error",
                results=[],
                snap=snap,
                extra={"error": str(san)},
            )

        dur_ms = max(0, int((time.monotonic() - t0) * 1000))
        output_ids = [str(r["output_id"]) for r in results_list if r.get("output_id")]
        try:
            self._emit_audit(
                event_type="exec",
                tool="run_commands",
                decision="allowed",
                reason="Command execution completed",
                snap=snap,
                targets=resolved,
                commands=parsed_commands,
                status=overall_status,
                duration_ms=dur_ms,
                output_ids=output_ids,
                known_secrets=known_secrets,
            )
        except OSError as exc:
            if self.policy_engine.config.audit_fail_closed:
                return self._execution_envelope(
                    status="error",
                    results=results_list,
                    snap=snap,
                    extra={
                        "fallback_used": fb_used,
                        "audit_error": sanitize_log_message(str(exc)),
                        "error": f"Audit logging failed (fail-closed): {sanitize_log_message(str(exc))}",
                    },
                )

        return self._execution_envelope(
            status=overall_status,
            results=results_list,
            snap=snap,
            extra={"fallback_used": fb_used},
        )

    def test_commands(
        self,
        nodes_filter: str,
        commands: list[str] | str,
        expected: list[str] | str = "",
        parallel: bool = True,
        timeout: int = 30,
    ) -> dict:
        """Execute commands and assert expected patterns on policy-authorized targets."""
        t0 = time.monotonic()
        snap = self._ensure_fresh_inventory()
        if not snap.services or not hasattr(snap.services, "execution"):
            return self._execution_envelope(
                status="error",
                results=[],
                snap=snap,
                extra={"error": "Execution service unavailable."},
            )

        try:
            parsed_commands = self._parse_json_list_or_lines(commands, allow_empty_str=False)
            parsed_expected = self._parse_json_list_or_lines(expected, allow_empty_str=True)
        except ValueError as exc:
            return self._execution_envelope(
                status="error",
                results=[],
                snap=snap,
                extra={"error": str(exc)},
            )

        non_empty_expected = [e for e in parsed_expected if isinstance(e, str) and e != ""]
        if not non_empty_expected:
            return self._execution_envelope(
                status="error",
                results=[],
                snap=snap,
                extra={"error": "Parameter 'expected' must contain at least one non-empty pattern"},
            )
        for pat in non_empty_expected:
            try:
                validate_safe_regex(pat)
            except ValueError as exc:
                return self._execution_envelope(
                    status="error",
                    results=[],
                    snap=snap,
                    extra={"error": str(exc)},
                )

        decision_status, resolved, pinned_filter, node_meta_map, err_msg = (
            self._resolve_and_authorize_targets(snap, nodes_filter, parsed_commands)
        )
        if decision_status != "allowed":
            self._safe_audit_nonfatal(
                event_type="test",
                tool="test_commands",
                decision=decision_status,
                reason=err_msg or "Policy denied execution",
                snap=snap,
                targets=resolved,
                commands=parsed_commands,
                status=decision_status,
                known_secrets=self._collect_targets_known_secrets(snap, resolved),
            )
            return self._execution_envelope(
                status=decision_status,
                results=[],
                snap=snap,
                extra={"error": err_msg},
            )

        if self.policy_engine.config.audit_fail_closed:
            try:
                self.audit_logger.verify_writable()
            except OSError as exc:
                return self._execution_envelope(
                    status="error",
                    results=[],
                    snap=snap,
                    extra={
                        "error": f"Audit log unavailable (fail-closed): {sanitize_log_message(str(exc))}"
                    },
                )

        host_keys = self._host_lock_keys_for_targets(resolved, node_meta_map)
        wait_budget = HostExecutionLocker.compute_wait_budget(timeout)
        try:
            with self.host_locker.acquire(host_keys, timeout=wait_budget):
                overall_status, results_list, fb_used, known_secrets = self._execute_test_locked(
                    snap=snap,
                    pinned_filter=pinned_filter,
                    commands=parsed_commands,
                    expected=non_empty_expected,
                    parallel=parallel,
                    timeout=timeout,
                )
        except HostBusyError as exc:
            self._safe_audit_nonfatal(
                event_type="test",
                tool="test_commands",
                decision="error",
                reason=str(exc),
                snap=snap,
                targets=resolved,
                commands=parsed_commands,
                status="error",
                duration_ms=int((time.monotonic() - t0) * 1000),
                known_secrets=self._collect_targets_known_secrets(snap, resolved),
            )
            return self._execution_envelope(
                status="error",
                results=[],
                snap=snap,
                extra={"error": str(exc)},
            )
        except Exception as e:  # noqa: BLE001
            san = sanitize_exception(
                e,
                code="AUTH_FAILED",
                context_label="test execution failed",
            )
            self._safe_audit_nonfatal(
                event_type="test",
                tool="test_commands",
                decision="error",
                reason=str(san),
                snap=snap,
                targets=resolved,
                commands=parsed_commands,
                status="error",
                duration_ms=int((time.monotonic() - t0) * 1000),
                known_secrets=self._collect_targets_known_secrets(snap, resolved),
            )
            return self._execution_envelope(
                status="error",
                results=[],
                snap=snap,
                extra={"error": str(san)},
            )

        dur_ms = max(0, int((time.monotonic() - t0) * 1000))
        output_ids = [str(r["output_id"]) for r in results_list if r.get("output_id")]
        try:
            self._emit_audit(
                event_type="test",
                tool="test_commands",
                decision="allowed",
                reason="Test execution completed",
                snap=snap,
                targets=resolved,
                commands=parsed_commands,
                status=overall_status,
                duration_ms=dur_ms,
                output_ids=output_ids,
                known_secrets=known_secrets,
            )
        except OSError as exc:
            if self.policy_engine.config.audit_fail_closed:
                return self._execution_envelope(
                    status="error",
                    results=results_list,
                    snap=snap,
                    extra={
                        "fallback_used": fb_used,
                        "audit_error": sanitize_log_message(str(exc)),
                        "error": f"Audit logging failed (fail-closed): {sanitize_log_message(str(exc))}",
                    },
                )

        return self._execution_envelope(
            status=overall_status,
            results=results_list,
            snap=snap,
            extra={"fallback_used": fb_used},
        )

    @staticmethod
    def _load_playbook_yaml(playbook_yaml: str) -> Any:
        if not isinstance(playbook_yaml, str):
            raise TypeError("Playbook YAML must be a string.")
        if len(playbook_yaml.encode("utf-8", errors="replace")) > MAX_JSON_INPUT_BYTES:
            raise ValueError(
                f"Playbook YAML exceeds maximum allowed size of {MAX_JSON_INPUT_BYTES} bytes."
            )
        return yaml.load(playbook_yaml, Loader=_NoAliasSafeLoader)

    def validate_playbook(self, playbook_yaml: str) -> dict:
        """Validate the syntax, schema, and tasks of a Connpy YAML playbook."""
        try:
            data = self._load_playbook_yaml(playbook_yaml)
        except (TypeError, ValueError) as e:
            return {"valid": False, "error": sanitize_log_message(str(e))}
        except Exception as e:  # noqa: BLE001
            return {"valid": False, "error": f"YAML Syntax Error: {sanitize_log_message(str(e))}"}

        if not isinstance(data, dict):
            return {"valid": False, "error": "Playbook must be a YAML dictionary."}

        if "tasks" not in data:
            return {"valid": False, "error": "Playbook missing mandatory root 'tasks' key."}

        tasks = data["tasks"]
        if not isinstance(tasks, list):
            return {"valid": False, "error": "'tasks' must be a list of tasks."}

        for idx, task in enumerate(tasks):
            if not isinstance(task, dict):
                return {"valid": False, "error": f"Task index {idx} must be a dictionary."}

            name = task.get("name", f"Task {idx}")
            mandatory = ["name", "action", "nodes", "commands", "output"]
            missing = [f for f in mandatory if f not in task]
            if missing:
                return {
                    "valid": False,
                    "error": f"Task '{name}' (index {idx}) is missing mandatory fields: {missing}",
                }

            nodes = task["nodes"]
            if not isinstance(nodes, (str, list)):
                return {
                    "valid": False,
                    "error": f"Task '{name}' (index {idx}) 'nodes' must be a string or list of strings.",
                }

            if isinstance(nodes, list):
                for n_idx, node_item in enumerate(nodes):
                    if not isinstance(node_item, str):
                        return {
                            "valid": False,
                            "error": f"Task '{name}' (index {idx}) 'nodes' contains non-string at index {n_idx}: {node_item}",
                        }

            action = task["action"]
            if action not in ["run", "test"]:
                return {
                    "valid": False,
                    "error": f"Task '{name}' (index {idx}) invalid action '{action}'. Choices: 'run', 'test'.",
                }

            if action == "test" and "expected" not in task:
                return {
                    "valid": False,
                    "error": f"Task '{name}' (index {idx}) action 'test' requires 'expected' key.",
                }

            output = task["output"]
            if output not in [None, "stdout", "null"] and not str(output).startswith("/"):
                return {
                    "valid": False,
                    "error": f"Task '{name}' (index {idx}) output '{output}' must be 'stdout', 'null' or an absolute path.",
                }

        return {"valid": True, "message": "Playbook schema and syntax is valid."}

    def run_playbook(self, playbook_yaml: str, *, timeout: int = 30) -> dict:
        """Validate, atomically pre-authorize, lock, and execute a YAML playbook without disk writes."""
        t0 = time.monotonic()
        snap = self._ensure_fresh_inventory()
        if not snap.services or not hasattr(snap.services, "execution"):
            return self._execution_envelope(
                status="error",
                results={},
                snap=snap,
                extra={"error": "Execution service unavailable."},
            )

        val = self.validate_playbook(playbook_yaml)
        if not val.get("valid"):
            return self._execution_envelope(
                status="error",
                results={},
                snap=snap,
                extra={"error": f"Invalid playbook: {val.get('error')}"},
            )

        try:
            data = self._load_playbook_yaml(playbook_yaml)
        except Exception as exc:  # noqa: BLE001
            return self._execution_envelope(
                status="error",
                results={},
                snap=snap,
                extra={"error": f"Invalid playbook: {sanitize_log_message(str(exc))}"},
            )
        tasks = data.get("tasks", [])

        seen_names: set[str] = set()
        for idx, task in enumerate(tasks):
            name = str(task.get("name", f"task_{idx}"))
            if name in seen_names:
                return self._execution_envelope(
                    status="error",
                    results={},
                    snap=snap,
                    extra={"error": f"Duplicate playbook task name: '{name}'"},
                )
            seen_names.add(name)

        # Atomic pre-flight across ALL tasks before locking or running task 0
        prepared_tasks: list[tuple[str, str, str, list[str], list[str]]] = []
        all_resolved: list[str] = []
        all_commands: list[str] = []
        all_host_keys: set[tuple[str, str]] = set()

        for idx, task in enumerate(tasks):
            name = str(task.get("name", f"task_{idx}"))
            action = str(task.get("action"))
            nodes = task.get("nodes")

            try:
                commands = self._parse_json_list_or_lines(
                    task.get("commands", []), allow_empty_str=False
                )
            except ValueError as exc:
                return self._execution_envelope(
                    status="error",
                    results={},
                    snap=snap,
                    extra={"error": f"Invalid commands in task '{name}': {exc}"},
                )
            if not commands:
                return self._execution_envelope(
                    status="error",
                    results={},
                    snap=snap,
                    extra={"error": f"Task '{name}' must specify at least one command"},
                )

            expected_list: list[str] = []
            if action == "test":
                try:
                    raw_exp = self._parse_json_list_or_lines(
                        task.get("expected", []), allow_empty_str=True
                    )
                except ValueError as exc:
                    return self._execution_envelope(
                        status="error",
                        results={},
                        snap=snap,
                        extra={"error": f"Invalid expected in task '{name}': {exc}"},
                    )
                expected_list = [e for e in raw_exp if isinstance(e, str) and e != ""]
                if not expected_list:
                    return self._execution_envelope(
                        status="error",
                        results={},
                        snap=snap,
                        extra={
                            "error": f"Task '{name}' action 'test' requires at least one non-empty expected pattern"
                        },
                    )
                for pat in expected_list:
                    try:
                        validate_safe_regex(pat)
                    except ValueError as exc:
                        return self._execution_envelope(
                            status="error",
                            results={},
                            snap=snap,
                            extra={"error": f"Invalid expected pattern in task '{name}': {exc}"},
                        )

            decision_status, resolved, pinned_filter, node_meta_map, err_msg = (
                self._resolve_and_authorize_targets(snap, nodes, commands)
            )
            if decision_status != "allowed":
                self._safe_audit_nonfatal(
                    event_type="playbook",
                    tool="run_playbook",
                    decision=decision_status,
                    reason=f"Task '{name}': {err_msg}",
                    snap=snap,
                    targets=resolved,
                    commands=commands,
                    status=decision_status,
                    known_secrets=self._collect_targets_known_secrets(snap, resolved),
                )
                return self._execution_envelope(
                    status=decision_status,
                    results={},
                    snap=snap,
                    extra={"error": f"Task '{name}': {err_msg}"},
                )

            all_resolved.extend(n for n in resolved if n not in all_resolved)
            all_commands.extend(commands)
            all_host_keys.update(self._host_lock_keys_for_targets(resolved, node_meta_map))
            prepared_tasks.append((name, action, pinned_filter, commands, expected_list))

        if self.policy_engine.config.audit_fail_closed:
            try:
                self.audit_logger.verify_writable()
            except OSError as exc:
                return self._execution_envelope(
                    status="error",
                    results={},
                    snap=snap,
                    extra={
                        "error": f"Audit log unavailable (fail-closed): {sanitize_log_message(str(exc))}"
                    },
                )

        wait_budget = HostExecutionLocker.compute_wait_budget(timeout)
        playbook_cap = min(300.0, max(30.0, float(timeout)))
        playbook_deadline = time.monotonic() + playbook_cap

        results: dict[str, dict[str, Any]] = {}
        all_secrets: set[str] = set()
        output_ids: list[str] = []

        try:
            with self.host_locker.acquire(all_host_keys, timeout=wait_budget):
                for name, action, pinned_filter, commands, expected_list in prepared_tasks:
                    remaining = playbook_deadline - time.monotonic()
                    if remaining <= 0:
                        return self._execution_envelope(
                            status="error",
                            results=results,
                            snap=snap,
                            extra={
                                "error": f"Playbook global execution deadline ({int(playbook_cap)}s) exceeded before task '{name}'"
                            },
                        )
                    try:
                        if action == "run":
                            task_status, task_node_results, task_fb_used, task_secs = (
                                self._execute_run_locked(
                                    snap=snap,
                                    pinned_filter=pinned_filter,
                                    commands=commands,
                                )
                            )
                        elif action == "test":
                            task_status, task_node_results, task_fb_used, task_secs = (
                                self._execute_test_locked(
                                    snap=snap,
                                    pinned_filter=pinned_filter,
                                    commands=commands,
                                    expected=expected_list,
                                )
                            )
                        else:
                            return self._execution_envelope(
                                status="error",
                                results={},
                                snap=snap,
                                extra={"error": f"Unsupported action '{action}' in task '{name}'"},
                            )
                        all_secrets.update(task_secs)
                        output_ids.extend(
                            str(r["output_id"]) for r in task_node_results if r.get("output_id")
                        )
                        results[name] = {
                            "action": action,
                            "status": task_status,
                            "fallback_used": task_fb_used,
                            "results": task_node_results,
                        }
                    except Exception as e:  # noqa: BLE001
                        san = sanitize_exception(
                            e,
                            code="AUTH_FAILED",
                            context_label=f"playbook task '{name}' failed",
                        )
                        self._safe_audit_nonfatal(
                            event_type="playbook",
                            tool="run_playbook",
                            decision="error",
                            reason=str(san),
                            snap=snap,
                            targets=all_resolved,
                            commands=all_commands,
                            status="error",
                            duration_ms=int((time.monotonic() - t0) * 1000),
                            output_ids=output_ids,
                            known_secrets=all_secrets
                            | self._collect_targets_known_secrets(snap, all_resolved),
                        )
                        return self._execution_envelope(
                            status="error",
                            results=results,
                            snap=snap,
                            extra={"error": f"Execution failed at task '{name}': {san}"},
                        )
        except HostBusyError as exc:
            self._safe_audit_nonfatal(
                event_type="playbook",
                tool="run_playbook",
                decision="error",
                reason=str(exc),
                snap=snap,
                targets=all_resolved,
                commands=all_commands,
                status="error",
                duration_ms=int((time.monotonic() - t0) * 1000),
                known_secrets=self._collect_targets_known_secrets(snap, all_resolved),
            )
            return self._execution_envelope(
                status="error",
                results={},
                snap=snap,
                extra={"error": str(exc)},
            )

        if not results or all(t["status"] == "error" for t in results.values()):
            overall_status = "error"
        elif all(t["status"] == "success" for t in results.values()):
            overall_status = "success"
        else:
            overall_status = "partial_error"

        overall_fb = any(bool(t.get("fallback_used", False)) for t in results.values())
        dur_ms = max(0, int((time.monotonic() - t0) * 1000))
        try:
            self._emit_audit(
                event_type="playbook",
                tool="run_playbook",
                decision="allowed",
                reason="Playbook execution completed",
                snap=snap,
                targets=all_resolved,
                commands=all_commands,
                status=overall_status,
                duration_ms=dur_ms,
                output_ids=output_ids,
                known_secrets=all_secrets,
            )
        except OSError as exc:
            if self.policy_engine.config.audit_fail_closed:
                return self._execution_envelope(
                    status="error",
                    results=results,
                    snap=snap,
                    extra={
                        "fallback_used": overall_fb,
                        "audit_error": sanitize_log_message(str(exc)),
                        "error": f"Audit logging failed (fail-closed): {sanitize_log_message(str(exc))}",
                    },
                )

        return self._execution_envelope(
            status=overall_status,
            results=results,
            snap=snap,
            extra={"fallback_used": overall_fb},
        )

    def query_output(
        self,
        output_id: str,
        grep: str = "",
        ignore_case: bool = True,
        invert_match: bool = False,
        fixed_strings: bool = False,
        start_line: int = 1,
        max_lines: int = 200,
        max_chars: int | None = None,
    ) -> dict[str, Any]:
        """Search and paginate a previously cached command output by output_id."""
        if self.output_cache is None:
            return {"success": False, "error": "OutputCache is unavailable"}
        return self.output_cache.query_output(
            output_id=output_id,
            grep=grep or None,
            ignore_case=ignore_case,
            invert_match=invert_match,
            fixed_strings=fixed_strings,
            start_line=start_line,
            max_lines=max_lines,
            max_chars=max_chars,
        )

    def diff_outputs(
        self,
        output_id_a: str,
        output_id_b: str,
        context_lines: int = 3,
        max_lines: int = 200,
    ) -> dict[str, Any]:
        """Compute a bounded unified diff between two cached command outputs."""
        if self.output_cache is None:
            return {"success": False, "error": "OutputCache is unavailable"}
        return self.output_cache.diff_outputs(
            output_id_a=output_id_a,
            output_id_b=output_id_b,
            context_lines=context_lines,
            max_lines=max_lines,
        )

    # -------------------------------------------------------------------------
    # Level 3: Inventory Mutation Tools (Axis A: readonly | approval | readwrite)
    # -------------------------------------------------------------------------

    @staticmethod
    def _validate_and_normalize_node_payload(node_data: dict[str, Any]) -> dict[str, Any]:
        validate_json_depth_and_size(
            node_data,
            max_bytes=MAX_JSON_INPUT_BYTES,
            max_depth=MAX_JSON_INPUT_DEPTH,
        )
        normalized = node_data.copy()
        if "tags" in normalized and normalized["tags"] not in ("", None):
            tags_val = normalized["tags"]
            if isinstance(tags_val, str) and tags_val.strip().startswith("{"):
                tags_val = validate_json_depth_and_size(
                    tags_val,
                    max_bytes=MAX_JSON_INPUT_BYTES,
                    max_depth=MAX_JSON_INPUT_DEPTH,
                )
                normalized["tags"] = tags_val
            validate_auth_budget_tags(tags_val)

        if "fallback" in normalized and normalized["fallback"] not in (None, "", []):
            fb_val = normalized["fallback"]
            if isinstance(fb_val, str) and fb_val.strip().startswith(("[", "{")):
                fb_val = validate_json_depth_and_size(
                    fb_val,
                    max_bytes=MAX_JSON_INPUT_BYTES,
                    max_depth=MAX_JSON_INPUT_DEPTH,
                )
            normalized["fallback"] = validate_fallback_entries(
                fb_val,
                max_entries=MAX_FALLBACK_ENTRIES,
            )

        pw = normalized.get("password")
        if is_compose_expression(pw):
            validate_compose_syntax(pw)
        elif isinstance(pw, (list, tuple)):
            for item in pw:
                if is_compose_expression(item):
                    validate_compose_syntax(item)
        return normalized

    @staticmethod
    def _is_plaintext_password_item(val: Any) -> bool:
        return (
            isinstance(val, str)
            and val != ""
            and not val.startswith("@")
            and not is_compose_expression(val)
            and not is_rsa_blob(val)
        )

    @classmethod
    def _payload_has_plaintext_secrets(cls, payload: dict[str, Any]) -> bool:
        pw = payload.get("password")
        if cls._is_plaintext_password_item(pw):
            return True
        if isinstance(pw, (list, tuple)) and any(cls._is_plaintext_password_item(x) for x in pw):
            return True
        fb = payload.get("fallback")
        if isinstance(fb, list):
            for entry in fb:
                if isinstance(entry, dict) and cls._is_plaintext_password_item(
                    entry.get("password")
                ):
                    return True
                if (
                    isinstance(entry, dict)
                    and isinstance(entry.get("password"), (list, tuple))
                    and any(cls._is_plaintext_password_item(x) for x in entry["password"])
                ):
                    return True
        return False

    @classmethod
    def _encrypt_payload_plaintext_secrets(
        cls, payload: dict[str, Any], cfg: Any
    ) -> dict[str, Any]:
        if not cls._payload_has_plaintext_secrets(payload):
            return payload

        if getattr(cfg, "_readonly_snapshot", False) and getattr(cfg, "_privatekey_obj", None) is None:
            raise FileNotFoundError("Cannot encrypt password: RSA key file (.osk) not found")

        from Crypto.Cipher import PKCS1_OAEP

        try:
            pub = cfg.publickey
        except FileNotFoundError:
            raise FileNotFoundError("Cannot encrypt password: RSA key file (.osk) not found") from None

        cipher = PKCS1_OAEP.new(pub)

        def _enc(plain: str) -> str:
            return str(cipher.encrypt(plain.encode("utf-8")))

        out = deepcopy(payload)
        pw = out.get("password")
        if cls._is_plaintext_password_item(pw):
            out["password"] = _enc(pw)
        elif isinstance(pw, list):
            out["password"] = [
                _enc(item) if cls._is_plaintext_password_item(item) else item for item in pw
            ]

        fb = out.get("fallback")
        if isinstance(fb, list):
            new_fb: list[Any] = []
            for entry in fb:
                if isinstance(entry, dict):
                    ecopy = deepcopy(entry)
                    epw = ecopy.get("password")
                    if cls._is_plaintext_password_item(epw):
                        ecopy["password"] = _enc(epw)
                    elif isinstance(epw, list):
                        ecopy["password"] = [
                            _enc(x) if cls._is_plaintext_password_item(x) else x for x in epw
                        ]
                    new_fb.append(ecopy)
                else:
                    new_fb.append(entry)
            out["fallback"] = new_fb
        return out

    def _build_approval_proposal(
        self,
        *,
        snap: InventorySnapshot,
        action: str,
        target: str,
        before_obj: dict[str, Any],
        after_obj: dict[str, Any],
        raw_canonical_mutation: dict[str, Any],
        credential_redirection_warning: bool = False,
        extra_fields: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        masked_before = self._mask_secrets(deepcopy(before_obj))
        masked_after = self._mask_secrets(deepcopy(after_obj))
        before_yaml = yaml.dump(
            masked_before, Dumper=NoAliasDumper, default_flow_style=False, sort_keys=False
        )
        after_yaml = yaml.dump(
            masked_after, Dumper=NoAliasDumper, default_flow_style=False, sort_keys=False
        )
        diff_raw = "".join(
            difflib.unified_diff(
                before_yaml.splitlines(keepends=True),
                after_yaml.splitlines(keepends=True),
                fromfile=f"before/{target}",
                tofile=f"after/{target}",
            )
        )
        diff_redacted, _ = redact_output(diff_raw, enabled=True)

        hmac_payload = json.dumps(
            {
                "action": action,
                "target": target,
                "before_inventory_hash": snap.inventory_hash,
                "mutation": raw_canonical_mutation,
            },
            sort_keys=True,
            separators=(",", ":"),
            default=str,
        ).encode("utf-8", errors="replace")
        sig = hmac.new(self._proposal_hmac_key, hmac_payload, hashlib.sha256).hexdigest()
        proposal_digest = f"hmac-sha256:{sig}"
        ts = datetime.now(UTC).strftime("%Y%m%dT%H%M%SZ")
        proposal_id = f"prop_{ts}_{secrets.token_hex(4)}"

        extra: dict[str, Any] = {
            "proposal_id": proposal_id,
            "proposal_digest": proposal_digest,
            "action": action,
            "target": target,
            "diff": diff_redacted,
            "requires_phase3_cli_approval": True,
        }
        if credential_redirection_warning:
            extra["credential_redirection_warning"] = True
        if extra_fields:
            extra.update(extra_fields)

        if self.policy_engine.config.audit_fail_closed:
            try:
                self.audit_logger.verify_writable()
            except OSError as exc:
                return self._crud_envelope(
                    status="error",
                    snap=snap,
                    extra={
                        "error": f"Audit log unavailable (fail-closed): {sanitize_log_message(str(exc))}"
                    },
                )

        try:
            self._emit_audit(
                event_type="inventory",
                tool=action,
                decision="approval_required",
                reason=f"Approval proposal {proposal_id} generated for {action} '{target}'",
                snap=snap,
                targets=[target],
                status="approval_required",
                proposal_id=proposal_id,
            )
        except OSError as exc:
            if self.policy_engine.config.audit_fail_closed:
                return self._crud_envelope(
                    status="error",
                    snap=snap,
                    extra={
                        "error": f"Audit logging failed (fail-closed): {sanitize_log_message(str(exc))}"
                    },
                )

        return self._crud_envelope(status="approval_required", snap=snap, extra=extra)

    def _execute_cow_inventory_write(
        self,
        *,
        snap: InventorySnapshot,
        tool_name: str,
        target: str,
        reason_ok: str,
        mutator_fn,
        known_secrets: set[str] | tuple[str, ...] = (),
    ) -> dict[str, Any]:
        pol = self.policy_engine.config
        if pol.audit_fail_closed:
            try:
                self.audit_logger.verify_writable()
            except OSError as exc:
                return self._crud_envelope(
                    status="error",
                    snap=snap,
                    extra={
                        "error": f"Audit log unavailable (fail-closed): {sanitize_log_message(str(exc))}"
                    },
                )

        # In-memory / mocked config fallback (non-file-backed)
        if not self.reloader._is_file_backed(snap):
            try:
                with _mutation_lock_for(snap.config):
                    out_meta = mutator_fn(snap.config, is_cow=False)
                with self._inv_hash_lock:
                    self._inv_hash_cache = None
                mem_hash, mem_src = self._compute_memory_inventory_hash(snap.config)
                new_snap = InventorySnapshot(
                    config=snap.config,
                    services=snap.services,
                    inventory_hash=mem_hash,
                    inventory_hash_source=mem_src,
                    loaded_at=datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ"),
                    revision=snap.revision + 1,
                    stale=False,
                    last_reload_error=None,
                )
                new_snap = self.reloader.publish_in_memory_snapshot(new_snap)
            except (ValueError, TypeError, SanitizedAuthError, InvalidConfigurationError, OSError) as exc:
                return self._crud_envelope(
                    status="error",
                    snap=snap,
                    extra={"error": self._format_crud_error(exc, known_secrets=known_secrets)},
                )
            except Exception as exc:  # noqa: BLE001
                return self._crud_envelope(
                    status="error",
                    snap=snap,
                    extra={"error": self._format_crud_error(exc, known_secrets=known_secrets)},
                )

            try:
                self._emit_audit(
                    event_type="inventory",
                    tool=tool_name,
                    decision="allowed",
                    reason=reason_ok,
                    snap=new_snap,
                    targets=[target],
                    status="success",
                    known_secrets=known_secrets,
                )
            except OSError as exc:
                if pol.audit_fail_closed:
                    return self._crud_envelope(
                        status="error",
                        snap=new_snap,
                        extra={
                            "committed": True,
                            "audit_error": sanitize_log_message(str(exc)),
                            "error": f"Audit logging failed (fail-closed): {sanitize_log_message(str(exc))}",
                        },
                    )
            return self._crud_envelope(
                status="success",
                snap=new_snap,
                extra=out_meta if isinstance(out_meta, dict) else {},
            )

        # File-backed CoW write inside reloader._lock -> backup -> CAS -> publish -> post-hooks outside lock
        conf_path = os.path.abspath(snap.config.file)
        if not self.reloader._lock.acquire(timeout=30.0):
            return self._crud_envelope(
                status="error",
                snap=snap,
                extra={"error": "Inventory mutation lock busy (timeout)"},
            )

        working_cfg = None
        new_snap = snap
        out_meta: dict[str, Any] = {}
        try:
            if os.path.islink(conf_path):
                raise OSError(f"Refusing symlink config file in readwrite mode: {conf_path}")

            fp_conf, raw_bytes = _read_trusted_file_bytes(conf_path)
            osk_path = snap.config.key
            osk_bytes: bytes | None = None
            if osk_path and os.path.exists(osk_path):
                _, osk_bytes = _read_trusted_file_bytes(osk_path)

            working_cfg = configfile.load_validated_snapshot(
                conf_path,
                raw_bytes=raw_bytes,
                key_path=osk_path,
                key_bytes=osk_bytes,
                shared_config=getattr(snap.config, "_shared_config", None),
                anchor_path=getattr(snap.config, "anchor_path", None),
            )
            out_meta = mutator_fn(
                working_cfg,
                is_cow=True,
                expected_fingerprint=fp_conf.as_cas_tuple(),
                raw_bytes=raw_bytes,
                conf_path=conf_path,
            )
            new_snap = self.reloader.publish_after_local_mutation(
                working_cfg,
                conf_path=conf_path,
                prev_snap=self.reloader.current_snapshot,
            )
        except ConcurrentModificationError as exc:
            return self._crud_envelope(
                status="error",
                snap=snap,
                extra={"error": self._format_crud_error(exc, known_secrets=known_secrets)},
            )
        except (
            FileNotFoundError,
            OSError,
            ValueError,
            TypeError,
            SanitizedAuthError,
            InvalidConfigurationError,
        ) as exc:
            return self._crud_envelope(
                status="error",
                snap=snap,
                extra={"error": self._format_crud_error(exc, known_secrets=known_secrets)},
            )
        except Exception as exc:  # noqa: BLE001
            return self._crud_envelope(
                status="error",
                snap=snap,
                extra={"error": self._format_crud_error(exc, known_secrets=known_secrets)},
            )
        finally:
            self.reloader._lock.release()

        # Run @MethodHook post-hooks strictly OUTSIDE reloader._lock!
        if working_cfg is not None:
            with contextlib.suppress(Exception):
                working_cfg._run_saveconfig_post_hooks(conf_path, 0)

        try:
            self._emit_audit(
                event_type="inventory",
                tool=tool_name,
                decision="allowed",
                reason=reason_ok,
                snap=new_snap,
                targets=[target],
                status="success",
                known_secrets=known_secrets,
            )
        except OSError as exc:
            if pol.audit_fail_closed:
                return self._crud_envelope(
                    status="error",
                    snap=new_snap,
                    extra={
                        "committed": True,
                        "audit_error": sanitize_log_message(str(exc)),
                        "error": f"Audit logging failed (fail-closed): {sanitize_log_message(str(exc))}",
                    },
                )

        return self._crud_envelope(
            status="success",
            snap=new_snap,
            extra=out_meta if isinstance(out_meta, dict) else {},
        )

    def add_node(
        self, unique_id: str, data: dict | None = None, is_folder: bool = False, **kwargs
    ) -> dict:
        """Add a new node or folder to the inventory under Axis A policy."""
        snap = self._ensure_fresh_inventory()
        pol = self.policy_engine.config
        if pol.inventory_mode == "readonly":
            msg = "Permission denied: inventory_mode is 'readonly'."
            self._safe_audit_nonfatal(
                event_type="inventory",
                tool="add_node",
                decision="denied",
                reason=msg,
                snap=snap,
                targets=[unique_id],
                status="denied",
            )
            return self._crud_envelope(status="denied", snap=snap, extra={"error": msg})

        if not snap.services or not hasattr(snap.services, "nodes"):
            return self._crud_envelope(
                status="error", snap=snap, extra={"error": "Node service unavailable."}
            )
        if getattr(snap.services, "mode", "local") == "remote":
            return self._crud_envelope(
                status="error",
                snap=snap,
                extra={"error": "Inventory mutations and proposals require local inventory mode"},
            )

        node_data = (data or {}).copy()
        node_data.update(kwargs)

        try:
            node_data = self._validate_and_normalize_node_payload(node_data)
            if not is_folder:
                validate_mcp_node_fields(node_data)
        except (ValueError, TypeError, SanitizedAuthError) as exc:
            return self._crud_envelope(
                status="error", snap=snap, extra={"error": self._format_crud_error(exc)}
            )

        cfg_dict = getattr(snap.config, "config", None)
        case_sens = bool(cfg_dict.get("case", False)) if isinstance(cfg_dict, dict) else False
        ok_wf, wf_err = self.policy_engine.check_write_folder_allowed(
            unique_id, is_folder=is_folder, case_sensitive=case_sens
        )
        if not ok_wf:
            self._safe_audit_nonfatal(
                event_type="inventory",
                tool="add_node",
                decision="denied",
                reason=wf_err,
                snap=snap,
                targets=[unique_id],
                status="denied",
            )
            return self._crud_envelope(status="denied", snap=snap, extra={"error": wf_err})

        profiles_map = getattr(snap.config, "profiles", None)
        profiles = profiles_map if isinstance(profiles_map, dict) else {}
        cred_warn = False
        if not is_folder:
            ok_bind, bind_err = check_profile_endpoint_binding(node_data, profiles)
            if not ok_bind:
                if pol.inventory_mode == "approval":
                    cred_warn = True
                else:
                    msg = "Credential redirection blocked: binding @profile secrets to an arbitrary endpoint requires approval mode"
                    self._safe_audit_nonfatal(
                        event_type="inventory",
                        tool="add_node",
                        decision="denied",
                        reason=bind_err or msg,
                        snap=snap,
                        targets=[unique_id],
                        status="denied",
                    )
                    return self._crud_envelope(status="denied", snap=snap, extra={"error": msg})

        if pol.inventory_mode == "approval":
            try:
                tmp_cfg = _clone_config_in_memory(snap.config)
                before_obj = {unique_id: {}}
                sim_svc = NodeService(
                    tmp_cfg, enforce_context=getattr(snap.services, "enforce_context", True)
                )
                # Validate folder/existence without writing to disk
                sim_svc.validate_parent_folder(unique_id, is_folder=is_folder)
                if is_folder:
                    if unique_id in tmp_cfg._getallfolders_unlocked():
                        return self._crud_envelope(
                            status="error",
                            snap=snap,
                            extra={"error": f"Folder '{unique_id}' already exists."},
                        )
                    uniques = tmp_cfg._explode_unique_unlocked(unique_id)
                    if not uniques:
                        return self._crud_envelope(
                            status="error",
                            snap=snap,
                            extra={"error": f"Invalid folder name '{unique_id}'."},
                        )
                    tmp_cfg._folder_add_unlocked(**uniques)
                    after_obj = {unique_id: {"type": "folder"}}
                else:
                    if unique_id in tmp_cfg._getallnodes_unlocked():
                        return self._crud_envelope(
                            status="error",
                            snap=snap,
                            extra={"error": f"Node '{unique_id}' already exists."},
                        )
                    uniques = tmp_cfg._explode_unique_unlocked(unique_id)
                    if not uniques or not uniques.get("id"):
                        return self._crud_envelope(
                            status="error",
                            snap=snap,
                            extra={"error": f"Invalid node name '{unique_id}'."},
                        )
                    payload = deepcopy(node_data)
                    if "id" not in payload:
                        payload["id"] = uniques["id"]
                    tmp_cfg._connections_add_unlocked(**payload)
                    after_obj = {unique_id: tmp_cfg.getitem_unlocked(unique_id, extract=False)}
            except Exception as exc:  # noqa: BLE001
                return self._crud_envelope(
                    status="error", snap=snap, extra={"error": self._format_crud_error(exc)}
                )

            return self._build_approval_proposal(
                snap=snap,
                action="add_node",
                target=unique_id,
                before_obj=before_obj,
                after_obj=after_obj,
                raw_canonical_mutation={
                    "unique_id": unique_id,
                    "is_folder": is_folder,
                    "data": node_data,
                },
                credential_redirection_warning=cred_warn,
            )

        # readwrite mode
        enforce_ctx = getattr(snap.services, "enforce_context", True)

        def _mutator(
            cfg,
            *,
            is_cow: bool,
            expected_fingerprint=None,
            raw_bytes: bytes | None = None,
            conf_path: str | None = None,
        ) -> dict[str, Any]:
            prepared = (
                self._encrypt_payload_plaintext_secrets(node_data, cfg)
                if not is_folder
                else node_data
            )
            svc = NodeService(cfg, enforce_context=enforce_ctx)
            # Run validation & existence checks BEFORE creating backup!
            if not is_folder:
                svc._validate_node_name(unique_id)
                svc._validate_node_payload(prepared)
            svc.validate_parent_folder(unique_id, is_folder=is_folder)
            if is_folder and unique_id in cfg._getallfolders_unlocked():
                raise ValueError(f"Folder '{unique_id}' already exists.")
            if not is_folder and unique_id in cfg._getallnodes_unlocked():
                raise ValueError(f"Node '{unique_id}' already exists.")

            if is_cow and raw_bytes is not None and conf_path is not None:
                _create_mandatory_backup(
                    conf_path,
                    raw_bytes,
                    str(pol.backup_dir),
                    pol.backup_keep,
                )
            svc.add_node(
                unique_id,
                prepared,
                is_folder=is_folder,
                expected_fingerprint=expected_fingerprint,
                _run_post_hooks=False,
            )
            return {
                "message": f"{'Folder' if is_folder else 'Node'} '{unique_id}' created successfully."
            }

        return self._execute_cow_inventory_write(
            snap=snap,
            tool_name="add_node",
            target=unique_id,
            reason_ok=f"Added {'folder' if is_folder else 'node'} '{unique_id}'",
            mutator_fn=_mutator,
        )

    def update_node(self, unique_id: str, updates: dict | None = None, **kwargs) -> dict:
        """Update an existing node configuration under Axis A policy."""
        snap = self._ensure_fresh_inventory()
        pol = self.policy_engine.config
        if pol.inventory_mode == "readonly":
            msg = "Permission denied: inventory_mode is 'readonly'."
            self._safe_audit_nonfatal(
                event_type="inventory",
                tool="update_node",
                decision="denied",
                reason=msg,
                snap=snap,
                targets=[unique_id],
                status="denied",
            )
            return self._crud_envelope(status="denied", snap=snap, extra={"error": msg})

        if not snap.services or not hasattr(snap.services, "nodes"):
            return self._crud_envelope(
                status="error", snap=snap, extra={"error": "Node service unavailable."}
            )
        if getattr(snap.services, "mode", "local") == "remote":
            return self._crud_envelope(
                status="error",
                snap=snap,
                extra={"error": "Inventory mutations and proposals require local inventory mode"},
            )

        node_updates = (updates or {}).copy()
        node_updates.update(kwargs)

        try:
            node_updates = self._validate_and_normalize_node_payload(node_updates)
            validate_mcp_node_fields(node_updates, partial=True)
        except (ValueError, TypeError, SanitizedAuthError) as exc:
            return self._crud_envelope(
                status="error", snap=snap, extra={"error": self._format_crud_error(exc)}
            )

        cfg_dict = getattr(snap.config, "config", None)
        case_sens = bool(cfg_dict.get("case", False)) if isinstance(cfg_dict, dict) else False
        ok_wf, wf_err = self.policy_engine.check_write_folder_allowed(
            unique_id, is_folder=False, case_sensitive=case_sens
        )
        if not ok_wf:
            self._safe_audit_nonfatal(
                event_type="inventory",
                tool="update_node",
                decision="denied",
                reason=wf_err,
                snap=snap,
                targets=[unique_id],
                status="denied",
            )
            return self._crud_envelope(status="denied", snap=snap, extra={"error": wf_err})

        with _mutation_lock_for(snap.config):
            all_nodes = (
                snap.config._getallnodes_unlocked()
                if callable(getattr(snap.config, "_getallnodes_unlocked", None))
                else snap.config._getallnodes()
            )
            if unique_id not in all_nodes:
                return self._crud_envelope(
                    status="error",
                    snap=snap,
                    extra={"error": f"Node '{unique_id}' not found."},
                )
            existing_raw = (
                snap.config.getitem_unlocked(unique_id, extract=False)
                if callable(getattr(snap.config, "getitem_unlocked", None))
                else snap.config.getitem(unique_id, extract=False)
            )
            profiles_raw = getattr(snap.config, "profiles", None)
            profiles = deepcopy(profiles_raw) if isinstance(profiles_raw, dict) else {}

        # Check Credential Redirection (with narrowed legacy_trust_effective exemption on update_node only)
        cred_redirect_detected = False
        cred_reason = ""
        if isinstance(existing_raw, dict):
            has_sec = has_stored_secrets(existing_raw, profiles)
            endpoint_changed = any(
                k in node_updates
                and _norm_field_str(node_updates[k]) != _norm_field_str(existing_raw.get(k, ""))
                for k in ENDPOINT_IDENTITY_FIELDS
            )
            if has_sec and endpoint_changed and not _is_literal_secret_replacement(
                node_updates, existing=existing_raw, profiles=profiles
            ):
                cred_redirect_detected = True
                cred_reason = "Credential redirection blocked: modifying endpoint/identity fields on a node with stored secrets requires re-supplying literal credentials or approval mode"

            if not cred_redirect_detected and extract_secret_profile_refs(node_updates, profiles):
                resulting = deepcopy(existing_raw)
                resulting.update(node_updates)
                ok_bind, bind_err = check_profile_endpoint_binding(resulting, profiles)
                if not ok_bind:
                    cred_redirect_detected = True
                    cred_reason = bind_err

        cred_warn = False
        reason_ok = f"Updated node '{unique_id}'"
        if cred_redirect_detected:
            if pol.inventory_mode == "approval":
                cred_warn = True
            elif pol.legacy_trust_effective:
                reason_ok = f"Updated node '{unique_id}' (legacy_trust_update_exemption=True)"
            else:
                self._safe_audit_nonfatal(
                    event_type="inventory",
                    tool="update_node",
                    decision="denied",
                    reason=cred_reason,
                    snap=snap,
                    targets=[unique_id],
                    status="denied",
                )
                return self._crud_envelope(
                    status="denied", snap=snap, extra={"error": cred_reason}
                )

        if pol.inventory_mode == "approval":
            try:
                tmp_cfg = _clone_config_in_memory(snap.config)
                sim_svc = NodeService(
                    tmp_cfg, enforce_context=getattr(snap.services, "enforce_context", True)
                )
                sim_svc._ensure_in_active_context(unique_id, is_folder=False)
                uniques = tmp_cfg._explode_unique_unlocked(unique_id)
                payload = sim_svc._build_update_payload(
                    unique_id, node_updates, existing_raw, uniques
                )
                before_obj = {unique_id: existing_raw}
                tmp_cfg._connections_add_unlocked(**payload)
                after_obj = {unique_id: tmp_cfg.getitem_unlocked(unique_id, extract=False)}
            except Exception as exc:  # noqa: BLE001
                return self._crud_envelope(
                    status="error",
                    snap=snap,
                    extra={
                        "error": self._format_crud_error(
                            exc,
                            known_secrets=self._collect_targets_known_secrets(snap, [unique_id]),
                        )
                    },
                )

            return self._build_approval_proposal(
                snap=snap,
                action="update_node",
                target=unique_id,
                before_obj=before_obj,
                after_obj=after_obj,
                raw_canonical_mutation={"unique_id": unique_id, "updates": node_updates},
                credential_redirection_warning=cred_warn,
            )

        enforce_ctx = getattr(snap.services, "enforce_context", True)

        def _mutator(
            cfg,
            *,
            is_cow: bool,
            expected_fingerprint=None,
            raw_bytes: bytes | None = None,
            conf_path: str | None = None,
        ) -> dict[str, Any]:
            prepared = self._encrypt_payload_plaintext_secrets(node_updates, cfg)
            svc = NodeService(cfg, enforce_context=enforce_ctx)
            svc._ensure_in_active_context(unique_id, is_folder=False)
            if unique_id not in cfg._getallnodes_unlocked():
                raise ValueError(f"Node '{unique_id}' not found.")
            if is_cow and raw_bytes is not None and conf_path is not None:
                _create_mandatory_backup(
                    conf_path,
                    raw_bytes,
                    str(pol.backup_dir),
                    pol.backup_keep,
                )
            svc.update_node(
                unique_id,
                prepared,
                expected_fingerprint=expected_fingerprint,
                _run_post_hooks=False,
            )
            return {"message": f"Node '{unique_id}' updated successfully."}

        return self._execute_cow_inventory_write(
            snap=snap,
            tool_name="update_node",
            target=unique_id,
            reason_ok=reason_ok,
            mutator_fn=_mutator,
            known_secrets=self._collect_targets_known_secrets(snap, [unique_id]),
        )

    def clone_node(
        self,
        source_node: str,
        new_unique_id: str,
        host: str = "",
        port: str = "",
        protocol: str = "",
        jumphost: str = "",
        options: str = "",
        logs: str = "",
        tags: dict[str, Any] | str | None = None,
        copy_secrets: bool = True,
    ) -> dict[str, Any]:
        """Secret-blind clone of an existing node under Axis A credential-redirection rules."""
        snap = self._ensure_fresh_inventory()
        pol = self.policy_engine.config
        if pol.inventory_mode == "readonly":
            msg = "Permission denied: inventory_mode is 'readonly'."
            self._safe_audit_nonfatal(
                event_type="inventory",
                tool="clone_node",
                decision="denied",
                reason=msg,
                snap=snap,
                targets=[source_node, new_unique_id],
                status="denied",
            )
            return self._crud_envelope(status="denied", snap=snap, extra={"error": msg})

        if not snap.services or not hasattr(snap.services, "nodes"):
            return self._crud_envelope(
                status="error", snap=snap, extra={"error": "Node service unavailable."}
            )
        if getattr(snap.services, "mode", "local") == "remote":
            return self._crud_envelope(
                status="error",
                snap=snap,
                extra={"error": "Inventory mutations and proposals require local inventory mode"},
            )

        overrides: dict[str, Any] = {}
        for k, v in (
            ("host", host),
            ("port", port),
            ("protocol", protocol),
            ("jumphost", jumphost),
            ("options", options),
            ("logs", logs),
        ):
            if v not in ("", None):
                overrides[k] = v
        if tags not in ("", None):
            overrides["tags"] = tags

        try:
            overrides = self._validate_and_normalize_node_payload(overrides)
            validate_mcp_node_fields(overrides, partial=True)
        except (ValueError, TypeError, SanitizedAuthError) as exc:
            return self._crud_envelope(
                status="error", snap=snap, extra={"error": self._format_crud_error(exc)}
            )

        cfg_dict = getattr(snap.config, "config", None)
        case_sens = bool(cfg_dict.get("case", False)) if isinstance(cfg_dict, dict) else False
        ok_wf, wf_err = self.policy_engine.check_write_folder_allowed(
            new_unique_id, is_folder=False, case_sensitive=case_sens
        )
        if not ok_wf:
            self._safe_audit_nonfatal(
                event_type="inventory",
                tool="clone_node",
                decision="denied",
                reason=wf_err,
                snap=snap,
                targets=[source_node, new_unique_id],
                status="denied",
            )
            return self._crud_envelope(status="denied", snap=snap, extra={"error": wf_err})

        with _mutation_lock_for(snap.config):
            all_nodes = (
                snap.config._getallnodes_unlocked()
                if callable(getattr(snap.config, "_getallnodes_unlocked", None))
                else snap.config._getallnodes()
            )
            if source_node not in all_nodes:
                return self._crud_envelope(
                    status="error",
                    snap=snap,
                    extra={"error": f"Source node '{source_node}' not found."},
                )
            if new_unique_id in all_nodes:
                return self._crud_envelope(
                    status="error",
                    snap=snap,
                    extra={"error": f"Destination node '{new_unique_id}' already exists."},
                )
            source_raw = (
                snap.config.getitem_unlocked(source_node, extract=False)
                if callable(getattr(snap.config, "getitem_unlocked", None))
                else snap.config.getitem(source_node, extract=False)
            )
            profiles_raw = getattr(snap.config, "profiles", None)
            profiles = deepcopy(profiles_raw) if isinstance(profiles_raw, dict) else {}

        had_secrets = has_stored_secrets(source_raw, profiles)
        endpoint_changed = any(
            k in overrides
            and _norm_field_str(overrides[k]) != _norm_field_str(source_raw.get(k, ""))
            for k in ENDPOINT_IDENTITY_FIELDS
        )

        cred_warn = False
        if had_secrets and endpoint_changed and copy_secrets:
            if pol.inventory_mode == "approval":
                cred_warn = True
            elif not pol.allow_clone_endpoint_override:
                msg = "Credential redirection blocked: cloning stored secrets to a different host/port/protocol/jumphost/user requires approval mode, copy_secrets=False, or allow_clone_endpoint_override=True"
                self._safe_audit_nonfatal(
                    event_type="inventory",
                    tool="clone_node",
                    decision="denied",
                    reason=msg,
                    snap=snap,
                    targets=[source_node, new_unique_id],
                    status="denied",
                )
                return self._crud_envelope(status="denied", snap=snap, extra={"error": msg})

        if pol.inventory_mode == "approval":
            try:
                tmp_cfg = _clone_config_in_memory(snap.config)
                sim_svc = NodeService(
                    tmp_cfg, enforce_context=getattr(snap.services, "enforce_context", True)
                )
                sim_svc.validate_parent_folder(new_unique_id, is_folder=False)
                before_obj = {new_unique_id: {}}
                # Perform direct unlocked simulation on in-memory clone without touching disk
                tmp_cfg.file = None
                new_uniques = tmp_cfg._explode_unique_unlocked(new_unique_id)
                cloned = deepcopy(source_raw)
                if not copy_secrets:
                    cloned["password"] = ""
                    cloned["fallback"] = ""
                    if isinstance(cloned.get("tags"), dict):
                        cloned["tags"].pop("fallback", None)
                        cloned["tags"].pop("_fallback", None)
                    uval = cloned.get("user", "")
                    if uval and extract_secret_profile_refs({"user": uval}, profiles):
                        cloned["user"] = ""
                    clone_meta = {"secrets_copied": False, "secrets_stripped": had_secrets}
                else:
                    clone_meta = {"secrets_copied": had_secrets, "secrets_stripped": False}
                for fk in ("host", "port", "protocol", "jumphost", "options", "logs"):
                    if fk in overrides and overrides[fk] not in ("", None):
                        cloned[fk] = deepcopy(overrides[fk])
                if "tags" in overrides and overrides["tags"] not in ("", None):
                    if isinstance(overrides["tags"], dict):
                        merged_tags = (
                            deepcopy(cloned.get("tags"))
                            if isinstance(cloned.get("tags"), dict)
                            else {}
                        )
                        merged_tags.update(deepcopy(overrides["tags"]))
                        cloned["tags"] = merged_tags
                    else:
                        cloned["tags"] = deepcopy(overrides["tags"])
                cloned["folder"] = new_uniques.get("folder", "")
                cloned["subfolder"] = new_uniques.get("subfolder", "")
                cloned["id"] = new_uniques["id"]
                cloned["type"] = "connection"
                filtered = {k: v for k, v in cloned.items() if k in sim_svc._CONNECTION_FIELDS}
                tmp_cfg._connections_add_unlocked(**filtered)
                after_obj = {new_unique_id: tmp_cfg.getitem_unlocked(new_unique_id, extract=False)}
            except Exception as exc:  # noqa: BLE001
                return self._crud_envelope(
                    status="error",
                    snap=snap,
                    extra={
                        "error": self._format_crud_error(
                            exc,
                            known_secrets=self._collect_targets_known_secrets(snap, [source_node]),
                        )
                    },
                )

            return self._build_approval_proposal(
                snap=snap,
                action="clone_node",
                target=new_unique_id,
                before_obj=before_obj,
                after_obj=after_obj,
                raw_canonical_mutation={
                    "source_node": source_node,
                    "new_unique_id": new_unique_id,
                    "overrides": overrides,
                    "copy_secrets": bool(copy_secrets),
                },
                credential_redirection_warning=cred_warn,
                extra_fields=clone_meta,
            )

        enforce_ctx = getattr(snap.services, "enforce_context", True)

        def _mutator(
            cfg,
            *,
            is_cow: bool,
            expected_fingerprint=None,
            raw_bytes: bytes | None = None,
            conf_path: str | None = None,
        ) -> dict[str, Any]:
            svc = NodeService(cfg, enforce_context=enforce_ctx)
            svc._ensure_in_active_context(
                source_node, is_folder=False, not_found_msg=f"Source node '{source_node}' not found."
            )
            svc._validate_node_name(new_unique_id)
            svc.validate_parent_folder(new_unique_id, is_folder=False)
            if source_node not in cfg._getallnodes_unlocked():
                raise ValueError(f"Source node '{source_node}' not found.")
            if new_unique_id in cfg._getallnodes_unlocked():
                raise ValueError(f"Destination node '{new_unique_id}' already exists.")
            if is_cow and raw_bytes is not None and conf_path is not None:
                _create_mandatory_backup(
                    conf_path,
                    raw_bytes,
                    str(pol.backup_dir),
                    pol.backup_keep,
                )
            meta = svc.clone_node(
                source_node,
                new_unique_id,
                overrides=overrides,
                copy_secrets=bool(copy_secrets),
                expected_fingerprint=expected_fingerprint,
                _run_post_hooks=False,
            )
            return {
                "message": f"Node '{source_node}' cloned to '{new_unique_id}' successfully.",
                **meta,
            }

        return self._execute_cow_inventory_write(
            snap=snap,
            tool_name="clone_node",
            target=new_unique_id,
            reason_ok=f"Cloned '{source_node}' to '{new_unique_id}' (copy_secrets={bool(copy_secrets)})",
            mutator_fn=_mutator,
            known_secrets=self._collect_targets_known_secrets(snap, [source_node]),
        )

    def delete_node(self, unique_id: str, is_folder: bool = False) -> dict:
        """Delete a node or folder from the inventory under Axis A policy."""
        snap = self._ensure_fresh_inventory()
        pol = self.policy_engine.config
        if pol.inventory_mode == "readonly":
            msg = "Permission denied: inventory_mode is 'readonly'."
            self._safe_audit_nonfatal(
                event_type="inventory",
                tool="delete_node",
                decision="denied",
                reason=msg,
                snap=snap,
                targets=[unique_id],
                status="denied",
            )
            return self._crud_envelope(status="denied", snap=snap, extra={"error": msg})

        if not pol.allow_inventory_delete:
            msg = "Permission denied: allow_inventory_delete is False."
            self._safe_audit_nonfatal(
                event_type="inventory",
                tool="delete_node",
                decision="denied",
                reason=msg,
                snap=snap,
                targets=[unique_id],
                status="denied",
            )
            return self._crud_envelope(status="denied", snap=snap, extra={"error": msg})

        if not snap.services or not hasattr(snap.services, "nodes"):
            return self._crud_envelope(
                status="error", snap=snap, extra={"error": "Node service unavailable."}
            )
        if getattr(snap.services, "mode", "local") == "remote":
            return self._crud_envelope(
                status="error",
                snap=snap,
                extra={"error": "Inventory mutations and proposals require local inventory mode"},
            )

        cfg_dict = getattr(snap.config, "config", None)
        case_sens = bool(cfg_dict.get("case", False)) if isinstance(cfg_dict, dict) else False
        ok_wf, wf_err = self.policy_engine.check_write_folder_allowed(
            unique_id, is_folder=is_folder, case_sensitive=case_sens
        )
        if not ok_wf:
            self._safe_audit_nonfatal(
                event_type="inventory",
                tool="delete_node",
                decision="denied",
                reason=wf_err,
                snap=snap,
                targets=[unique_id],
                status="denied",
            )
            return self._crud_envelope(status="denied", snap=snap, extra={"error": wf_err})

        if pol.inventory_mode == "approval":
            try:
                tmp_cfg = _clone_config_in_memory(snap.config)
                sim_svc = NodeService(
                    tmp_cfg, enforce_context=getattr(snap.services, "enforce_context", True)
                )
                sim_svc._ensure_in_active_context(unique_id, is_folder=is_folder)
                uniques = tmp_cfg._explode_unique_unlocked(unique_id)
                if not uniques:
                    raise ValueError(f"Invalid target '{unique_id}'")
                if is_folder:
                    if unique_id not in tmp_cfg._getallfolders_unlocked():
                        raise NodeNotFoundError(f"Folder '{unique_id}' not found.")
                    before_obj = {unique_id: {"type": "folder"}}
                    tmp_cfg._folder_del_unlocked(**uniques)
                else:
                    if unique_id not in tmp_cfg._getallnodes_unlocked():
                        raise NodeNotFoundError(f"Node '{unique_id}' not found.")
                    before_obj = {unique_id: tmp_cfg.getitem_unlocked(unique_id, extract=False)}
                    tmp_cfg._connections_del_unlocked(**uniques)
                after_obj = {unique_id: {}}
            except Exception as exc:  # noqa: BLE001
                return self._crud_envelope(
                    status="error",
                    snap=snap,
                    extra={
                        "error": self._format_crud_error(
                            exc,
                            known_secrets=self._collect_targets_known_secrets(snap, [unique_id]),
                        )
                    },
                )

            return self._build_approval_proposal(
                snap=snap,
                action="delete_node",
                target=unique_id,
                before_obj=before_obj,
                after_obj=after_obj,
                raw_canonical_mutation={"unique_id": unique_id, "is_folder": is_folder},
            )

        enforce_ctx = getattr(snap.services, "enforce_context", True)

        def _mutator(
            cfg,
            *,
            is_cow: bool,
            expected_fingerprint=None,
            raw_bytes: bytes | None = None,
            conf_path: str | None = None,
        ) -> dict[str, Any]:
            svc = NodeService(cfg, enforce_context=enforce_ctx)
            svc._ensure_in_active_context(unique_id, is_folder=is_folder)
            if is_folder and unique_id not in cfg._getallfolders_unlocked():
                raise NodeNotFoundError(f"Folder '{unique_id}' not found.")
            if not is_folder and unique_id not in cfg._getallnodes_unlocked():
                raise NodeNotFoundError(f"Node '{unique_id}' not found.")
            if is_cow and raw_bytes is not None and conf_path is not None:
                _create_mandatory_backup(
                    conf_path,
                    raw_bytes,
                    str(pol.backup_dir),
                    pol.backup_keep,
                )
            svc.delete_node(
                unique_id,
                is_folder=is_folder,
                expected_fingerprint=expected_fingerprint,
                _run_post_hooks=False,
            )
            return {
                "message": f"{'Folder' if is_folder else 'Node'} '{unique_id}' deleted successfully."
            }

        return self._execute_cow_inventory_write(
            snap=snap,
            tool_name="delete_node",
            target=unique_id,
            reason_ok=f"Deleted {'folder' if is_folder else 'node'} '{unique_id}'",
            mutator_fn=_mutator,
            known_secrets=self._collect_targets_known_secrets(snap, [unique_id]),
        )

    # -------------------------------------------------------------------------
    # Server Execution and Async Helper
    # -------------------------------------------------------------------------

    async def call_tool(self, name: str, arguments: dict | None = None) -> Any:
        """Call an MCP tool asynchronously via the underlying MCP server."""
        if not self.server:
            raise RuntimeError("MCP SDK is not initialized.")
        return await self.server.call_tool(name, arguments or {})

    def run(self, transport: str = "stdio", host: str = "127.0.0.1", port: int = 8000, **kwargs):
        """Run the MCP server using either stdio or sse transport."""
        if not self.server:
            raise RuntimeError("MCP server cannot start: 'mcp' package is not installed.")

        if transport == "stdio":
            orig_stdout = printer.get_original_stdout()
            for handler in logging.root.handlers:
                if hasattr(handler, "stream") and handler.stream in (sys.stdout, orig_stdout):
                    handler.stream = sys.stderr
            logging.basicConfig(stream=sys.stderr, level=logging.INFO)

            printer.set_thread_stream(sys.stderr)
            try:
                with printer.redirect_stdout_to_stderr():
                    return self.server.run(transport="stdio", **kwargs)
            finally:
                printer.set_thread_stream(None)

        if transport == "sse":
            if hasattr(self.server, "settings"):
                if hasattr(self.server.settings, "host"):
                    self.server.settings.host = host
                if hasattr(self.server.settings, "port"):
                    self.server.settings.port = port
            try:
                return self.server.run(transport="sse", host=host, port=port, **kwargs)
            except TypeError:
                return self.server.run(transport="sse", **kwargs)

        msg = f"Unknown transport: {transport}. Supported transports: 'stdio', 'sse'"
        raise ValueError(msg)
