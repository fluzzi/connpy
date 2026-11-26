from __future__ import annotations

import contextlib
import hashlib
import ipaddress
import json
import logging
import os
import re
import sys
import threading
from typing import Any, ClassVar

import yaml

from .auth_utils import (
    MAX_FALLBACK_ENTRIES,
    MAX_JSON_INPUT_BYTES,
    MAX_JSON_INPUT_DEPTH,
    SanitizedAuthError,
    is_compose_expression,
    mask_node_secrets,
    sanitize_exception,
    validate_auth_budget_tags,
    validate_compose_syntax,
    validate_fallback_entries,
    validate_json_depth_and_size,
)
from .mcp_core.models import (
    OutputConfig,
    SearchNodeItem,
    build_node_execution_result,
    is_sensitive_key,
    validate_safe_regex,
)
from .mcp_core.output_cache import OutputCache
from .mcp_core.redactor import collect_node_known_secrets, redact_output
from .services.exceptions import InvalidConfigurationError

try:
    from mcp.server.mcpserver import MCPServer
except ImportError:
    try:
        from mcp.server.fastmcp import FastMCP as MCPServer
    except ImportError:
        MCPServer = None

logger = logging.getLogger("connpy.mcp_server")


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

    def __init__(self, config=None, services=None, trust: bool = False):
        self.config = config
        self.services = services
        if self.services is None:
            if self.config is not None:
                from .services.provider import ServiceProvider

                self.services = ServiceProvider(self.config)
        elif self.config is None and hasattr(self.services, "config"):
            self.config = self.services.config

        self.trust = bool(trust)
        self._inv_hash_lock = threading.Lock()
        self._inv_hash_cache: tuple[tuple[int, int, int], str] | None = None
        self.output_config = OutputConfig.from_config(self.config)
        try:
            self.output_cache: OutputCache | None = OutputCache(self.output_config)
        except OSError as exc:
            logger.warning("OutputCache unavailable (%s); falling back to inline truncation", exc)
            with contextlib.suppress(Exception):
                from . import printer

                printer.warning(f"OutputCache unavailable: {exc}")
            self.output_cache = None

        # Build list of safe commands (SAFE_COMMANDS + trusted_commands from config)
        aiconfig = {}
        if self.config:
            if hasattr(self.config, "get_effective_setting"):
                aiconfig = self.config.get_effective_setting("ai", {})
            elif hasattr(self.config, "config") and isinstance(self.config.config, dict):
                aiconfig = self.config.config.get("ai", {})

        custom_trusted = aiconfig.get("trusted_commands", []) if isinstance(aiconfig, dict) else []
        if isinstance(custom_trusted, str):
            custom_trusted = [c.strip() for c in custom_trusted.split(",") if c.strip()]
        self.safe_commands = list(self.SAFE_COMMANDS) + (
            custom_trusted if isinstance(custom_trusted, list) else []
        )

        # Initialize MCP Server
        if MCPServer is not None:
            self.server = MCPServer("connpy")
            self._register_tools()
        else:
            self.server = None

    def _register_tools(self):
        """Register the 3 tiers of MCP tools."""
        if not self.server:
            return

        # Level 1 Tools (Read-Only)
        self.server.tool()(self.list_nodes)
        self.server.tool()(self.list_folders)
        self.server.tool()(self.get_node_info)
        self.server.tool()(self.list_profiles)
        self.server.tool()(self.get_active_context)
        self.server.tool()(self.search_nodes)

        # Level 2 Tools (Execution, Testing, Playbooks, Output Cache)
        self.server.tool()(self.run_commands)
        self.server.tool()(self.test_commands)
        self.server.tool()(self.validate_playbook)
        self.server.tool()(self.run_playbook)
        self.server.tool()(self.query_output)
        self.server.tool()(self.diff_outputs)

        # Level 3 Tools (CRUD - Requires trust=True)
        self.server.tool()(self.add_node)
        self.server.tool()(self.update_node)
        self.server.tool()(self.delete_node)

    # -------------------------------------------------------------------------
    # Security Validation & Inventory Fingerprinting
    # -------------------------------------------------------------------------

    def is_safe_command(self, cmd: str) -> bool:
        """Validate if a command is considered safe under current trust settings.

        - If trust is True, all commands are allowed.
        - Block chaining/injection characters: ';', '&&', '||', '|', '`', '$(', '$', '{', '}', '>', '<', '\\n', '\\r', '&'.
        - Validates against self.safe_commands (SAFE_COMMANDS + trusted_commands).
        """
        if self.trust:
            return True

        if not isinstance(cmd, str):
            cmd = str(cmd)

        # Check for shell chaining and redirection injection tokens
        injection_tokens = [";", "&&", "||", "|", "`", "$(", "$", "{", "}", ">", "<", "\n", "\r", "&"]
        if any(tok in cmd for tok in injection_tokens):
            return False

        clean_cmd = cmd.strip()
        return any(re.match(pattern, clean_cmd, re.IGNORECASE) for pattern in self.safe_commands)

    def _mask_secrets(self, val: Any) -> Any:
        """Recursively mask passwords, passphrases, secrets, and auth tokens with '***'."""
        return mask_node_secrets(val)

    def _get_inventory_hash(self) -> tuple[str, str]:
        """Compute a thread-safe, TOCTOU-free inventory fingerprint (file or memory)."""
        with self._inv_hash_lock:
            cfg_file = getattr(self.config, "file", None)
            if isinstance(cfg_file, str) and cfg_file and os.path.exists(cfg_file):
                try:
                    fd = os.open(cfg_file, os.O_RDONLY)
                    fd_owned = True
                    try:
                        st = os.fstat(fd)
                        stat_key = (st.st_ino, st.st_mtime_ns, st.st_size)
                        if self._inv_hash_cache is not None and self._inv_hash_cache[0] == stat_key:
                            return self._inv_hash_cache[1], "file"
                        fd_owned = False
                        with os.fdopen(fd, "rb") as fp:
                            digest = hashlib.sha256(fp.read()).hexdigest()
                        inv_hash = f"file:sha256:{digest}"
                        self._inv_hash_cache = (stat_key, inv_hash)
                        return inv_hash, "file"
                    finally:
                        if fd_owned:
                            os.close(fd)
                except OSError:
                    pass

            from .services.profile_service import ProfileService, _sanitize_public_tags

            nodes_payload: list[dict[str, Any]] = []
            folders_payload: list[str] = []
            profiles_payload: dict[str, Any] = {}

            if self.config is not None:
                with contextlib.suppress(Exception):
                    if callable(getattr(self.config, "_getallfolders", None)):
                        raw_folders = self.config._getallfolders()
                        if isinstance(raw_folders, list):
                            folders_payload = sorted(str(f) for f in raw_folders)

                prof_svc = ProfileService(self.config)
                with contextlib.suppress(Exception):
                    raw_nodes = (
                        self.config._getallnodes()
                        if callable(getattr(self.config, "_getallnodes", None))
                        else []
                    )
                    if isinstance(raw_nodes, list):
                        for nid in sorted(str(n) for n in raw_nodes):
                            details = None
                            with contextlib.suppress(Exception):
                                details = self.config.getitem(nid, extract=False)
                            if isinstance(details, dict):
                                meta = prof_svc.resolve_node_metadata(details)
                                nodes_payload.append({"node": nid, **meta})
                            else:
                                nodes_payload.append({"node": nid})

                raw_profiles = getattr(self.config, "profiles", None)
                if isinstance(raw_profiles, dict):
                    for pname in sorted(raw_profiles.keys()):
                        pval = raw_profiles[pname]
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

    def _safe_context_name(self) -> str:
        if self.services and hasattr(self.services, "context"):
            with contextlib.suppress(Exception):
                name = getattr(self.services.context, "current_context", None)
                if isinstance(name, str) and name:
                    return name
        return "all"

    def _execution_envelope(
        self,
        *,
        status: str,
        results: Any = None,
        extra: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        inv_hash, inv_source = self._get_inventory_hash()
        payload: dict[str, Any] = {
            "status": status,
            "success": status == "success",
            "policy_mode": "legacy_safe_commands",
            "returncode_semantics": "transport",
            "device_mode": "full" if self.trust else "legacy_readonly",
            "inventory_mode": "readwrite" if self.trust else "legacy_readonly",
            "inventory_hash": inv_hash,
            "inventory_hash_source": inv_source,
        }
        if results is not None:
            payload["results"] = results
        if extra:
            payload.update(extra)
        return payload

    def _resolve_node_exec_context(self, node_name: str) -> tuple[dict[str, Any], set[str]]:
        public_meta: dict[str, Any] = {}
        nodes_svc = getattr(self.services, "nodes", None) if self.services else None
        resolver = getattr(nodes_svc, "resolve_public_node_metadata", None)
        if callable(resolver):
            with contextlib.suppress(Exception):
                candidate = resolver(node_name)
                if isinstance(candidate, dict):
                    public_meta = candidate
        known_secrets = (
            collect_node_known_secrets(node_name, self.config)
            if self.output_config.redact_secrets
            else set()
        )
        return public_meta, known_secrets

    def _get_durations_map(self) -> dict[str, int]:
        exec_svc = getattr(self.services, "execution", None) if self.services else None
        last_exec = getattr(exec_svc, "last_executor", None) if exec_svc is not None else None
        dur_map = getattr(last_exec, "durations_ms", None) if last_exec is not None else None
        return dur_map if isinstance(dur_map, dict) else {}

    def _get_default_duration_ms(self) -> int:
        exec_svc = getattr(self.services, "execution", None) if self.services else None
        raw_rem = getattr(exec_svc, "last_remote_duration_ms", None) if exec_svc is not None else None
        if isinstance(raw_rem, (int, float)) and type(raw_rem) is not bool:
            return max(0, int(raw_rem))
        return 0

    def _call_test_commands_detailed(self, **kwargs: Any) -> Any:
        test_fn = self.services.execution.test_commands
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
    ) -> list[dict[str, Any]]:
        durations_map = self._get_durations_map()
        default_dur_ms = self._get_default_duration_ms()
        items: list[dict[str, Any]] = []
        if not isinstance(raw_results, dict):
            return items

        for node_name, val in raw_results.items():
            public_meta, known_secrets = self._resolve_node_exec_context(node_name)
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
        return items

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

    # -------------------------------------------------------------------------
    # Level 1: Read-Only Inventory and Context Tools
    # -------------------------------------------------------------------------

    def list_nodes(self, filter_pattern: str = "", format_str: str = "") -> list[str]:
        """List inventory nodes, optionally filtered by regex pattern and formatted."""
        if filter_pattern:
            validate_safe_regex(filter_pattern)
        if not self.services or not hasattr(self.services, "nodes"):
            return []
        f = filter_pattern if filter_pattern else None
        fmt = format_str if format_str else None
        try:
            return self.services.nodes.list_nodes(filter_str=f, format_str=fmt)
        except InvalidConfigurationError as exc:
            raise ValueError(str(exc)) from None

    def list_folders(self, filter_pattern: str = "") -> list[str]:
        """List inventory folders, optionally filtered by regex pattern."""
        if filter_pattern:
            validate_safe_regex(filter_pattern)
        if not self.services or not hasattr(self.services, "nodes"):
            return []
        f = filter_pattern if filter_pattern else None
        return self.services.nodes.list_folders(filter_str=f)

    def get_node_info(self, node_name: str) -> dict:
        """Get full configuration metadata for a specific node.

        Passwords, passphrases, and secrets are ALWAYS masked with '***'.
        """
        if not self.services or not hasattr(self.services, "nodes"):
            return {"error": "Node service unavailable."}
        try:
            details = self.services.nodes.get_node_details(node_name)
            if hasattr(self.services, "profiles"):
                with contextlib.suppress(Exception):
                    details = self.services.profiles.resolve_node_data(details)
            return self._mask_secrets(details)
        except Exception as e:  # noqa: BLE001
            return {"error": f"Node '{node_name}' not found: {e}"}

    def list_profiles(self, filter_pattern: str = "") -> list[str]:
        """List all available node connection profiles."""
        if filter_pattern:
            validate_safe_regex(filter_pattern)
        if not self.services or not hasattr(self.services, "profiles"):
            return []
        f = filter_pattern if filter_pattern else None
        return self.services.profiles.list_profiles(filter_str=f)

    def get_active_context(self) -> dict:
        """Get the currently active context name, matching regex patterns, and inventory hash."""
        inv_hash, inv_source = self._get_inventory_hash()
        if not self.services or not hasattr(self.services, "context"):
            return {
                "context": "all",
                "patterns": [".*"],
                "inventory_hash": inv_hash,
                "inventory_hash_source": inv_source,
            }
        try:
            ctx_name = self.services.context.current_context
            patterns = [p.pattern for p in self.services.context.get_active_regexes()]
            return {
                "context": ctx_name,
                "patterns": patterns,
                "inventory_hash": inv_hash,
                "inventory_hash_source": inv_source,
            }
        except Exception as e:  # noqa: BLE001
            return {
                "context": "unknown",
                "error": str(e),
                "inventory_hash": inv_hash,
                "inventory_hash_source": inv_source,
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
        if not self.services or not hasattr(self.services, "nodes"):
            return {"status": "error", "success": False, "error": "Node service unavailable.", "nodes": []}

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

        candidate_nodes = self.services.nodes.list_nodes(filter_str=filter_pattern or None)

        os_q = str(os or "").strip().lower()
        folder_q = str(folder or "").strip().lower().lstrip("@")
        proto_q = str(protocol or "").strip().lower()
        jump_q = str(jumphost or "").strip().lower()
        tk_q = str(tag_key or "").strip()
        tv_q = str(tag_value or "")

        matched: list[dict[str, Any]] = []
        for n_id in candidate_nodes:
            try:
                public_meta = self.services.nodes.resolve_public_node_metadata(n_id)
            except Exception as exc:  # noqa: BLE001
                logger.debug("Skipping node '%s' during search_nodes: %s", n_id, exc)
                continue

            explode_fn = getattr(self.services.nodes, "explode_unique", None)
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

    # -------------------------------------------------------------------------
    # Level 2: Execution, Testing, and Playbooks Tools
    # -------------------------------------------------------------------------

    @staticmethod
    def _parse_json_list_or_lines(raw_val: list[str] | str, *, allow_empty_str: bool = False) -> list[str]:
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
            return ([raw_val] if raw_val else []) if allow_empty_str else [
                c.strip() for c in raw_val.splitlines() if c.strip()
            ]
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
        """Execute commands on nodes matching the filter pattern.

        Unsafe commands are blocked unless trust mode is enabled.
        """
        if not self.services or not hasattr(self.services, "execution"):
            return self._execution_envelope(
                status="error",
                results=[],
                extra={"error": "Execution service unavailable."},
            )

        if nodes_filter:
            try:
                validate_safe_regex(nodes_filter)
            except ValueError as exc:
                return self._execution_envelope(
                    status="error",
                    results=[],
                    extra={"error": str(exc)},
                )

        try:
            parsed_commands = self._parse_json_list_or_lines(commands, allow_empty_str=False)
        except ValueError as exc:
            return self._execution_envelope(
                status="error",
                results=[],
                extra={"error": str(exc)},
            )

        # Check safety
        if not self.trust:
            unsafe = [cmd for cmd in parsed_commands if not self.is_safe_command(cmd)]
            if unsafe:
                return self._execution_envelope(
                    status="denied",
                    results=[],
                    extra={
                        "error": f"Permission denied: unsafe commands detected: {unsafe}. Requires trust=True."
                    },
                )

        par_count = (
            10
            if parallel is True
            else (parallel if type(parallel) is int and parallel >= 1 else 1)
        )
        try:
            raw_results = self.services.execution.run_commands(
                nodes_filter=nodes_filter,
                commands=parsed_commands,
                parallel=par_count,
                timeout=timeout,
            )
            results_list = self._build_mcp_results_list(
                raw_results,
                commands=parsed_commands,
                is_test=False,
                context_name=self._safe_context_name(),
            )
            fb_used = any(bool(r.get("fallback_used", False)) for r in results_list)
            if not fb_used:
                fb_map = getattr(self.services.execution, "last_fallback_used", {})
                if isinstance(fb_map, dict):
                    fb_used = any(bool(v) for v in fb_map.values())
            overall_status = self._compute_exec_status(results_list, is_test=False)
            return self._execution_envelope(
                status=overall_status,
                results=results_list,
                extra={"fallback_used": fb_used},
            )
        except Exception as e:  # noqa: BLE001
            san = sanitize_exception(
                e,
                code="AUTH_FAILED",
                context_label="command execution failed",
            )
            return self._execution_envelope(
                status="error",
                results=[],
                extra={"error": str(san)},
            )

    def test_commands(
        self,
        nodes_filter: str,
        commands: list[str] | str,
        expected: list[str] | str = "",
        parallel: bool = True,
        timeout: int = 30,
    ) -> dict:
        """Execute commands and assert expected patterns on nodes matching the filter."""
        if not self.services or not hasattr(self.services, "execution"):
            return self._execution_envelope(
                status="error",
                results=[],
                extra={"error": "Execution service unavailable."},
            )

        if nodes_filter:
            try:
                validate_safe_regex(nodes_filter)
            except ValueError as exc:
                return self._execution_envelope(
                    status="error",
                    results=[],
                    extra={"error": str(exc)},
                )

        try:
            parsed_commands = self._parse_json_list_or_lines(commands, allow_empty_str=False)
            parsed_expected = self._parse_json_list_or_lines(expected, allow_empty_str=True)
        except ValueError as exc:
            return self._execution_envelope(
                status="error",
                results=[],
                extra={"error": str(exc)},
            )

        non_empty_expected = [e for e in parsed_expected if isinstance(e, str) and e != ""]
        if not non_empty_expected:
            return self._execution_envelope(
                status="error",
                results=[],
                extra={"error": "Parameter 'expected' must contain at least one non-empty pattern"},
            )
        for pat in non_empty_expected:
            try:
                validate_safe_regex(pat)
            except ValueError as exc:
                return self._execution_envelope(
                    status="error",
                    results=[],
                    extra={"error": str(exc)},
                )

        # Check safety
        if not self.trust:
            unsafe = [cmd for cmd in parsed_commands if not self.is_safe_command(cmd)]
            if unsafe:
                return self._execution_envelope(
                    status="denied",
                    results=[],
                    extra={
                        "error": f"Permission denied: unsafe commands detected: {unsafe}. Requires trust=True."
                    },
                )

        par_count = (
            10
            if parallel is True
            else (parallel if type(parallel) is int and parallel >= 1 else 1)
        )
        try:
            raw_results = self._call_test_commands_detailed(
                nodes_filter=nodes_filter,
                commands=parsed_commands,
                expected=non_empty_expected,
                parallel=par_count,
                timeout=timeout,
            )
            results_list = self._build_mcp_results_list(
                raw_results,
                commands=parsed_commands,
                is_test=True,
                context_name=self._safe_context_name(),
            )
            fb_used = any(bool(r.get("fallback_used", False)) for r in results_list)
            if not fb_used:
                fb_map = getattr(self.services.execution, "last_fallback_used", {})
                if isinstance(fb_map, dict):
                    fb_used = any(bool(v) for v in fb_map.values())
            overall_status = self._compute_exec_status(results_list, is_test=True)
            return self._execution_envelope(
                status=overall_status,
                results=results_list,
                extra={"fallback_used": fb_used},
            )
        except Exception as e:  # noqa: BLE001
            san = sanitize_exception(
                e,
                code="AUTH_FAILED",
                context_label="test execution failed",
            )
            return self._execution_envelope(
                status="error",
                results=[],
                extra={"error": str(san)},
            )

    def validate_playbook(self, playbook_yaml: str) -> dict:
        """Validate the syntax, schema, and tasks of a Connpy YAML playbook."""
        try:
            data = yaml.safe_load(playbook_yaml)
        except Exception as e:  # noqa: BLE001
            return {"valid": False, "error": f"YAML Syntax Error: {e}"}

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

    def run_playbook(self, playbook_yaml: str) -> dict:
        """Validate and execute a playbook without writing lateral output files."""
        if not self.services or not hasattr(self.services, "execution"):
            return self._execution_envelope(
                status="error",
                results={},
                extra={"error": "Execution service unavailable."},
            )

        val = self.validate_playbook(playbook_yaml)
        if not val.get("valid"):
            return self._execution_envelope(
                status="error",
                results={},
                extra={"error": f"Invalid playbook: {val.get('error')}"},
            )

        data = yaml.safe_load(playbook_yaml)
        tasks = data.get("tasks", [])

        # Reject duplicate task names before executing anything
        seen_names: set[str] = set()
        for idx, task in enumerate(tasks):
            name = str(task.get("name", f"task_{idx}"))
            if name in seen_names:
                return self._execution_envelope(
                    status="error",
                    results={},
                    extra={"error": f"Duplicate playbook task name: '{name}'"},
                )
            seen_names.add(name)

        # Pre-validate node regexes, expected regexes, and command safety across all tasks
        prepared_tasks: list[tuple[str, str, Any, list[str], list[str]]] = []
        for idx, task in enumerate(tasks):
            name = str(task.get("name", f"task_{idx}"))
            action = str(task.get("action"))
            nodes = task.get("nodes")

            node_patterns = [nodes] if isinstance(nodes, str) else list(nodes or [])
            for npat in node_patterns:
                if npat:
                    try:
                        validate_safe_regex(npat)
                    except ValueError as exc:
                        return self._execution_envelope(
                            status="error",
                            results={},
                            extra={"error": f"Invalid node filter in task '{name}': {exc}"},
                        )

            try:
                commands = self._parse_json_list_or_lines(
                    task.get("commands", []), allow_empty_str=False
                )
            except ValueError as exc:
                return self._execution_envelope(
                    status="error",
                    results={},
                    extra={"error": f"Invalid commands in task '{name}': {exc}"},
                )
            if not commands:
                return self._execution_envelope(
                    status="error",
                    results={},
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
                        extra={"error": f"Invalid expected in task '{name}': {exc}"},
                    )
                expected_list = [e for e in raw_exp if isinstance(e, str) and e != ""]
                if not expected_list:
                    return self._execution_envelope(
                        status="error",
                        results={},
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
                            extra={"error": f"Invalid expected pattern in task '{name}': {exc}"},
                        )

            if not self.trust:
                unsafe = [cmd for cmd in commands if not self.is_safe_command(cmd)]
                if unsafe:
                    return self._execution_envelope(
                        status="denied",
                        results={},
                        extra={
                            "error": f"Permission denied: unsafe commands detected in task '{name}': {unsafe}. Requires trust=True."
                        },
                    )

            prepared_tasks.append((name, action, nodes, commands, expected_list))

        # Execute tasks strictly in memory/OutputCache (never pass task["output"] as folder)
        results: dict[str, dict[str, Any]] = {}
        ctx_name = self._safe_context_name()
        for name, action, nodes, commands, expected_list in prepared_tasks:
            try:
                if action == "run":
                    raw_res = self.services.execution.run_commands(
                        nodes_filter=nodes,
                        commands=commands,
                    )
                    task_node_results = self._build_mcp_results_list(
                        raw_res,
                        commands=commands,
                        is_test=False,
                        context_name=ctx_name,
                    )
                    task_status = self._compute_exec_status(task_node_results, is_test=False)
                elif action == "test":
                    raw_res = self._call_test_commands_detailed(
                        nodes_filter=nodes,
                        commands=commands,
                        expected=expected_list,
                    )
                    task_node_results = self._build_mcp_results_list(
                        raw_res,
                        commands=commands,
                        is_test=True,
                        context_name=ctx_name,
                    )
                    task_status = self._compute_exec_status(task_node_results, is_test=True)
                else:
                    return self._execution_envelope(
                        status="error",
                        results={},
                        extra={"error": f"Unsupported action '{action}' in task '{name}'"},
                    )

                task_fb_used = any(
                    bool(r.get("fallback_used", False)) for r in task_node_results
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
                return self._execution_envelope(
                    status="error",
                    results=results,
                    extra={"error": f"Execution failed at task '{name}': {san}"},
                )

        if not results or all(t["status"] == "error" for t in results.values()):
            overall_status = "error"
        elif all(t["status"] == "success" for t in results.values()):
            overall_status = "success"
        else:
            overall_status = "partial_error"

        overall_fb = any(bool(t.get("fallback_used", False)) for t in results.values())
        return self._execution_envelope(
            status=overall_status,
            results=results,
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
    # Level 3: Inventory Mutation Tools (CRUD - Requires trust=True)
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

    def add_node(
        self, unique_id: str, data: dict | None = None, is_folder: bool = False, **kwargs
    ) -> dict:
        """Add a new node or folder to the inventory (requires trust=True)."""
        if not self.trust:
            return {
                "success": False,
                "error": "Permission denied: CRUD operations require trust mode (--trust).",
            }

        if not self.services or not hasattr(self.services, "nodes"):
            return {"success": False, "error": "Node service unavailable."}

        node_data = (data or {}).copy()
        node_data.update(kwargs)

        try:
            node_data = self._validate_and_normalize_node_payload(node_data)
            self.services.nodes.add_node(unique_id, node_data, is_folder=is_folder)
            return {
                "success": True,
                "message": f"{'Folder' if is_folder else 'Node'} '{unique_id}' created successfully.",
            }
        except (ValueError, TypeError, SanitizedAuthError) as exc:
            return {"success": False, "error": str(exc)}
        except Exception as e:  # noqa: BLE001
            return {"success": False, "error": str(e)}

    def update_node(self, unique_id: str, updates: dict | None = None, **kwargs) -> dict:
        """Update an existing node configuration (requires trust=True)."""
        if not self.trust:
            return {
                "success": False,
                "error": "Permission denied: CRUD operations require trust mode (--trust).",
            }

        if not self.services or not hasattr(self.services, "nodes"):
            return {"success": False, "error": "Node service unavailable."}

        node_updates = (updates or {}).copy()
        node_updates.update(kwargs)

        try:
            node_updates = self._validate_and_normalize_node_payload(node_updates)
            self.services.nodes.update_node(unique_id, node_updates)
            return {"success": True, "message": f"Node '{unique_id}' updated successfully."}
        except (ValueError, TypeError, SanitizedAuthError) as exc:
            return {"success": False, "error": str(exc)}
        except Exception as e:  # noqa: BLE001
            return {"success": False, "error": str(e)}

    def delete_node(self, unique_id: str, is_folder: bool = False) -> dict:
        """Delete a node or folder from the inventory (requires trust=True)."""
        if not self.trust:
            return {
                "success": False,
                "error": "Permission denied: CRUD operations require trust mode (--trust).",
            }

        if not self.services or not hasattr(self.services, "nodes"):
            return {"success": False, "error": "Node service unavailable."}

        try:
            self.services.nodes.delete_node(unique_id, is_folder=is_folder)
            return {
                "success": True,
                "message": f"{'Folder' if is_folder else 'Node'} '{unique_id}' deleted successfully.",
            }
        except Exception as e:  # noqa: BLE001
            return {"success": False, "error": str(e)}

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
            from . import printer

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
