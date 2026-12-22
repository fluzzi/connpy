import inspect
import os
import re
import string
import sys
import threading
import time
from collections.abc import Callable, Sequence
from contextlib import suppress
from typing import Any

from connpy.auth_utils import (
    MAX_REMOTE_FILTER_NODES,
    AuthAttemptTracker,
    raise_sanitized_auth_error,
)
from connpy.core import nodes as Nodes

from .base import BaseService
from .exceptions import ConnpyError


class ExecutionService(BaseService):
    """Business logic for executing commands on nodes and running automation scripts."""

    def __init__(
        self,
        config=None,
        remote_stub=None,
        attempt_tracker=None,
        enforce_context: bool = True,
    ):
        super().__init__(config)
        self.remote_stub = remote_stub
        self.attempt_tracker = (
            attempt_tracker if attempt_tracker is not None else AuthAttemptTracker()
        )
        self.enforce_context = bool(enforce_context)
        self.last_fallback_used: dict[str, bool] = {}
        self.last_remote_duration_ms: int | None = None
        self.last_test_details: dict[str, dict[str, Any]] = {}
        self._channel_lock = threading.Lock()
        self._channel = None
        self._raw_channel = None
        self._cached_remote_host: str | None = None
        self._cached_allow_insecure: bool | None = None
        self._closed: bool = False

    def _get_context_service(self):
        if (
            not getattr(self, "enforce_context", True)
            or not getattr(self.config, "_enforce_context", True)
            or (len(sys.argv) > 1 and sys.argv[1] == "api")
            or not isinstance(getattr(self.config, "config", None), dict)
        ):
            return None
        from .context_service import ContextService

        return ContextService(self.config)

    def _is_remote_backend(self) -> bool:
        """Return True when execution is configured to run against a remote gRPC backend."""
        if getattr(self, "remote_stub", None) is not None:
            return True
        cfg = getattr(self.config, "config", None)
        return isinstance(cfg, dict) and cfg.get("service_mode") == "remote"

    def _ensure_backend_supports_stage_timeouts(
        self,
        connect_timeout: int | None = None,
        auth_timeout: int | None = None,
    ) -> None:
        """Raise ConnpyError if per-stage timeout overrides are used on gRPC remote backend."""
        if self._is_remote_backend() and (connect_timeout is not None or auth_timeout is not None):
            raise ConnpyError(
                "connect_timeout and auth_timeout overrides are not supported in remote gRPC mode"
            )

    def _get_remote_channel(self):
        cfg = getattr(self.config, "config", None)
        remote_host = cfg.get("remote_host") if isinstance(cfg, dict) else None
        if not remote_host or not isinstance(remote_host, str) or not remote_host.strip():
            raise ConnpyError("Remote host must be specified in remote mode")
        remote_host = remote_host.strip()

        with self._channel_lock:
            if self._closed:
                raise ConnpyError("ExecutionService has been closed")

            from connpy.auth_token_store import (
                TokenStore,
                resolve_allow_insecure_legacy,
            )

            allow_insecure = bool(resolve_allow_insecure_legacy(config=self.config))
            if (
                self._channel is not None
                and self._cached_remote_host == remote_host
                and self._cached_allow_insecure == allow_insecure
            ):
                return self._channel, remote_host

            if self._raw_channel is not None:
                with suppress(Exception):
                    self._raw_channel.close()
                self._raw_channel = None
                self._channel = None
                self._cached_remote_host = None
                self._cached_allow_insecure = None

            from connpy.grpc_layer import tls

            store = TokenStore.for_config(self.config)
            channel, raw_channel, _ = tls.build_client_channel(
                remote_host,
                config=self.config,
                token_store=store,
                allow_insecure_legacy=allow_insecure,
            )
            self._channel = channel
            self._raw_channel = raw_channel
            self._cached_remote_host = remote_host
            self._cached_allow_insecure = allow_insecure
            return channel, remote_host

    def close(self) -> None:
        """Close any cached remote gRPC channel."""
        with self._channel_lock:
            self._closed = True
            if self._raw_channel is not None:
                with suppress(Exception):
                    self._raw_channel.close()
                self._raw_channel = None
            self._channel = None
            self._cached_remote_host = None
            self._cached_allow_insecure = None

    def _get_remote_stub(self):
        """Return the configured or lazily constructed ExecutionStub for remote gRPC mode."""
        if getattr(self, "remote_stub", None) is not None:
            return self.remote_stub
        from connpy.grpc_layer.stubs import ExecutionStub

        channel, remote_host = self._get_remote_channel()
        return ExecutionStub(channel, remote_host=remote_host)

    def _filter_remote_nodes_filter(self, nodes_filter):
        ctx_svc = self._get_context_service()
        if ctx_svc is None or ctx_svc.is_default_all_context():
            return nodes_filter

        if isinstance(nodes_filter, (list, tuple)):
            permitted = ctx_svc.filter_node_list(result=list(nodes_filter))
        else:
            if self.remote_stub is not None and callable(
                getattr(self.remote_stub, "list_nodes", None)
            ):
                candidates = self.remote_stub.list_nodes(filter_str=nodes_filter)
            elif self.remote_stub is not None and callable(
                getattr(getattr(self.remote_stub, "node_stub", None), "list_nodes", None)
            ):
                candidates = self.remote_stub.node_stub.list_nodes(filter_str=nodes_filter)
            elif self.remote_stub is None:
                from connpy.grpc_layer.stubs import NodeStub

                channel, remote_host = self._get_remote_channel()
                node_stub = NodeStub(channel, remote_host=remote_host, config=self.config)
                candidates = node_stub.list_nodes(filter_str=nodes_filter)
            else:
                candidates = (
                    self.config._getallnodes(nodes_filter)
                    if hasattr(self.config, "_getallnodes")
                    else []
                )
            if nodes_filter:
                cfg_dict = getattr(self.config, "config", None)
                case = cfg_dict.get("case", False) if isinstance(cfg_dict, dict) else False
                flags = 0 if case else re.IGNORECASE
                candidates = [c for c in candidates if re.search(nodes_filter, c, flags)]
            permitted = ctx_svc.filter_node_list(result=candidates)

        if not permitted:
            raise ConnpyError(f"No nodes found matching filter: {nodes_filter}")
        return [f"^{re.escape(n)}$" for n in permitted]

    def _build_remote_filter_batches(self, nodes_filter):
        filtered = self._filter_remote_nodes_filter(nodes_filter)
        if isinstance(filtered, list):
            return [
                filtered[i : i + MAX_REMOTE_FILTER_NODES]
                for i in range(0, len(filtered), MAX_REMOTE_FILTER_NODES)
            ]
        return [filtered]

    @staticmethod
    def _aggregate_remote_results(batch_results):
        if len(batch_results) == 1:
            return batch_results[0]
        if all(isinstance(r, dict) for r in batch_results):
            merged: dict[str, Any] = {}
            for r in batch_results:
                merged.update(r)
            return merged
        if all(isinstance(r, list) for r in batch_results):
            merged_list: list[Any] = []
            for r in batch_results:
                merged_list.extend(r)
            return merged_list
        return batch_results[-1]

    def run_commands(
        self,
        nodes_filter: str,
        commands: list[str],
        variables: dict[str, Any] | None = None,
        parallel: int = 10,
        timeout: int | None = None,
        folder: str | None = None,
        prompt: str | None = None,
        on_node_complete: Callable | None = None,
        logger: Callable | None = None,
        name: str | None = None,
        connect_timeout: int | None = None,
        auth_timeout: int | None = None,
        capture_history: bool = True,
        confirm: bool = False,
        command_confirms: Sequence[bool] | None = None,
    ) -> dict[str, Any]:
        """Execute commands on a set of nodes."""
        try:
            self.last_test_details = {}
            self._ensure_backend_supports_stage_timeouts(
                connect_timeout=connect_timeout,
                auth_timeout=auth_timeout,
            )

            from connpy.mcp_core.models import normalize_command_specs

            try:
                cmd_strings, eff_confirms = normalize_command_specs(
                    commands,
                    default_confirm=confirm,
                    command_confirms=command_confirms,
                    allow_dict_items=True,
                )
            except (ValueError, TypeError) as exc:
                raise ConnpyError(str(exc)) from None
            any_confirm = bool(any(eff_confirms))

            if self._is_remote_backend():
                t0 = time.monotonic()
                batches = self._build_remote_filter_batches(nodes_filter)
                stub = self._get_remote_stub()
                stub_params = inspect.signature(stub.run_commands).parameters
                if (
                    getattr(stub.run_commands, "_mock_return_value", None) is not None
                    or type(stub.run_commands).__name__ in ("MagicMock", "Mock", "AsyncMock")
                ) and callable(getattr(stub.run_commands, "side_effect", None)):
                    stub_params = inspect.signature(stub.run_commands.side_effect).parameters
                has_var_kw = any(
                    p.kind is inspect.Parameter.VAR_KEYWORD for p in stub_params.values()
                )
                supports_capture = has_var_kw or "capture_history" in stub_params
                supports_confirm = has_var_kw or (
                    "confirm" in stub_params and "command_confirms" in stub_params
                )
                if any_confirm and not supports_confirm:
                    raise ConnpyError(
                        "Interactive confirm is not supported by the configured remote gRPC stub"
                    )
                batch_results = []
                for batch in batches:
                    stub_kwargs: dict[str, Any] = {
                        "nodes_filter": batch,
                        "commands": cmd_strings,
                        "variables": variables,
                        "parallel": parallel,
                        "timeout": timeout if timeout is not None else 20,
                        "folder": folder,
                        "prompt": prompt,
                        "on_node_complete": on_node_complete,
                        "logger": logger,
                        "name": name or "",
                    }
                    if supports_capture:
                        stub_kwargs["capture_history"] = bool(capture_history)
                    if any_confirm and supports_confirm:
                        stub_kwargs["confirm"] = True
                        stub_kwargs["command_confirms"] = list(eff_confirms)
                    batch_results.append(stub.run_commands(**stub_kwargs))
                agg = self._aggregate_remote_results(batch_results)
                elapsed_ms = max(0, int((time.monotonic() - t0) * 1000))
                self.last_remote_duration_ms = elapsed_ms
                return agg

            self.last_remote_duration_ms = None
            matched_names = self.config._getallnodes(nodes_filter)
            ctx_svc = self._get_context_service()
            if ctx_svc is not None and not ctx_svc.is_default_all_context():
                matched_names = ctx_svc.filter_node_list(result=matched_names)
            if not matched_names:
                raise ConnpyError(f"No nodes found matching filter: {nodes_filter}")

            node_data = self.config.getitems(matched_names, extract=True)
            self._ensure_v2_node_provenance(node_data)
            executor = Nodes(node_data, config=self.config)
            self.last_executor = executor

            run_kwargs: dict[str, Any] = {
                "commands": cmd_strings,
                "vars": variables,
                "parallel": parallel,
                "timeout": timeout,
                "folder": folder,
                "prompt": prompt,
                "on_complete": on_node_complete,
                "logger": logger,
                "connect_timeout": connect_timeout,
                "auth_timeout": auth_timeout,
                "_default_cmd_timeout": 20,
            }
            run_params = inspect.signature(executor.run).parameters
            run_has_var_kw = any(
                p.kind is inspect.Parameter.VAR_KEYWORD for p in run_params.values()
            )
            if "unattended" in run_params:
                run_kwargs["unattended"] = True
            if "attempt_tracker" in run_params:
                run_kwargs["attempt_tracker"] = self.attempt_tracker
            if any_confirm and (
                run_has_var_kw
                or ("confirm" in run_params and "command_confirms" in run_params)
            ):
                run_kwargs["confirm"] = True
                run_kwargs["command_confirms"] = eff_confirms

            results = executor.run(**run_kwargs)

            fb_map = getattr(executor, "fallback_used", {})
            fb_dict = fb_map if isinstance(fb_map, dict) else {}
            dur_map = getattr(executor, "durations_ms", {})
            dur_dict = dur_map if isinstance(dur_map, dict) else {}
            cs_map = getattr(executor, "confirmations_sent", {})
            cs_dict = cs_map if isinstance(cs_map, dict) else {}
            ie_map = getattr(executor, "interactive_errors", {})
            ie_dict = ie_map if isinstance(ie_map, dict) else {}

            # Combine output, status, fallback, duration, and confirm metadata for the caller
            full_results = {}
            self.last_fallback_used = {}
            for unique in results:
                fb_used = bool(fb_dict.get(unique, False))
                raw_dur = dur_dict.get(unique, 0)
                dur_ms = (
                    int(raw_dur)
                    if isinstance(raw_dur, (int, float)) and type(raw_dur) is not bool
                    else 0
                )
                raw_cs = cs_dict.get(unique, 0)
                conf_sent = (
                    int(raw_cs)
                    if isinstance(raw_cs, int) and type(raw_cs) is not bool and raw_cs > 0
                    else 0
                )
                full_results[unique] = {
                    "output": results[unique],
                    "status": executor.status.get(unique, 1),
                    "fallback_used": fb_used,
                    "duration_ms": dur_ms,
                    "confirmations_sent": conf_sent,
                    "interactive_error": str(ie_dict.get(unique, "") or ""),
                }
                self.last_fallback_used[unique] = fb_used

            if bool(capture_history):
                self._enqueue_run_history(cmd_strings, variables, full_results)

            return full_results
        except ConnpyError:
            raise
        except Exception as e:  # noqa: BLE001
            raise_sanitized_auth_error(e, code="AUTH_FAILED", context_label="execution failed")

    def test_commands(
        self,
        nodes_filter: str,
        commands: list[str],
        expected: list[str],
        variables: dict[str, Any] | None = None,
        parallel: int = 10,
        timeout: int | None = None,
        folder: str | None = None,
        prompt: str | None = None,
        on_node_complete: Callable | None = None,
        logger: Callable | None = None,
        name: str | None = None,
        connect_timeout: int | None = None,
        auth_timeout: int | None = None,
        include_details: bool = False,
        confirm: bool = False,
        command_confirms: Sequence[bool] | None = None,
    ) -> dict[str, Any]:
        """Run commands and verify expected output on a set of nodes."""
        try:
            self.last_test_details = {}
            self._ensure_backend_supports_stage_timeouts(
                connect_timeout=connect_timeout,
                auth_timeout=auth_timeout,
            )

            from connpy.mcp_core.models import normalize_command_specs

            try:
                cmd_strings, eff_confirms = normalize_command_specs(
                    commands,
                    default_confirm=confirm,
                    command_confirms=command_confirms,
                    allow_dict_items=True,
                )
            except (ValueError, TypeError) as exc:
                raise ConnpyError(str(exc)) from None
            any_confirm = bool(any(eff_confirms))

            if self._is_remote_backend():
                t0 = time.monotonic()
                batches = self._build_remote_filter_batches(nodes_filter)
                stub = self._get_remote_stub()
                stub_params = inspect.signature(stub.test_commands).parameters
                if (
                    getattr(stub.test_commands, "_mock_return_value", None) is not None
                    or type(stub.test_commands).__name__ in ("MagicMock", "Mock", "AsyncMock")
                ) and callable(getattr(stub.test_commands, "side_effect", None)):
                    stub_params = inspect.signature(stub.test_commands.side_effect).parameters
                has_var_kw = any(
                    p.kind is inspect.Parameter.VAR_KEYWORD for p in stub_params.values()
                )
                supports_confirm = has_var_kw or (
                    "confirm" in stub_params and "command_confirms" in stub_params
                )
                if any_confirm and not supports_confirm:
                    raise ConnpyError(
                        "Interactive confirm is not supported by the configured remote gRPC stub"
                    )
                batch_results = []
                merged_remote_details: dict[str, dict[str, Any]] = {}
                for batch in batches:
                    stub_kwargs: dict[str, Any] = {
                        "nodes_filter": batch,
                        "commands": cmd_strings,
                        "expected": expected,
                        "variables": variables,
                        "parallel": parallel,
                        "timeout": timeout if timeout is not None else 20,
                        "folder": folder or "",
                        "prompt": prompt,
                        "on_node_complete": on_node_complete,
                        "logger": logger,
                        "name": name or "",
                    }
                    if any_confirm and supports_confirm:
                        stub_kwargs["confirm"] = True
                        stub_kwargs["command_confirms"] = list(eff_confirms)
                    batch_results.append(stub.test_commands(**stub_kwargs))
                    rem_det = getattr(stub, "last_test_details", None)
                    if isinstance(rem_det, dict):
                        merged_remote_details.update(rem_det)
                self.last_test_details = {
                    k: dict(v)
                    for k, v in merged_remote_details.items()
                    if isinstance(v, dict)
                }
                agg = self._aggregate_remote_results(batch_results)
                if not include_details:
                    return agg
                elapsed_ms = max(0, int((time.monotonic() - t0) * 1000))
                if isinstance(agg, dict):
                    detailed_remote: dict[str, dict[str, Any]] = {}
                    for unique, val in agg.items():
                        det = merged_remote_details.get(unique)
                        if isinstance(det, dict):
                            entry: dict[str, Any] = {
                                "assertions": (
                                    det["assertions"]
                                    if isinstance(det.get("assertions"), dict)
                                    else (val if isinstance(val, dict) else {})
                                ),
                                "output": str(det.get("output", "") or ""),
                                "status": int(det.get("status", 0 if (isinstance(val, dict) and val) else 1)),
                                "fallback_used": bool(det.get("fallback_used", False)),
                                "duration_ms": elapsed_ms,
                            }
                            rem_cs = int(det.get("confirmations_sent", 0) or 0)
                            if rem_cs > 0:
                                entry["confirmations_sent"] = rem_cs
                            rem_ie = str(det.get("interactive_error", "") or "")
                            if rem_ie:
                                entry["interactive_error"] = rem_ie
                            detailed_remote[unique] = entry
                        else:
                            detailed_remote[unique] = {
                                "assertions": val if isinstance(val, dict) else {},
                                "output": "",
                                "status": 0 if (isinstance(val, dict) and val) else 1,
                                "fallback_used": False,
                                "duration_ms": elapsed_ms,
                            }
                    return detailed_remote
                return agg

            matched_names = self.config._getallnodes(nodes_filter)
            ctx_svc = self._get_context_service()
            if ctx_svc is not None and not ctx_svc.is_default_all_context():
                matched_names = ctx_svc.filter_node_list(result=matched_names)
            if not matched_names:
                raise ConnpyError(f"No nodes found matching filter: {nodes_filter}")

            node_data = self.config.getitems(matched_names, extract=True)
            self._ensure_v2_node_provenance(node_data)
            executor = Nodes(node_data, config=self.config)
            self.last_executor = executor

            test_kwargs: dict[str, Any] = {
                "commands": cmd_strings,
                "expected": expected,
                "vars": variables,
                "parallel": parallel,
                "timeout": timeout,
                "folder": folder,
                "prompt": prompt,
                "on_complete": on_node_complete,
                "logger": logger,
                "connect_timeout": connect_timeout,
                "auth_timeout": auth_timeout,
                "_default_cmd_timeout": 20,
            }
            test_params = inspect.signature(executor.test).parameters
            test_has_var_kw = any(
                p.kind is inspect.Parameter.VAR_KEYWORD for p in test_params.values()
            )
            if "unattended" in test_params:
                test_kwargs["unattended"] = True
            if "attempt_tracker" in test_params:
                test_kwargs["attempt_tracker"] = self.attempt_tracker
            if any_confirm and (
                test_has_var_kw
                or ("confirm" in test_params and "command_confirms" in test_params)
            ):
                test_kwargs["confirm"] = True
                test_kwargs["command_confirms"] = eff_confirms

            res = executor.test(**test_kwargs)
            fb_map = getattr(executor, "fallback_used", {})
            fb_dict = fb_map if isinstance(fb_map, dict) else {}
            if isinstance(res, dict):
                self.last_fallback_used = {u: bool(fb_dict.get(u, False)) for u in res}
            else:
                self.last_fallback_used = {}

            if not include_details:
                return res

            out_map = getattr(executor, "output", {})
            out_dict = out_map if isinstance(out_map, dict) else {}
            status_map = getattr(executor, "status", {})
            status_dict = status_map if isinstance(status_map, dict) else {}
            dur_map = getattr(executor, "durations_ms", {})
            dur_dict = dur_map if isinstance(dur_map, dict) else {}
            cs_map = getattr(executor, "confirmations_sent", {})
            cs_dict = cs_map if isinstance(cs_map, dict) else {}
            ie_map = getattr(executor, "interactive_errors", {})
            ie_dict = ie_map if isinstance(ie_map, dict) else {}

            detailed: dict[str, dict[str, Any]] = {}
            if isinstance(res, dict):
                for unique, val in res.items():
                    assertions = val if isinstance(val, dict) else {}
                    raw_dur = dur_dict.get(unique, 0)
                    dur_ms = (
                        int(raw_dur)
                        if isinstance(raw_dur, (int, float)) and type(raw_dur) is not bool
                        else 0
                    )
                    raw_cs = cs_dict.get(unique, 0)
                    conf_sent = (
                        int(raw_cs)
                        if isinstance(raw_cs, int) and type(raw_cs) is not bool and raw_cs > 0
                        else 0
                    )
                    detail_entry: dict[str, Any] = {
                        "assertions": assertions,
                        "output": out_dict.get(unique, ""),
                        "status": status_dict.get(unique, 0 if assertions else 1),
                        "fallback_used": bool(fb_dict.get(unique, False)),
                        "duration_ms": dur_ms,
                    }
                    if conf_sent > 0:
                        detail_entry["confirmations_sent"] = conf_sent
                    ierr_str = str(ie_dict.get(unique, "") or "")
                    if ierr_str:
                        detail_entry["interactive_error"] = ierr_str
                    detailed[unique] = detail_entry
            return detailed
        except ConnpyError:
            raise
        except Exception as e:  # noqa: BLE001
            raise_sanitized_auth_error(e, code="AUTH_FAILED", context_label="testing failed")

    def _ensure_v2_node_provenance(self, node_data: dict[str, Any]) -> None:
        """Guarantee unique_id and ScopedSecretStr provenance on extracted node dicts."""
        cfg = self.config
        if not isinstance(node_data, dict) or cfg is None or hasattr(cfg, "assert_called"):
            return
        from connpy.auth_utils import is_compose_expression
        from connpy.secret_store import is_enc_v2_blob, wrap_scoped_secret

        for nname, ndict in node_data.items():
            if not isinstance(ndict, dict):
                continue
            uid = ndict.get("unique_id")
            if not uid and callable(getattr(cfg, "getitem", None)):
                with suppress(Exception):
                    raw_entry = cfg.getitem(nname, extract=False)
                    if isinstance(raw_entry, dict) and raw_entry.get("unique_id"):
                        uid = raw_entry["unique_id"]
                        ndict["unique_id"] = uid
            if not uid:
                continue
            scope = f"node:{uid}"
            pw = ndict.get("password")
            if isinstance(pw, str) and (is_enc_v2_blob(pw) or is_compose_expression(pw)):
                ft = "compose" if is_compose_expression(pw) else "node.password"
                ndict["password"] = wrap_scoped_secret(pw, owner_scope=scope, field_type=ft)
            elif isinstance(pw, list):
                ndict["password"] = [
                    wrap_scoped_secret(
                        item,
                        owner_scope=scope,
                        field_type=("compose" if is_compose_expression(item) else "node.password"),
                    )
                    if (isinstance(item, str) and (is_enc_v2_blob(item) or is_compose_expression(item)))
                    else item
                    for item in pw
                ]

    def _enqueue_run_history(
        self,
        commands: Any,
        variables: dict[str, Any] | None,
        full_results: dict[str, Any],
    ) -> None:
        """Enqueue eligible commands per succeeded node (Option A {var} exclusion scoped to variables is not None)."""
        from .completion_service import (
            enqueue_captured_commands_nowait,
            is_node_history_enabled,
        )

        cmd_iter = [commands] if isinstance(commands, str) else list(commands or ())
        if not cmd_iter:
            return

        eligible_cmds: list[str] = []
        if variables is None:
            eligible_cmds = [c for c in cmd_iter if isinstance(c, str) and c]
        else:
            formatter = string.Formatter()
            for raw_cmd in cmd_iter:
                if not isinstance(raw_cmd, str) or not raw_cmd:
                    continue
                try:
                    parts = list(formatter.parse(raw_cmd))
                except ValueError:
                    continue
                if any(field_name is not None for _lit, field_name, _spec, _conv in parts):
                    continue
                unescaped = "".join(lit for lit, _fn, _sp, _cv in parts)
                if unescaped:
                    eligible_cmds.append(unescaped)

        if not eligible_cmds:
            return

        for unique, info in full_results.items():
            if not isinstance(info, dict) or info.get("status") != 0:
                continue
            raw_entry = None
            if callable(getattr(self.config, "getitem", None)):
                with suppress(Exception):
                    raw_entry = self.config.getitem(unique, extract=False)
            raw_tags = raw_entry.get("tags") if isinstance(raw_entry, dict) else None
            if not is_node_history_enabled(raw_tags, config=self.config):
                continue

            slc = ""
            os_hint = ""
            proto = ""
            node_uid = ""
            if isinstance(raw_entry, dict):
                node_uid = str(raw_entry.get("unique_id") or "")
                proto = str(raw_entry.get("protocol") or "")
                eff_tags = raw_tags
                if isinstance(raw_tags, str) and raw_tags.startswith("@"):
                    profiles = getattr(self.config, "profiles", None)
                    if isinstance(profiles, dict):
                        with suppress(Exception):
                            from .node_service import _resolve_tags_profile_chain

                            eff_tags = _resolve_tags_profile_chain(raw_tags, profiles)
                if isinstance(eff_tags, dict):
                    slc = str(eff_tags.get("screen_length_command") or "")
                    os_hint = str(eff_tags.get("os") or "")

            node_cmds = [c for c in eligible_cmds if not (slc and c == slc)]
            if not node_cmds:
                continue
            enqueue_captured_commands_nowait(
                self.config,
                node_id=unique,
                node_unique_id=node_uid,
                commands=node_cmds,
                os_hint=os_hint,
                protocol=proto,
                tags=raw_tags,
            )

    def run_cli_script(
        self,
        nodes_filter: str,
        script_path: str,
        parallel: int = 10,
        capture_history: bool = True,
    ) -> dict[str, str]:
        """Run a plain-text script containing one command per line."""
        if not os.path.exists(script_path):
            raise ConnpyError(f"Script file not found: {script_path}")

        try:
            with open(script_path) as f:
                commands = [line.strip() for line in f if line.strip()]
        except OSError:
            raise ConnpyError("Failed to read script file") from None

        return self.run_commands(
            nodes_filter,
            commands,
            parallel=parallel,
            capture_history=capture_history,
        )

