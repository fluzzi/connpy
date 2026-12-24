import asyncio
import datetime
import inspect
import json
import logging
import math
import queue
import re
import threading
import time
from collections.abc import Sequence
from contextlib import suppress
from functools import wraps

import grpc
from google.protobuf.empty_pb2 import Empty

from .. import printer
from ..auth_utils import MAX_REMOTE_FILTER_NODES, is_rsa_blob, sanitize_log_message
from ..hooks import MethodHook
from ..secret_store import ServerRestoreFenceError, is_enc_v2_blob
from ..services.exceptions import (
    AADOwnerMismatchError,
    ActiveKeyMismatchError,
    ConnpyError,
    InvalidConfigurationError,
    KeybagIntegrityError,
    KeybagLockedError,
    KeybagSecurityFloorError,
    LegacyCiphertextRejectedError,
    NodeNotFoundError,
    PlaintextSecretRejectedError,
    SecretFormatSkewError,
    SecretKeyMismatchError,
    SecretStoreDependencyError,
    UnsupportedKeySlotError,
    VaultLockBusyError,
)
from . import connpy_pb2, connpy_pb2_grpc, remote_plugin_pb2, remote_plugin_pb2_grpc
from .utils import from_struct, from_value, to_struct, to_value

_UTC = datetime.timezone.utc  # noqa: UP017
MAX_GRPC_PAYLOAD_BYTES = 3 * 1024 * 1024
MAX_PINNED_REGEX_CHARS = 65_536
_WIDE_RPC_FORMAT = "{id}\t{subfolder}\t{folder}\t{host}\t{port}\t{protocol}\t{user}\t{os}\t{jumphost}"
_PINNED_EXACT_RE = re.compile(r"\A\(\?-i:\\A(.+)\\Z\)\Z", re.DOTALL)


def _chunk_pinned_node_regexes(node_ids: Sequence[str]) -> list[str]:
    """Partition node IDs into bounded anchored regexes respecting node-count and char caps."""
    if not node_ids:
        return []
    chunks: list[str] = []
    cur_escaped: list[str] = []
    # 8-byte wrapper overhead for r"\A(?:" + r")\Z"
    cur_bytes = 8
    for raw_nid in node_ids:
        esc = re.escape(str(raw_nid))
        esc_bytes = len(esc.encode("utf-8"))
        if 8 + esc_bytes > MAX_PINNED_REGEX_CHARS:
            raise InvalidConfigurationError(
                "Pinned target filter exceeds maximum safe regex/gRPC bound"
            )
        sep_bytes = 1 if cur_escaped else 0
        if cur_escaped and (
            len(cur_escaped) >= MAX_REMOTE_FILTER_NODES
            or cur_bytes + sep_bytes + esc_bytes > MAX_PINNED_REGEX_CHARS
        ):
            chunks.append(rf"\A(?:{'|'.join(cur_escaped)})\Z")
            cur_escaped = [esc]
            cur_bytes = 8 + esc_bytes
        else:
            cur_escaped.append(esc)
            cur_bytes += sep_bytes + esc_bytes
    if cur_escaped:
        chunks.append(rf"\A(?:{'|'.join(cur_escaped)})\Z")
    return chunks

_RPC_ERR_PREFIX_MAP: tuple[tuple[str, type[ConnpyError]], ...] = (
    ("[VAULT_LOCKED]", KeybagLockedError),
    ("[VAULT_LOCK_BUSY]", VaultLockBusyError),
    ("[AAD_OWNER_MISMATCH]", AADOwnerMismatchError),
    ("[SECRET_KEY_MISMATCH]", SecretKeyMismatchError),
    ("[ACTIVE_KEY_MISMATCH]", ActiveKeyMismatchError),
    ("[UNSUPPORTED_KEY_SLOT]", UnsupportedKeySlotError),
    ("[PLAINTEXT_SECRET_REJECTED]", PlaintextSecretRejectedError),
    ("[LEGACY_CIPHERTEXT_REJECTED]", LegacyCiphertextRejectedError),
    ("[SECRET_FORMAT_SKEW]", SecretFormatSkewError),
    ("[KEYBAG_INTEGRITY]", KeybagIntegrityError),
    ("[KEYBAG_SECURITY_FLOOR]", KeybagSecurityFloorError),
    ("[SECRET_STORE_DEPENDENCY]", SecretStoreDependencyError),
    ("[SERVER_RESTORE_FENCE]", ServerRestoreFenceError),
)


def _translate_rpc_error(e: grpc.RpcError, args: tuple) -> ConnpyError:
    raw_details = None
    if hasattr(e, "details") and callable(e.details):
        with suppress(Exception):
            raw_details = e.details()
    details = raw_details if raw_details else str(e)

    instance = args[0] if args else None
    host = getattr(instance, "remote_host", "remote host")

    err_cls: type[ConnpyError] = ConnpyError
    if "failed to connect to all addresses" in details:
        simplified = f"Failed to connect to remote host at {host} (Connection refused)"
    elif "Method not found" in details:
        simplified = f"Remote server at {host} is using an incompatible version"
    elif "Deadline Exceeded" in details:
        simplified = f"Request to {host} timed out"
    else:
        simplified = details
        for prefix, cls in _RPC_ERR_PREFIX_MAP:
            if prefix in details:
                err_cls = cls
                simplified = details.replace(prefix, "", 1).strip() or details
                break

    err = err_cls(simplified)
    grpc_code = None
    if hasattr(e, "code") and callable(e.code):
        with suppress(Exception):
            grpc_code = e.code()
    err.grpc_code = grpc_code
    return err


def handle_errors(func):
    if inspect.isgeneratorfunction(func):
        @wraps(func)
        def gen_wrapper(*args, **kwargs):
            try:
                yield from func(*args, **kwargs)
            except grpc.RpcError as e:
                raise _translate_rpc_error(e, args) from None
        return gen_wrapper

    @wraps(func)
    def wrapper(*args, **kwargs):
        try:
            return func(*args, **kwargs)
        except grpc.RpcError as e:
            raise _translate_rpc_error(e, args) from None
    return wrapper


_BULK_ADDED_COUNT_META_KEY = "x-connpy-bulk-added-count"
_BULK_ADDED_COUNT_RE = re.compile(r"^[0-9]{1,10}$", re.ASCII)
_AMBIGUOUS_GRPC_STATUS_CODES = frozenset(
    {
        grpc.StatusCode.DEADLINE_EXCEEDED,
        grpc.StatusCode.UNAVAILABLE,
        grpc.StatusCode.CANCELLED,
    }
)


def _run_remote_mutation_rpc(callback, op_name: str, rpc_callable):
    """Execute a mutating gRPC RPC and record synchronous/async remote auto-sync safely."""
    try:
        result = rpc_callable()
    except BaseException as exc:
        code = (
            exc.code()
            if callable(getattr(exc, "code", None))
            else getattr(exc, "grpc_code", None)
        )
        if callable(callback) and code in _AMBIGUOUS_GRPC_STATUS_CODES:
            with suppress(Exception):
                callback(reason=f"{op_name}_ambiguous", spawn=False)
        raise
    if callable(callback):
        with suppress(Exception):
            callback(reason=op_name, spawn=True)
    return result


class NodeStub:
    def __init__(self, channel, remote_host, config=None, on_remote_mutation=None):
        self._channel = channel
        self.stub = connpy_pb2_grpc.NodeServiceStub(channel)
        self.remote_host = remote_host
        self.config = config
        self._last_observed_inventory_sha256: str | None = None
        self._on_remote_mutation = on_remote_mutation
        self.last_session_meta: dict | None = None

    def _get_context_service(self):
        if not getattr(self.config, "_enforce_context", True):
            return None
        if not isinstance(getattr(self.config, "config", None), dict):
            return None
        from ..services.context_service import ContextService

        return ContextService(self.config)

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

    @handle_errors
    def _get_raw_nodes(self) -> list[str]:
        req = connpy_pb2.FilterRequest(filter_str="", format_str="")
        return from_value(self.stub.list_nodes(req).data) or []

    @handle_errors
    def _get_raw_folders(self) -> list[str]:
        req = connpy_pb2.FilterRequest(filter_str="")
        return from_value(self.stub.list_folders(req).data) or []

    def _handle_remote_copilot(
        self,
        res,
        request_queue,
        response_queue,
        client_buffer_bytes,
        pause_generator,
        resume_generator,
        old_tty,
        *,
        hud_mux=None,
        reinstall_signals_cb=None,
        buffer_lock=None,
        copilot_streaming_direct=None,
        pulse_wake_cb=None,
        copilot_interface=None,
        os_refresh_lock=None,
        os_refresh_seq=None,
        node_id: str = "",
        on_line_tracker_os_change=None,
    ):
        import asyncio
        import copy
        import inspect
        import json
        import os
        import sys
        import termios
        import threading
        import tty

        from ..auth_token_store import _is_mock_obj
        from ..cli.hud_mux import sanitize_hud_text
        from ..cli.terminal_ui import (
            CopilotInterface,
            count_captured_command_blocks,
            format_insert_without_enter,
        )
        from ..core import copilot_terminal_mode
        from ..services.completion_service import resolve_completion_os_family
        from . import connpy_pb2

        eff_os_lock = os_refresh_lock if os_refresh_lock is not None else threading.Lock()
        eff_os_seq = os_refresh_seq if os_refresh_seq is not None else [0]

        def _pulse() -> None:
            if callable(pulse_wake_cb):
                pulse_wake_cb()

        def _hydrate_session_state_from_node_info(session_state: dict, info: dict) -> None:
            if not isinstance(session_state, dict) or not isinstance(info, dict):
                return
            if isinstance(info.get("persona"), str) and info["persona"] in ("engineer", "architect"):
                session_state["persona"] = info["persona"]
            if "trust_mode" in info and type(info["trust_mode"]) is bool:
                session_state["trust_mode"] = info["trust_mode"]
            elif "trust" in info and type(info["trust"]) is bool:
                session_state["trust_mode"] = info["trust"]
            if "os" in info and (info["os"] is None or isinstance(info["os"], str)):
                session_state["os"] = info["os"]
            if "prompt" in info and (info["prompt"] is None or isinstance(info["prompt"], str)):
                session_state["prompt"] = info["prompt"]
            if "memories" in info and isinstance(info["memories"], list):
                session_state["memories"] = [m for m in info["memories"] if isinstance(m, str)]
            if "copilot_chat_history" in info and isinstance(info["copilot_chat_history"], list):
                session_state["copilot_chat_history"] = [
                    dict(item)
                    for item in info["copilot_chat_history"]
                    if isinstance(item, dict)
                    and item.get("role") in ("user", "assistant")
                    and isinstance(item.get("content"), str)
                ]
            if "context_mode" in info and type(info["context_mode"]) is int:
                session_state["context_mode"] = info["context_mode"]
            if "context_cmd" in info and type(info["context_cmd"]) is int:
                session_state["context_cmd"] = info["context_cmd"]
            if "context_lines" in info and type(info["context_lines"]) is int:
                session_state["context_lines"] = info["context_lines"]
            if "mission" in info and isinstance(info["mission"], dict):
                session_state["mission"] = copy.deepcopy(info["mission"])

        use_hud_micro = hud_mux is not None and bool(getattr(hud_mux, "active", False))
        pause_generator()
        if use_hud_micro:
            hud_mux.suspend_for_modal(reset_scroll_region=False)
            if old_tty is not None:
                with suppress(Exception):
                    tty.setraw(sys.stdin.fileno())
        else:
            if hud_mux is not None:
                hud_mux.suspend_for_modal(reset_scroll_region=True)
            if old_tty is not None:
                termios.tcsetattr(sys.stdin, termios.TCSADRAIN, old_tty)

        node_info = json.loads(res.copilot_node_info_json) if res.copilot_node_info_json else {}
        blocks = node_info.get("context_blocks", [])
        server_has_hud_v1 = bool(node_info.get("hud_micro_v1", False))

        if copilot_interface is not None:
            interface = copilot_interface
        else:
            interface = CopilotInterface(
                self.config,
                history=getattr(self, "copilot_history", None),
                session_state=getattr(self, "copilot_state", None),
            )
        self.copilot_history = interface.history
        self.copilot_state = interface.session_state
        interface.session_state["banner_shown"] = False
        _hydrate_session_state_from_node_info(interface.session_state, node_info)

        def _snapshot_buffer() -> bytes:
            if buffer_lock is not None:
                with buffer_lock:
                    return bytes(client_buffer_bytes)
            return bytes(client_buffer_bytes)

        def _build_sync_json() -> str:
            st = interface.session_state
            trust_val = bool(st.get("trust_mode", False))
            payload = {
                "persona": str(st.get("persona") or "engineer"),
                "trust": trust_val,
                "trust_mode": trust_val,
                "os": st.get("os"),
                "prompt": st.get("prompt"),
                "memories": list(st.get("memories") or []),
                "copilot_chat_history": list(st.get("copilot_chat_history") or []),
                "context_mode": st.get("context_mode", 0),
                "context_cmd": st.get("context_cmd", 1),
                "context_lines": st.get("context_lines", 50),
            }
            if isinstance(st.get("mission"), dict):
                payload["mission"] = copy.deepcopy(st["mission"])
            return json.dumps(payload)

        if use_hud_micro:
            entry_buf = _snapshot_buffer()
            entry_cnt = (
                int(node_info["valid_cmd_count"])
                if type(node_info.get("valid_cmd_count")) is int
                else count_captured_command_blocks(blocks, entry_buf)
            )
            hud_mux.update_copilot_state(
                persona=str(interface.session_state.get("persona") or "engineer"),
                context_count=entry_cnt,
                trust=bool(interface.session_state.get("trust_mode", False)),
                synced_log_len=len(entry_buf),
            )

        server_awaiting_msg = True
        cancel_already_sent = False

        async def on_ai_call_remote(active_buffer, question, chunk_callback, merged_node_info):
            nonlocal server_awaiting_msg, cancel_already_sent
            server_awaiting_msg = False
            request_queue.put(connpy_pb2.InteractRequest(
                copilot_question=question,
                copilot_context_buffer=active_buffer,
                copilot_node_info_json=json.dumps(merged_node_info),
            ))
            _pulse()
            try:
                while True:
                    try:
                        chunk_res = response_queue.get(timeout=0.05)
                        if chunk_res is None:
                            return {"error": "Server disconnected"}
                        if chunk_res.copilot_stream_chunk:
                            chunk_callback(chunk_res.copilot_stream_chunk)
                        elif chunk_res.copilot_response_json:
                            server_awaiting_msg = True
                            return json.loads(chunk_res.copilot_response_json)
                    except queue.Empty:
                        await asyncio.sleep(0.02)
            except asyncio.CancelledError:
                cancel_act = "silent_cancel" if (use_hud_micro and server_has_hud_v1) else "web_cancel"
                request_queue.put(connpy_pb2.InteractRequest(
                    copilot_action=cancel_act,
                    copilot_node_info_json=_build_sync_json(),
                ))
                cancel_already_sent = True
                _pulse()
                raise

        run_session_params = {}
        has_var_kw = False
        if use_hud_micro:
            try:
                sig_target = interface.run_session
                sig_se = getattr(sig_target, "side_effect", None)
                if callable(sig_se) and not isinstance(sig_se, type):
                    sig_target = sig_se
                run_session_params = inspect.signature(sig_target).parameters
                has_var_kw = any(
                    p.kind == inspect.Parameter.VAR_KEYWORD for p in run_session_params.values()
                )
            except (TypeError, ValueError):
                run_session_params = {}
                has_var_kw = False
        try:
            cur_stdin_fd = sys.stdin.fileno()
        except (OSError, ValueError, AttributeError):
            cur_stdin_fd = 0

        def _on_remote_os_change(new_os: str) -> None:
            clean_os = sanitize_hud_text(new_os).strip()
            if not clean_os:
                return
            node_info["os"] = clean_os
            if hud_mux is None:
                return
            with eff_os_lock:
                eff_os_seq[0] += 1
                my_seq = eff_os_seq[0]
                hud_mux.set_session_meta(os_alias=clean_os)
                with hud_mux._lock:
                    hud_mux.tracker.configure(
                        os_family=resolve_completion_os_family(clean_os)
                    )
                if callable(on_line_tracker_os_change):
                    on_line_tracker_os_change(clean_os)
                hud_mux.refresh_hud()
            if self._channel is not None and not _is_mock_obj(self._channel):
                eff_nid = node_id or str(node_info.get("name") or "")
                eff_proto = str(node_info.get("protocol") or hud_mux.protocol)

                def _bg_remote_os_refresh(
                    seq: int = my_seq,
                    os_hint: str = clean_os[:64],
                    raw_clean: str = clean_os,
                ) -> None:
                    try:
                        if not hud_mux.active:
                            return
                        comp_stub = CompletionStub(self._channel, self.remote_host)
                        b_res = comp_stub.get_bootstrap(
                            node_id=eff_nid,
                            os_hint=os_hint,
                            protocol=eff_proto,
                        )
                        with eff_os_lock:
                            if seq != eff_os_seq[0] or not hud_mux.active:
                                return
                            hud_mux.bootstrap_cache.replace_from_bootstrap(
                                b_res.get("candidates") or [], meta=b_res.get("meta")
                            )
                            b_meta = b_res.get("meta") or {}
                            resolved_os = str(b_meta.get("os_family") or os_hint)
                            with hud_mux._lock:
                                hud_mux.tracker.configure(
                                    os_family=resolve_completion_os_family(resolved_os)
                                )
                            if callable(on_line_tracker_os_change):
                                on_line_tracker_os_change(resolved_os)
                            hud_mux.set_session_meta(
                                os_alias=str(b_meta.get("os_alias") or raw_clean)
                            )
                            hud_mux.refresh_hud()
                    except Exception as exc:  # noqa: BLE001
                        logging.getLogger(__name__).debug(
                            "Remote OS completion refresh skipped (%s)", type(exc).__name__
                        )

                threading.Thread(target=_bg_remote_os_refresh, daemon=True).start()

        async def run_remote_copilot():
            nonlocal blocks, node_info, server_awaiting_msg, cancel_already_sent, server_has_hud_v1
            while True:
                if use_hud_micro:
                    run_kwargs = {
                        "raw_bytes": _snapshot_buffer(),
                        "node_info": node_info,
                        "on_ai_call": on_ai_call_remote,
                        "blocks": blocks,
                    }
                    if has_var_kw or "hud_mux" in run_session_params:
                        run_kwargs["hud_mux"] = hud_mux
                    if has_var_kw or "stdin_fd" in run_session_params:
                        run_kwargs["stdin_fd"] = cur_stdin_fd
                    if has_var_kw or "on_os_change" in run_session_params:
                        run_kwargs["on_os_change"] = _on_remote_os_change
                    action, commands, custom_cmd = await interface.run_session(**run_kwargs)
                    new_p = interface.session_state.get("prompt")
                    if isinstance(new_p, str) and new_p.strip() and hud_mux is not None:
                        with hud_mux._lock:
                            hud_mux.tracker.configure(prompt_regex=str(new_p))
                else:
                    action, commands, custom_cmd = await interface.run_session(
                        raw_bytes=_snapshot_buffer(),
                        node_info=node_info,
                        on_ai_call=on_ai_call_remote,
                        blocks=blocks,
                    )

                if action == "continue":
                    request_queue.put(connpy_pb2.InteractRequest(
                        copilot_action="continue",
                        copilot_node_info_json=_build_sync_json(),
                    ))
                    _pulse()
                    continue

                if action == "silent_cancel":
                    if not cancel_already_sent:
                        cancel_act = "silent_cancel" if server_has_hud_v1 else "web_cancel"
                        request_queue.put(connpy_pb2.InteractRequest(
                            copilot_action=cancel_act,
                            copilot_node_info_json=_build_sync_json(),
                        ))
                        server_awaiting_msg = False
                        cancel_already_sent = True
                        _pulse()
                    return action, None, None

                if action == "insert":
                    cmd_str, note = format_insert_without_enter(commands or [], node_info)
                    if note:
                        interface.session_state["last_hud_status_msg"] = note
                    if server_has_hud_v1:
                        request_queue.put(connpy_pb2.InteractRequest(
                            copilot_action=f"insert:{cmd_str}",
                            copilot_node_info_json=_build_sync_json(),
                        ))
                    else:
                        request_queue.put(connpy_pb2.InteractRequest(
                            copilot_action="web_cancel",
                            copilot_node_info_json=_build_sync_json(),
                        ))
                        if cmd_str:
                            request_queue.put(connpy_pb2.InteractRequest(
                                stdin_data=b"\x05\x15" + cmd_str.encode("utf-8"),
                            ))
                    if cmd_str and hud_mux is not None:
                        hud_mux.tracker.apply_accepted_command(cmd_str)
                    server_awaiting_msg = False
                    cancel_already_sent = True
                    _pulse()
                    return action, commands, None

                if action in ("send_all", "custom"):
                    cmds = (commands if action == "send_all" else custom_cmd) or []
                    action_sent = f"custom:{chr(10).join(cmds)}" if cmds else "cancel"
                    server_awaiting_msg = False
                    request_queue.put(connpy_pb2.InteractRequest(
                        copilot_action=action_sent,
                        copilot_node_info_json=_build_sync_json(),
                    ))
                    _pulse()

                    if use_hud_micro:
                        exec_msg = f"⚙ Executing ({len(cmds)})..."

                        def _exec_overlay(cols: int, _m: str = exec_msg) -> bytes:
                            return hud_mux.render_static_bar(
                                _m, cols, fg_sgr=hud_mux.palette.bold_warning_sgr
                            )

                        hud_mux.set_row_overlay(_exec_overlay)
                        hud_mux.resume_from_modal()
                    else:
                        print("\r\n\033[2m [Remote] Ejecutando comandos y esperando al prompt...\033[0m\r\n", flush=True)
                        if copilot_streaming_direct is not None:
                            copilot_streaming_direct[0] = True
                    try:
                        while True:
                            try:
                                prompt_res = response_queue.get(timeout=0.1)
                                if prompt_res is None:
                                    server_awaiting_msg = False
                                    return "cancel", None, None
                                if prompt_res.stdout_data and not use_hud_micro:
                                    os.write(sys.stdout.fileno(), prompt_res.stdout_data)
                                    if buffer_lock is not None:
                                        with buffer_lock:
                                            client_buffer_bytes.extend(prompt_res.stdout_data)
                                    else:
                                        client_buffer_bytes.extend(prompt_res.stdout_data)
                                if prompt_res.copilot_prompt:
                                    server_awaiting_msg = True
                                    if prompt_res.copilot_node_info_json:
                                        node_info = json.loads(prompt_res.copilot_node_info_json)
                                        blocks = node_info.get("context_blocks", [])
                                        server_has_hud_v1 = bool(
                                            node_info.get("hud_micro_v1", server_has_hud_v1)
                                        )
                                        _hydrate_session_state_from_node_info(
                                            interface.session_state, node_info
                                        )
                                    break
                            except queue.Empty:
                                await asyncio.sleep(0.05)
                    finally:
                        if copilot_streaming_direct is not None and not use_hud_micro:
                            copilot_streaming_direct[0] = False

                    if use_hud_micro:
                        mission = interface.session_state.get("mission", {})
                        if (
                            isinstance(mission, dict)
                            and mission.get("active", False)
                            and not mission.get("paused", False)
                        ):
                            hud_mux.suspend_for_modal(reset_scroll_region=False)
                            continue
                        return action, commands, custom_cmd
                    continue

                return action, commands, custom_cmd

        try:
            if use_hud_micro:
                asyncio.run(run_remote_copilot())
            else:
                with copilot_terminal_mode():
                    asyncio.run(run_remote_copilot())
        finally:
            if copilot_streaming_direct is not None:
                copilot_streaming_direct[0] = False
            if use_hud_micro:
                hud_mux.set_row_overlay(None)
                if interface.session_state.get("os"):
                    os_val = sanitize_hud_text(str(interface.session_state["os"])).strip()
                    if os_val:
                        with eff_os_lock:
                            hud_mux.set_session_meta(os_alias=os_val)
                            with hud_mux._lock:
                                hud_mux.tracker.configure(
                                    os_family=resolve_completion_os_family(os_val)
                                )
                            if callable(on_line_tracker_os_change):
                                on_line_tracker_os_change(os_val)
                final_buf = _snapshot_buffer()
                final_cnt = (
                    int(node_info["valid_cmd_count"])
                    if type(node_info.get("valid_cmd_count")) is int
                    else count_captured_command_blocks(blocks, final_buf)
                )
                hud_mux.update_copilot_state(
                    persona=str(interface.session_state.get("persona") or "engineer"),
                    context_count=final_cnt,
                    trust=bool(interface.session_state.get("trust_mode", False)),
                    status_msg=str(
                        interface.session_state.pop("last_hud_status_msg", "") or ""
                    ),
                    synced_log_len=len(final_buf),
                )
                if server_awaiting_msg and not cancel_already_sent:
                    cancel_act = "silent_cancel" if server_has_hud_v1 else "web_cancel"
                    request_queue.put(connpy_pb2.InteractRequest(
                        copilot_action=cancel_act,
                        copilot_node_info_json=_build_sync_json(),
                    ))
                    cancel_already_sent = True
                    _pulse()
                hud_mux.resume_from_modal()
                hud_mux.refresh_hud(force=True)
            else:
                if hud_mux is not None:
                    hud_mux.update_copilot_state(
                        persona=str(interface.session_state.get("persona") or "engineer"),
                        trust=bool(interface.session_state.get("trust_mode", False)),
                    )
                print("\033[2m Returning to session...\033[0m", flush=True)
                request_queue.put(connpy_pb2.InteractRequest(copilot_action="cancel"))
                if hud_mux is not None:
                    hud_mux.resume_from_modal()
            if old_tty is not None:
                with suppress(Exception):
                    tty.setraw(sys.stdin.fileno())
            if callable(reinstall_signals_cb):
                reinstall_signals_cb()
            elif (
                use_hud_micro
                and str(getattr(hud_mux, "protocol", "") or "").strip().lower() == "mosh"
            ):
                cur_pty_r = (
                    hud_mux.rows
                    if hud_mux.dormant_small_tty
                    else max(1, hud_mux.rows - 1)
                )
                cur_pty_c = hud_mux.cols
                if cur_pty_r >= 1 and cur_pty_c >= 1:
                    request_queue.put(
                        connpy_pb2.InteractRequest(cols=cur_pty_c, rows=cur_pty_r)
                    )
                    _pulse()
            resume_generator()

    def _run_interactive_session(
        self,
        *,
        unique_id: str,
        sftp: bool = False,
        debug: bool = False,
        logger=None,
        incognito: bool = False,
        hud: bool | None = None,
        connection_params: dict | None = None,
    ):
        import asyncio
        import errno
        import fcntl
        import io
        import json
        import os
        import queue
        import select
        import signal
        import sys
        import termios
        import threading
        import tty

        from ..auth_token_store import _is_mock_obj
        from ..auth_utils import HostKeyChangedInfo, is_enc_v2_blob, is_rsa_blob
        from ..cli.hud_mux import (
            MIN_HUD_COLS,
            MIN_HUD_ROWS,
            WINCH_DEBOUNCE_SECONDS,
            BootstrapCache,
            HudHotkeyScanner,
            HudTerminalMux,
            LiveShadowInputTracker,
            compile_hud_hotkeys,
            query_terminal_winsize,
            should_enable_hud,
        )
        from ..core import is_interactive_tty, prompt_host_key_removal_confirmation
        from ..services.completion_service import (
            TerminalLineTracker,
            classify_completion_risk_tier,
            resolve_completion_os_family,
            should_drop_command,
        )

        _ = logger
        _LOCAL_POPUP_SENTINEL = object()
        self.last_session_meta = None

        request_queue = queue.Queue()
        control_queue = queue.Queue()
        phase2_ready_event = threading.Event()
        session_closed = threading.Event()
        req_gen_started = [False]
        req_gen_done = threading.Event()
        phase2_in_session = [False]
        copilot_streaming_direct = [False]
        session_copilot_interface = [None]
        buffer_lock = threading.Lock()
        client_buffer_bytes = bytearray()
        pause_stdin = [True]
        client_tty_interactive = bool(is_interactive_tty())
        wake_r, wake_w = os.pipe()
        with suppress(OSError, ValueError):
            os.set_blocking(wake_r, False)
            os.set_blocking(wake_w, False)

        def _pulse_wake() -> None:
            with suppress(BlockingIOError, OSError):
                os.write(wake_w, b"\x00")

        def pause_generator():
            pause_stdin[0] = True
            _pulse_wake()

        def resume_generator():
            pause_stdin[0] = False
            _pulse_wake()

        def _write_raw_fd_all(fd: int, data: bytes) -> None:
            mv = memoryview(data)
            retries = 0
            while mv:
                try:
                    w = os.write(fd, mv)
                    if w is None:
                        return
                    if w <= 0:
                        retries += 1
                        if retries >= 50:
                            return
                        continue
                    mv = mv[w:]
                except BlockingIOError:
                    retries += 1
                    if retries >= 50:
                        return
                    with suppress(OSError, ValueError):
                        select.select([], [fd], [], 0.010)
                except OSError as exc:
                    if exc.errno in (errno.EAGAIN, errno.EWOULDBLOCK, errno.EINTR):
                        retries += 1
                        if retries >= 50:
                            return
                        continue
                    return

        try:
            stdin_fd = sys.stdin.fileno()
        except (OSError, ValueError, AttributeError):
            stdin_fd = 0
        try:
            stdout_fd = sys.stdout.fileno()
        except (OSError, ValueError, AttributeError):
            stdout_fd = 1

        on_main_thread = threading.current_thread() is threading.main_thread()
        sig_wake_r = -1
        sig_wake_w = -1
        orig_prev_sigwinch = None
        orig_prev_sigint = None
        orig_prev_wakeup_fd = -1
        winch_sig_byte = bytes([signal.SIGWINCH])

        def _session_sigwinch_noop(_signum, _frame):
            return None

        def _install_session_sigwinch() -> None:
            if not on_main_thread or sig_wake_w < 0:
                return
            with suppress(ValueError, OSError):
                signal.signal(signal.SIGWINCH, _session_sigwinch_noop)
            with suppress(ValueError, OSError):
                signal.set_wakeup_fd(sig_wake_w, warn_on_full_buffer=False)

        if on_main_thread:
            with suppress(OSError):
                sig_wake_r, sig_wake_w = os.pipe()
                os.set_blocking(sig_wake_r, False)
                os.set_blocking(sig_wake_w, False)
                fcntl.fcntl(sig_wake_r, fcntl.F_SETFD, fcntl.FD_CLOEXEC)
                fcntl.fcntl(sig_wake_w, fcntl.F_SETFD, fcntl.FD_CLOEXEC)
                orig_prev_sigwinch = signal.getsignal(signal.SIGWINCH)
                orig_prev_sigint = signal.getsignal(signal.SIGINT)
                orig_prev_wakeup_fd = signal.set_wakeup_fd(sig_wake_w, warn_on_full_buffer=False)
                signal.signal(signal.SIGWINCH, _session_sigwinch_noop)

        os_refresh_lock = threading.Lock()
        os_refresh_seq = [0]
        line_tracker_lock = threading.Lock()
        hud_mux = None
        init_proto = ""
        hotkey_scanner = None
        bootstrap_cache = None
        live_tracker = None
        remote_line_tracker = None
        remote_known_secrets: tuple[str, ...] = ()
        init_enabled, init_rows, init_cols = should_enable_hud(
            self.config,
            cli_hud=hud,
            is_shell=False,
            stdin_fd=stdin_fd,
            stdout_fd=stdout_fd,
        )
        if init_enabled:
            cfg_dict = getattr(self.config, "config", None)
            raw_hk = cfg_dict.get("hud_hotkeys") if isinstance(cfg_dict, dict) else None
            try:
                compiled_hk = compile_hud_hotkeys(raw_hk)
            except Exception:  # noqa: BLE001
                compiled_hk = None
            if compiled_hk is not None:
                init_proto = (
                    "sftp"
                    if sftp
                    else (
                        str(connection_params.get("protocol") or "ssh")
                        if isinstance(connection_params, dict)
                        else "ssh"
                    )
                )
                init_tags = (
                    connection_params.get("tags")
                    if isinstance(connection_params, dict)
                    and isinstance(connection_params.get("tags"), dict)
                    else {}
                )
                init_os = str(init_tags.get("os") or "")
                init_prompt = str(init_tags.get("prompt") or "")
                if isinstance(connection_params, dict):
                    pw = connection_params.get("password")
                    if (
                        isinstance(pw, str)
                        and pw
                        and not is_enc_v2_blob(pw)
                        and not is_rsa_blob(pw)
                        and not pw.startswith(("$", "@"))
                    ):
                        remote_known_secrets = (pw,)
                bootstrap_cache = BootstrapCache()
                live_tracker = LiveShadowInputTracker(
                    protocol=init_proto,
                    os_family=resolve_completion_os_family(init_os),
                    prompt_regex=init_prompt,
                )
                remote_line_tracker = TerminalLineTracker(
                    prompt_regex=init_prompt or r">$|#$|\$$|>.$|#.$|\$.$",
                    os_family=init_os,
                    protocol=init_proto,
                    child_fd=None,
                )
                hotkey_scanner = HudHotkeyScanner(compiled_hk, include_copilot_hotkey=True)
                display_name = (
                    str(connection_params.get("name") or unique_id)
                    if isinstance(connection_params, dict)
                    else str(unique_id)
                )
                hud_mux = HudTerminalMux(
                    stdout_fd=stdout_fd,
                    rows=init_rows,
                    cols=init_cols,
                    node_id=display_name,
                    os_alias=init_os,
                    protocol=init_proto,
                    is_remote=True,
                    history_enabled=(not bool(incognito)),
                    incognito=bool(incognito),
                    hotkeys=compiled_hk,
                    bootstrap_cache=bootstrap_cache,
                    tracker=live_tracker,
                    theme=printer.get_active_styles(self.config),
                )

        def _record_remote_verified_commands(entries, *, os_family: str) -> bool:
            if hud_mux is None or bootstrap_cache is None or not entries:
                return False
            recorded_any = False
            incog = bool(incognito) or hud_mux.incognito
            hist_on = hud_mux.history_enabled
            for raw_cmd, cmd_mode in entries:
                if should_drop_command(
                    raw_cmd,
                    incognito=incog,
                    history_enabled=hist_on,
                    known_secrets=remote_known_secrets,
                ):
                    continue
                clean_cmd = raw_cmd.strip()
                if not clean_cmd:
                    continue
                rtier = classify_completion_risk_tier(clean_cmd, os_family=os_family)
                bootstrap_cache.observe_session_command(
                    clean_cmd, cli_mode=cmd_mode, risk_tier=rtier
                )
                recorded_any = True
            return recorded_any

        def _on_remote_lt_os_change(new_os: str) -> None:
            if remote_line_tracker is not None:
                with line_tracker_lock:
                    remote_line_tracker.configure(os_family=new_os)

        init_pty_rows = max(1, init_rows - 1) if hud_mux is not None else init_rows
        init_pty_cols = init_cols
        last_sent_pty_size = [(init_pty_rows, init_pty_cols)]
        active_session_proto = [init_proto.lower() if hud_mux is not None else ""]

        def _drain_sig_wake() -> bool:
            if sig_wake_r < 0:
                return False
            saw_winch = False
            while True:
                try:
                    chunk = os.read(sig_wake_r, 256)
                    if not chunk:
                        break
                    if orig_prev_wakeup_fd != -1:
                        with suppress(BlockingIOError, OSError):
                            os.write(orig_prev_wakeup_fd, chunk)
                    if winch_sig_byte in chunk:
                        saw_winch = True
                except BlockingIOError:
                    break
                except OSError:
                    break
            return saw_winch

        def _reinstall_signals_and_catchup_resize() -> None:
            if on_main_thread and orig_prev_sigint is not None:
                with suppress(ValueError, OSError):
                    signal.signal(signal.SIGINT, orig_prev_sigint)
            _install_session_sigwinch()
            _drain_sig_wake()
            cur_r, cur_c = query_terminal_winsize(stdout_fd, (init_rows, init_cols))
            if hud_mux is not None:
                pty_r, pty_c = hud_mux.on_terminal_resize(cur_r, cur_c)
            else:
                pty_r, pty_c = cur_r, cur_c
            queued = False
            if (pty_r, pty_c) != last_sent_pty_size[0]:
                last_sent_pty_size[0] = (pty_r, pty_c)
                request_queue.put(connpy_pb2.InteractRequest(cols=pty_c, rows=pty_r))
                queued = True
            if hud_mux is not None and not sftp and active_session_proto[0] == "mosh":
                cur_pty_r, cur_pty_c = last_sent_pty_size[0]
                if cur_pty_r >= 1 and cur_pty_c >= 1:
                    request_queue.put(
                        connpy_pb2.InteractRequest(cols=cur_pty_c, rows=cur_pty_r)
                    )
                    queued = True
            if queued:
                _pulse_wake()

        def _handle_remote_input_events(events):
            to_yield = []
            for kind, action, raw in events:
                if kind == "bytes":
                    if live_tracker is not None and raw:
                        if hud_mux is not None:
                            with hud_mux._lock:
                                live_tracker.on_input(raw)
                        else:
                            live_tracker.on_input(raw)
                        if hud_mux is not None:
                            hud_mux.refresh_hud()
                    if raw:
                        if hud_mux is not None and hud_mux.clear_transient_status():
                            hud_mux.refresh_hud()
                        to_yield.append(connpy_pb2.InteractRequest(stdin_data=raw))
                    continue

                if hud_mux is None or live_tracker is None or not phase2_in_session[0]:
                    if raw:
                        to_yield.append(connpy_pb2.InteractRequest(stdin_data=raw))
                    continue

                if action == "copilot":
                    with hud_mux._lock:
                        live_tracker.refresh_echo_state()
                    copilot_ineligible = (
                        hud_mux.alt_screen_active
                        or live_tracker.is_sensitive_or_echo_off
                    )
                    if copilot_ineligible:
                        if raw:
                            to_yield.append(connpy_pb2.InteractRequest(stdin_data=raw))
                    else:
                        to_yield.append(connpy_pb2.InteractRequest(stdin_data=b"\x00"))
                    continue

                base_ineligible = (
                    hud_mux.alt_screen_active
                    or live_tracker.is_sensitive_or_echo_off
                    or hud_mux.dormant_small_tty
                )
                if action in ("accept", "next", "prev"):
                    active_match, _, _ = hud_mux.get_active_match()
                    ineligible = (
                        base_ineligible
                        or not live_tracker.shadow_line
                        or live_tracker.mosh_conservative_active
                        or active_match is None
                    )
                else:
                    ineligible = base_ineligible

                if ineligible:
                    if raw:
                        to_yield.append(connpy_pb2.InteractRequest(stdin_data=raw))
                    continue

                if action == "accept":
                    active_match, _, _ = hud_mux.get_active_match()
                    if active_match is not None:
                        cmd_txt = str(active_match.get("command") or "")
                        payload = live_tracker.build_accept_payload(cmd_txt)
                        live_tracker.apply_accepted_command(cmd_txt)
                        hud_mux.refresh_hud(force=True)
                        if payload:
                            to_yield.append(connpy_pb2.InteractRequest(stdin_data=payload))
                elif action == "next":
                    hud_mux.cycle_match(1)
                elif action == "prev":
                    hud_mux.cycle_match(-1)
                elif action == "popup":
                    pause_stdin[0] = True
                    control_queue.put(_LOCAL_POPUP_SENTINEL)
                elif raw:
                    to_yield.append(connpy_pb2.InteractRequest(stdin_data=raw))
            return to_yield

        params_json = json.dumps(connection_params) if connection_params is not None else ""

        def _observe_outgoing_pty_request(req) -> None:
            if remote_line_tracker is None:
                return
            if req.stdin_data and req.stdin_data != b"\x00":
                with line_tracker_lock:
                    remote_line_tracker.on_input(req.stdin_data)
            elif req.copilot_action:
                act = req.copilot_action
                if act.startswith("insert:"):
                    ins = act[7:].replace("\r", "").replace("\n", "")
                    if ins:
                        with line_tracker_lock:
                            remote_line_tracker.on_input(b"\x05\x15" + ins.encode("utf-8"))
                elif act == "cancel":
                    with line_tracker_lock:
                        remote_line_tracker.on_input(b"\x15\r")
                elif act == "send_all" or act.startswith("custom:"):
                    if hud_mux is not None and live_tracker is not None:
                        with hud_mux._lock:
                            live_tracker.reset_line()
                    with line_tracker_lock:
                        remote_line_tracker.reset_pending_line()

        def request_generator():
            req_gen_started[0] = True
            try:
                if connection_params is not None:
                    yield connpy_pb2.InteractRequest(
                        id="dynamic",
                        debug=debug,
                        cols=init_pty_cols,
                        rows=init_pty_rows,
                        connection_params_json=params_json,
                        incognito=bool(incognito),
                        hud_active=bool(hud_mux is not None and not sftp),
                        host_key_recovery_supported=client_tty_interactive,
                    )
                else:
                    yield connpy_pb2.InteractRequest(
                        id=unique_id,
                        sftp=sftp,
                        debug=debug,
                        cols=init_pty_cols,
                        rows=init_pty_rows,
                        incognito=bool(incognito),
                        hud_active=bool(hud_mux is not None and not sftp),
                        host_key_recovery_supported=client_tty_interactive,
                    )

                winch_deadline: float | None = None
                while not session_closed.is_set():
                    try:
                        while True:
                            req = request_queue.get_nowait()
                            if req is None:
                                return
                            _observe_outgoing_pty_request(req)
                            yield req
                    except queue.Empty:
                        pass

                    now = time.monotonic()
                    if winch_deadline is not None and now >= winch_deadline:
                        winch_deadline = None
                        cur_r, cur_c = query_terminal_winsize(stdout_fd, (init_rows, init_cols))
                        if hud_mux is not None:
                            pty_r, pty_c = hud_mux.on_terminal_resize(cur_r, cur_c)
                        else:
                            pty_r, pty_c = cur_r, cur_c
                        if (pty_r, pty_c) != last_sent_pty_size[0]:
                            last_sent_pty_size[0] = (pty_r, pty_c)
                            yield connpy_pb2.InteractRequest(cols=pty_c, rows=pty_r)

                    if hotkey_scanner is not None and not pause_stdin[0] and hotkey_scanner.has_pending():
                        expired = hotkey_scanner.flush_expired(now)
                        if expired:
                            for req_item in _handle_remote_input_events(expired):
                                _observe_outgoing_pty_request(req_item)
                                yield req_item

                    timeout_s = 0.05
                    if winch_deadline is not None:
                        timeout_s = min(timeout_s, max(0.001, winch_deadline - now))
                    if hotkey_scanner is not None and not pause_stdin[0]:
                        esc_dl = hotkey_scanner.next_deadline()
                        if esc_dl is not None:
                            timeout_s = min(timeout_s, max(0.001, esc_dl - now))

                    if pause_stdin[0]:
                        watch_fds = [wake_r] + ([sig_wake_r] if sig_wake_r >= 0 else [])
                        try:
                            r, _, _ = select.select(watch_fds, [], [], timeout_s)
                        except (OSError, ValueError):
                            break
                        if wake_r in r:
                            with suppress(BlockingIOError, OSError):
                                os.read(wake_r, 64)
                        if session_closed.is_set():
                            break
                        if sig_wake_r >= 0 and sig_wake_r in r and _drain_sig_wake():
                            winch_deadline = time.monotonic() + WINCH_DEBOUNCE_SECONDS
                        continue

                    watch_fds = [stdin_fd, wake_r] + ([sig_wake_r] if sig_wake_r >= 0 else [])
                    try:
                        r, _, _ = select.select(watch_fds, [], [], timeout_s)
                    except (OSError, ValueError):
                        break
                    if wake_r in r:
                        with suppress(BlockingIOError, OSError):
                            os.read(wake_r, 64)
                    if session_closed.is_set():
                        break
                    if sig_wake_r >= 0 and sig_wake_r in r and _drain_sig_wake():
                        winch_deadline = time.monotonic() + WINCH_DEBOUNCE_SECONDS
                    if stdin_fd in r and not pause_stdin[0]:
                        try:
                            data = os.read(stdin_fd, 1024)
                            if not data:
                                break
                            if hotkey_scanner is not None:
                                events = hotkey_scanner.feed(data, time.monotonic())
                                for req_item in _handle_remote_input_events(events):
                                    _observe_outgoing_pty_request(req_item)
                                    yield req_item
                            else:
                                req_item = connpy_pb2.InteractRequest(stdin_data=data)
                                _observe_outgoing_pty_request(req_item)
                                yield req_item
                        except OSError:
                            break
            finally:
                req_gen_done.set()

        # Prepare connection message
        if connection_params is not None:
            try:
                node_name = connection_params.get("name", "dynamic@remote")
                host = connection_params.get("host", "dynamic")
                port = str(connection_params.get("port", ""))
                protocol = connection_params.get("protocol", "ssh")
                port_str = f":{port}" if port and protocol not in ["ssm", "kubectl", "docker"] else ""
                conn_msg = f"Connected to {node_name} at {host}{port_str} via: {protocol}"
            except Exception as exc:  # noqa: BLE001
                logging.getLogger(__name__).debug(
                    "Dynamic connection banner details unavailable (%s)", type(exc).__name__
                )
                node_name = connection_params.get("name", "dynamic@remote") if isinstance(connection_params, dict) else "dynamic@remote"
                conn_msg = f"Connected to {node_name}"
        else:
            try:
                node_details = self.get_node_details(unique_id)
                host = node_details.get("host", "unknown")
                port = str(node_details.get("port", ""))
                protocol = "sftp" if sftp else node_details.get("protocol", "ssh")
                port_str = f":{port}" if port and protocol not in ["ssm", "kubectl", "docker"] else ""
                conn_msg = f"Connected to {unique_id} at {host}{port_str} via: {protocol}"
            except Exception as exc:  # noqa: BLE001
                logging.getLogger(__name__).debug(
                    "Connection banner details unavailable (%s)", type(exc).__name__
                )
                conn_msg = f"Connected to {unique_id}"

        response_iterator = None
        t_consumer = None
        phase1_ok = False
        try:
            old_tty = termios.tcgetattr(sys.stdin)
        except (termios.error, OSError, ValueError, AttributeError, io.UnsupportedOperation):
            old_tty = None

        def _flush_decline_and_drain() -> None:
            request_queue.put(connpy_pb2.InteractRequest(host_key_action="decline"))
            request_queue.put(None)
            _pulse_wake()
            if req_gen_started[0]:
                req_gen_done.wait(timeout=0.5)
            if t_consumer is not None:
                t_consumer.join(timeout=0.5)

        try:
            response_iterator = self.stub.interact_node(request_generator())

            def response_consumer():
                try:
                    for r in response_iterator:
                        if not phase2_in_session[0]:
                            control_queue.put(r)
                            if getattr(r, "success", False):
                                phase2_ready_event.wait()
                                if not phase2_in_session[0]:
                                    return
                            continue

                        # Phase 2 Direct-Write Mode: stdout_data bypasses control_queue completely.
                        if r.stdout_data:
                            with buffer_lock:
                                client_buffer_bytes.extend(r.stdout_data)
                            if copilot_streaming_direct[0] or hud_mux is None:
                                _write_raw_fd_all(stdout_fd, r.stdout_data)
                                if live_tracker is not None and hud_mux is not None:
                                    with hud_mux._lock:
                                        changed = live_tracker.on_output(
                                            r.stdout_data,
                                            alt_screen_active=hud_mux.alt_screen_active,
                                        )
                                    if changed:
                                        hud_mux.refresh_hud()
                            else:
                                hud_mux.write_remote_output(r.stdout_data)
                                if live_tracker is not None:
                                    saw_v = hud_mux.consume_vertical_jump()
                                    with hud_mux._lock:
                                        changed = live_tracker.on_output(
                                            r.stdout_data,
                                            saw_vertical_cursor_jump=saw_v,
                                            alt_screen_active=hud_mux.alt_screen_active,
                                        )
                                    if changed and not hud_mux.modal_suspended:
                                        hud_mux.refresh_hud()
                            if remote_line_tracker is not None and hud_mux is not None:
                                with line_tracker_lock:
                                    captured_remote = remote_line_tracker.on_output(r.stdout_data)
                                    eff_fam = remote_line_tracker._effective_os_family()
                                if (
                                    captured_remote
                                    and _record_remote_verified_commands(
                                        captured_remote, os_family=eff_fam
                                    )
                                    and not hud_mux.modal_suspended
                                ):
                                    hud_mux.refresh_hud()
                        if (
                            r.copilot_injected_command
                            and remote_line_tracker is not None
                            and hud_mux is not None
                        ):
                            with hud_mux._lock:
                                inj_mode = (
                                    live_tracker.cli_mode if live_tracker is not None else "exec"
                                )
                            with line_tracker_lock:
                                eff_fam = remote_line_tracker._effective_os_family()
                            if (
                                _record_remote_verified_commands(
                                    [(r.copilot_injected_command, inj_mode)],
                                    os_family=eff_fam,
                                )
                                and not hud_mux.modal_suspended
                            ):
                                hud_mux.refresh_hud()
                        if (
                            r.copilot_prompt
                            or r.copilot_stream_chunk
                            or r.copilot_response_json
                            or r.copilot_injected_command
                        ):
                            control_queue.put(r)
                except Exception:
                    pass
                finally:
                    control_queue.put(None)

            t_consumer = threading.Thread(target=response_consumer, daemon=True)
            t_consumer.start()

            # First phase: Wait for connection status, print early data
            hk_prompt_handled = False
            try:
                while True:
                    try:
                        res = control_queue.get(timeout=0.1)
                    except queue.Empty:
                        continue
                    if res is None:
                        return
                    if res.stdout_data:
                        data = res.stdout_data
                        if debug:
                            data = data.replace(b"\x1b[H\x1b[2J", b"").replace(b"\x1bc", b"").replace(b"\x1b[3J", b"")
                        _write_raw_fd_all(stdout_fd, data)
                        if hud_mux is not None and live_tracker is not None:
                            with hud_mux._lock:
                                live_tracker.on_output(
                                    res.stdout_data,
                                    alt_screen_active=hud_mux.sanitizer.alt_screen_active,
                                )
                        if remote_line_tracker is not None:
                            with line_tracker_lock:
                                remote_line_tracker.on_output(res.stdout_data)

                    if (
                        getattr(res, "success", False) is not True
                        and getattr(res, "host_key_changed", False) is True
                    ):
                        if hk_prompt_handled or not client_tty_interactive:
                            _flush_decline_and_drain()
                            if old_tty is not None:
                                termios.tcsetattr(sys.stdin, termios.TCSADRAIN, old_tty)
                            return
                        hk_prompt_handled = True
                        pause_generator()
                        if old_tty is not None:
                            termios.tcsetattr(sys.stdin, termios.TCSADRAIN, old_tty)
                        pb_hk = getattr(res, "host_key_info", None)
                        raw_ln = getattr(pb_hk, "offending_line", 0) if pb_hk is not None else 0
                        hk_info = HostKeyChangedInfo(
                            target=str(getattr(pb_hk, "target", "") or "")
                            if pb_hk is not None
                            else "",
                            known_hosts_path=str(getattr(pb_hk, "known_hosts_path", "") or "")
                            if pb_hk is not None
                            else "",
                            offending_line=(
                                int(raw_ln) if type(raw_ln) is int and raw_ln > 0 else None
                            ),
                            key_type=str(getattr(pb_hk, "key_type", "") or "")
                            if pb_hk is not None
                            else "",
                            fingerprint=str(getattr(pb_hk, "fingerprint", "") or "")
                            if pb_hk is not None
                            else "",
                            can_recover=True,
                        )
                        confirmed = bool(
                            prompt_host_key_removal_confirmation(hk_info, is_remote=True)
                        )
                        if confirmed:
                            printer.info(
                                f"Removing old host key for '{hk_info.target}' on remote server "
                                "and retrying connection..."
                            )
                            request_queue.put(
                                connpy_pb2.InteractRequest(host_key_action="confirm_remove")
                            )
                            _pulse_wake()
                            continue
                        printer.warning("Host key removal cancelled; connection aborted.")
                        _flush_decline_and_drain()
                        return

                    if res.success:
                        if res.HasField("session_meta"):
                            sm = res.session_meta
                            self.last_session_meta = {
                                "os_alias": str(sm.os_alias),
                                "protocol": str(sm.protocol),
                                "fallback_used": bool(sm.fallback_used),
                                "logging_active": bool(sm.logging_active),
                                "history_enabled": bool(sm.history_enabled),
                                "prompt_regex": str(sm.prompt_regex),
                            }
                        else:
                            self.last_session_meta = None
                        if old_tty is not None:
                            termios.tcsetattr(sys.stdin, termios.TCSADRAIN, old_tty)
                        printer.success(conn_msg)
                        pause_stdin[0] = False
                        if old_tty is not None:
                            tty.setraw(stdin_fd)
                        _pulse_wake()
                        sm_dict = self.last_session_meta or {}
                        eff_session_proto = (
                            "sftp"
                            if sftp
                            else str(
                                sm_dict.get("protocol")
                                or (hud_mux.protocol if hud_mux is not None else "")
                                or (
                                    connection_params.get("protocol")
                                    if isinstance(connection_params, dict)
                                    else ""
                                )
                                or init_proto
                            ).strip().lower()
                        )
                        active_session_proto[0] = eff_session_proto
                        if hud_mux is not None:
                            if sm_dict:
                                hud_mux.set_session_meta(
                                    os_alias=str(sm_dict.get("os_alias") or ""),
                                    protocol=str(sm_dict.get("protocol") or hud_mux.protocol),
                                    fallback_used=bool(sm_dict.get("fallback_used", False)),
                                    logging_active=bool(sm_dict.get("logging_active", False)),
                                    history_enabled=bool(sm_dict.get("history_enabled", True)) and not bool(incognito),
                                )
                                if live_tracker is not None:
                                    with hud_mux._lock:
                                        live_tracker.configure(
                                            prompt_regex=(
                                                str(sm_dict.get("prompt_regex") or "") or None
                                            ),
                                            os_family=(
                                                resolve_completion_os_family(
                                                    str(sm_dict["os_alias"])
                                                )
                                                if sm_dict.get("os_alias")
                                                else None
                                            ),
                                            protocol=hud_mux.protocol.lower(),
                                        )
                                if remote_line_tracker is not None:
                                    with line_tracker_lock:
                                        remote_line_tracker.configure(
                                            prompt_regex=str(sm_dict.get("prompt_regex") or "") or None,
                                            os_family=str(sm_dict.get("os_alias") or "") or None,
                                            protocol=str(sm_dict.get("protocol") or hud_mux.protocol),
                                        )
                            cur_r, cur_c = query_terminal_winsize(
                                stdout_fd, (init_rows, init_cols)
                            )
                            with hud_mux._lock:
                                if (cur_r, cur_c) != (hud_mux.rows, hud_mux.cols):
                                    hud_mux.rows = max(1, int(cur_r))
                                    hud_mux.cols = max(1, int(cur_c))
                                    hud_mux._dormant_small_tty = (
                                        hud_mux.rows < MIN_HUD_ROWS
                                        or hud_mux.cols < MIN_HUD_COLS
                                    )
                                    hud_mux.sanitizer.update_dimensions(
                                        hud_mux.rows, hud_mux.cols
                                    )
                                    hud_mux._local_overlay_sanitizer.update_dimensions(
                                        hud_mux.rows, hud_mux.cols
                                    )
                            pty_r, pty_c = hud_mux.enter()
                            if (pty_r, pty_c) != last_sent_pty_size[0]:
                                last_sent_pty_size[0] = (pty_r, pty_c)
                                request_queue.put(
                                    connpy_pb2.InteractRequest(cols=pty_c, rows=pty_r)
                                )
                                _pulse_wake()
                            if (
                                eff_session_proto == "mosh"
                                and not sftp
                                and not debug
                                and hud_mux.active
                            ):
                                hud_mux.write_remote_output(b"\x1b[H\x1b[2J")
                            if (
                                self._channel is not None
                                and not _is_mock_obj(self._channel)
                                and bootstrap_cache is not None
                            ):
                                _meta_os = str(sm_dict.get("os_alias") or "")
                                _meta_proto = str(sm_dict.get("protocol") or hud_mux.protocol)
                                _meta_prompt_regex = str(sm_dict.get("prompt_regex") or "")

                                def _bg_remote_bootstrap(
                                    meta_os: str = _meta_os,
                                    meta_proto: str = _meta_proto,
                                    meta_prompt_regex: str = _meta_prompt_regex,
                                ) -> None:
                                    try:
                                        with os_refresh_lock:
                                            my_seq = os_refresh_seq[0]
                                        if not hud_mux.active:
                                            return
                                        comp_stub = CompletionStub(self._channel, self.remote_host)
                                        b_res = comp_stub.get_bootstrap(
                                            node_id=unique_id,
                                            os_hint=meta_os,
                                            protocol=meta_proto,
                                        )
                                        with os_refresh_lock:
                                            if my_seq != os_refresh_seq[0] or not hud_mux.active:
                                                return
                                            bootstrap_cache.replace_from_bootstrap(
                                                b_res.get("candidates") or [], meta=b_res.get("meta")
                                            )
                                            b_meta = b_res.get("meta") or {}
                                            if live_tracker is not None and (
                                                b_meta.get("os_family")
                                                or (
                                                    b_meta.get("prompt_regex")
                                                    and not meta_prompt_regex
                                                )
                                            ):
                                                with hud_mux._lock:
                                                    live_tracker.configure(
                                                        os_family=(
                                                            resolve_completion_os_family(
                                                                str(b_meta["os_family"])
                                                            )
                                                            if b_meta.get("os_family")
                                                            else None
                                                        ),
                                                        prompt_regex=(
                                                            str(b_meta["prompt_regex"])
                                                            if (
                                                                b_meta.get("prompt_regex")
                                                                and not meta_prompt_regex
                                                            )
                                                            else None
                                                        ),
                                                    )
                                            if remote_line_tracker is not None and b_meta.get("os_family"):
                                                with line_tracker_lock:
                                                    remote_line_tracker.configure(
                                                        os_family=str(b_meta["os_family"])
                                                    )
                                            if b_meta.get("os_alias"):
                                                hud_mux.set_session_meta(os_alias=str(b_meta["os_alias"]))
                                            hud_mux.refresh_hud()
                                    except Exception as exc:  # noqa: BLE001
                                        logging.getLogger(__name__).debug(
                                            "Remote completion bootstrap skipped (%s)",
                                            type(exc).__name__,
                                        )

                                threading.Thread(target=_bg_remote_bootstrap, daemon=True).start()
                        phase2_in_session[0] = True
                        phase1_ok = True
                        break

                    if res.error_message:
                        if old_tty is not None:
                            termios.tcsetattr(sys.stdin, termios.TCSADRAIN, old_tty)
                        printer.error(f"Connection failed: {res.error_message}")
                        return
            except queue.Empty:
                return
            finally:
                phase2_ready_event.set()

            if not phase1_ok:
                return

            # Second phase: Control events only (stdout_data handled directly by response_consumer)
            while True:
                try:
                    res = control_queue.get(timeout=0.05)
                except queue.Empty:
                    continue
                if res is None:
                    break
                if res is _LOCAL_POPUP_SENTINEL:
                    if hud_mux is None or bootstrap_cache is None or live_tracker is None:
                        resume_generator()
                        continue
                    popup_res = None
                    pause_generator()
                    try:
                        hud_mux.suspend_for_modal(reset_scroll_region=False)
                        try:
                            try:
                                from ..cli.completion_popup import (
                                    run_completion_popup_async,
                                )
                            except ImportError:
                                popup_res = None
                            else:
                                comp_backend = (
                                    CompletionStub(self._channel, self.remote_host)
                                    if self._channel is not None
                                    else None
                                )
                                cur_r, cur_c = query_terminal_winsize(stdout_fd, (hud_mux.rows, hud_mux.cols))
                                popup_res = asyncio.run(
                                    run_completion_popup_async(
                                        bootstrap_cache=bootstrap_cache,
                                        initial_query=live_tracker.shadow_line,
                                        cli_mode=live_tracker.cli_mode,
                                        os_family=live_tracker.os_family,
                                        completion_backend=comp_backend,
                                        node_id=unique_id,
                                        rows=cur_r,
                                        cols=cur_c,
                                        handle_sigint=False,
                                        protocol=hud_mux.protocol,
                                        alt_screen_active=hud_mux.alt_screen_active,
                                        hud_mux=hud_mux,
                                        stdin_fd=stdin_fd,
                                        stdout_fd=stdout_fd,
                                        theme=hud_mux.palette,
                                    )
                                )
                        except Exception as exc:  # noqa: BLE001
                            logging.getLogger(__name__).debug(
                                "Completion popup failed (%s)", type(exc).__name__
                            )
                            popup_res = None
                        finally:
                            hud_mux.resume_from_modal()
                            if old_tty is not None:
                                with suppress(Exception):
                                    tty.setraw(stdin_fd)
                            _reinstall_signals_and_catchup_resize()
                        # R1: Inject accepted command strictly AFTER teardown & mosh repaint.
                        if popup_res is not None and popup_res.action == "accept" and popup_res.command:
                            payload = live_tracker.build_accept_payload(popup_res.command)
                            live_tracker.apply_accepted_command(popup_res.command)
                            hud_mux.refresh_hud(force=True)
                            if payload:
                                request_queue.put(connpy_pb2.InteractRequest(stdin_data=payload))
                                _pulse_wake()
                    finally:
                        resume_generator()
                    continue

                if res.copilot_prompt:
                    if session_copilot_interface[0] is None:
                        from ..cli.terminal_ui import CopilotInterface

                        session_copilot_interface[0] = CopilotInterface(
                            self.config,
                            history=getattr(self, "copilot_history", None),
                            session_state=getattr(self, "copilot_state", None),
                        )
                        self.copilot_history = session_copilot_interface[0].history
                        self.copilot_state = session_copilot_interface[0].session_state
                    self._handle_remote_copilot(
                        res,
                        request_queue,
                        control_queue,
                        client_buffer_bytes,
                        pause_generator,
                        resume_generator,
                        old_tty,
                        hud_mux=hud_mux,
                        reinstall_signals_cb=_reinstall_signals_and_catchup_resize,
                        buffer_lock=buffer_lock,
                        copilot_streaming_direct=copilot_streaming_direct,
                        pulse_wake_cb=_pulse_wake,
                        copilot_interface=session_copilot_interface[0],
                        os_refresh_lock=os_refresh_lock,
                        os_refresh_seq=os_refresh_seq,
                        node_id=unique_id,
                        on_line_tracker_os_change=_on_remote_lt_os_change,
                    )
                    continue
        finally:
            phase2_ready_event.set()
            session_closed.set()
            request_queue.put(None)
            _pulse_wake()
            if not phase1_ok and response_iterator is not None:
                cancel_fn = getattr(response_iterator, "cancel", None)
                if callable(cancel_fn):
                    with suppress(Exception):
                        cancel_fn()
            if req_gen_started[0]:
                req_gen_done.wait(timeout=0.5)
            if not phase1_ok and t_consumer is not None:
                t_consumer.join(timeout=0.5)
            if hud_mux is not None:
                with suppress(Exception):
                    hud_mux.leave()
            if old_tty is not None:
                with suppress(Exception):
                    termios.tcsetattr(sys.stdin, termios.TCSADRAIN, old_tty)
            if on_main_thread:
                with suppress(ValueError, OSError):
                    signal.set_wakeup_fd(orig_prev_wakeup_fd)
                if orig_prev_sigwinch is not None:
                    with suppress(ValueError, OSError):
                        signal.signal(signal.SIGWINCH, orig_prev_sigwinch)
                if orig_prev_sigint is not None:
                    with suppress(ValueError, OSError):
                        signal.signal(signal.SIGINT, orig_prev_sigint)
            for fd in (sig_wake_r, sig_wake_w, wake_r, wake_w):
                if isinstance(fd, int) and fd >= 0:
                    with suppress(OSError):
                        os.close(fd)

    @handle_errors
    def connect_node(self, unique_id, sftp=False, debug=False, logger=None, incognito: bool = False, hud: bool | None = None):
        self._ensure_in_active_context(unique_id, is_folder=False)
        return self._run_interactive_session(
            unique_id=unique_id,
            sftp=sftp,
            debug=debug,
            logger=logger,
            incognito=incognito,
            hud=hud,
        )

    @handle_errors
    def connect_dynamic(self, connection_params, debug=False, incognito: bool = False, hud: bool | None = None):
        return self._run_interactive_session(
            unique_id="dynamic",
            sftp=False,
            debug=debug,
            incognito=incognito,
            hud=hud,
            connection_params=connection_params,
        )

    @MethodHook
    @handle_errors
    def list_nodes(self, filter_str=None, format_str=None):
        if format_str:
            from ..services.node_service import validate_safe_format_str

            validate_safe_format_str(format_str)
            ctx_svc = self._get_context_service()
            if ctx_svc is not None and not ctx_svc.is_default_all_context():
                raw_req = connpy_pb2.FilterRequest(filter_str=filter_str or "", format_str="")
                raw_ids = from_value(self.stub.list_nodes(raw_req).data) or []
                ctx_ids = ctx_svc.filter_node_list(result=raw_ids)
                if not ctx_ids:
                    return []
                formatted: list[str] = []
                for batch_re in _chunk_pinned_node_regexes(ctx_ids):
                    batch_req = connpy_pb2.FilterRequest(
                        filter_str=batch_re,
                        format_str=format_str,
                    )
                    batch_items = from_value(self.stub.list_nodes(batch_req).data) or []
                    formatted.extend(batch_items)
                return formatted

        req = connpy_pb2.FilterRequest(filter_str=filter_str or "", format_str=format_str or "")
        nodes = from_value(self.stub.list_nodes(req).data) or []
        if not format_str:
            ctx_svc = self._get_context_service()
            if ctx_svc is not None and not ctx_svc.is_default_all_context():
                nodes = ctx_svc.filter_node_list(result=nodes)
        return nodes

    @handle_errors
    def _fetch_wide_for_ids(self, matched_ids: Sequence[str]) -> list[dict[str, str]]:
        """Fetch sanitized wide node metadata dicts for already-resolved node IDs."""
        if not matched_ids:
            return []
        from ..services.node_service import (
            _scrub_public_field,
            format_host_port_display,
        )

        cfg_dict = getattr(self.config, "config", None)
        case_sensitive = bool(cfg_dict.get("case", False)) if isinstance(cfg_dict, dict) else False
        row_by_key: dict[str, dict[str, str]] = {}

        for batch_re in _chunk_pinned_node_regexes(matched_ids):
            req = connpy_pb2.FilterRequest(filter_str=batch_re, format_str=_WIDE_RPC_FORMAT)
            lines = from_value(self.stub.list_nodes(req).data) or []
            for line in lines:
                parts = str(line).split("\t", 8)
                if len(parts) < 9:
                    continue
                id_s, sub_s, fld_s, host_s, port_s, proto_s, user_s, os_s, jh_s = parts
                if sub_s and fld_s:
                    server_nid = f"{id_s}@{sub_s}@{fld_s}"
                elif fld_s:
                    server_nid = f"{id_s}@{fld_s}"
                else:
                    server_nid = id_s
                key = server_nid if case_sensitive else server_nid.lower()
                host_clean = _scrub_public_field(host_s)
                port_clean = _scrub_public_field(port_s)
                proto_clean = _scrub_public_field(proto_s) or "ssh"
                user_clean = _scrub_public_field(user_s)
                os_clean = _scrub_public_field(os_s) or "unknown"
                jh_clean = _scrub_public_field(jh_s)
                row_by_key[key] = {
                    "node": server_nid,
                    "host": host_clean,
                    "port": port_clean,
                    "host_port": format_host_port_display(host_clean, port_clean),
                    "protocol": proto_clean,
                    "user": user_clean,
                    "os": os_clean,
                    "jumphost": jh_clean,
                }

        ordered: list[dict[str, str]] = []
        for nid in matched_ids:
            k = nid if case_sensitive else nid.lower()
            if k in row_by_key:
                ordered.append(row_by_key[k])
        return ordered

    @handle_errors
    def list_nodes_wide(self, filter_str=None) -> list[dict[str, str]]:
        """Fetch sanitized extended node metadata over existing FilterRequest RPC."""
        matched_ids = self.list_nodes(filter_str=filter_str)
        return self._fetch_wide_for_ids(matched_ids)

    @MethodHook
    @handle_errors
    def list_folders(self, filter_str=None):
        req = connpy_pb2.FilterRequest(filter_str=filter_str or "")
        folders = from_value(self.stub.list_folders(req).data) or []
        ctx_svc = self._get_context_service()
        if ctx_svc is not None and not ctx_svc.is_default_all_context():
            folders = ctx_svc.filter_node_list(result=folders)
        return folders

    @handle_errors
    def get_node_details(self, unique_id):
        self._ensure_in_active_context(unique_id, is_folder=False)
        return from_struct(self.stub.get_node_details(connpy_pb2.IdRequest(id=unique_id)).data)

    @handle_errors
    def explode_unique(self, unique_id):
        return from_value(self.stub.explode_unique(connpy_pb2.IdRequest(id=unique_id)).data)

    @handle_errors
    def validate_parent_folder(self, unique_id, is_folder=False):
        ctx_svc = self._get_context_service()
        if ctx_svc is not None:
            ctx_svc.validate_in_active_context(unique_id, is_folder=is_folder)
        if not is_folder:
            self.stub.validate_parent_folder(connpy_pb2.IdRequest(id=unique_id))

    @handle_errors
    def generate_cache(self, nodes=None, folders=None, profiles=None):
        # 1. Update remote cache on server
        self.stub.generate_cache(Empty())
        
        # 2. Update local fzf/text cache files
        # If no data provided, we fetch it all from remote to sync local files
        if nodes is None and folders is None and profiles is None:
            nodes = self.list_nodes()
            folders = self.list_folders()
            # We don't have direct access to ProfileStub here, but usually 
            # node cache is what matters for fzf. We'll fetch profiles if we can.
            # For now, let's sync what we have.
            
        if self.config is not None and (nodes is not None or folders is not None or profiles is not None):
            self.config._generate_nodes_cache(nodes=nodes, folders=folders, profiles=profiles)

    def _trigger_local_cache_sync(self):
        """Helper to fetch remote data and update local fzf cache files after a change."""
        try:
            nodes = self.list_nodes()
            folders = self.list_folders()
            self.generate_cache(nodes=nodes, folders=folders)
        except Exception:
            # Failure to sync cache shouldn't break the main operation's success feedback
            pass

    @handle_errors
    def add_node(self, unique_id, data, is_folder=False):
        ctx_svc = self._get_context_service()
        if ctx_svc is not None:
            ctx_svc.validate_in_active_context(unique_id, is_folder=is_folder)
        req = connpy_pb2.NodeRequest(id=unique_id, data=to_struct(data), is_folder=is_folder)
        _run_remote_mutation_rpc(self._on_remote_mutation, "add_node", lambda: self.stub.add_node(req))
        self._trigger_local_cache_sync()

    @handle_errors
    def update_node(self, unique_id, data, save=True):
        self._ensure_in_active_context(unique_id, is_folder=False)
        req = connpy_pb2.NodeRequest(id=unique_id, data=to_struct(data), is_folder=False)
        _run_remote_mutation_rpc(
            self._on_remote_mutation, "update_node", lambda: self.stub.update_node(req)
        )
        if save:
            self._trigger_local_cache_sync()

    @handle_errors
    def delete_node(self, unique_id, is_folder=False, save=True):
        self._ensure_in_active_context(unique_id, is_folder=is_folder)
        req = connpy_pb2.DeleteRequest(id=unique_id, is_folder=is_folder)
        _run_remote_mutation_rpc(
            self._on_remote_mutation, "delete_node", lambda: self.stub.delete_node(req)
        )
        if save:
            self._trigger_local_cache_sync()

    @handle_errors
    def move_node(self, src_id, dst_id, copy=False, strip_secrets=False):
        self._ensure_in_active_context(
            src_id, is_folder=False, not_found_msg=f"Source node '{src_id}' not found."
        )
        ctx_svc = self._get_context_service()
        if ctx_svc is not None:
            ctx_svc.validate_in_active_context(dst_id, is_folder=False)
        if (
            copy
            and strip_secrets
            and not ConfigStub(self._channel, self.remote_host).is_v2_security_active()
        ):
            raise SecretFormatSkewError(
                "Remote server does not support enc:v2 --strip-secrets (upgrade server to v2)"
            )
        req = connpy_pb2.MoveRequest(
            src_id=src_id,
            dst_id=dst_id,
            copy=copy,
            strip_secrets=bool(strip_secrets) if copy else False,
        )
        _run_remote_mutation_rpc(
            self._on_remote_mutation, "move_node", lambda: self.stub.move_node(req)
        )
        self._trigger_local_cache_sync()

    @staticmethod
    def _extract_bulk_add_count(call) -> int | None:
        with suppress(Exception):
            trailing = call.trailing_metadata()
            if not trailing:
                return None
            parsed_values: list[int] = []
            for key, val in trailing:
                if not isinstance(key, str) or key.lower() != _BULK_ADDED_COUNT_META_KEY:
                    continue
                if isinstance(val, bytes):
                    val_str = val.decode("ascii")
                elif isinstance(val, str):
                    val_str = val
                else:
                    return None
                if not _BULK_ADDED_COUNT_RE.fullmatch(val_str):
                    return None
                parsed_values.append(int(val_str))
            if not parsed_values or len(set(parsed_values)) != 1:
                return None
            return parsed_values[0]
        return None

    @handle_errors
    def bulk_add(self, ids, hosts, common_data) -> int | None:
        ctx_svc = self._get_context_service()
        if ctx_svc is not None:
            for uid in ids:
                ctx_svc.validate_in_active_context(uid, is_folder=False)
        req = connpy_pb2.BulkRequest(ids=ids, hosts=hosts, common_data=to_struct(common_data))
        bulk_rpc = self.stub.bulk_add

        def _invoke_bulk() -> int | None:
            if isinstance(bulk_rpc, grpc.UnaryUnaryMultiCallable):
                res = bulk_rpc.with_call(req)
                if isinstance(res, tuple) and len(res) == 2:
                    _, call = res
                    return self._extract_bulk_add_count(call)
                return None
            bulk_rpc(req)
            return None

        count = _run_remote_mutation_rpc(self._on_remote_mutation, "bulk_add", _invoke_bulk)
        with suppress(Exception):
            self._trigger_local_cache_sync()
        return count

    @handle_errors
    def set_reserved_names(self, names):
        self.stub.set_reserved_names(connpy_pb2.ListRequest(items=names))
        self._trigger_local_cache_sync()

    @staticmethod
    def _scan_inventory_secret_formats(connections, profiles) -> tuple[bool, bool]:
        has_v2 = False
        has_rsa = False

        def _check_val(val) -> None:
            nonlocal has_v2, has_rsa
            if isinstance(val, str):
                if is_enc_v2_blob(val):
                    has_v2 = True
                elif is_rsa_blob(val):
                    has_rsa = True
            elif isinstance(val, list):
                for item in val:
                    _check_val(item)
            elif isinstance(val, dict):
                for sub in val.values():
                    _check_val(sub)

        _check_val(connections)
        _check_val(profiles)
        return has_v2, has_rsa

    @handle_errors
    def full_replace(
        self,
        connections,
        profiles,
        *,
        expected_inventory_sha256: str = "",
        merge: bool = False,
    ):
        if (expected_inventory_sha256 or merge) and self._last_observed_inventory_sha256 == "":
            raise SecretFormatSkewError(
                "Remote server omitted inventory_sha256 in get_inventory(); upgrade server before CAS or merge full_replace"
            )
        has_v2, has_rsa = self._scan_inventory_secret_formats(connections, profiles)
        if has_v2 or has_rsa:
            remote_v2: bool | None = None
            with suppress(Exception):
                remote_v2 = ConfigStub(self._channel, self.remote_host).is_v2_security_active()
            if remote_v2 is True and has_rsa:
                raise SecretFormatSkewError(
                    "Remote vault is enc:v2; legacy RSA ciphertext cannot be pushed via full_replace"
                )
            if remote_v2 is False and has_v2:
                raise SecretFormatSkewError(
                    "Remote vault is legacy v1; enc:v2 ciphertext cannot be pushed via full_replace"
                )
            if (
                has_v2
                and remote_v2 is True
                and not expected_inventory_sha256
                and not self._last_observed_inventory_sha256
            ):
                raise SecretFormatSkewError(
                    "Refusing enc:v2 ciphertext full_replace without observed/expected remote inventory CAS or plaintext streaming"
                )

        req = connpy_pb2.FullReplaceRequest(
            connections=to_struct(connections),
            profiles=to_struct(profiles),
            expected_inventory_sha256=str(expected_inventory_sha256 or ""),
            merge=bool(merge),
        )
        if req.ByteSize() > MAX_GRPC_PAYLOAD_BYTES:
            raise InvalidConfigurationError(
                f"full_replace payload ({req.ByteSize()} bytes) exceeds 3 MiB gRPC ceiling; split folders or use encrypted Drive backup"
            )
        _run_remote_mutation_rpc(
            self._on_remote_mutation, "full_replace", lambda: self.stub.full_replace(req)
        )
        self._last_observed_inventory_sha256 = None
        self._trigger_local_cache_sync()

    @handle_errors
    def get_inventory(self):
        resp = self.stub.get_inventory(Empty())
        conns = from_struct(resp.connections)
        profs = from_struct(resp.profiles)
        inv_sha = str(getattr(resp, "inventory_sha256", "") or "")
        self._last_observed_inventory_sha256 = inv_sha
        return {
            "connections": conns,
            "profiles": profs,
            "inventory_sha256": inv_sha,
        }


class ProfileStub:
    def __init__(self, channel, remote_host, node_stub=None, on_remote_mutation=None):
        self.stub = connpy_pb2_grpc.ProfileServiceStub(channel)
        self.remote_host = remote_host
        self.node_stub = node_stub
        self._on_remote_mutation = on_remote_mutation

    @handle_errors
    def list_profiles(self, filter_str=None):
        req = connpy_pb2.FilterRequest(filter_str=filter_str or "")
        return from_value(self.stub.list_profiles(req).data) or []

    @handle_errors
    def get_profile(self, name, resolve=True):
        req = connpy_pb2.ProfileRequest(name=name, resolve=resolve)
        return from_struct(self.stub.get_profile(req).data)

    @handle_errors
    def add_profile(self, name, data):
        req = connpy_pb2.NodeRequest(id=name, data=to_struct(data))
        _run_remote_mutation_rpc(
            self._on_remote_mutation, "add_profile", lambda: self.stub.add_profile(req)
        )
        if self.node_stub:
            self.node_stub._trigger_local_cache_sync()

    @handle_errors
    def resolve_node_data(self, node_data):
        req = connpy_pb2.StructRequest(data=to_struct(node_data))
        return from_struct(self.stub.resolve_node_data(req).data)

    @handle_errors
    def delete_profile(self, name):
        req = connpy_pb2.IdRequest(id=name)
        _run_remote_mutation_rpc(
            self._on_remote_mutation, "delete_profile", lambda: self.stub.delete_profile(req)
        )
        if self.node_stub:
            self.node_stub._trigger_local_cache_sync()

    @handle_errors
    def update_profile(self, name, data):
        req = connpy_pb2.NodeRequest(id=name, data=to_struct(data))
        _run_remote_mutation_rpc(
            self._on_remote_mutation, "update_profile", lambda: self.stub.update_profile(req)
        )
        if self.node_stub:
            self.node_stub._trigger_local_cache_sync()

class ConfigStub:
    def __init__(self, channel, remote_host, on_remote_mutation=None):
        self.stub = connpy_pb2_grpc.ConfigServiceStub(channel)
        self.remote_host = remote_host
        self._on_remote_mutation = on_remote_mutation

    @handle_errors
    def get_settings(self):
        return from_struct(self.stub.get_settings(Empty()).data)

    @handle_errors
    def update_setting(self, key, value):
        req = connpy_pb2.UpdateRequest(key=key, value=to_value(value))
        _run_remote_mutation_rpc(
            self._on_remote_mutation, "update_setting", lambda: self.stub.update_setting(req)
        )

    @handle_errors
    def get_default_dir(self):
        return self.stub.get_default_dir(Empty()).value

    @handle_errors
    def set_config_folder(self, folder):
        self.stub.set_config_folder(connpy_pb2.StringRequest(value=folder))

    @handle_errors
    def is_v2_security_active(self) -> bool:
        """Check whether the authenticated remote user vault runs enc:v2 via get_settings RPC."""
        settings = self.get_settings()
        msv = settings.get("min_security_version", 1) if isinstance(settings, dict) else 1
        return (
            not isinstance(msv, bool)
            and isinstance(msv, (int, float))
            and math.isfinite(msv)
            and float(msv).is_integer()
            and int(msv) >= 2
        )

    @handle_errors
    def encrypt_password(self, password, *, owner_scope: str = "", field_type: str = ""):
        req = connpy_pb2.EncryptPasswordRequest(
            value=password,
            owner_scope=owner_scope,
            field_type=field_type,
        )
        resp = self.stub.encrypt_password(req)
        val = resp.value
        if (owner_scope or field_type) and (not getattr(resp, "v2_active", False) or not is_enc_v2_blob(val)):
            raise SecretFormatSkewError(
                "Remote server returned legacy ciphertext instead of enc:v2 envelope"
            )
        return val

    @handle_errors
    def export_user_backup(
        self,
        *,
        issue_restore_challenge: bool = False,
        include_ai_sessions: bool = False,
        include_plugins: bool = False,
    ) -> dict[str, object]:
        req = connpy_pb2.ExportUserBackupRequest(
            issue_restore_challenge=bool(issue_restore_challenge),
            include_ai_sessions=bool(include_ai_sessions),
            include_plugins=bool(include_plugins),
        )
        resp = self.stub.export_user_backup(req)
        return {
            "archive_bytes": bytes(resp.archive_bytes),
            "config_yaml": str(resp.config_yaml),
            "keybag_json": str(resp.keybag_json),
            "vault_keyset_json": str(resp.vault_keyset_json),
            "manifest_json": str(resp.manifest_json),
            "inventory_sha256": str(resp.inventory_sha256),
            "security_mode": str(resp.security_mode),
            "username": str(resp.username),
            "effective_sync_instance": str(resp.effective_sync_instance),
            "has_enc_v2": bool(resp.has_enc_v2),
            "restore_challenge_nonce": str(resp.restore_challenge_nonce),
        }

    @handle_errors
    def import_user_backup(
        self,
        *,
        archive_bytes: bytes = b"",
        config_yaml: str = "",
        keybag_json: str = "",
        vault_keyset_json: str = "",
        expected_inventory_sha256: str = "",
        restore_config: bool = True,
        restore_nodes: bool = True,
        restore_ai: bool = False,
        restore_mcp: bool = False,
        restore_challenge_nonce: str = "",
        allow_high_kdf_cost: bool = False,
        adopt_vault: bool = False,
    ) -> None:
        req = connpy_pb2.ImportUserBackupRequest(
            archive_bytes=bytes(archive_bytes or b""),
            config_yaml=str(config_yaml or ""),
            keybag_json=str(keybag_json or ""),
            vault_keyset_json=str(vault_keyset_json or ""),
            expected_inventory_sha256=str(expected_inventory_sha256 or ""),
            restore_config=bool(restore_config),
            restore_nodes=bool(restore_nodes),
            restore_ai=bool(restore_ai),
            restore_challenge_nonce=str(restore_challenge_nonce or ""),
            restore_mcp=bool(restore_mcp),
            allow_high_kdf_cost=bool(allow_high_kdf_cost),
            adopt_vault=bool(adopt_vault),
        )
        if req.ByteSize() > MAX_GRPC_PAYLOAD_BYTES:
            raise InvalidConfigurationError(
                f"import_user_backup payload ({req.ByteSize()} bytes) exceeds 3 MiB gRPC ceiling"
            )
        _run_remote_mutation_rpc(
            self._on_remote_mutation,
            "import_user_backup",
            lambda: self.stub.import_user_backup(req),
        )

    @handle_errors
    def export_server_backup(
        self,
        *,
        bundle_passphrase: str,
        server_instance: str = "",
    ) -> dict[str, object]:
        req = connpy_pb2.ExportServerBackupRequest(
            server_instance=str(server_instance or ""),
            bundle_passphrase=str(bundle_passphrase or ""),
        )
        if req.ByteSize() > MAX_GRPC_PAYLOAD_BYTES:
            raise InvalidConfigurationError(
                f"export_server_backup request ({req.ByteSize()} bytes) exceeds 3 MiB gRPC ceiling"
            )
        resp = self.stub.export_server_backup(req)
        return {
            "bundle_bytes": bytes(resp.bundle_bytes),
            "manifest_json": str(resp.manifest_json),
            "server_instance": str(resp.server_instance),
            "bundle_sha256": str(resp.bundle_sha256),
            "created_epoch": int(resp.created_epoch),
        }

class PluginStub:
    def __init__(self, channel, remote_host):
        self.stub = connpy_pb2_grpc.PluginServiceStub(channel)
        self.remote_stub = remote_plugin_pb2_grpc.RemotePluginServiceStub(channel)
        self.remote_host = remote_host

    @handle_errors
    def list_plugins(self):
        return from_value(self.stub.list_plugins(Empty()).data)

    @handle_errors
    def add_plugin(self, name, source_file, update=False):
        # Read the local file content to send it to the server
        with open(source_file, "r") as f:
            content = f.read()
        
        # Use source_file as a marker for "content-inside"
        marker_content = f"---CONTENT---\n{content}"
        req = connpy_pb2.PluginRequest(name=name, source_file=marker_content, update=update)
        self.stub.add_plugin(req)

    @handle_errors
    def delete_plugin(self, name):
        self.stub.delete_plugin(connpy_pb2.IdRequest(id=name))

    @handle_errors
    def enable_plugin(self, name):
        self.stub.enable_plugin(connpy_pb2.IdRequest(id=name))

    @handle_errors
    def disable_plugin(self, name):
        self.stub.disable_plugin(connpy_pb2.IdRequest(id=name))

    @handle_errors
    def get_plugin_source(self, name):
        resp = self.remote_stub.get_plugin_source(remote_plugin_pb2.IdRequest(id=name))
        return resp.value

    @handle_errors
    def invoke_plugin(self, name, args_namespace):
        import json
        args_dict = {k: v for k, v in vars(args_namespace).items()
                     if isinstance(v, (str, int, float, bool, list, type(None)))}
        if hasattr(args_namespace, "func") and hasattr(args_namespace.func, "__name__"):
            args_dict["__func_name__"] = args_namespace.func.__name__
            
        req = remote_plugin_pb2.PluginInvokeRequest(name=name, args_json=json.dumps(args_dict))
        for chunk in self.remote_stub.invoke_plugin(req):
            yield chunk.text

class ExecutionStub:
    def __init__(self, channel, remote_host, config=None, node_stub=None):
        self.stub = connpy_pb2_grpc.ExecutionServiceStub(channel)
        self.remote_host = remote_host
        self.config = config
        self.node_stub = node_stub
        self._interactive_confirm_supported: bool | None = None
        self.last_test_details: dict[str, dict] = {}

    def _ensure_interactive_confirm_supported(self) -> None:
        """Fail closed before executing commands if remote server lacks interactive confirm."""
        if self._interactive_confirm_supported is True:
            return
        if self._interactive_confirm_supported is False:
            raise ConnpyError(
                "Remote gRPC server does not support interactive confirm; upgrade remote connpy server"
            )
        try:
            resp = self.stub.get_execution_capabilities(Empty())
        except grpc.RpcError as exc:
            if exc.code() == grpc.StatusCode.UNIMPLEMENTED:
                self._interactive_confirm_supported = False
                raise ConnpyError(
                    "Remote gRPC server does not support interactive confirm; upgrade remote connpy server"
                ) from None
            raise
        if not bool(getattr(resp, "interactive_confirm", False)):
            self._interactive_confirm_supported = False
            raise ConnpyError(
                "Remote gRPC server does not support interactive confirm; upgrade remote connpy server"
            )
        self._interactive_confirm_supported = True

    def _get_context_service(self):
        if not getattr(self.config, "_enforce_context", True):
            return None
        if not isinstance(getattr(self.config, "config", None), dict):
            return None
        from ..services.context_service import ContextService

        return ContextService(self.config)

    def _filter_candidates_by_filter_str(self, candidates: list[str], nodes_filter: str) -> list[str]:
        if not nodes_filter:
            return list(candidates)
        if isinstance(nodes_filter, str) and nodes_filter.strip().lower().startswith("tag:"):
            return list(candidates)
        cfg_dict = getattr(self.config, "config", None)
        case = cfg_dict.get("case", False) if isinstance(cfg_dict, dict) else False
        flags = 0 if case else re.IGNORECASE
        return [c for c in candidates if re.search(nodes_filter, c, flags)]

    def _resolve_remote_batches(self, nodes_filter):
        ctx_svc = self._get_context_service()
        if ctx_svc is not None and not ctx_svc.is_default_all_context():
            if isinstance(nodes_filter, (list, tuple)):
                raw_items = list(nodes_filter)
                pinned_matches = [
                    (_PINNED_EXACT_RE.fullmatch(item) if isinstance(item, str) else None)
                    for item in raw_items
                ]
                if raw_items and all(m is not None for m in pinned_matches):
                    patterns: list[str] = []
                    for item, match in zip(raw_items, pinned_matches, strict=True):
                        inner_nid = re.sub(r"\\(.)", r"\1", match.group(1), flags=re.DOTALL)
                        if ctx_svc.matches_active_context(inner_nid):
                            patterns.append(item)
                    if not patterns:
                        raise ConnpyError(f"No nodes found matching filter: {nodes_filter}")
                else:
                    permitted = ctx_svc.filter_node_list(result=raw_items)
                    if not permitted:
                        raise ConnpyError(f"No nodes found matching filter: {nodes_filter}")
                    patterns = [f"^{re.escape(n)}$" for n in permitted]
                return [
                    patterns[i : i + MAX_REMOTE_FILTER_NODES]
                    for i in range(0, len(patterns), MAX_REMOTE_FILTER_NODES)
                ]
            candidates = (
                self.node_stub.list_nodes(filter_str=nodes_filter)
                if self.node_stub is not None
                else []
            )
            candidates = self._filter_candidates_by_filter_str(candidates, nodes_filter)
            permitted = ctx_svc.filter_node_list(result=candidates)
            if not permitted:
                raise ConnpyError(f"No nodes found matching filter: {nodes_filter}")
            patterns = [f"^{re.escape(n)}$" for n in permitted]
            return [
                patterns[i : i + MAX_REMOTE_FILTER_NODES]
                for i in range(0, len(patterns), MAX_REMOTE_FILTER_NODES)
            ]
        if isinstance(nodes_filter, (list, tuple)):
            items = list(nodes_filter)
            if not items:
                return [[]]
            return [
                items[i : i + MAX_REMOTE_FILTER_NODES]
                for i in range(0, len(items), MAX_REMOTE_FILTER_NODES)
            ]
        return [[nodes_filter]]

    @handle_errors
    def run_commands(
        self,
        nodes_filter,
        commands,
        variables=None,
        parallel=10,
        timeout=10,
        folder=None,
        prompt=None,
        capture_history: bool = True,
        confirm: bool = False,
        command_confirms: Sequence[bool] | None = None,
        **kwargs,
    ):
        from ..mcp_core.models import normalize_command_specs

        self.last_test_details = {}
        try:
            cmd_strings, eff_confirms = normalize_command_specs(
                commands,
                default_confirm=confirm,
                command_confirms=command_confirms,
                allow_dict_items=True,
            )
        except (ValueError, TypeError) as exc:
            raise ConnpyError(str(exc)) from None

        want_confirm = bool(any(eff_confirms))
        if want_confirm:
            self._ensure_interactive_confirm_supported()

        batches = self._resolve_remote_batches(nodes_filter)
        final_results = {}
        on_complete = kwargs.get("on_node_complete")

        for nodes_list in batches:
            req = connpy_pb2.RunRequest(
                nodes=nodes_list,
                commands=cmd_strings,
                folder=folder or "",
                prompt=prompt or "",
                parallel=parallel,
                timeout=timeout,
                name=kwargs.get("name", ""),
                skip_history_capture=(not bool(capture_history)),
                confirm=want_confirm,
            )
            req.command_confirms.extend(eff_confirms)
            if variables is not None:
                req.vars.CopyFrom(to_struct(variables))
            if req.ByteSize() > MAX_GRPC_PAYLOAD_BYTES:
                raise InvalidConfigurationError(
                    "gRPC execution request exceeds maximum payload size (3 MiB)"
                )

            for response in self.stub.run_commands(req):
                if on_complete:
                    on_complete(response.unique_id, response.output, response.status)
                raw_cs = getattr(response, "confirmations_sent", 0)
                conf_sent = (
                    int(raw_cs)
                    if isinstance(raw_cs, int) and type(raw_cs) is not bool and raw_cs > 0
                    else 0
                )
                final_results[response.unique_id] = {
                    "output": response.output,
                    "status": response.status,
                    "confirmations_sent": conf_sent,
                    "interactive_error": str(getattr(response, "interactive_error", "") or ""),
                }

        return final_results

    @handle_errors
    def test_commands(
        self,
        nodes_filter,
        commands,
        expected,
        variables=None,
        parallel=10,
        timeout=10,
        prompt=None,
        confirm: bool = False,
        command_confirms: Sequence[bool] | None = None,
        **kwargs,
    ):
        from ..mcp_core.models import normalize_command_specs

        self.last_test_details = {}
        try:
            cmd_strings, eff_confirms = normalize_command_specs(
                commands,
                default_confirm=confirm,
                command_confirms=command_confirms,
                allow_dict_items=True,
            )
        except (ValueError, TypeError) as exc:
            raise ConnpyError(str(exc)) from None

        want_confirm = bool(any(eff_confirms))
        if want_confirm:
            self._ensure_interactive_confirm_supported()

        include_details = bool(kwargs.get("include_details", False))
        batches = self._resolve_remote_batches(nodes_filter)
        final_results = {}
        on_complete = kwargs.get("on_node_complete")

        for nodes_list in batches:
            req = connpy_pb2.TestRequest(
                nodes=nodes_list,
                commands=cmd_strings,
                expected=expected if isinstance(expected, list) else [expected],
                folder=kwargs.get("folder", ""),
                prompt=prompt or "",
                parallel=parallel,
                timeout=timeout,
                name=kwargs.get("name", ""),
                confirm=want_confirm,
            )
            req.command_confirms.extend(eff_confirms)
            if variables is not None:
                req.vars.CopyFrom(to_struct(variables))
            if req.ByteSize() > MAX_GRPC_PAYLOAD_BYTES:
                raise InvalidConfigurationError(
                    "gRPC execution request exceeds maximum payload size (3 MiB)"
                )

            for response in self.stub.test_commands(req):
                result_dict = from_struct(response.test_result) if response.HasField("test_result") else {}
                raw_cs = getattr(response, "confirmations_sent", 0)
                conf_sent = (
                    int(raw_cs)
                    if isinstance(raw_cs, int) and type(raw_cs) is not bool and raw_cs > 0
                    else 0
                )
                detail_entry = {
                    "assertions": result_dict,
                    "output": response.output,
                    "status": int(response.status),
                    "confirmations_sent": conf_sent,
                    "interactive_error": str(getattr(response, "interactive_error", "") or ""),
                }
                self.last_test_details[response.unique_id] = detail_entry
                if on_complete:
                    on_complete(response.unique_id, response.output, response.status, result_dict)
                final_results[response.unique_id] = detail_entry if include_details else result_dict

        return final_results

    @handle_errors
    def run_cli_script(self, nodes_filter, script_path, parallel=10, capture_history: bool = True):
        ctx_svc = self._get_context_service()
        effective_filter = nodes_filter
        if ctx_svc is not None and not ctx_svc.is_default_all_context():
            candidates = (
                self.node_stub.list_nodes(filter_str=nodes_filter)
                if self.node_stub is not None
                else []
            )
            if isinstance(nodes_filter, str):
                candidates = self._filter_candidates_by_filter_str(candidates, nodes_filter)
            permitted = ctx_svc.filter_node_list(result=candidates)
            if not permitted:
                raise ConnpyError(f"No nodes found matching filter: {nodes_filter}")
            effective_filter = "|".join(f"^{re.escape(n)}$" for n in permitted)
        req = connpy_pb2.ScriptRequest(
            param1=effective_filter,
            param2=script_path,
            parallel=parallel,
            skip_history_capture=(not bool(capture_history)),
        )
        return from_struct(self.stub.run_cli_script(req).data)

class ImportExportStub:
    def __init__(self, channel, remote_host, on_remote_mutation=None):
        self.stub = connpy_pb2_grpc.ImportExportServiceStub(channel)
        self.remote_host = remote_host
        self._on_remote_mutation = on_remote_mutation

    @handle_errors
    def export_to_file(self, file_path, folders=None):
        req = connpy_pb2.ExportRequest(file_path=file_path, folders=folders or [])
        self.stub.export_to_file(req)

    @handle_errors
    def import_from_file(self, file_path):
        with open(file_path, "r") as f:
            content = f.read()
        # Marker to tell the server this is content, not a path
        marker_content = f"---YAML---\n{content}"
        req = connpy_pb2.StringRequest(value=marker_content)
        _run_remote_mutation_rpc(
            self._on_remote_mutation,
            "import_from_file",
            lambda: self.stub.import_from_file(req),
        )

    @handle_errors
    def set_reserved_names(self, names):
        self.stub.set_reserved_names(connpy_pb2.ListRequest(items=names))

class AIStub:
    def __init__(self, channel, remote_host):
        self.stub = connpy_pb2_grpc.AIServiceStub(channel)
        self.remote_host = remote_host

    def _ai_chat_stream(self, stub_method, input_text, dryrun=False, chat_history=None, session_id=None, debug=False, status=None, chunk_callback=None, **overrides):
        import queue
        from rich.prompt import Prompt
        from rich.text import Text
        from rich.panel import Panel
        from rich.markdown import Markdown
        
        req_queue = queue.Queue()
        
        initial_req = connpy_pb2.AskRequest(
            input_text=input_text,
            dryrun=dryrun,
            session_id=session_id or "",
            debug=debug,
            engineer_model=overrides.get("engineer_model", ""),
            engineer_api_key=overrides.get("engineer_api_key", ""),
            architect_model=overrides.get("architect_model", ""),
            architect_api_key=overrides.get("architect_api_key", ""),
            trust=overrides.get("trust", False)
        )
        if chat_history is not None:
            initial_req.chat_history.CopyFrom(to_value(chat_history))
        if "engineer_auth" in overrides and overrides["engineer_auth"]:
            initial_req.engineer_auth.CopyFrom(to_struct(overrides["engineer_auth"]))
        if "architect_auth" in overrides and overrides["architect_auth"]:
            initial_req.architect_auth.CopyFrom(to_struct(overrides["architect_auth"]))
            
        req_queue.put(initial_req)

        def request_generator():
            while True:
                req = req_queue.get()
                if req is None: break
                yield req

        responses = stub_method(request_generator())
        
        full_content = ""
        header_printed = False
        current_responder = "engineer"
        final_result = {"response": "", "chat_history": []}

        # Background thread to pull responses from gRPC into a local queue
        # This prevents KeyboardInterrupt from corrupting the gRPC iterator state
        response_queue = queue.Queue()
        
        def pull_responses():
            try:
                for response in responses:
                    response_queue.put(("data", response))
            except Exception as e:
                response_queue.put(("error", e))
            finally:
                response_queue.put((None, None))

        threading.Thread(target=pull_responses, daemon=True).start()

        try:
            while True:
                try:
                    # BLOCKING GET from local queue (interruptible by signal)
                    msg_type, response = response_queue.get()
                except KeyboardInterrupt:
                    # Signal interruption to the server
                    if status:
                        status.update("[error]Interrupted! Closing pending tasks...")
                    
                    # Send the interrupt signal to the server
                    req_queue.put(connpy_pb2.AskRequest(interrupt=True))
                    
                    # CONTINUE the loop to receive remaining data and summary from the queue
                    continue
                
                if msg_type is None: # Sentinel
                    break
                
                if msg_type == "error":
                    # Re-raise or handle gRPC error from background thread
                    if isinstance(response, grpc.RpcError):
                        raise response
                    printer.warning(f"Stream interrupted: {response}")
                    break

                if response.status_update:
                    if response.status_update.startswith("__RESPONDER__:"):
                        current_responder = response.status_update.split(":")[1].lower()
                        continue
                        
                    if response.requires_confirmation:
                        if status: status.stop()
                        
                        # Show prompt and wait for answer
                        prompt_text = Text.from_ansi(response.status_update)
                        ans = Prompt.ask(prompt_text)
                        
                        if status: 
                            status.update("[ai_status]Agent: Resuming...")
                            status.start()
                        
                        req_queue.put(connpy_pb2.AskRequest(confirmation_answer=ans))
                        continue
                        
                    if status:
                        status.update(response.status_update)
                    continue
                
                if response.debug_message:
                    if debug:
                        if status:
                            try: status.stop()
                            except: pass
                        printer.console.print(Text.from_ansi(response.debug_message))
                        if status:
                            try: status.start()
                            except: pass
                    continue
                
                if response.important_message:
                    if status:
                        try: status.stop()
                        except: pass
                    printer.console.print(Text.from_ansi(response.important_message))
                    if status:
                        try: status.start()
                        except: pass
                    continue

                if not response.is_final:
                    if response.text_chunk:
                        if not header_printed:
                            if status:
                                try: status.stop()
                                except: pass
                            
                            if chunk_callback:
                                header_printed = True
                            else:
                                from rich.console import Console as RichConsole
                                from rich.rule import Rule
                                from ..printer import connpy_theme, get_original_stdout, IncrementalMarkdownParser
                                stable_console = RichConsole(theme=connpy_theme, file=get_original_stdout())
                                
                                # Print header on first chunk
                                alias = "architect" if current_responder == "architect" else "engineer"
                                role_label = "Network Architect" if current_responder == "architect" else "Network Engineer"
                                stable_console.print(Rule(f"[bold {alias}]{role_label}[/bold {alias}]", style=alias))
                                header_printed = True
                                
                                # Initialize parser
                                md_parser = IncrementalMarkdownParser(console=stable_console)
                        
                        full_content += response.text_chunk
                        if chunk_callback:
                            chunk_callback(response.text_chunk)
                        elif md_parser:
                            md_parser.feed(response.text_chunk)
                    continue
                
                if response.is_final:
                    if not chunk_callback and header_printed:
                        from rich.rule import Rule
                        md_parser.flush()
                        
                    if status:
                        try: status.stop()
                        except: pass

                    final_result = from_struct(response.full_result)
                    
                    if not chunk_callback and header_printed:
                        from rich.console import Console as RichConsole
                        from ..printer import connpy_theme, get_original_stdout
                        stable_console = RichConsole(theme=connpy_theme, file=get_original_stdout())
                        stable_console.print(Rule(style=alias))
                    break
        except Exception as e:
            # Check if it was a gRPC error that we should let handle_errors catch
            if isinstance(e, grpc.RpcError):
                raise
            printer.warning(f"Stream interrupted: {e}")
        finally:
            req_queue.put(None)
        
        if full_content:
            final_result["streamed"] = True
            
        return final_result

    @handle_errors
    def ask(self, input_text, dryrun=False, chat_history=None, session_id=None, debug=False, status=None, **overrides):
        return self._ai_chat_stream(self.stub.ask, input_text, dryrun=dryrun, chat_history=chat_history, session_id=session_id, debug=debug, status=status, **overrides)

    @handle_errors
    def build_playbook_chat(self, user_input, chat_history=None, status=None, chunk_callback=None):
        return self._ai_chat_stream(self.stub.build_playbook_chat, user_input, chat_history=chat_history, status=status, chunk_callback=chunk_callback)

    def _process_unary_stream(self, responses, status=None, chunk_callback=None):
        full_content = ""
        header_printed = False
        final_result = {"response": "", "chat_history": []}
        md_parser = None

        try:
            for response in responses:
                if response.status_update:
                    if status:
                        status.update(response.status_update)
                    continue
                
                if response.important_message:
                    if status:
                        try: status.stop()
                        except: pass
                    printer.console.print(Text.from_ansi(response.important_message))
                    if status:
                        try: status.start()
                        except: pass
                    continue

                if not response.is_final:
                    if response.text_chunk:
                        if not header_printed:
                            if status:
                                try: status.stop()
                                except: pass
                            
                            if chunk_callback:
                                header_printed = True
                            else:
                                from rich.console import Console as RichConsole
                                from rich.rule import Rule
                                from ..printer import connpy_theme, get_original_stdout, IncrementalMarkdownParser
                                stable_console = RichConsole(theme=connpy_theme, file=get_original_stdout())
                                
                                # Print default header
                                stable_console.print(Rule("[bold engineer]AI Analysis[/bold engineer]", style="engineer"))
                                header_printed = True
                                md_parser = IncrementalMarkdownParser(console=stable_console)
                        
                        full_content += response.text_chunk
                        if chunk_callback:
                            chunk_callback(response.text_chunk)
                        elif md_parser:
                            md_parser.feed(response.text_chunk)
                    continue
                
                if response.is_final:
                    if md_parser:
                        md_parser.flush()
                        
                    if status:
                        try: status.stop()
                        except: pass

                    final_result = from_struct(response.full_result)
                    
                    if md_parser:
                        from rich.console import Console as RichConsole
                        from rich.rule import Rule
                        from ..printer import connpy_theme, get_original_stdout
                        stable_console = RichConsole(theme=connpy_theme, file=get_original_stdout())
                        stable_console.print(Rule(style="engineer"))
                    break
        except Exception as e:
            if isinstance(e, grpc.RpcError):
                raise
            printer.warning(f"Stream interrupted: {e}")
            
        if full_content:
            final_result["streamed"] = True
            
        return final_result

    @handle_errors
    def analyze_execution_results(self, results, query=None, status=None, chunk_callback=None):
        req = connpy_pb2.AnalyzeRequest(query=query or "")
        req.results.CopyFrom(to_struct(results))
        responses = self.stub.analyze_execution_results(req)
        return self._process_unary_stream(responses, status, chunk_callback)

    @handle_errors
    def predict_execution_results(self, target_nodes, commands, status=None, chunk_callback=None):
        req = connpy_pb2.PreflightRequest(target_nodes=target_nodes, commands=commands)
        responses = self.stub.predict_execution_results(req)
        return self._process_unary_stream(responses, status, chunk_callback)

    @handle_errors
    def confirm(self, input_text, console=None):
        return self.stub.confirm(connpy_pb2.StringRequest(value=input_text)).value

    @handle_errors
    def list_sessions(self, limit=None):
        from .utils import from_value
        res = self.stub.list_sessions(Empty())
        sessions = from_value(res.data) or []
        if limit and len(sessions) > limit:
            return sessions[:limit], len(sessions)
        return sessions, len(sessions)

    @handle_errors
    def delete_session(self, session_id):
        self.stub.delete_session(connpy_pb2.StringRequest(value=session_id))

    @handle_errors
    def configure_provider(self, provider, model=None, api_key=None, auth=None):
        req = connpy_pb2.ProviderRequest(provider=provider, model=model or "", api_key=api_key or "")
        if auth:
            req.auth.CopyFrom(to_struct(auth))
        self.stub.configure_provider(req)

    @handle_errors
    def configure_mcp(self, name, url=None, enabled=True, auto_load_on_os=None, remove=False):
        req = connpy_pb2.MCPRequest(
            name=name,
            url=url or "",
            enabled=enabled,
            auto_load_on_os=auto_load_on_os or "",
            remove=remove
        )
        self.stub.configure_mcp(req)

    @handle_errors
    def list_mcp_servers(self):
        res = self.stub.list_mcp_servers(Empty())
        return from_value(res.data) or {}

    @handle_errors
    def load_session_data(self, session_id):
        return from_struct(self.stub.load_session_data(connpy_pb2.StringRequest(value=session_id)).data)

    @staticmethod
    def _build_copilot_request(terminal_buffer, user_question, node_info=None) -> connpy_pb2.CopilotRequest:
        if node_info is None:
            node_info_json = ""
        elif isinstance(node_info, dict):
            clean_info = {
                k: v
                for k, v in node_info.items()
                if k not in ("context_blocks", "full_buffer")
            }
            node_info_json = json.dumps(clean_info, default=str)
        else:
            node_info_json = json.dumps(node_info, default=str)
        return connpy_pb2.CopilotRequest(
            terminal_buffer=str(terminal_buffer or ""),
            user_question=str(user_question or ""),
            node_info_json=node_info_json,
        )

    @staticmethod
    def _normalize_copilot_result(raw: dict | None) -> dict:
        d = raw if isinstance(raw, dict) else {}
        return {
            "commands": list(d.get("commands") or []),
            "guide": str(d.get("guide") or ""),
            "notes": str(d.get("notes") or ""),
            "risk_level": str(d.get("risk_level") or "low"),
            "error": d.get("error") or None,
        }

    @staticmethod
    def _copilot_error_result(msg: str) -> dict:
        return {
            "commands": [],
            "guide": "",
            "notes": "",
            "risk_level": "low",
            "error": msg,
        }

    def _normalize_unary_copilot_response(self, resp) -> dict:
        return self._normalize_copilot_result({
            "commands": list(getattr(resp, "commands", []) or []),
            "guide": getattr(resp, "guide", ""),
            "notes": getattr(resp, "notes", ""),
            "risk_level": getattr(resp, "risk_level", "low"),
            "error": getattr(resp, "error", "") or None,
        })

    def _format_copilot_rpc_error(self, exc: grpc.RpcError) -> str:
        code = exc.code() if callable(getattr(exc, "code", None)) else None
        raw_detail = exc.details() if callable(getattr(exc, "details", None)) else None
        detail = sanitize_log_message(raw_detail or str(exc))
        if code == grpc.StatusCode.UNAUTHENTICATED:
            return f"Remote AI authentication failed (run 'conn login'): {detail}"
        if (
            code == grpc.StatusCode.UNAVAILABLE
            or "failed to connect to all addresses" in detail.lower()
        ):
            return f"Failed to connect to remote host at {self.remote_host} (Connection refused)"
        if code == grpc.StatusCode.DEADLINE_EXCEEDED:
            return f"Request to {self.remote_host} timed out"
        return detail

    def ask_copilot(self, terminal_buffer, user_question, node_info=None, chunk_callback=None) -> dict:
        req = self._build_copilot_request(terminal_buffer, user_question, node_info=node_info)
        chunks_received = False
        try:
            for resp in self.stub.ask_copilot_stream(req):
                if resp.text_chunk:
                    chunks_received = True
                    if chunk_callback:
                        chunk_callback(resp.text_chunk)
                if resp.is_final:
                    return self._normalize_copilot_result(from_struct(resp.full_result))
            return self._copilot_error_result("Remote AI stream ended unexpectedly")
        except grpc.RpcError as exc:
            code = exc.code() if callable(getattr(exc, "code", None)) else None
            if code == grpc.StatusCode.UNIMPLEMENTED and not chunks_received:
                try:
                    unary_resp = self.stub.ask_copilot(req)
                    return self._normalize_unary_copilot_response(unary_resp)
                except grpc.RpcError as unary_exc:
                    return self._copilot_error_result(self._format_copilot_rpc_error(unary_exc))
                except Exception as unary_exc:  # noqa: BLE001
                    return self._copilot_error_result(sanitize_log_message(str(unary_exc)))
            return self._copilot_error_result(self._format_copilot_rpc_error(exc))
        except Exception as exc:  # noqa: BLE001
            return self._copilot_error_result(sanitize_log_message(str(exc)))

    async def aask_copilot(self, terminal_buffer, user_question, node_info=None, chunk_callback=None) -> dict:
        req = self._build_copilot_request(terminal_buffer, user_question, node_info=node_info)
        loop = asyncio.get_running_loop()
        event_queue: asyncio.Queue = asyncio.Queue()
        call_lock = threading.Lock()
        state: dict[str, object] = {"cancelled": False, "call": None}

        def _put(item):
            with suppress(RuntimeError):
                loop.call_soon_threadsafe(event_queue.put_nowait, item)

        def _reader():
            chunks_received = False
            saw_final = False
            try:
                with call_lock:
                    if state["cancelled"]:
                        return
                    rpc_call = self.stub.ask_copilot_stream(req)
                    state["call"] = rpc_call
                    if state["cancelled"]:
                        with suppress(Exception):
                            rpc_call.cancel()
                        return
                for resp in rpc_call:
                    if state["cancelled"]:
                        break
                    if resp.text_chunk:
                        chunks_received = True
                        _put(("chunk", resp.text_chunk))
                    if resp.is_final:
                        saw_final = True
                        _put(("final", self._normalize_copilot_result(from_struct(resp.full_result))))
                        break
            except grpc.RpcError as exc:
                code = exc.code() if callable(getattr(exc, "code", None)) else None
                if (
                    code == grpc.StatusCode.UNIMPLEMENTED
                    and not chunks_received
                    and not state["cancelled"]
                ):
                    try:
                        with call_lock:
                            if state["cancelled"]:
                                return
                        unary_resp = self.stub.ask_copilot(req)
                        if not state["cancelled"]:
                            saw_final = True
                            _put(("final", self._normalize_unary_copilot_response(unary_resp)))
                    except grpc.RpcError as unary_exc:
                        if not state["cancelled"]:
                            _put(("error", self._format_copilot_rpc_error(unary_exc)))
                    except Exception as unary_exc:  # noqa: BLE001
                        if not state["cancelled"]:
                            _put(("error", sanitize_log_message(str(unary_exc))))
                elif not state["cancelled"]:
                    _put(("error", self._format_copilot_rpc_error(exc)))
            except Exception as exc:  # noqa: BLE001
                if not state["cancelled"]:
                    _put(("error", sanitize_log_message(str(exc))))
            else:
                if not saw_final and not state["cancelled"]:
                    _put(("error", "Remote AI stream ended unexpectedly"))
            finally:
                _put(("eof", None))

        threading.Thread(target=_reader, daemon=True).start()

        try:
            while True:
                kind, payload = await event_queue.get()
                if kind == "chunk":
                    if chunk_callback:
                        chunk_callback(payload)
                elif kind == "final":
                    return payload
                elif kind == "error":
                    return self._copilot_error_result(payload)
                elif kind == "eof":
                    return self._copilot_error_result("Remote AI stream ended unexpectedly")
        finally:
            with call_lock:
                state["cancelled"] = True
                active_call = state["call"]
            if active_call is not None and hasattr(active_call, "cancel"):
                with suppress(Exception):
                    active_call.cancel()

class SystemStub:
    def __init__(self, channel, remote_host):
        self.stub = connpy_pb2_grpc.SystemServiceStub(channel)
        self.remote_host = remote_host

    @handle_errors
    def start_api(self, port=None):
        self.stub.start_api(connpy_pb2.IntRequest(value=port or 8048))

    @handle_errors
    def debug_api(self, port=None):
        self.stub.debug_api(connpy_pb2.IntRequest(value=port or 8048))

    @handle_errors
    def stop_api(self):
        self.stub.stop_api(Empty())

    @handle_errors
    def restart_api(self, port=None):
        self.stub.restart_api(connpy_pb2.IntRequest(value=port or 8048))

    @handle_errors
    def get_api_status(self):
        return self.stub.get_api_status(Empty()).value

class _ClientCallDetails(object):
    def __init__(self, method, timeout, metadata, credentials, wait_for_ready, compression=None):
        self.method = method
        self.timeout = timeout
        self.metadata = metadata
        self.credentials = credentials
        self.wait_for_ready = wait_for_ready
        self.compression = compression

class AuthClientInterceptor(grpc.UnaryUnaryClientInterceptor,
                            grpc.UnaryStreamClientInterceptor,
                            grpc.StreamUnaryClientInterceptor,
                            grpc.StreamStreamClientInterceptor):
    def __init__(self, token_provider):
        self.token_provider = token_provider

    def _add_metadata(self, client_call_details):
        token = self.token_provider()
        if not token:
            return client_call_details
        
        metadata = []
        if client_call_details.metadata:
            metadata = list(client_call_details.metadata)
            
        # Check if already present to avoid duplicates
        if not any(k.lower() == "authorization" for k, v in metadata):
            metadata.append(("authorization", f"Bearer {token}"))
            
        return _ClientCallDetails(
            method=client_call_details.method,
            timeout=client_call_details.timeout,
            metadata=metadata,
            credentials=client_call_details.credentials,
            wait_for_ready=client_call_details.wait_for_ready,
            compression=client_call_details.compression,
        )

    def intercept_unary_unary(self, continuation, client_call_details, request):
        new_details = self._add_metadata(client_call_details)
        return continuation(new_details, request)

    def intercept_unary_stream(self, continuation, client_call_details, request):
        new_details = self._add_metadata(client_call_details)
        return continuation(new_details, request)

    def intercept_stream_unary(self, continuation, client_call_details, request_iterator):
        new_details = self._add_metadata(client_call_details)
        return continuation(new_details, request_iterator)

    def intercept_stream_stream(self, continuation, client_call_details, request_iterator):
        new_details = self._add_metadata(client_call_details)
        return continuation(new_details, request_iterator)


class AuthStub:
    def __init__(self, channel, remote_host):
        self.stub = connpy_pb2_grpc.AuthServiceStub(channel)
        self.remote_host = remote_host

    @handle_errors
    def login(self, username, password):
        req = connpy_pb2.LoginRequest(username=username, password=password)
        resp = self.stub.login(req)
        return {
            "token": resp.token,
            "username": resp.username,
            "expires_at": resp.expires_at
        }

    @handle_errors
    def change_password(self, old_password, new_password):
        req = connpy_pb2.ChangePasswordRequest(old_password=old_password, new_password=new_password)
        self.stub.change_password(req)

    @handle_errors
    def create_api_token(self, name, expires_in_days=0):
        req = connpy_pb2.CreateApiTokenRequest(name=name, expires_in_days=expires_in_days)
        resp = self.stub.create_api_token(req)
        return {
            "token_id": resp.token_id,
            "raw_token": resp.raw_token,
            "name": resp.name,
        }

    @handle_errors
    def list_api_tokens(self, timeout=None):
        if timeout is not None:
            resp = self.stub.list_api_tokens(Empty(), timeout=timeout)
        else:
            resp = self.stub.list_api_tokens(Empty())
        return [
            {
                "token_id": t.token_id,
                "name": t.name,
                "token_prefix": t.token_prefix,
                "created_at": t.created_at,
                "last_used_at": t.last_used_at,
                "expires_at": t.expires_at,
            }
            for t in resp.tokens
        ]

    @handle_errors
    def revoke_api_token(self, token_id):
        req = connpy_pb2.RevokeApiTokenRequest(token_id=token_id)
        self.stub.revoke_api_token(req)


_SFTP_UPLOAD_CHUNK_BYTES = 65_536


def _sftp_entry_from_pb(entry) -> dict:
    return {
        "name": str(entry.name),
        "path": str(entry.path),
        "entry_type": str(entry.entry_type),
        "size": int(entry.size),
        "mode": int(entry.mode),
        "mtime": int(entry.mtime),
        "uid": int(entry.uid),
        "gid": int(entry.gid),
        "is_dir": bool(entry.is_dir),
        "is_symlink": bool(entry.is_symlink),
        "symlink_target": str(entry.symlink_target),
    }


class SftpStub:
    def __init__(self, channel, remote_host):
        self.stub = connpy_pb2_grpc.SftpServiceStub(channel)
        self.remote_host = remote_host

    @handle_errors
    def list_dir(
        self,
        node_id: str,
        path: str = "",
        *,
        include_hidden: bool = False,
        timeout: float | None = None,
    ) -> dict:
        req = connpy_pb2.SftpListDirRequest(
            node_id=node_id,
            path=path,
            include_hidden=bool(include_hidden),
        )
        kw = {"timeout": timeout} if timeout is not None else {}
        resp = self.stub.list_dir(req, **kw)
        return {
            "canonical_path": str(resp.canonical_path),
            "entries": [_sftp_entry_from_pb(e) for e in resp.entries],
        }

    @handle_errors
    def stat(
        self,
        node_id: str,
        path: str = "",
        *,
        follow_symlinks: bool = True,
        timeout: float | None = None,
    ) -> dict:
        req = connpy_pb2.SftpStatRequest(
            node_id=node_id,
            path=path,
            follow_symlinks=bool(follow_symlinks),
        )
        kw = {"timeout": timeout} if timeout is not None else {}
        resp = self.stub.stat(req, **kw)
        return {
            "canonical_path": str(resp.canonical_path),
            "entry": _sftp_entry_from_pb(resp.entry),
        }

    @handle_errors
    def mkdir(
        self,
        node_id: str,
        path: str,
        *,
        parents: bool = False,
        mode: int = 0,
        timeout: float | None = None,
    ) -> dict:
        req = connpy_pb2.SftpMkdirRequest(
            node_id=node_id,
            path=path,
            parents=bool(parents),
            mode=int(mode),
        )
        kw = {"timeout": timeout} if timeout is not None else {}
        resp = self.stub.mkdir(req, **kw)
        return {"canonical_path": str(resp.canonical_path)}

    @handle_errors
    def remove(
        self,
        node_id: str,
        path: str,
        *,
        recursive: bool = False,
        timeout: float | None = None,
    ) -> dict:
        req = connpy_pb2.SftpRemoveRequest(
            node_id=node_id,
            path=path,
            recursive=bool(recursive),
        )
        kw = {"timeout": timeout} if timeout is not None else {}
        resp = self.stub.remove(req, **kw)
        return {
            "removed_path": str(resp.removed_path),
            "removed_count": int(resp.removed_count),
        }

    @handle_errors
    def rename(
        self,
        node_id: str,
        old_path: str,
        new_path: str,
        *,
        overwrite: bool = False,
        timeout: float | None = None,
    ) -> dict:
        req = connpy_pb2.SftpRenameRequest(
            node_id=node_id,
            old_path=old_path,
            new_path=new_path,
            overwrite=bool(overwrite),
        )
        kw = {"timeout": timeout} if timeout is not None else {}
        resp = self.stub.rename(req, **kw)
        return {
            "final_path": str(resp.final_path),
            "overwritten": bool(resp.overwritten),
        }

    @handle_errors
    def download(
        self,
        node_id: str,
        path: str,
        *,
        timeout: float | None = None,
    ):
        req = connpy_pb2.SftpDownloadRequest(node_id=node_id, path=path)
        kw = {"timeout": timeout} if timeout is not None else {}
        for chunk in self.stub.download(req, **kw):
            yield {
                "metadata": _sftp_entry_from_pb(chunk.metadata) if chunk.HasField("metadata") else None,
                "data": bytes(chunk.data),
                "offset": int(chunk.offset),
                "eof": bool(chunk.eof),
            }

    @handle_errors
    def upload(
        self,
        node_id: str,
        remote_path: str,
        data_or_iter,
        *,
        collision_mode: int = 0,
        expected_size: int | None = None,
        mode: int = 0,
        timeout: float | None = None,
    ) -> dict:
        if expected_size is None:
            if isinstance(data_or_iter, (bytes, bytearray, memoryview)):
                eff_expected = len(data_or_iter)
            elif isinstance(data_or_iter, (list, tuple)):
                eff_expected = sum(len(x) for x in data_or_iter)
            else:
                raise InvalidConfigurationError(
                    "expected_size must be provided when uploading from an unsized stream"
                )
        else:
            eff_expected = int(expected_size)

        header = connpy_pb2.SftpUploadHeader(
            node_id=node_id,
            remote_path=remote_path,
            collision_mode=int(collision_mode),
            expected_size=eff_expected,
            mode=int(mode),
        )

        def _req_iter():
            sent_header = False
            if isinstance(data_or_iter, (bytes, bytearray, memoryview)):
                mv = memoryview(data_or_iter)
                if len(mv) == 0:
                    yield connpy_pb2.SftpUploadChunk(header=header, chunk_data=b"")
                    return
                for pos in range(0, len(mv), _SFTP_UPLOAD_CHUNK_BYTES):
                    sl = bytes(mv[pos : pos + _SFTP_UPLOAD_CHUNK_BYTES])
                    if not sent_header:
                        sent_header = True
                        yield connpy_pb2.SftpUploadChunk(header=header, chunk_data=sl)
                    else:
                        yield connpy_pb2.SftpUploadChunk(chunk_data=sl)
            else:
                for raw in data_or_iter:
                    if not raw:
                        continue
                    mv = memoryview(raw)
                    for pos in range(0, len(mv), _SFTP_UPLOAD_CHUNK_BYTES):
                        sl = bytes(mv[pos : pos + _SFTP_UPLOAD_CHUNK_BYTES])
                        if not sent_header:
                            sent_header = True
                            yield connpy_pb2.SftpUploadChunk(header=header, chunk_data=sl)
                        else:
                            yield connpy_pb2.SftpUploadChunk(chunk_data=sl)
                if not sent_header:
                    yield connpy_pb2.SftpUploadChunk(header=header, chunk_data=b"")

        kw = {"timeout": timeout} if timeout is not None else {}
        resp = self.stub.upload(_req_iter(), **kw)
        return {
            "final_path": str(resp.final_path),
            "bytes_written": int(resp.bytes_written),
            "overwritten": bool(resp.overwritten),
        }

    @handle_errors
    def search(
        self,
        node_id: str,
        root_path: str = "",
        query: str = "",
        *,
        max_depth: int = 0,
        max_results: int = 0,
        timeout_seconds: int = 0,
        include_hidden: bool = False,
        timeout: float | None = None,
    ) -> dict:
        req = connpy_pb2.SftpSearchRequest(
            node_id=node_id,
            root_path=root_path,
            query=query,
            max_depth=int(max_depth),
            max_results=int(max_results),
            timeout_seconds=int(timeout_seconds),
            include_hidden=bool(include_hidden),
        )
        kw = {"timeout": timeout} if timeout is not None else {}
        resp = self.stub.search(req, **kw)
        return {
            "canonical_root": str(resp.canonical_root),
            "entries": [_sftp_entry_from_pb(e) for e in resp.entries],
            "truncated": bool(resp.truncated),
            "directories_scanned": int(resp.directories_scanned),
        }


UNIMPLEMENTED_REPROBE_TTL_SECONDS = 300.0


def _candidate_from_pb(c) -> dict:
    return {
        "command": str(c.command),
        "source": str(c.source),
        "risk_tier": str(c.risk_tier),
        "cli_mode": str(c.cli_mode),
        "score": float(c.score),
        "use_count": int(c.use_count),
        "last_used_ms": int(c.last_used_ms),
        "title": str(c.title),
        "description": str(c.description),
        "snippet_id": str(c.snippet_id),
        "history_id": int(c.history_id),
        "cmd_hash": str(c.cmd_hash),
        "pinned": bool(c.pinned),
    }


def _snippet_from_pb(s) -> dict:
    return {
        "snippet_id": str(s.snippet_id),
        "title": str(s.title),
        "command_template": str(s.command_template),
        "description": str(s.description),
        "os_family": str(s.os_family),
        "protocol": str(s.protocol),
        "folder_scope": str(s.folder_scope),
        "pinned": bool(s.pinned),
        "use_count": int(s.use_count),
        "last_used_ms": int(s.last_used_ms),
        "updated_ms": int(s.updated_ms),
        "risk_tier": str(s.risk_tier),
    }


def _history_entry_from_pb(e) -> dict:
    return {
        "history_id": int(e.history_id),
        "node_scope": str(e.node_scope),
        "last_node_id": str(e.last_node_id),
        "os_family": str(e.os_family),
        "os_alias": str(e.os_alias),
        "protocol": str(e.protocol),
        "cli_mode": str(e.cli_mode),
        "command": str(e.command),
        "cmd_hash": str(e.cmd_hash),
        "use_count": int(e.use_count),
        "first_seen_ms": int(e.first_seen_ms),
        "last_used_ms": int(e.last_used_ms),
        "risk_tier": str(e.risk_tier),
    }


def _empty_bootstrap_response() -> dict:
    return {
        "candidates": [],
        "meta": {
            "node_scope": "",
            "os_family": "unknown",
            "os_alias": "",
            "protocol": "",
            "prompt_regex": "",
            "history_enabled": False,
            "server_version": "",
        },
    }


class CompletionStub:
    """gRPC CompletionService stub with 300s TTL-reprobing UNIMPLEMENTED degradation."""

    def __init__(
        self,
        channel,
        remote_host,
        on_remote_mutation=None,
        *,
        clock=time.monotonic,
    ):
        self.stub = connpy_pb2_grpc.CompletionServiceStub(channel)
        self.remote_host = remote_host
        self._on_remote_mutation = on_remote_mutation
        self._clock = clock
        self._unsupported_until_monotonic: float = 0.0
        self._list_history_unsupported_until_monotonic: float = 0.0

    @property
    def _remote_unsupported(self) -> bool:
        return self._clock() < self._unsupported_until_monotonic

    def reset_unsupported_latch(self) -> None:
        self._unsupported_until_monotonic = 0.0

    def _latch_unimplemented(self) -> None:
        self._unsupported_until_monotonic = self._clock() + UNIMPLEMENTED_REPROBE_TTL_SECONDS

    def _is_unimplemented(self, exc: grpc.RpcError) -> bool:
        if hasattr(exc, "code") and callable(exc.code):
            with suppress(Exception):
                return exc.code() == grpc.StatusCode.UNIMPLEMENTED
        return False

    @handle_errors
    def get_bootstrap(
        self,
        *,
        node_id: str = "",
        os_hint: str = "",
        protocol: str = "",
        cli_mode: str = "",
        max_candidates: int = 0,
        timeout: float | None = None,
    ) -> dict:
        if self._remote_unsupported:
            return _empty_bootstrap_response()
        req = connpy_pb2.CompletionBootstrapRequest(
            node_id=node_id,
            os_hint=os_hint,
            protocol=protocol,
            cli_mode=cli_mode,
            max_candidates=int(max_candidates),
        )
        kw = {"timeout": timeout} if timeout is not None else {}
        try:
            resp = self.stub.get_bootstrap(req, **kw)
        except grpc.RpcError as exc:
            if self._is_unimplemented(exc):
                self._latch_unimplemented()
                return _empty_bootstrap_response()
            raise
        self.reset_unsupported_latch()
        m = resp.meta
        return {
            "candidates": [_candidate_from_pb(c) for c in resp.candidates],
            "meta": {
                "node_scope": str(m.node_scope),
                "os_family": str(m.os_family),
                "os_alias": str(m.os_alias),
                "protocol": str(m.protocol),
                "prompt_regex": str(m.prompt_regex),
                "history_enabled": bool(m.history_enabled),
                "server_version": str(m.server_version),
            },
        }

    @handle_errors
    def suggest_commands(
        self,
        *,
        query: str = "",
        node_id: str = "",
        os_hint: str = "",
        protocol: str = "",
        cli_mode: str = "",
        limit: int = 0,
        timeout: float | None = None,
    ) -> list[dict]:
        if self._remote_unsupported:
            return []
        req = connpy_pb2.SuggestCommandsRequest(
            query=query,
            node_id=node_id,
            os_hint=os_hint,
            protocol=protocol,
            cli_mode=cli_mode,
            limit=int(limit),
        )
        kw = {"timeout": timeout} if timeout is not None else {}
        try:
            resp = self.stub.suggest_commands(req, **kw)
        except grpc.RpcError as exc:
            if self._is_unimplemented(exc):
                self._latch_unimplemented()
                return []
            raise
        self.reset_unsupported_latch()
        return [_candidate_from_pb(c) for c in resp.candidates]

    @handle_errors
    def record_commands(
        self,
        *,
        node_id: str = "",
        commands=(),
        entries=(),
        os_hint: str = "",
        protocol: str = "",
        cli_mode: str = "",
        client_event_id: str = "",
        incognito: bool = False,
        timeout: float | None = None,
    ) -> dict:
        if self._remote_unsupported:
            return {"recorded": 0, "dropped": 0, "deduplicated": False}
        pb_entries = []
        for ent in entries:
            if isinstance(ent, dict):
                pb_entries.append(
                    connpy_pb2.RecordedCommandInput(
                        command=str(ent.get("command") or ""),
                        cli_mode=str(ent.get("cli_mode") or ""),
                        timestamp_ms=int(ent.get("timestamp_ms") or 0),
                    )
                )
            elif isinstance(ent, tuple) and len(ent) == 3:
                pb_entries.append(
                    connpy_pb2.RecordedCommandInput(
                        command=str(ent[0]),
                        cli_mode=str(ent[1]),
                        timestamp_ms=int(ent[2]),
                    )
                )
        req = connpy_pb2.RecordCommandsRequest(
            node_id=node_id,
            commands=list(commands),
            entries=pb_entries,
            os_hint=os_hint,
            protocol=protocol,
            cli_mode=cli_mode,
            client_event_id=client_event_id,
            incognito=bool(incognito),
        )
        kw = {"timeout": timeout} if timeout is not None else {}
        try:
            resp = self.stub.record_commands(req, **kw)
        except grpc.RpcError as exc:
            if self._is_unimplemented(exc):
                self._latch_unimplemented()
                return {"recorded": 0, "dropped": 0, "deduplicated": False}
            raise
        self.reset_unsupported_latch()
        return {
            "recorded": int(resp.recorded),
            "dropped": int(resp.dropped),
            "deduplicated": bool(resp.deduplicated),
        }

    @handle_errors
    def delete_history_entry(
        self,
        *,
        history_id: int = 0,
        node_id: str = "",
        cmd_hash: str = "",
        command: str = "",
        cli_mode: str = "",
        timeout: float | None = None,
    ) -> int:
        if self._remote_unsupported:
            return 0
        req = connpy_pb2.DeleteHistoryRequest(
            history_id=int(history_id),
            node_id=node_id,
            cmd_hash=cmd_hash,
            command=command,
            cli_mode=cli_mode,
        )
        kw = {"timeout": timeout} if timeout is not None else {}
        try:
            resp = self.stub.delete_history_entry(req, **kw)
        except grpc.RpcError as exc:
            if self._is_unimplemented(exc):
                self._latch_unimplemented()
                return 0
            raise
        self.reset_unsupported_latch()
        return int(resp.deleted_count)

    @handle_errors
    def clear_history(
        self,
        *,
        node_id: str = "",
        os_family: str = "",
        all: bool = False,
        timeout: float | None = None,
    ) -> int:
        if self._remote_unsupported:
            return 0
        req = connpy_pb2.ClearHistoryRequest(
            node_id=node_id,
            os_family=os_family,
            all=bool(all),
        )
        kw = {"timeout": timeout} if timeout is not None else {}
        try:
            resp = self.stub.clear_history(req, **kw)
        except grpc.RpcError as exc:
            if self._is_unimplemented(exc):
                self._latch_unimplemented()
                return 0
            raise
        self.reset_unsupported_latch()
        return int(resp.deleted_count)

    @handle_errors
    def upsert_snippet(
        self,
        *,
        snippet_id: str = "",
        title: str,
        command_template: str,
        description: str = "",
        os_family: str = "",
        protocol: str = "",
        folder_scope: str = "",
        pinned: bool = False,
        timeout: float | None = None,
    ) -> dict:
        # Always attempt live RPC (never short-circuit on _remote_unsupported)
        req = connpy_pb2.UpsertSnippetRequest(
            snippet_id=snippet_id,
            title=title,
            command_template=command_template,
            description=description,
            os_family=os_family,
            protocol=protocol,
            folder_scope=folder_scope,
            pinned=bool(pinned),
        )
        kw = {"timeout": timeout} if timeout is not None else {}
        resp = _run_remote_mutation_rpc(
            self._on_remote_mutation,
            "upsert_snippet",
            lambda: self.stub.upsert_snippet(req, **kw),
        )
        self.reset_unsupported_latch()
        return _snippet_from_pb(resp)

    @handle_errors
    def list_snippets(
        self,
        *,
        os_family: str = "",
        protocol: str = "",
        folder_scope: str = "",
        query: str = "",
        timeout: float | None = None,
    ) -> list[dict]:
        if self._remote_unsupported:
            return []
        req = connpy_pb2.ListSnippetsRequest(
            os_family=os_family,
            protocol=protocol,
            folder_scope=folder_scope,
            query=query,
        )
        kw = {"timeout": timeout} if timeout is not None else {}
        try:
            resp = self.stub.list_snippets(req, **kw)
        except grpc.RpcError as exc:
            if self._is_unimplemented(exc):
                self._latch_unimplemented()
                return []
            raise
        self.reset_unsupported_latch()
        return [_snippet_from_pb(s) for s in resp.snippets]

    @handle_errors
    def delete_snippet(
        self,
        *,
        snippet_id: str,
        timeout: float | None = None,
    ) -> bool:
        # Always attempt live RPC (never short-circuit on _remote_unsupported)
        req = connpy_pb2.DeleteSnippetRequest(snippet_id=snippet_id)
        kw = {"timeout": timeout} if timeout is not None else {}
        resp = _run_remote_mutation_rpc(
            self._on_remote_mutation,
            "delete_snippet",
            lambda: self.stub.delete_snippet(req, **kw),
        )
        self.reset_unsupported_latch()
        return bool(resp.deleted)

    @handle_errors
    def list_history(
        self,
        *,
        query: str = "",
        node_id: str = "",
        os_family: str = "",
        cli_mode: str = "",
        limit: int = 0,
        timeout: float | None = None,
    ) -> list[dict]:
        """List history with isolated UNIMPLEMENTED TTL latch (never affects get_bootstrap)."""
        if self._clock() < self._list_history_unsupported_until_monotonic:
            return []
        req = connpy_pb2.ListHistoryRequest(
            query=query,
            node_id=node_id,
            os_family=os_family,
            cli_mode=cli_mode,
            limit=int(limit),
        )
        kw = {"timeout": timeout} if timeout is not None else {}
        try:
            resp = self.stub.list_history(req, **kw)
        except grpc.RpcError as exc:
            if self._is_unimplemented(exc):
                self._list_history_unsupported_until_monotonic = (
                    self._clock() + UNIMPLEMENTED_REPROBE_TTL_SECONDS
                )
                return []
            raise
        self._list_history_unsupported_until_monotonic = 0.0
        return [_history_entry_from_pb(e) for e in resp.entries]

    def close(self) -> None:
        """Idempotent no-op matching CompletionService.close()."""
