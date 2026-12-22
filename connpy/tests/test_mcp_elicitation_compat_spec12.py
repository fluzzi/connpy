"""SPEC-12 Part A Test Suite: MCP Elicitation Compatibility Fixes (_meta.progressToken & Binary Clients)."""

from __future__ import annotations

import asyncio
import contextlib
import hashlib
import json
import logging
import os
from pathlib import Path
from types import SimpleNamespace
from typing import Any
from unittest.mock import MagicMock, patch

import anyio
import mcp.types as mcp_types
import pytest
import yaml
from mcp.client.session import ClientSession
from mcp.shared.memory import create_client_server_memory_streams
from pydantic import BaseModel, Field

import connpy.mcp_server as mcp_server_mod
from connpy.configfile import configfile
from connpy.mcp_server import ConnpyMCPServer, _ProposalElicitationForm


@pytest.fixture(scope="module")
def shared_osk_pem() -> bytes:
    """Generate one RSA-2048 keypair per module to keep test runtime fast."""
    from Crypto.PublicKey import RSA

    return RSA.generate(2048).export_key()


def _mkdir_secure(path: Path) -> Path:
    path.mkdir(parents=True, exist_ok=True)
    os.chmod(path, 0o700)
    return path


def _write_inventory(
    root_dir: Path,
    *,
    connections: dict[str, Any] | None = None,
    osk_pem: bytes | None = None,
) -> str:
    os.makedirs(root_dir, mode=0o700, exist_ok=True)
    os.chmod(root_dir, 0o700)
    conf_path = root_dir / "config.yaml"
    payload = {
        "config": {"default_context": "all", "contexts": {}, "case": True},
        "connections": connections if connections is not None else {},
        "profiles": {},
    }
    conf_path.write_text(yaml.safe_dump(payload, sort_keys=False), encoding="utf-8")
    os.chmod(conf_path, 0o600)
    if osk_pem is not None:
        osk_path = root_dir / ".osk"
        osk_path.write_bytes(osk_pem)
        os.chmod(osk_path, 0o600)
    return str(conf_path)


def _base_node(node_id: str, *, host: str = "10.0.0.1", port: int = 22) -> dict[str, Any]:
    return {
        "id": node_id,
        "type": "connection",
        "host": host,
        "port": port,
        "protocol": "ssh",
        "user": "admin",
        "tags": {"os": "linux"},
    }


def _make_server(
    tmp_path: Path,
    osk_pem: bytes,
    *,
    inventory_mode: str = "approval",
    approval_mode: str = "hybrid",
    connections: dict[str, Any] | None = None,
    policy_overrides: dict[str, Any] | None = None,
    name: str = "compat_env",
) -> tuple[ConnpyMCPServer, str, Path]:
    base = _mkdir_secure(tmp_path / name)
    inv_dir = _mkdir_secure(base / "inv")
    prop_dir = _mkdir_secure(base / "proposals")
    backup_dir = _mkdir_secure(base / "backups")
    audit_path = base / "audit.jsonl"
    conf_path = _write_inventory(
        inv_dir,
        connections=connections if connections is not None else {"r1": _base_node("r1")},
        osk_pem=osk_pem,
    )
    cfg = configfile(conf=conf_path, key=str(inv_dir / ".osk"))
    pol: dict[str, Any] = {
        "inventory_mode": inventory_mode,
        "approval_mode": approval_mode,
        "allow_inventory_delete": True,
        "proposal_ttl_seconds": 60,
        "proposal_dir": str(prop_dir),
        "backup_dir": str(backup_dir),
        "audit_log_path": str(audit_path),
        "audit_fail_closed": True,
    }
    if policy_overrides:
        pol.update(policy_overrides)
    srv = ConnpyMCPServer(config=cfg, policy=pol)
    return srv, conf_path, audit_path


def _read_audit_records(audit_path: Path) -> list[dict[str, Any]]:
    if not audit_path.exists():
        return []
    return [
        json.loads(line)
        for line in audit_path.read_text(encoding="utf-8").splitlines()
        if line.strip()
    ]


def _sha256_file_tag(path: str) -> str:
    return f"file:sha256:{hashlib.sha256(Path(path).read_bytes()).hexdigest()}"


def _resolve_lowlevel_server(mcp_srv: Any) -> Any:
    lowlevel = (
        getattr(mcp_srv, "_mcp_server", None)
        or getattr(mcp_srv, "_lowlevel_server", None)
        or getattr(mcp_srv, "server", None)
    )
    if lowlevel is None and hasattr(mcp_srv, "__dict__"):
        for val in vars(mcp_srv).values():
            if callable(getattr(val, "create_initialization_options", None)) and callable(
                getattr(val, "run", None)
            ):
                return val
    return lowlevel


def _wrap_client_request(inner_req: Any) -> Any:
    client_req_cls = getattr(mcp_types, "ClientRequest", None)
    if isinstance(client_req_cls, type) and issubclass(client_req_cls, BaseModel):
        return client_req_cls(inner_req)
    return inner_req


def _get_requested_schema(params: Any) -> dict[str, Any]:
    dumped = params.model_dump(by_alias=True) if hasattr(params, "model_dump") else {}
    if isinstance(dumped, dict) and isinstance(dumped.get("requestedSchema"), dict):
        return dumped["requestedSchema"]
    return (
        getattr(params, "requestedSchema", None)
        or getattr(params, "requested_schema", None)
        or {}
    )


def _get_params_meta(params: Any) -> Any:
    if hasattr(params, "model_dump"):
        dumped = params.model_dump(by_alias=True, exclude_none=True)
        if isinstance(dumped, dict) and "_meta" in dumped:
            return dumped["_meta"]
    return getattr(params, "_meta", None) or getattr(params, "meta", None)


async def _with_wire_session(
    srv: ConnpyMCPServer,
    coro_fn,
    *,
    elicitation_callback=None,
    wire_inspector: list[dict[str, Any]] | None = None,
):
    """Run an MCP ClientSession connected over real memory streams, optionally capturing wire JSON."""
    lowlevel = _resolve_lowlevel_server(srv.server)
    assert lowlevel is not None
    init_opts = lowlevel.create_initialization_options()
    async with (
        create_client_server_memory_streams() as (c_streams, s_streams),
        anyio.create_task_group() as tg,
    ):
        c_read, c_write = c_streams
        s_read, s_write = s_streams

        if wire_inspector is not None:
            orig_s_write = s_write

            class _InspectingSendStream:
                async def __aenter__(self):
                    return self

                async def __aexit__(self, *exc: object) -> bool:
                    return False

                async def send(self, item: Any) -> None:
                    with contextlib.suppress(Exception):
                        msg = getattr(item, "message", item)
                        if hasattr(msg, "model_dump"):
                            wire_inspector.append(
                                msg.model_dump(by_alias=True, exclude_none=True)
                            )
                    await orig_s_write.send(item)

                async def aclose(self) -> None:
                    await orig_s_write.aclose()

                def clone(self):
                    return orig_s_write.clone()

                def __getattr__(self, attr: str) -> Any:
                    return getattr(orig_s_write, attr)

            eff_s_write: Any = _InspectingSendStream()
        else:
            eff_s_write = s_write

        tg.start_soon(lowlevel.run, s_read, eff_s_write, init_opts)
        try:
            session_kwargs: dict[str, Any] = {}
            if elicitation_callback is not None:
                session_kwargs["elicitation_callback"] = elicitation_callback
            async with ClientSession(c_read, c_write, **session_kwargs) as session:
                await asyncio.wait_for(session.initialize(), timeout=10.0)
                return await asyncio.wait_for(coro_fn(session), timeout=15.0)
        finally:
            tg.cancel_scope.cancel()


def _parse_tool_json(result: mcp_types.CallToolResult) -> dict[str, Any]:
    assert not bool(getattr(result, "is_error", getattr(result, "isError", False))), (
        f"Unexpected MCP error: {result.content}"
    )
    assert result.content
    return json.loads(getattr(result.content[0], "text", ""))


class TestExtractRequestProgressToken:
    """Validate strict extraction and rejection of inbound _meta.progressToken."""

    @pytest.mark.parametrize(
        ("meta", "expected"),
        [
            ({"progressToken": "agy-tok-1"}, "agy-tok-1"),
            ({"progress_token": "v2-snake-2"}, "v2-snake-2"),
            ({"progressToken": "  padded  "}, "  padded  "),
            ({"progressToken": "u" * 512}, "u" * 512),
            ({"progressToken": 0}, 0),
            ({"progressToken": 42}, 42),
            ({"progressToken": -7}, -7),
            ({"progressToken": (1 << 53) - 1}, (1 << 53) - 1),
            ({"progressToken": -((1 << 53) - 1)}, -((1 << 53) - 1)),
            ({"progressToken": "camel", "progress_token": "snake"}, "camel"),
            (SimpleNamespace(progressToken="attr-camel"), "attr-camel"),
            (SimpleNamespace(progress_token="attr-snake"), "attr-snake"),
            (SimpleNamespace(model_extra={"progressToken": "extra-1"}), "extra-1"),
            (SimpleNamespace(model_extra={"progress_token": 99}), 99),
        ],
    )
    def test_accepts_valid_tokens(self, meta: Any, expected: str | int) -> None:
        ctx = SimpleNamespace(request_context=SimpleNamespace(meta=meta))
        got = ConnpyMCPServer._extract_request_progress_token(ctx)
        assert got == expected
        assert type(got) is type(expected)

    @pytest.mark.parametrize(
        "meta",
        [
            None,
            {},
            {"progressToken": None},
            {"progressToken": ""},
            {"progressToken": "   \t  "},
            {"progressToken": "x" * 513},
            {"progressToken": "bad\nline"},
            {"progressToken": "bad\rret"},
            {"progressToken": "bad\x1besc"},
            {"progressToken": "bad\x00nul"},
            {"progressToken": "bad\x7fdel"},
            {"progressToken": True},
            {"progressToken": False},
            {"progressToken": 1.5},
            {"progressToken": 1 << 53},
            {"progressToken": -(1 << 53)},
            {"progressToken": {"nested": "bad"}},
            {"progressToken": ["bad"]},
        ],
    )
    def test_rejects_malformed_or_hostile_tokens(self, meta: Any) -> None:
        ctx = SimpleNamespace(request_context=SimpleNamespace(meta=meta))
        assert ConnpyMCPServer._extract_request_progress_token(ctx) is None

    def test_handles_missing_ctx_exceptions_and_magicmock(self) -> None:
        assert ConnpyMCPServer._extract_request_progress_token(None) is None
        assert ConnpyMCPServer._extract_request_progress_token(SimpleNamespace()) is None

        class _ExplodingCtx:
            @property
            def request_context(self) -> Any:
                raise LookupError("not in request context")

        assert ConnpyMCPServer._extract_request_progress_token(_ExplodingCtx()) is None
        assert ConnpyMCPServer._extract_request_progress_token(MagicMock()) is None


class TestWireProgressTokenAndBinaryClients:
    """Live wire tests over real MCP streams verifying agy 1.5.18 compatibility."""

    def test_real_wire_echoes_progress_token_on_elicitation_create(
        self, tmp_path: Path, shared_osk_pem: bytes
    ) -> None:
        srv, conf_path, audit_path = _make_server(tmp_path, shared_osk_pem, name="wire_tok")
        observed_wire: list[dict[str, Any]] = []
        observed_cb_meta: list[Any] = []

        async def _cb(context, params):
            observed_cb_meta.append(_get_params_meta(params))
            req_schema = _get_requested_schema(params)
            assert set(req_schema.get("properties", {}).keys()) == {"reason"}
            return mcp_types.ElicitResult(action="accept", content={})

        async def _call_with_progress_token(session: ClientSession):
            req = _wrap_client_request(
                mcp_types.CallToolRequest(
                    params=mcp_types.CallToolRequestParams(
                        name="update_node",
                        arguments={"unique_id": "r1", "port": 2222},
                        _meta={"progressToken": "agy-req-tok-123"},
                    )
                )
            )
            res = await session.send_request(req, mcp_types.CallToolResult)
            res_int_req = _wrap_client_request(
                mcp_types.CallToolRequest(
                    params=mcp_types.CallToolRequestParams(
                        name="update_node",
                        arguments={"unique_id": "r1", "port": 2223},
                        _meta={"progressToken": 7007},
                    )
                )
            )
            res2 = await session.send_request(res_int_req, mcp_types.CallToolResult)
            return _parse_tool_json(res), _parse_tool_json(res2)

        r1, r2 = asyncio.run(
            _with_wire_session(
                srv,
                _call_with_progress_token,
                elicitation_callback=_cb,
                wire_inspector=observed_wire,
            )
        )
        assert r1["status"] == "success" and r1["committed"] is True
        assert r2["status"] == "success" and r2["committed"] is True

        elicit_frames = [
            frame for frame in observed_wire if frame.get("method") == "elicitation/create"
        ]
        assert len(elicit_frames) == 2
        assert elicit_frames[0]["params"]["_meta"]["progressToken"] == "agy-req-tok-123"
        assert elicit_frames[1]["params"]["_meta"]["progressToken"] == 7007
        assert type(elicit_frames[1]["params"]["_meta"]["progressToken"]) is int
        assert observed_cb_meta[0]["progressToken"] == "agy-req-tok-123"
        assert observed_cb_meta[1]["progressToken"] == 7007
        assert srv._extract_request_progress_token(SimpleNamespace()) is None
        recs = _read_audit_records(audit_path)
        assert len([r for r in recs if r.get("event_type") == "proposal_approve"]) == 2
        assert yaml.safe_load(Path(conf_path).read_text())["connections"]["r1"]["port"] == 2223

    def test_hostile_inbound_progress_token_falls_back_cleanly_without_echo(
        self, tmp_path: Path, shared_osk_pem: bytes
    ) -> None:
        srv, _, _ = _make_server(tmp_path, shared_osk_pem, name="hostile_tok")
        observed_wire: list[dict[str, Any]] = []

        async def _cb(context, params):
            return mcp_types.ElicitResult(action="accept", content={"reason": ""})

        async def _run(session: ClientSession):
            req = _wrap_client_request(
                mcp_types.CallToolRequest(
                    params=mcp_types.CallToolRequestParams(
                        name="update_node",
                        arguments={"unique_id": "r1", "port": 2244},
                        _meta={"progressToken": "bad\ninjected"},
                    )
                )
            )
            return _parse_tool_json(await session.send_request(req, mcp_types.CallToolResult))

        out = asyncio.run(
            _with_wire_session(
                srv, _run, elicitation_callback=_cb, wire_inspector=observed_wire
            )
        )
        assert out["status"] == "success"
        elicit_frames = [
            f for f in observed_wire if f.get("method") == "elicitation/create"
        ]
        assert len(elicit_frames) == 1
        assert "_meta" not in elicit_frames[0]["params"]

    def test_notifications_progress_carrying_echoed_token_is_ignored(
        self, tmp_path: Path, shared_osk_pem: bytes
    ) -> None:
        srv, conf_path, _ = _make_server(tmp_path, shared_osk_pem, name="prog_notify")
        before_hash = _sha256_file_tag(conf_path)
        cb_session_holder: list[ClientSession] = []

        async def _cb(context, params):
            # Client notifies progress with the exact echoed progressToken while dialog open
            sess = cb_session_holder[0]
            await asyncio.wait_for(
                sess.send_progress_notification(
                    progress_token="echo-prog-99", progress=50.0, total=100.0
                ),
                timeout=3.0,
            )
            await asyncio.sleep(0.03)
            # Server has NOT mutated disk before user clicks Accept
            assert _sha256_file_tag(conf_path) == before_hash
            return mcp_types.ElicitResult(action="accept", content={"reason": ""})

        async def _run(session: ClientSession):
            cb_session_holder.append(session)
            req = _wrap_client_request(
                mcp_types.CallToolRequest(
                    params=mcp_types.CallToolRequestParams(
                        name="update_node",
                        arguments={"unique_id": "r1", "port": 2255},
                        _meta={"progressToken": "echo-prog-99"},
                    )
                )
            )
            return _parse_tool_json(await session.send_request(req, mcp_types.CallToolResult))

        res = asyncio.run(_with_wire_session(srv, _run, elicitation_callback=_cb))
        assert res["status"] == "success"
        assert res["committed"] is True

    def test_binary_client_accept_decline_cancel_and_content_none_parity(
        self, tmp_path: Path, shared_osk_pem: bytes
    ) -> None:
        srv, _, _ = _make_server(tmp_path, shared_osk_pem, name="binary_parity")

        # 1. Binary Accept ({}) and ({"reason": ""}) approve
        for idx, content in enumerate([{}, {"reason": ""}]):
            async def _acc_cb(_c, _p, payload=content):
                return mcp_types.ElicitResult(action="accept", content=payload)

            async def _run_acc(session: ClientSession, p=2300 + idx, tok_idx=idx):
                req = _wrap_client_request(
                    mcp_types.CallToolRequest(
                        params=mcp_types.CallToolRequestParams(
                            name="update_node",
                            arguments={"unique_id": "r1", "port": p},
                            _meta={"progressToken": f"bin-acc-{tok_idx}"},
                        )
                    )
                )
                return _parse_tool_json(await session.send_request(req, mcp_types.CallToolResult))

            out = asyncio.run(_with_wire_session(srv, _run_acc, elicitation_callback=_acc_cb))
            assert out["status"] == "success"
            assert out["committed"] is True

        # 2. Binary accidental close / Decline (None or {}) -> permanently rejected
        for idx, content in enumerate([None, {}]):
            async def _dec_cb(_c, _p, payload=content):
                return mcp_types.ElicitResult(action="decline", content=payload)

            async def _run_dec(session: ClientSession, p=2310 + idx, tok_idx=idx):
                req = _wrap_client_request(
                    mcp_types.CallToolRequest(
                        params=mcp_types.CallToolRequestParams(
                            name="update_node",
                            arguments={"unique_id": "r1", "port": p},
                            _meta={"progressToken": f"bin-dec-{tok_idx}"},
                        )
                    )
                )
                return _parse_tool_json(await session.send_request(req, mcp_types.CallToolResult))

            out = asyncio.run(_with_wire_session(srv, _run_dec, elicitation_callback=_dec_cb))
            assert out["status"] == "rejected"
            assert out["proposal_status"] == "rejected"
            assert out["decided_by"] == "mcp-elicitation"
            assert out["committed"] is False

        # 3. accept(content=None) fails closed identically on BOTH standard & direct send_request paths
        async def _accept_none_cb(_c, _p):
            return mcp_types.ElicitResult(action="accept", content=None)

        for path_kind in ("standard", "direct"):
            async def _run_none(session: ClientSession, kind=path_kind):
                meta = {"progressToken": "tok-none"} if kind == "direct" else None
                req = _wrap_client_request(
                    mcp_types.CallToolRequest(
                        params=mcp_types.CallToolRequestParams(
                            name="update_node",
                            arguments={"unique_id": "r1", "port": 2325},
                            _meta=meta,
                        )
                    )
                )
                return _parse_tool_json(await session.send_request(req, mcp_types.CallToolResult))

            res_none = asyncio.run(
                _with_wire_session(srv, _run_none, elicitation_callback=_accept_none_cb)
            )
            assert res_none["status"] == "approval_required"
            assert res_none["committed"] is False
            assert res_none["proposal_status"] == "pending"

        # 4. Guarded decline with non-str / oversized reason -> still rejects cleanly without crash
        staged_g = srv.update_node("r1", {"port": 2340})
        mock_sess = SimpleNamespace(
            can_send_request=True,
            client_params=SimpleNamespace(
                capabilities=SimpleNamespace(elicitation=SimpleNamespace(form=object(), url=None))
            ),
        )
        ctx_weird_decl = SimpleNamespace(
            session=mock_sess,
            elicit=lambda **_kw: asyncio.sleep(
                0, result=SimpleNamespace(action="decline", data={"reason": 999})
            ),
        )
        res_weird_decl = asyncio.run(
            srv._maybe_resolve_hybrid_elicitation(
                ctx=ctx_weird_decl,
                tool_name="update_node",
                staged_response=staged_g,
                target="r1",
            )
        )
        assert res_weird_decl["status"] == "rejected"
        assert res_weird_decl["decision_reason"] == "Rejected via MCP elicitation"


class TestDualSdkTransportAndErrorContainment:
    """Unit and concurrency tests for _send_form_elicitation, dual SDK shapes, and non-leakage."""

    def test_dual_sdk_params_fallback_server_request_wrapper_and_schema_validation(
        self, tmp_path: Path, shared_osk_pem: bytes
    ) -> None:
        # Constructor 1 silently drops _meta -> falls back to constructor 2
        class _DropFirstParams:
            def __init__(self, **kwargs):
                self._kwargs = kwargs

            def model_dump(self, by_alias: bool = True, exclude_none: bool = True):
                # Drop _meta (constructor 1), honor meta (constructor 2)
                out = {"message": self._kwargs.get("message", "")}
                if "meta" in self._kwargs:
                    out["_meta"] = self._kwargs["meta"]
                return out

        fake_types = SimpleNamespace(ElicitRequestFormParams=_DropFirstParams)
        built = ConnpyMCPServer._build_elicit_form_params(
            fake_types,
            message="Approve?",
            json_schema={"type": "object", "properties": {"reason": {"type": "string"}}},
            progress_token="tok-drop1",
        )
        assert built.model_dump()["_meta"]["progressToken"] == "tok-drop1"

        # Both constructors drop _meta -> raises RuntimeError BEFORE send_request
        class _DropAllParams:
            def __init__(self, **kwargs):
                pass

            def model_dump(self, **_kw):
                return {"message": "stripped"}

        with pytest.raises(RuntimeError, match="Failed to serialize _meta.progressToken"):
            ConnpyMCPServer._build_elicit_form_params(
                SimpleNamespace(ElicitRequestFormParams=_DropAllParams),
                message="Approve?",
                json_schema={"type": "object", "properties": {"reason": {"type": "string"}}},
                progress_token="tok-dropall",
            )

        # Schema validator rejects nested/composite schema BEFORE send_request
        class _BadNestedSchema(BaseModel):
            nested: dict[str, str] = Field(default_factory=dict)

        srv, *_ = _make_server(tmp_path, shared_osk_pem, name="dual_sdk")
        send_calls = 0

        async def _never_send(*_a, **_kw):
            nonlocal send_calls
            send_calls += 1
            return SimpleNamespace(action="cancel", content=None)

        sess_nested = SimpleNamespace(
            can_send_request=True,
            client_params=SimpleNamespace(
                capabilities=SimpleNamespace(
                    elicitation=SimpleNamespace(form=object(), url=None)
                )
            ),
            send_request=_never_send,
        )
        ctx_nested = SimpleNamespace(
            session=sess_nested,
            request_context=SimpleNamespace(
                meta={"progressToken": "tok-schema"},
                session=sess_nested,
            ),
        )
        with pytest.raises(TypeError):
            asyncio.run(
                srv._send_form_elicitation(
                    ctx=ctx_nested, message="msg", schema=_BadNestedSchema
                )
            )
        assert send_calls == 0

        # Non-BaseModel ServerRequest (v2 union/absent) passes ElicitRequest directly
        captured_wire: list[Any] = []

        async def _cap_send(wire_req, result_type, **_kw):
            captured_wire.append((wire_req, result_type))
            return SimpleNamespace(action="accept", content={"reason": "v2 ok"})

        _v2_sess = SimpleNamespace(
            can_send_request=True,
            client_params=SimpleNamespace(
                capabilities=SimpleNamespace(
                    elicitation=SimpleNamespace(form=object(), url=None)
                )
            ),
            send_request=_cap_send,
        )
        ctx_v2 = SimpleNamespace(
            request_id="rid-v2",
            session=_v2_sess,
            request_context=SimpleNamespace(
                meta={"progress_token": 88},
                session=_v2_sess,
            ),
        )
        with patch.object(mcp_types, "ServerRequest", object()):
            res_v2 = asyncio.run(
                srv._send_form_elicitation(
                    ctx=ctx_v2, message="v2 check", schema=_ProposalElicitationForm
                )
            )
        assert res_v2.action == "accept"
        assert res_v2.data.reason == "v2 ok"
        assert isinstance(captured_wire[0][0], mcp_types.ElicitRequest)

    def test_server_message_metadata_fail_closed_and_magicmock_safety(
        self, tmp_path: Path, shared_osk_pem: bytes, monkeypatch
    ) -> None:
        assert mcp_server_mod.ServerMessageMetadata is not None
        srv, *_ = _make_server(tmp_path, shared_osk_pem, name="sm_meta")
        send_count = 0

        async def _send_spy(wire_req, res_t, **kw):
            nonlocal send_count
            send_count += 1
            return SimpleNamespace(action="accept", content={"reason": "ok"})

        sess = SimpleNamespace(
            can_send_request=True,
            client_params=SimpleNamespace(
                capabilities=SimpleNamespace(elicitation=SimpleNamespace(form=object(), url=None))
            ),
            send_request=_send_spy,
        )
        ctx_with_rid = SimpleNamespace(
            request_id="req-stream-7",
            session=sess,
            request_context=SimpleNamespace(
                meta={"progressToken": "tok-stream"},
                session=sess,
            ),
        )

        # Normal path passes ServerMessageMetadata(related_request_id='req-stream-7')
        seen_meta: list[Any] = []

        async def _send_capture(wire_req, res_t, metadata=None):
            nonlocal send_count
            send_count += 1
            seen_meta.append(metadata)
            return SimpleNamespace(action="accept", content={})

        sess.send_request = _send_capture
        asyncio.run(
            srv._send_form_elicitation(
                ctx=ctx_with_rid, message="ok", schema=_ProposalElicitationForm
            )
        )
        assert send_count == 1
        assert seen_meta[0].related_request_id == "req-stream-7"

        # If ServerMessageMetadata is None while related_request_id is set -> FAIL CLOSED before send
        send_count = 0
        with monkeypatch.context() as mp:
            mp.setattr(mcp_server_mod, "ServerMessageMetadata", None)
            with pytest.raises(RuntimeError, match="ServerMessageMetadata unavailable"):
                asyncio.run(
                    srv._send_form_elicitation(
                        ctx=ctx_with_rid, message="ok", schema=_ProposalElicitationForm
                    )
                )
        assert send_count == 0

        # MagicMock ctx without real str/int request_id does NOT crash or leak MagicMock rid
        mm_ctx = MagicMock()
        mm_ctx.request_context.meta = {"progressToken": "tok-mm"}
        mm_ctx.request_context.session = sess
        mm_ctx.session = sess
        seen_meta.clear()
        asyncio.run(
            srv._send_form_elicitation(ctx=mm_ctx, message="ok", schema=_ProposalElicitationForm)
        )
        assert seen_meta[0].related_request_id is None

    def test_mock_ctx_pre_send_fallback_vs_no_double_prompt_after_send(
        self, tmp_path: Path, shared_osk_pem: bytes
    ) -> None:
        srv, *_ = _make_server(tmp_path, shared_osk_pem, name="no_double")
        elicit_calls = 0

        async def _fallback_elicit(**_kw):
            nonlocal elicit_calls
            elicit_calls += 1
            return SimpleNamespace(action="accept", data=_ProposalElicitationForm(reason="elicit"))

        # Clean mock session lacking send_request -> falls back cleanly BEFORE sending
        ctx_no_send = SimpleNamespace(
            request_context=SimpleNamespace(
                meta={"progressToken": "tok-fallback"},
                session=SimpleNamespace(
                    can_send_request=True,
                    client_params=SimpleNamespace(
                        capabilities=SimpleNamespace(
                            elicitation=SimpleNamespace(form=object(), url=None)
                        )
                    ),
                ),
            ),
            elicit=_fallback_elicit,
        )
        res_fb = asyncio.run(
            srv._send_form_elicitation(
                ctx=ctx_no_send, message="hi", schema=_ProposalElicitationForm
            )
        )
        assert elicit_calls == 1
        assert res_fb.action == "accept"

        # After send_request raises -> NEVER falls back to ctx.elicit (zero double prompt)
        elicit_calls = 0
        send_calls = 0

        async def _failing_send(*_a, **_kw):
            nonlocal send_calls
            send_calls += 1
            raise RuntimeError("wire error mid-flight")

        sess_fail = SimpleNamespace(
            can_send_request=True,
            client_params=SimpleNamespace(
                capabilities=SimpleNamespace(
                    elicitation=SimpleNamespace(form=object(), url=None)
                )
            ),
            send_request=_failing_send,
        )
        ctx_fail_send = SimpleNamespace(
            session=sess_fail,
            request_context=SimpleNamespace(
                meta={"progressToken": "tok-nodbl"},
                session=sess_fail,
            ),
            elicit=_fallback_elicit,
        )
        staged = srv.update_node("r1", {"port": 2401})
        out = asyncio.run(
            srv._maybe_resolve_hybrid_elicitation(
                ctx=ctx_fail_send,
                tool_name="update_node",
                staged_response=staged,
                target="r1",
            )
        )
        assert send_calls == 1
        assert elicit_calls == 0
        assert out["status"] == "approval_required"
        assert out["proposal_status"] == "pending"

    def test_concurrent_dual_session_token_interleaving_and_cancellation(
        self, tmp_path: Path, shared_osk_pem: bytes
    ) -> None:
        srv, conf_path, audit_path = _make_server(tmp_path, shared_osk_pem, name="conc_tok")
        before_hash = _sha256_file_tag(conf_path)
        dispatched: dict[str, Any] = {}
        entered_send = asyncio.Event()

        async def _send_task_driver():
            async def _slow_send(wire_req, _res_cls, **_kw):
                params = wire_req.root.params if hasattr(wire_req, "root") else wire_req.params
                tok = _get_params_meta(params)["progressToken"]
                dispatched[tok] = params
                if tok == "tok-A":
                    entered_send.set()
                    await asyncio.sleep(0.06)
                else:
                    await asyncio.sleep(0.01)
                return SimpleNamespace(action="accept", content={"reason": f"done-{tok}"})

            def _mk_ctx(tok: str) -> Any:
                _sess = SimpleNamespace(
                    can_send_request=True,
                    client_params=SimpleNamespace(
                        capabilities=SimpleNamespace(
                            elicitation=SimpleNamespace(form=object(), url=None)
                        )
                    ),
                    send_request=_slow_send,
                )
                return SimpleNamespace(
                    request_id=f"rid-{tok}",
                    session=_sess,
                    request_context=SimpleNamespace(
                        meta={"progressToken": tok},
                        session=_sess,
                    ),
                )

            ra, rb = await asyncio.wait_for(
                asyncio.gather(
                    srv._send_form_elicitation(
                        ctx=_mk_ctx("tok-A"), message="msg-A", schema=_ProposalElicitationForm
                    ),
                    srv._send_form_elicitation(
                        ctx=_mk_ctx("tok-B"), message="msg-B", schema=_ProposalElicitationForm
                    ),
                ),
                timeout=5.0,
            )
            return ra, rb

        ra, rb = asyncio.run(_send_task_driver())
        assert ra.data.reason == "done-tok-A"
        assert rb.data.reason == "done-tok-B"
        assert set(dispatched.keys()) == {"tok-A", "tok-B"}

        # External asyncio.CancelledError during direct send_request releases semaphore & stays pending
        staged = srv.update_node("r1", {"port": 2411})

        async def _cancel_driver():
            entered = asyncio.Event()

            async def _hang_send(*_a, **_kw):
                entered.set()
                await asyncio.sleep(5.0)
                return SimpleNamespace(action="accept", content={})

            sess_hang = SimpleNamespace(
                can_send_request=True,
                client_params=SimpleNamespace(
                    capabilities=SimpleNamespace(
                        elicitation=SimpleNamespace(form=object(), url=None)
                    )
                ),
                send_request=_hang_send,
            )
            ctx_hang = SimpleNamespace(
                request_id="rid-hang",
                session=sess_hang,
                request_context=SimpleNamespace(
                    meta={"progressToken": "tok-cancel"},
                    session=sess_hang,
                ),
            )
            task = asyncio.create_task(
                srv._maybe_resolve_hybrid_elicitation(
                    ctx=ctx_hang,
                    tool_name="update_node",
                    staged_response=staged,
                    target="r1",
                )
            )
            await asyncio.wait_for(entered.wait(), timeout=5.0)
            task.cancel()
            with pytest.raises(asyncio.CancelledError):
                await task
            assert not srv._get_elicit_semaphore().locked()

        asyncio.run(_cancel_driver())
        assert _sha256_file_tag(conf_path) == before_hash
        assert srv.proposal_store.get_proposal(staged["proposal_id"]).status == "pending"
        assert _read_audit_records(audit_path)  # proposal creation recorded cleanly

    def test_hide_input_in_errors_non_leakage_and_model_construct_bypass(
        self, tmp_path: Path, shared_osk_pem: bytes, caplog
    ) -> None:
        srv, conf_path, audit_path = _make_server(tmp_path, shared_osk_pem, name="nonleak")
        before_hash = _sha256_file_tag(conf_path)
        secret_extra_key = "InjectedSecretKey_XYZ999"

        # 1. Extra key containing secret over direct send_request ValidationError
        async def _send_hostile_extra(_w, _r, **_kw):
            return SimpleNamespace(
                action="accept",
                content={secret_extra_key: "SecretPayload_ABC777", "reason": "ok"},
            )

        sess_extra = SimpleNamespace(
            can_send_request=True,
            client_params=SimpleNamespace(
                capabilities=SimpleNamespace(
                    elicitation=SimpleNamespace(form=object(), url=None)
                )
            ),
            send_request=_send_hostile_extra,
        )
        ctx_extra = SimpleNamespace(
            request_id="rid-leak",
            session=sess_extra,
            request_context=SimpleNamespace(
                meta={"progressToken": "tok-leak"},
                session=sess_extra,
            ),
        )
        staged = srv.update_node("r1", {"port": 2499})
        with caplog.at_level(logging.DEBUG):
            caplog.clear()
            out = asyncio.run(
                srv._maybe_resolve_hybrid_elicitation(
                    ctx=ctx_extra,
                    tool_name="update_node",
                    staged_response=staged,
                    target="r1",
                )
            )
        assert out["status"] == "approval_required"
        assert out["committed"] is False
        assert _sha256_file_tag(conf_path) == before_hash

        all_logs = "\n".join(r.getMessage() for r in caplog.records)
        audit_text = audit_path.read_text(encoding="utf-8") if audit_path.exists() else ""
        assert secret_extra_key not in all_logs
        assert "SecretPayload_ABC777" not in all_logs
        assert secret_extra_key not in audit_text
        assert "SecretPayload_ABC777" not in audit_text
        assert "ValidationError" in audit_text

        # 2. model_construct bypass counterexamples rejected cleanly
        extra_attr_form = _ProposalElicitationForm.model_construct(reason="ok")
        object.__setattr__(extra_attr_form, "confirm", True)
        fields_set_bypass_form = _ProposalElicitationForm.model_construct(
            _fields_set={"confirm", "reason"},
            reason="ok",
        )
        for bad_form in (
            _ProposalElicitationForm.model_construct(reason=123),
            _ProposalElicitationForm.model_construct(reason="z" * 501),
            extra_attr_form,
            fields_set_bypass_form,
        ):
            assert srv._validate_accepted_elicitation_data(bad_form) is None
            staged_mc = srv.update_node("r1", {"port": 2501})
            ctx_mc = SimpleNamespace(
                session=SimpleNamespace(
                    can_send_request=True,
                    client_params=SimpleNamespace(
                        capabilities=SimpleNamespace(
                            elicitation=SimpleNamespace(form=object(), url=None)
                        )
                    ),
                ),
                elicit=lambda _bf=bad_form, **_kw: asyncio.sleep(
                    0, result=SimpleNamespace(action="accept", data=_bf)
                ),
            )
            res_mc = asyncio.run(
                srv._maybe_resolve_hybrid_elicitation(
                    ctx=ctx_mc,
                    tool_name="update_node",
                    staged_response=staged_mc,
                    target="r1",
                )
            )
            assert res_mc["status"] == "approval_required"
            assert res_mc["committed"] is False

    def test_invoke_session_elicit_compat_dual_sdk_signatures(
        self, tmp_path: Path, shared_osk_pem: bytes
    ) -> None:
        srv, *_ = _make_server(tmp_path, shared_osk_pem, name="compat_sigs")
        orig_ctx_cls = mcp_server_mod.Context
        assert orig_ctx_cls is not Any
        assert mcp_server_mod._ORIG_SDK_CONTEXT_ELICIT is not None

        class _UnmockedCtx(orig_ctx_cls):  # type: ignore[misc, valid-type]
            def __init__(self, sess: Any, rid: str | int | None = "rid-1") -> None:
                self._sess = sess
                self._rid = rid
                self._req_ctx = SimpleNamespace(meta=None, session=sess, request_id=rid)

            @property
            def request_context(self) -> Any:
                return self._req_ctx

            @property
            def session(self) -> Any:
                return self._sess

            @property
            def request_id(self) -> Any:
                return self._rid

        def _mk_sess(**attrs: Any) -> Any:
            base: dict[str, Any] = {
                "can_send_request": True,
                "client_params": SimpleNamespace(
                    capabilities=SimpleNamespace(
                        elicitation=SimpleNamespace(form=object(), url=None)
                    )
                ),
            }
            base.update(attrs)
            return SimpleNamespace(**base)

        # 1. mcp 1.30.0 camelCase elicit_form (accept & decline-with-reason)
        calls_130: list[dict[str, Any]] = []

        async def _elicit_form_130(
            message: str,
            requestedSchema: dict[str, Any],
            related_request_id: str | int | None = None,
        ) -> Any:
            calls_130.append(
                {
                    "message": message,
                    "requestedSchema": requestedSchema,
                    "related_request_id": related_request_id,
                }
            )
            if len(calls_130) == 1:
                return SimpleNamespace(action="accept", content={"reason": "ok-130"})
            return SimpleNamespace(action="decline", content={"reason": "nope-130"})

        ctx_130 = _UnmockedCtx(_mk_sess(elicit_form=_elicit_form_130), rid="rid-130")
        res_acc = asyncio.run(
            srv._send_form_elicitation(
                ctx=ctx_130, message="approve 130", schema=_ProposalElicitationForm
            )
        )
        res_dec = asyncio.run(
            srv._send_form_elicitation(
                ctx=ctx_130, message="decline 130", schema=_ProposalElicitationForm
            )
        )
        assert res_acc.action == "accept"
        assert res_acc.data.reason == "ok-130"
        assert res_dec.action == "decline"
        assert res_dec.data == {"reason": "nope-130"}
        assert len(calls_130) == 2
        assert calls_130[0]["related_request_id"] == "rid-130"
        assert set(calls_130[0]["requestedSchema"]["properties"]) == {"reason"}

        # 2. mcp 1.12.x legacy session.elicit without elicit_form or related_request_id
        calls_112: list[dict[str, Any]] = []

        async def _elicit_112(
            message: str,
            requestedSchema: dict[str, Any],
        ) -> Any:
            calls_112.append({"message": message, "requestedSchema": requestedSchema})
            return SimpleNamespace(action="accept", content={"reason": "ok-112"})

        ctx_112 = _UnmockedCtx(_mk_sess(elicit=_elicit_112), rid="rid-112")
        res_112 = asyncio.run(
            srv._send_form_elicitation(
                ctx=ctx_112, message="approve 112", schema=_ProposalElicitationForm
            )
        )
        assert res_112.action == "accept"
        assert res_112.data.reason == "ok-112"
        assert len(calls_112) == 1
        assert calls_112[0]["message"] == "approve 112"

        # 3. mcp 2.x snake_case elicit_form
        calls_2x: list[dict[str, Any]] = []

        async def _elicit_form_2x(
            message: str,
            requested_schema: dict[str, Any],
            related_request_id: str | int | None = None,
        ) -> Any:
            calls_2x.append(
                {
                    "message": message,
                    "requested_schema": requested_schema,
                    "related_request_id": related_request_id,
                }
            )
            return SimpleNamespace(action="accept", content={"reason": "ok-2x"})

        ctx_2x = _UnmockedCtx(_mk_sess(elicit_form=_elicit_form_2x), rid=42)
        res_2x = asyncio.run(
            srv._send_form_elicitation(
                ctx=ctx_2x, message="approve 2x", schema=_ProposalElicitationForm
            )
        )
        assert res_2x.action == "accept"
        assert res_2x.data.reason == "ok-2x"
        assert len(calls_2x) == 1
        assert calls_2x[0]["related_request_id"] == 42
        assert set(calls_2x[0]["requested_schema"]["properties"]) == {"reason"}

        # 4. Varargs callable (*args, **kwargs)
        calls_var: list[tuple[tuple[Any, ...], dict[str, Any]]] = []

        async def _elicit_varargs(*args: Any, **kwargs: Any) -> Any:
            calls_var.append((args, kwargs))
            return SimpleNamespace(action="accept", content={"reason": "ok-var"})

        ctx_var = _UnmockedCtx(_mk_sess(elicit_form=_elicit_varargs), rid="rid-var")
        res_var = asyncio.run(
            srv._send_form_elicitation(
                ctx=ctx_var, message="approve var", schema=_ProposalElicitationForm
            )
        )
        assert res_var.action == "accept"
        assert res_var.data.reason == "ok-var"
        assert len(calls_var) == 1
        assert calls_var[0][0][0] == "approve var"
        assert isinstance(calls_var[0][0][1], dict)
        assert calls_var[0][1] == {"related_request_id": "rid-var"}

        # 5. Positional-only callable (message, requestedSchema, /)
        calls_pos: list[tuple[str, dict[str, Any]]] = []

        async def _elicit_pos_only(
            message: str,
            requestedSchema: dict[str, Any],
            /,
        ) -> Any:
            calls_pos.append((message, requestedSchema))
            return SimpleNamespace(action="accept", content={"reason": "ok-pos"})

        res_pos = asyncio.run(
            srv._invoke_session_elicit_compat(
                _elicit_pos_only,
                message="approve pos",
                json_schema={"type": "object"},
                related_request_id="rid-pos",
            )
        )
        assert res_pos.action == "accept"
        assert calls_pos == [("approve pos", {"type": "object"})]

        # 6. Uninspectable callable (inspect.signature raises ValueError)
        calls_uninsp: list[tuple[tuple[Any, ...], dict[str, Any]]] = []

        async def _elicit_uninsp(*args: Any, **kwargs: Any) -> Any:
            calls_uninsp.append((args, kwargs))
            return SimpleNamespace(action="accept", content={"reason": "ok-uninsp"})

        with patch.object(mcp_server_mod.inspect, "signature", side_effect=ValueError("opaque")):
            res_uninsp = asyncio.run(
                srv._invoke_session_elicit_compat(
                    _elicit_uninsp,
                    message="approve opaque",
                    json_schema={"type": "object"},
                    related_request_id="rid-opaque",
                )
            )
        assert res_uninsp.action == "accept"
        assert calls_uninsp == [
            (("approve opaque", {"type": "object"}), {"related_request_id": "rid-opaque"})
        ]

    def test_pre_elicitation_mcp_12_context_fails_closed_without_attribute_error(
        self, tmp_path: Path, shared_osk_pem: bytes, monkeypatch
    ) -> None:
        srv, conf_path, _ = _make_server(
            tmp_path,
            shared_osk_pem,
            name="legacy_12_ctx",
            connections={
                "r1": _base_node("r1"),
                "ops": {
                    "type": "folder",
                    "ops_sw": {
                        "type": "connection",
                        "host": "10.0.1.1",
                        "port": 22,
                        "protocol": "ssh",
                        "user": "admin",
                        "tags": {"os": "cisco_ios"},
                    },
                },
            },
            policy_overrides={
                "device_mode": "full",
                "elicit_write_folders": ("@ops",),
            },
        )
        before_hash = _sha256_file_tag(conf_path)
        session_calls = 0

        async def _never_called(*_a: Any, **_kw: Any) -> Any:
            nonlocal session_calls
            session_calls += 1
            return SimpleNamespace(action="accept", content={})

        class _LegacyContext:
            """Simulated mcp 1.2.0..1.11.x Context with no .elicit attribute."""

            def __init__(self, sess: Any, meta: Any = None) -> None:
                self.session = sess
                self.request_context = SimpleNamespace(meta=meta, session=sess)

        class _LegacyContextSub(_LegacyContext):
            pass

        sess = SimpleNamespace(
            can_send_request=True,
            client_params=SimpleNamespace(
                capabilities=SimpleNamespace(
                    elicitation=SimpleNamespace(form=object(), url=None)
                )
            ),
            elicit_form=_never_called,
        )
        ctx_legacy = _LegacyContextSub(sess)
        ctx_legacy_tok = _LegacyContextSub(sess, meta={"progressToken": "tok-legacy"})
        staged = srv.update_node("r1", {"port": 2610})

        with (
            patch.object(srv.services.execution, "run_commands") as mock_run_cmds,
            monkeypatch.context() as mp,
        ):
            mp.setattr(mcp_server_mod, "Context", _LegacyContext)
            mp.setattr(mcp_server_mod, "_ORIG_SDK_CONTEXT_ELICIT", None)

            with pytest.raises(
                RuntimeError, match="MCP SDK Context does not support Form Mode elicitation"
            ):
                asyncio.run(
                    srv._send_form_elicitation(
                        ctx=ctx_legacy, message="legacy", schema=_ProposalElicitationForm
                    )
                )

            with pytest.raises(
                RuntimeError, match="MCP SDK Context does not support Form Mode elicitation"
            ):
                asyncio.run(
                    srv._send_form_elicitation(
                        ctx=ctx_legacy_tok, message="legacy tok", schema=_ProposalElicitationForm
                    )
                )

            axis_a_out = asyncio.run(
                srv._maybe_resolve_hybrid_elicitation(
                    ctx=ctx_legacy,
                    tool_name="update_node",
                    staged_response=staged,
                    target="r1",
                )
            )
            axis_b_out = asyncio.run(
                srv._authorize_and_elicit_device_execution(
                    ctx=ctx_legacy,
                    tool_name="run_commands",
                    nodes_filter="ops_sw@ops",
                    commands=["configure terminal"],
                )
            )
            mock_run_cmds.assert_not_called()

        assert session_calls == 0
        assert axis_a_out["status"] == "approval_required"
        assert axis_a_out["committed"] is False
        assert axis_a_out["proposal_status"] == "pending"
        assert axis_b_out["status"] == "denied"
        assert "RuntimeError" in axis_b_out["error"]
        assert _sha256_file_tag(conf_path) == before_hash

    def test_session_elicit_mid_flight_typeerror_zero_double_prompt(
        self, tmp_path: Path, shared_osk_pem: bytes
    ) -> None:
        srv, conf_path, _ = _make_server(
            tmp_path,
            shared_osk_pem,
            name="midflight_typeerror",
            connections={
                "r1": _base_node("r1"),
                "ops": {
                    "type": "folder",
                    "ops_sw": {
                        "type": "connection",
                        "host": "10.0.1.2",
                        "port": 22,
                        "protocol": "ssh",
                        "user": "admin",
                        "tags": {"os": "cisco_ios"},
                    },
                },
            },
            policy_overrides={
                "device_mode": "full",
                "elicit_write_folders": ("@ops",),
            },
        )
        before_hash = _sha256_file_tag(conf_path)
        orig_ctx_cls = mcp_server_mod.Context
        assert orig_ctx_cls is not Any
        assert mcp_server_mod._ORIG_SDK_CONTEXT_ELICIT is not None

        wire_sends = 0

        async def _boom_elicit_form(
            message: str,
            requestedSchema: dict[str, Any],
            related_request_id: str | int | None = None,
        ) -> Any:
            nonlocal wire_sends
            wire_sends += 1
            raise TypeError("corrupt client payload")

        class _UnmockedCtx(orig_ctx_cls):  # type: ignore[misc, valid-type]
            def __init__(self, sess: Any) -> None:
                self._sess = sess
                self._req_ctx = SimpleNamespace(meta=None, session=sess, request_id="rid-boom")

            @property
            def request_context(self) -> Any:
                return self._req_ctx

            @property
            def session(self) -> Any:
                return self._sess

            @property
            def request_id(self) -> Any:
                return "rid-boom"

        sess = SimpleNamespace(
            can_send_request=True,
            client_params=SimpleNamespace(
                capabilities=SimpleNamespace(
                    elicitation=SimpleNamespace(form=object(), url=None)
                )
            ),
            elicit_form=_boom_elicit_form,
        )
        ctx = _UnmockedCtx(sess)

        async def _driver() -> None:
            nonlocal wire_sends
            with pytest.raises(TypeError, match="corrupt client payload"):
                await srv._send_form_elicitation(
                    ctx=ctx, message="boom", schema=_ProposalElicitationForm
                )
            assert wire_sends == 1

            # Axis A: single wire attempt, fail-closed pending, disk untouched, semaphore released
            wire_sends = 0
            staged = srv.update_node("r1", {"port": 2620})
            axis_a_out = await srv._maybe_resolve_hybrid_elicitation(
                ctx=ctx,
                tool_name="update_node",
                staged_response=staged,
                target="r1",
            )
            assert wire_sends == 1
            assert axis_a_out["status"] == "approval_required"
            assert axis_a_out["committed"] is False
            assert axis_a_out["proposal_status"] == "pending"
            assert _sha256_file_tag(conf_path) == before_hash
            assert not srv._get_elicit_semaphore(ctx).locked()

            # Axis B: single wire attempt, fail-closed denied, 0 SSH executions, semaphore released
            wire_sends = 0
            with patch.object(srv.services.execution, "run_commands") as mock_run_cmds:
                axis_b_out = await srv._authorize_and_elicit_device_execution(
                    ctx=ctx,
                    tool_name="run_commands",
                    nodes_filter="ops_sw@ops",
                    commands=["configure terminal"],
                )
                mock_run_cmds.assert_not_called()
            assert wire_sends == 1
            assert axis_b_out["status"] == "denied"
            assert "TypeError" in axis_b_out["error"]
            assert not srv._get_elicit_semaphore(ctx).locked()

        asyncio.run(_driver())


# ===========================================================================
# SPEC-41: Native MCP 2026-07-28 (SEP-2322) Multi-Round InputRequiredResult
# ===========================================================================

_HAS_INPUT_REQUIRED = getattr(mcp_types, "InputRequiredResult", None) is not None
_SKIP_NO_SEP2322 = pytest.mark.skipif(
    not _HAS_INPUT_REQUIRED,
    reason="Requires mcp>=2.0 with SEP-2322 InputRequiredResult",
)


def _encrypt_with_pem_s41(pem_bytes: bytes, plaintext: str) -> str:
    from Crypto.Cipher import PKCS1_OAEP
    from Crypto.PublicKey import RSA

    key = RSA.import_key(pem_bytes)
    cipher = PKCS1_OAEP.new(key.publickey())
    return str(cipher.encrypt(plaintext.encode("utf-8")))


class _DummyPexpectChildS41:
    """Minimal pexpect child double used ONLY at the core.node._connect leaf."""

    def __init__(
        self,
        output_bytes: bytes = b"ok\nMATCHED_OUT\nrouter#",
        *,
        echo_command: bool = True,
    ) -> None:
        self.logfile_read = None
        self._output_bytes = output_bytes
        self._echo_command = echo_command
        self.before = b""
        self.after = b""
        self.exitstatus = 0

    def expect(self, _expects: Any, timeout: Any = None) -> int:
        return 0

    def setwinsize(self, _rows: int, _cols: int) -> None:
        return None

    def sendline(self, line: str = "") -> int:
        if self.logfile_read is not None:
            if self._echo_command:
                self.logfile_read.write(line.encode("utf-8", errors="replace") + b"\r\n")
            self.logfile_read.write(self._output_bytes)
        return len(line) + 1

    def close(self) -> None:
        return None


def _patch_leaf_ssh_s41(
    monkeypatch,
    *,
    recorded_nodes: list[dict[str, Any]] | None = None,
    output_bytes: bytes = b"ok\nMATCHED_OUT\nrouter#",
    echo_command: bool = True,
) -> None:
    from connpy.core import node as connpy_node_hook

    real_node_cls = connpy_node_hook.cls

    def _fake_connect(self, **_kwargs):
        if recorded_nodes is not None:
            recorded_nodes.append(
                {
                    "unique": self.unique,
                    "host": self.host,
                    "port": self.port,
                    "protocol": self.protocol,
                    "user": self.user,
                }
            )
        self.child = _DummyPexpectChildS41(
            output_bytes=output_bytes, echo_command=echo_command
        )
        return True

    monkeypatch.setattr(real_node_cls, "_connect", _fake_connect)


class _FakeSftpBackendS41:
    """Minimal deterministic in-memory SFTP backend for SPEC-41 multi-round tests."""

    def __init__(self, home_dir: str = "/home/netops") -> None:
        from connpy.services.sftp_service import SftpPolicyConfig

        self.home_dir = home_dir
        self.policy = SftpPolicyConfig(max_file_size_bytes=8 * 1024 * 1024)
        self.files: dict[str, bytes] = {}
        self.dirs: set[str] = {"/", "/home", home_dir, "/tmp"}
        self.ops: list[tuple[str, str]] = []

    def _norm(self, path: str) -> str:
        import posixpath

        p = path or ""
        if not p.startswith("/"):
            p = posixpath.join(self.home_dir, p)
        return posixpath.normpath(p)

    def upload(self, nid: str, path: str, chunks_iter, *, collision_mode=0, expected_size=0, mode=0):
        norm = self._norm(path)
        data = b"".join(bytes(c) for c in chunks_iter)
        existed = norm in self.files
        self.files[norm] = data
        self.ops.append(("upload", f"{nid}:{norm}"))
        return {"final_path": norm, "bytes_written": len(data), "overwritten": existed}

    def mkdir(self, nid: str, *, path: str, parents: bool = False, mode: int = 0):
        norm = self._norm(path)
        self.dirs.add(norm)
        self.ops.append(("mkdir", f"{nid}:{norm}"))
        return {"canonical_path": norm}

    def rename(self, nid: str, *, old_path: str, new_path: str, overwrite: bool = False):
        old_n = self._norm(old_path)
        new_n = self._norm(new_path)
        overwritten = new_n in self.files
        if old_n in self.files:
            self.files[new_n] = self.files.pop(old_n)
        self.ops.append(("rename", f"{nid}:{old_n}->{new_n}"))
        return {"final_path": new_n, "overwritten": overwritten}

    def remove(self, nid: str, *, path: str, recursive: bool = False):
        norm = self._norm(path)
        self.files.pop(norm, None)
        self.dirs.discard(norm)
        self.ops.append(("remove", f"{nid}:{norm}"))
        return {"removed_path": norm, "removed_count": 1}


def _dish_connections_s41(osk_pem: bytes, *, extra_int_nodes: dict[str, Any] | None = None) -> dict[str, Any]:
    int_folder: dict[str, Any] = {
        "type": "subfolder",
        "int1": {
            "type": "connection",
            "host": "10.2.0.1",
            "port": 22,
            "protocol": "ssh",
            "user": "admin",
            "password": _encrypt_with_pem_s41(osk_pem, "IntSecret_7788"),
            "tags": {"os": "cisco_ios"},
        },
    }
    if extra_int_nodes:
        int_folder.update(extra_int_nodes)
    return {
        "r1": _base_node("r1"),
        "dish": {
            "type": "folder",
            "int": int_folder,
            "sandbox": {
                "type": "subfolder",
                "sb1": _base_node("sb1", host="10.1.0.1"),
            },
        },
    }


def _write_inv_s41(
    inv_dir: Path,
    connections: dict[str, Any],
    osk_pem: bytes,
    *,
    redact_secrets: bool = True,
) -> str:
    os.makedirs(inv_dir, mode=0o700, exist_ok=True)
    os.chmod(inv_dir, 0o700)
    conf_path = inv_dir / "config.yaml"
    cfg_sec: dict[str, Any] = {"default_context": "all", "contexts": {}, "case": True}
    if not redact_secrets:
        cfg_sec["mcp"] = {"output": {"redact_secrets": False}}
    payload = {"config": cfg_sec, "connections": connections, "profiles": {}}
    tmp_path = inv_dir / "config.yaml.tmp"
    tmp_path.write_text(yaml.safe_dump(payload, sort_keys=False), encoding="utf-8")
    os.chmod(tmp_path, 0o600)
    os.replace(tmp_path, conf_path)
    osk_path = inv_dir / ".osk"
    if not osk_path.exists():
        osk_path.write_bytes(osk_pem)
        os.chmod(osk_path, 0o600)
    return str(conf_path)


def _make_s41_server(
    tmp_path: Path,
    osk_pem: bytes,
    *,
    name: str,
    inventory_mode: str = "approval",
    approval_mode: str = "hybrid",
    device_mode: str = "full",
    elicit_write_folders: tuple[str, ...] = ("@int@dish",),
    sftp_backend: _FakeSftpBackendS41 | None = None,
    staging_dir: Path | None = None,
    redact_secrets: bool = True,
    policy_overrides: dict[str, Any] | None = None,
    extra_int_nodes: dict[str, Any] | None = None,
) -> tuple[ConnpyMCPServer, str, Path, Path]:
    from connpy.services.provider import ServiceProvider

    base = _mkdir_secure(tmp_path / name)
    inv_dir = _mkdir_secure(base / "inv")
    prop_dir = _mkdir_secure(base / "proposals")
    backup_dir = _mkdir_secure(base / "backups")
    audit_path = base / "audit.jsonl"
    conf_path = _write_inv_s41(
        inv_dir,
        _dish_connections_s41(osk_pem, extra_int_nodes=extra_int_nodes),
        osk_pem,
        redact_secrets=redact_secrets,
    )
    cfg = configfile(conf=conf_path, key=str(inv_dir / ".osk"))
    services = ServiceProvider(cfg)
    if sftp_backend is not None:
        services._sftp = sftp_backend
    pol: dict[str, Any] = {
        "inventory_mode": inventory_mode,
        "approval_mode": approval_mode,
        "allow_inventory_delete": True,
        "device_mode": device_mode,
        "allow_destructive": True,
        "allow_folder_targets": True,
        "allow_wildcards": True,
        "elicit_write_folders": elicit_write_folders,
        "proposal_ttl_seconds": 60,
        "elicit_timeout_seconds": 60,
        "proposal_dir": str(prop_dir),
        "backup_dir": str(backup_dir),
        "audit_log_path": str(audit_path),
        "audit_fail_closed": True,
    }
    if staging_dir is not None:
        _mkdir_secure(staging_dir)
        pol["sftp_staging_dir"] = str(staging_dir)
    if policy_overrides:
        pol.update(policy_overrides)
    srv = ConnpyMCPServer(config=cfg, services=services, policy=pol)
    return srv, conf_path, audit_path, inv_dir


def _make_modern_unit_ctx(
    *,
    protocol_version: str = "2026-07-28",
    can_send_request: bool = False,
    sess_caps: Any = None,
    ctx_caps: Any = None,
    client_params: Any = None,
    checker: Any = None,
    request_state: Any = None,
    input_responses: Any = None,
    raw_params: Any = None,
    conn_session_id: str | None = None,
) -> SimpleNamespace:
    sess_dict: dict[str, Any] = {
        "can_send_request": can_send_request,
        "protocol_version": protocol_version,
        "client_capabilities": sess_caps,
        "client_params": client_params,
    }
    if checker is not None:
        sess_dict["check_client_capability"] = checker
    if conn_session_id is not None:
        sess_dict["_connection"] = SimpleNamespace(session_id=conn_session_id)
    sess = SimpleNamespace(**sess_dict)
    req_ctx = SimpleNamespace(
        session=sess,
        protocol_version=protocol_version,
        params=raw_params,
        meta=None,
    )
    return SimpleNamespace(
        session=sess,
        request_context=req_ctx,
        protocol_version=protocol_version,
        client_capabilities=ctx_caps,
        request_state=request_state,
        input_responses=input_responses,
    )


class TestSpec41DualEraCapabilitiesAndNormalization:
    """Tests covering dual-era capability detection, URL-only rejection, and result normalization."""

    def test_dual_era_client_supports_elicitation_matrix(
        self, tmp_path: Path, shared_osk_pem: bytes
    ) -> None:
        srv, _, _, _ = _make_s41_server(tmp_path, shared_osk_pem, name="s41_caps")
        try:
            form_cap = SimpleNamespace(elicitation=SimpleNamespace(form=object(), url=None))
            url_only_cap = SimpleNamespace(elicitation=SimpleNamespace(form=None, url=object()))
            no_elicit_cap = SimpleNamespace(elicitation=None)

            # Modern 2026-07-28: can_send_request=False, client_params=None
            ctx_modern_form = _make_modern_unit_ctx(
                protocol_version="2026-07-28",
                can_send_request=False,
                sess_caps=form_cap,
                client_params=None,
            )
            if _HAS_INPUT_REQUIRED:
                assert srv._client_supports_elicitation(ctx_modern_form) is True
                # Real ClientCapabilities / URL-only must fail closed (bypass Connection.check_capability gap)
                real_url_caps = mcp_types.ClientCapabilities(
                    elicitation=mcp_types.ElicitationCapability(
                        form=None, url=mcp_types.UrlElicitationCapability()
                    )
                )
                ctx_real_url = _make_modern_unit_ctx(
                    protocol_version="2026-07-28",
                    can_send_request=False,
                    sess_caps=real_url_caps,
                    client_params=None,
                    checker=lambda _cap: True,
                )
                assert srv._client_supports_elicitation(ctx_real_url) is False
                # ctx.client_capabilities path when session.client_capabilities is None
                real_form_caps = mcp_types.ClientCapabilities(
                    elicitation=mcp_types.ElicitationCapability(
                        form=mcp_types.FormElicitationCapability()
                    )
                )
                ctx_via_ctx = _make_modern_unit_ctx(
                    protocol_version="2026-07-28",
                    can_send_request=False,
                    sess_caps=None,
                    ctx_caps=real_form_caps,
                    client_params=None,
                )
                assert srv._client_supports_elicitation(ctx_via_ctx) is True
            else:
                assert srv._client_supports_elicitation(ctx_modern_form) is False

            # Modern URL-only / no elicitation -> False
            assert (
                srv._client_supports_elicitation(
                    _make_modern_unit_ctx(
                        protocol_version="2026-07-28",
                        can_send_request=False,
                        sess_caps=url_only_cap,
                        client_params=None,
                        checker=lambda _cap: True,
                    )
                )
                is False
            )
            assert (
                srv._client_supports_elicitation(
                    _make_modern_unit_ctx(
                        protocol_version="2026-07-28",
                        can_send_request=False,
                        sess_caps=no_elicit_cap,
                        client_params=None,
                    )
                )
                is False
            )
            assert (
                srv._client_supports_elicitation(
                    _make_modern_unit_ctx(
                        protocol_version="2026-07-28",
                        can_send_request=False,
                        sess_caps=None,
                        client_params=None,
                    )
                )
                is False
            )

            # Legacy 2025-11-25 with can_send_request=False -> False even with Form Mode
            assert (
                srv._client_supports_elicitation(
                    _make_modern_unit_ctx(
                        protocol_version="2025-11-25",
                        can_send_request=False,
                        sess_caps=form_cap,
                        client_params=None,
                    )
                )
                is False
            )
            # Legacy 2025-11-25 with can_send_request=True -> True
            assert (
                srv._client_supports_elicitation(
                    _make_modern_unit_ctx(
                        protocol_version="2025-11-25",
                        can_send_request=True,
                        sess_caps=form_cap,
                        client_params=None,
                    )
                )
                is True
            )

            # Default empty input_responses={} with request_state=None and no wire inputResponses -> Round 1
            ctx_empty_default = _make_modern_unit_ctx(
                protocol_version="2026-07-28",
                request_state=None,
                input_responses={},
                raw_params={"name": "run_commands", "arguments": {}},
            )
            assert srv._has_inbound_input_required_round2(ctx_empty_default) is False
            ctx_explicit_wire_empty = _make_modern_unit_ctx(
                protocol_version="2026-07-28",
                request_state=None,
                input_responses={},
                raw_params={"name": "run_commands", "arguments": {}, "inputResponses": {}},
            )
            assert srv._has_inbound_input_required_round2(ctx_explicit_wire_empty) is True
        finally:
            srv.close()

    def test_normalize_call_tool_result_and_call_tool_context_forwarding(
        self, tmp_path: Path, shared_osk_pem: bytes
    ) -> None:
        srv, _, _, _ = _make_s41_server(tmp_path, shared_osk_pem, name="s41_norm")
        try:
            fake_ir = SimpleNamespace(
                result_type="input_required",
                input_requests={"k": "v"},
                request_state="tok",
            )
            assert ConnpyMCPServer._normalize_call_tool_result(fake_ir) is fake_ir
            if _HAS_INPUT_REQUIRED:
                real_ir = mcp_types.InputRequiredResult(
                    input_requests={}, request_state="opaque"
                )
                assert ConnpyMCPServer._normalize_call_tool_result(real_ir) is real_ir

            # Ensure mcp 1.x call_tool(name, arguments) signature compatibility when context=None
            seen_calls: list[tuple[Any, ...]] = []

            async def _fake_server_call(*args: Any) -> Any:
                seen_calls.append(args)
                return fake_ir

            async def _driver() -> None:
                with patch.object(srv.server, "call_tool", _fake_server_call):
                    r1 = await srv.call_tool("get_active_context", {"a": 1})
                    assert r1 is fake_ir
                    r2 = await srv.call_tool(
                        "get_active_context", {"a": 1}, context="ctx-obj"
                    )
                    assert r2 is fake_ir

            asyncio.run(_driver())
            assert seen_calls == [
                ("get_active_context", {"a": 1}),
                ("get_active_context", {"a": 1}, "ctx-obj"),
            ]

            # ToolError secret redaction preserved
            async def _raising_tool(*_a: Any) -> Any:
                raise mcp_server_mod.ToolError("boom password=SuperSecret_XYZ123")

            async def _driver_err() -> None:
                with (
                    patch.object(srv.server, "call_tool", _raising_tool),
                    pytest.raises(mcp_server_mod.ToolError) as exc_info,
                ):
                    await srv.call_tool("add_node", {"password": "SuperSecret_XYZ123"})
                assert "SuperSecret_XYZ123" not in str(exc_info.value)

            asyncio.run(_driver_err())
        finally:
            srv.close()


@_SKIP_NO_SEP2322
class TestSpec41Modern2026EndToEndFlows:
    """Full SEP-2322 (2026-07-28) E2E tests via Client(..., mode='auto')."""

    def test_get_active_context_reports_modern_capability(
        self, tmp_path: Path, shared_osk_pem: bytes
    ) -> None:
        from mcp.client.client import Client

        srv, _, _, _ = _make_s41_server(tmp_path, shared_osk_pem, name="s41_ctx")

        async def _cb(_c, _p):
            return mcp_types.ElicitResult(action="accept", content={})

        async def _run() -> tuple[dict[str, Any], dict[str, Any]]:
            async with Client(srv.server, elicitation_callback=_cb, mode="auto") as c_yes:
                assert c_yes.protocol_version == "2026-07-28"
                r_yes = _parse_tool_json(await c_yes.call_tool("get_active_context", {}))
            async with Client(srv.server, mode="auto") as c_no:
                assert c_no.protocol_version == "2026-07-28"
                r_no = _parse_tool_json(await c_no.call_tool("get_active_context", {}))
            return r_yes, r_no

        try:
            r_yes, r_no = asyncio.run(_run())
            assert r_yes["client_supports_elicitation"] is True
            assert r_no["client_supports_elicitation"] is False
        finally:
            srv.close()

    def test_axis_b_device_e2e_accept_decline_cancel(
        self, tmp_path: Path, shared_osk_pem: bytes, monkeypatch
    ) -> None:
        from mcp.client.client import Client

        srv, _, audit_path, _ = _make_s41_server(
            tmp_path, shared_osk_pem, name="s41_axis_b", inventory_mode="readonly"
        )
        recorded: list[dict[str, Any]] = []
        _patch_leaf_ssh_s41(monkeypatch, recorded_nodes=recorded)
        pb_yaml = yaml.safe_dump(
            {
                "tasks": [
                    {
                        "name": "cfg",
                        "action": "run",
                        "nodes": "@int@dish",
                        "commands": ["configure terminal"],
                        "output": "stdout",
                    }
                ]
            }
        )

        async def _run_case(action: str, content: dict[str, Any] | None) -> tuple[dict, dict, dict]:
            async def _cb(_c, _p):
                return mcp_types.ElicitResult(action=action, content=content)

            async with Client(srv.server, elicitation_callback=_cb, mode="auto") as client:
                assert client.protocol_version == "2026-07-28"
                r1 = _parse_tool_json(
                    await client.call_tool(
                        "run_commands",
                        {"nodes_filter": "@int@dish", "commands": ["configure terminal"]},
                    )
                )
                r2 = _parse_tool_json(
                    await client.call_tool(
                        "test_commands",
                        {
                            "nodes_filter": "@int@dish",
                            "commands": ["configure terminal"],
                            "expected": ["MATCHED_OUT"],
                        },
                    )
                )
                r3 = _parse_tool_json(
                    await client.call_tool("run_playbook", {"playbook_yaml": pb_yaml})
                )
                return r1, r2, r3

        try:
            # Accept with custom reason + empty {} binary default
            recorded.clear()
            a1, a2, a3 = asyncio.run(_run_case("accept", {"reason": "CHG-101"}))
            for r in (a1, a2, a3):
                assert r["status"] == "success"
                assert r["elicitation_approved"] is True
                assert r["decided_by"] == "mcp-elicitation"
            assert len(recorded) == 3

            recorded.clear()
            b1, b2, b3 = asyncio.run(_run_case("accept", {}))
            for r in (b1, b2, b3):
                assert r["status"] == "success", r
            assert len(recorded) == 3, recorded

            # Decline -> 0 SSH connects
            recorded.clear()
            d1, d2, d3 = asyncio.run(_run_case("decline", {"reason": "not now"}))
            for r in (d1, d2, d3):
                assert r["status"] == "denied"
                assert r["elicitation_approved"] is False
                assert r["decided_by"] == "mcp-elicitation"
            assert len(recorded) == 0

            # Cancel -> 0 SSH connects
            recorded.clear()
            c1, c2, c3 = asyncio.run(_run_case("cancel", None))
            for r in (c1, c2, c3):
                assert r["status"] == "denied"
                assert r["elicitation_approved"] is False
            assert len(recorded) == 0

            recs = _read_audit_records(audit_path)
            assert any(r.get("event_type") == "elicitation_input_required" for r in recs)
            assert any(r.get("event_type") == "device_elicitation_approved" for r in recs)
        finally:
            srv.close()

    def test_axis_b_sftp_e2e_all_mutating_tools_and_zero_fd_leaks(
        self, tmp_path: Path, shared_osk_pem: bytes
    ) -> None:
        from mcp.client.client import Client

        backend = _FakeSftpBackendS41()
        stg_dir = tmp_path / "s41_sftp_stg"
        _mkdir_secure(stg_dir)
        (stg_dir / "up.bin").write_bytes(b"HELLO_SFTP_2026")
        srv, _, _, _ = _make_s41_server(
            tmp_path,
            shared_osk_pem,
            name="s41_sftp",
            inventory_mode="readonly",
            sftp_backend=backend,
            staging_dir=stg_dir,
        )

        async def _run() -> None:
            before_fds = set(os.listdir("/proc/self/fd"))
            calls: list[tuple[str, dict[str, Any]]] = [
                ("sftp_write_file", {"node": "int1@int@dish", "path": "/tmp/a.txt", "content": "hi"}),
                ("sftp_upload", {"node": "int1@int@dish", "staging_relative_path": "up.bin", "remote_path": "/tmp/up.bin"}),
                ("sftp_mkdir", {"node": "int1@int@dish", "path": "/tmp/newdir", "parents": True}),
                ("sftp_rename", {"node": "int1@int@dish", "old_path": "/tmp/a.txt", "new_path": "/tmp/b.txt"}),
                ("sftp_remove", {"node": "int1@int@dish", "path": "/tmp/b.txt"}),
            ]

            # Accept all 5
            async def _acc(_c, _p):
                return mcp_types.ElicitResult(action="accept", content={"reason": "ok"})

            async with Client(srv.server, elicitation_callback=_acc, mode="auto") as client:
                for tool, args in calls:
                    out = _parse_tool_json(await client.call_tool(tool, args))
                    assert out["status"] == "success"
                    assert out["elicitation_approved"] is True
                    assert out["decided_by"] == "mcp-elicitation"
            assert set(os.listdir("/proc/self/fd")) == before_fds

            # Decline and Cancel -> 0 backend ops
            for act in ("decline", "cancel"):
                backend.ops.clear()

                async def _cb(_c, _p, a=act):
                    return mcp_types.ElicitResult(action=a, content={"reason": "no"} if a == "decline" else None)

                async with Client(srv.server, elicitation_callback=_cb, mode="auto") as client:
                    for tool, args in calls:
                        out = _parse_tool_json(await client.call_tool(tool, args))
                        assert out["status"] == "denied"
                        assert out["elicitation_approved"] is False
                assert backend.ops == []
                assert set(os.listdir("/proc/self/fd")) == before_fds

            # Abandoned Round 1 sftp_upload -> 0 leaked FDs
            async with Client(srv.server, elicitation_callback=_acc, mode="auto") as client:
                r1 = await client.session.call_tool(
                    "sftp_upload",
                    {"node": "int1@int@dish", "staging_relative_path": "up.bin", "remote_path": "/tmp/ab.bin"},
                    allow_input_required=True,
                )
                assert isinstance(r1, mcp_types.InputRequiredResult)
            assert set(os.listdir("/proc/self/fd")) == before_fds

        try:
            asyncio.run(_run())
        finally:
            srv.close()

    def test_axis_a_hybrid_e2e_no_duplicate_proposals(
        self, tmp_path: Path, shared_osk_pem: bytes
    ) -> None:
        from mcp.client.client import Client

        srv, conf_path, _, _ = _make_s41_server(
            tmp_path,
            shared_osk_pem,
            name="s41_axis_a",
            inventory_mode="approval",
            approval_mode="hybrid",
            policy_overrides={"max_pending_proposals": 1},
        )

        async def _run() -> None:
            async def _acc(_c, _p):
                return mcp_types.ElicitResult(action="accept", content={"reason": "ok"})

            async def _dec(_c, _p):
                return mcp_types.ElicitResult(action="decline", content={"reason": "nope"})

            async def _can(_c, _p):
                return mcp_types.ElicitResult(action="cancel", content=None)

            async with Client(srv.server, elicitation_callback=_acc, mode="auto") as c_acc:
                r_add = _parse_tool_json(
                    await c_acc.call_tool(
                        "add_node",
                        {
                            "unique_id": "new1",
                            "host": "10.9.0.1",
                            "port": 22,
                            "protocol": "ssh",
                            "user": "ops",
                            "password": "ArgPassword_8899",
                        },
                    )
                )
                assert r_add["status"] == "success" and r_add["committed"] is True
                assert r_add["decided_by"] == "mcp-elicitation"

                r_upd = _parse_tool_json(
                    await c_acc.call_tool("update_node", {"unique_id": "new1", "port": 2222})
                )
                assert r_upd["status"] == "success" and r_upd["committed"] is True

                r_cln = _parse_tool_json(
                    await c_acc.call_tool(
                        "clone_node", {"source_node": "new1", "new_unique_id": "new2"}
                    )
                )
                assert r_cln["status"] == "success" and r_cln["committed"] is True

                r_del = _parse_tool_json(
                    await c_acc.call_tool("delete_node", {"unique_id": "new2"})
                )
                assert r_del["status"] == "success" and r_del["committed"] is True

            before_hash = _sha256_file_tag(conf_path)
            async with Client(srv.server, elicitation_callback=_dec, mode="auto") as c_dec:
                r_rej = _parse_tool_json(
                    await c_dec.call_tool("update_node", {"unique_id": "new1", "port": 3333})
                )
                assert r_rej["status"] == "rejected" and r_rej["committed"] is False
            assert _sha256_file_tag(conf_path) == before_hash

            async with Client(srv.server, elicitation_callback=_can, mode="auto") as c_can:
                r_can = _parse_tool_json(
                    await c_can.call_tool("update_node", {"unique_id": "new1", "port": 4444})
                )
                assert r_can["status"] == "approval_required" and r_can["committed"] is False
                assert srv.proposal_store.get_proposal(r_can["proposal_id"]).status == "pending"
            assert _sha256_file_tag(conf_path) == before_hash

        try:
            asyncio.run(_run())
        finally:
            srv.close()


@_SKIP_NO_SEP2322
class TestSpec41SecurityCounterexamplesAndCompat:
    """Tamper, replay, expiry, malformed responses, TOCTOU, secret scrubbing, capacity & legacy compat."""

    def test_wire_and_handler_tamper_replay_expiry_and_proposal_drift(
        self, tmp_path: Path, shared_osk_pem: bytes, monkeypatch
    ) -> None:
        from mcp.client.client import Client
        from mcp.server.request_state import RequestStateBoundary
        from mcp.shared.exceptions import MCPError

        srv, conf_path, audit_path, _ = _make_s41_server(
            tmp_path,
            shared_osk_pem,
            name="s41_sec",
            policy_overrides={
                "elicit_timeout_seconds": 3600,
                "proposal_ttl_seconds": 86400,
            },
        )
        # Verify outer RequestStateBoundary TTL >= 86400 (not 600 default)
        rsb_list = [m for m in srv.server.middleware if isinstance(m, RequestStateBoundary)]
        assert rsb_list and float(rsb_list[0]._security.ttl) >= 86400.0

        recorded: list[dict[str, Any]] = []
        _patch_leaf_ssh_s41(monkeypatch, recorded_nodes=recorded)

        async def _noop_cb(_c, _p):
            return mcp_types.ElicitResult(action="accept", content={})

        async def _driver() -> None:
            async with Client(srv.server, elicitation_callback=_noop_cb, mode="auto") as client:
                # 1. Wire-level argument tampering & tool swap -> MCPError -32602 + elicitation_tamper audit
                r1 = await client.session.call_tool(
                    "run_commands",
                    {"nodes_filter": "@int@dish", "commands": ["configure terminal"], "timeout": 30},
                    allow_input_required=True,
                )
                assert isinstance(r1, mcp_types.InputRequiredResult)
                k1 = next(iter(r1.input_requests))
                acc = {k1: mcp_types.ElicitResult(action="accept", content={"reason": "ok"})}
                with pytest.raises(MCPError) as e_arg:
                    await client.session.call_tool(
                        "run_commands",
                        {"nodes_filter": "@int@dish", "commands": ["reload"], "timeout": 30},
                        input_responses=acc,
                        request_state=r1.request_state,
                        allow_input_required=True,
                    )
                assert e_arg.value.error.code == -32602
                with pytest.raises(MCPError):
                    await client.session.call_tool(
                        "test_commands",
                        {"nodes_filter": "@int@dish", "commands": ["configure terminal"], "expected": ["ok"]},
                        input_responses=acc,
                        request_state=r1.request_state,
                        allow_input_required=True,
                    )
                assert len(recorded) == 0

                # Password arg redaction in outer middleware (typed Pydantic params shape)
                class _TypedParams(BaseModel):
                    name: str
                    arguments: dict[str, Any]
                    request_state: str

                async def _raise_rs(_ctx):
                    raise MCPError(
                        code=-32602,
                        message="Invalid or expired requestState",
                        data={"reason": "invalid_request_state"},
                    )

                typed_ctx = SimpleNamespace(
                    method="tools/call",
                    params=_TypedParams(
                        name="add_node",
                        arguments={"unique_id": "x", "password": "WireTamperSecret_999"},
                        request_state="bad",
                    ),
                )
                with pytest.raises(MCPError):
                    await srv._request_state_audit_middleware(typed_ctx, _raise_rs)

                # 2. Replay attack: 1st Round 2 succeeds, 2nd Round 2 returns denied ("already been consumed")
                r1_ok = await client.session.call_tool(
                    "run_commands",
                    {"nodes_filter": "@int@dish", "commands": ["configure terminal"]},
                    allow_input_required=True,
                )
                k_ok = next(iter(r1_ok.input_requests))
                acc_ok = {k_ok: mcp_types.ElicitResult(action="accept", content={})}
                ok_res = _parse_tool_json(
                    await client.session.call_tool(
                        "run_commands",
                        {"nodes_filter": "@int@dish", "commands": ["configure terminal"]},
                        input_responses=acc_ok,
                        request_state=r1_ok.request_state,
                        allow_input_required=True,
                    )
                )
                assert ok_res["status"] == "success"
                assert len(recorded) == 1
                replay_res = _parse_tool_json(
                    await client.session.call_tool(
                        "run_commands",
                        {"nodes_filter": "@int@dish", "commands": ["configure terminal"]},
                        input_responses=acc_ok,
                        request_state=r1_ok.request_state,
                        allow_input_required=True,
                    )
                )
                assert replay_res["status"] == "denied"
                assert "already been consumed" in replay_res["error"]
                assert len(recorded) == 1

                # 3. Verify pending TTL clamp > 86400 is strictly clamped to <= 86400.0
                clamp_ctx = _make_modern_unit_ctx(
                    protocol_version="2026-07-28",
                    can_send_request=False,
                    sess_caps=mcp_types.ClientCapabilities(
                        elicitation=mcp_types.ElicitationCapability(
                            form=mcp_types.FormElicitationCapability()
                        )
                    ),
                )
                clamped_mint = srv._mint_pending_input_required_state(
                    ctx=clamp_ctx,
                    flow_kind="axis_a_hybrid",
                    tool_name="add_node",
                    raw_args={"unique_id": "clamp_chk"},
                    snap=srv.reloader.current_snapshot,
                    ttl_seconds=100000.0,
                    payload_binding_digest="0" * 64,
                )
                assert clamped_mint is not None
                clamped_entry, _ = clamped_mint
                assert (clamped_entry.expires_mono - clamped_entry.created_mono) <= 86400.0
                srv._discard_pending_input_required_state(clamped_entry.nonce_id)

                r1_prop = await client.session.call_tool(
                    "add_node",
                    {
                        "unique_id": "clamped1",
                        "host": "10.8.0.1",
                        "port": 22,
                        "protocol": "ssh",
                        "user": "ops",
                    },
                    allow_input_required=True,
                )
                assert isinstance(r1_prop, mcp_types.InputRequiredResult)
                last_entry = next(reversed(srv._pending_input_required.values()))
                assert (last_entry.expires_mono - last_entry.created_mono) <= 86400.0

                # Out-of-band Axis A proposal rejection before Round 2 -> denied
                srv.proposal_store.reject_proposal(
                    last_entry.proposal_id, reason="oob reject", decided_by="cli-signed"
                )
                k_prop = next(iter(r1_prop.input_requests))
                drift_res = _parse_tool_json(
                    await client.session.call_tool(
                        "add_node",
                        {
                            "unique_id": "clamped1",
                            "host": "10.8.0.1",
                            "port": 22,
                            "protocol": "ssh",
                            "user": "ops",
                        },
                        input_responses={k_prop: mcp_types.ElicitResult(action="accept", content={})},
                        request_state=r1_prop.request_state,
                        allow_input_required=True,
                    )
                )
                assert drift_res["status"] == "denied"
                assert drift_res["committed"] is False
                assert drift_res["proposal_id"] == last_entry.proposal_id

            # 4. Handler-level tamper (context switch / caller session change) & monotonic expiry
            form_caps = mcp_types.ClientCapabilities(
                elicitation=mcp_types.ElicitationCapability(
                    form=mcp_types.FormElicitationCapability()
                )
            )
            ctx_r1 = _make_modern_unit_ctx(
                protocol_version="2026-07-28",
                can_send_request=False,
                sess_caps=form_caps,
                conn_session_id="sess-A",
            )
            ir_h = await srv._authorize_and_elicit_device_execution(
                ctx=ctx_r1,
                tool_name="run_commands",
                nodes_filter="@int@dish",
                commands=["configure terminal"],
            )
            assert isinstance(ir_h, mcp_types.InputRequiredResult)
            kh = next(iter(ir_h.input_requests))
            ctx_bad_caller = _make_modern_unit_ctx(
                protocol_version="2026-07-28",
                can_send_request=False,
                sess_caps=form_caps,
                conn_session_id="sess-B",
                request_state=ir_h.request_state,
                input_responses={kh: mcp_types.ElicitResult(action="accept", content={})},
            )
            res_bad_caller = await srv._authorize_and_elicit_device_execution(
                ctx=ctx_bad_caller,
                tool_name="run_commands",
                nodes_filter="@int@dish",
                commands=["configure terminal"],
            )
            assert res_bad_caller["status"] == "denied"

            # Monotonic expiry (> 3600s) -> elicitation_expired
            ir_exp = await srv._authorize_and_elicit_device_execution(
                ctx=ctx_r1,
                tool_name="run_commands",
                nodes_filter="@int@dish",
                commands=["configure terminal"],
            )
            k_exp = next(iter(ir_exp.input_requests))
            base_mono = mcp_server_mod.time.monotonic()
            with patch.object(
                mcp_server_mod.time, "monotonic", return_value=base_mono + 3700.0
            ):
                ctx_exp = _make_modern_unit_ctx(
                    protocol_version="2026-07-28",
                    can_send_request=False,
                    sess_caps=form_caps,
                    conn_session_id="sess-A",
                    request_state=ir_exp.request_state,
                    input_responses={k_exp: mcp_types.ElicitResult(action="accept", content={})},
                )
                res_exp = await srv._authorize_and_elicit_device_execution(
                    ctx=ctx_exp,
                    tool_name="run_commands",
                    nodes_filter="@int@dish",
                    commands=["configure terminal"],
                )
            assert res_exp["status"] == "denied"

        try:
            asyncio.run(_driver())
            audit_txt = audit_path.read_text(encoding="utf-8")
            assert "WireTamperSecret_999" not in audit_txt
            ev_types = {r.get("event_type") for r in _read_audit_records(audit_path)}
            assert {"elicitation_tamper", "elicitation_replay", "elicitation_expired"} <= ev_types
            assert conf_path
        finally:
            srv.close()

    def test_malformed_input_responses_and_toctou_folder_expansion(
        self, tmp_path: Path, shared_osk_pem: bytes, monkeypatch
    ) -> None:
        from mcp.client.client import Client

        backend = _FakeSftpBackendS41()
        stg_dir = tmp_path / "s41_toctou_stg"
        _mkdir_secure(stg_dir)
        (stg_dir / "up.bin").write_bytes(b"ORIG_BYTES")

        srv, conf_path, _, inv_dir = _make_s41_server(
            tmp_path,
            shared_osk_pem,
            name="s41_toctou",
            inventory_mode="readonly",
            sftp_backend=backend,
            staging_dir=stg_dir,
            policy_overrides={"reload_min_interval_ms": 5000, "max_target_nodes": 10},
        )
        recorded: list[dict[str, Any]] = []
        _patch_leaf_ssh_s41(monkeypatch, recorded_nodes=recorded)

        async def _cb(_c, _p):
            return mcp_types.ElicitResult(action="accept", content={})

        async def _driver() -> None:
            async with Client(srv.server, elicitation_callback=_cb, mode="auto") as client:
                # 1. All 5 malformed input_responses shapes fail closed and burn token
                form_caps = mcp_types.ClientCapabilities(
                    elicitation=mcp_types.ElicitationCapability(
                        form=mcp_types.FormElicitationCapability()
                    )
                )
                bad_shapes: list[Any] = [
                    None,
                    {},
                    {"wrong_key": mcp_types.ElicitResult(action="accept", content={})},
                    "USE_ROOTS",
                    mcp_types.ElicitResult(action="accept", content=None),
                    mcp_types.ElicitResult(action="accept", content={"extra": "x"}),
                    mcp_types.ElicitResult(action="accept", content={"reason": 123}),
                    mcp_types.ElicitResult(action="accept", content={"reason": "x" * 501}),
                ]
                for idx, shape in enumerate(bad_shapes):
                    ctx1 = _make_modern_unit_ctx(
                        protocol_version="2026-07-28",
                        can_send_request=False,
                        sess_caps=form_caps,
                    )
                    ir = await srv._authorize_and_elicit_device_execution(
                        ctx=ctx1,
                        tool_name="run_commands",
                        nodes_filter="int1@int@dish",
                        commands=["configure terminal"],
                    )
                    key = next(iter(ir.input_requests))
                    if shape == "USE_ROOTS":
                        in_resp = {key: mcp_types.ListRootsResult(roots=[])}
                    elif isinstance(shape, mcp_types.ElicitResult):
                        in_resp = {key: shape}
                    else:
                        in_resp = shape
                    ctx2 = _make_modern_unit_ctx(
                        protocol_version="2026-07-28",
                        can_send_request=False,
                        sess_caps=form_caps,
                        request_state=ir.request_state,
                        input_responses=in_resp,
                    )
                    out = await srv._authorize_and_elicit_device_execution(
                        ctx=ctx2,
                        tool_name="run_commands",
                        nodes_filter="int1@int@dish",
                        commands=["configure terminal"],
                    )
                    assert out["status"] == "denied", f"shape {idx} did not fail closed: {out!r}"
                assert len(recorded) == 0

                # 2. Folder expansion TOCTOU (<50ms with reload_min_interval_ms=5000 -> tests bypass_throttle!)
                r1_rc = await client.session.call_tool(
                    "run_commands",
                    {"nodes_filter": "@int@dish", "commands": ["configure terminal"]},
                    allow_input_required=True,
                )
                pb_yaml = yaml.safe_dump(
                    {
                        "tasks": [
                            {
                                "name": "t1",
                                "action": "run",
                                "nodes": "@int@dish",
                                "commands": ["configure terminal"],
                                "output": "stdout",
                            }
                        ]
                    }
                )
                r1_pb = await client.session.call_tool(
                    "run_playbook",
                    {"playbook_yaml": pb_yaml},
                    allow_input_required=True,
                )
                # Also start an sftp_upload Round 1 then mutate staged file bytes
                r1_up = await client.session.call_tool(
                    "sftp_upload",
                    {
                        "node": "int1@int@dish",
                        "staging_relative_path": "up.bin",
                        "remote_path": "/tmp/t.bin",
                    },
                    allow_input_required=True,
                )
                assert isinstance(r1_rc, mcp_types.InputRequiredResult)
                assert isinstance(r1_pb, mcp_types.InputRequiredResult)
                assert isinstance(r1_up, mcp_types.InputRequiredResult)

                # Mutate config.yaml (add int2 to @int@dish) and staging bytes immediately
                _write_inv_s41(
                    inv_dir,
                    _dish_connections_s41(
                        shared_osk_pem,
                        extra_int_nodes={
                            "int2": {
                                "type": "connection",
                                "host": "10.2.0.2",
                                "port": 22,
                                "protocol": "ssh",
                                "user": "admin",
                                "tags": {"os": "cisco_ios"},
                            }
                        },
                    ),
                    shared_osk_pem,
                )
                (stg_dir / "up.bin").write_bytes(b"TAMPERED_LONGER_BYTES")

                k_rc = next(iter(r1_rc.input_requests))
                k_pb = next(iter(r1_pb.input_requests))
                k_up = next(iter(r1_up.input_requests))

                res_rc = _parse_tool_json(
                    await client.session.call_tool(
                        "run_commands",
                        {"nodes_filter": "@int@dish", "commands": ["configure terminal"]},
                        input_responses={k_rc: mcp_types.ElicitResult(action="accept", content={})},
                        request_state=r1_rc.request_state,
                        allow_input_required=True,
                    )
                )
                res_pb = _parse_tool_json(
                    await client.session.call_tool(
                        "run_playbook",
                        {"playbook_yaml": pb_yaml},
                        input_responses={k_pb: mcp_types.ElicitResult(action="accept", content={})},
                        request_state=r1_pb.request_state,
                        allow_input_required=True,
                    )
                )
                res_up = _parse_tool_json(
                    await client.session.call_tool(
                        "sftp_upload",
                        {
                            "node": "int1@int@dish",
                            "staging_relative_path": "up.bin",
                            "remote_path": "/tmp/t.bin",
                        },
                        input_responses={k_up: mcp_types.ElicitResult(action="accept", content={})},
                        request_state=r1_up.request_state,
                        allow_input_required=True,
                    )
                )
                assert res_rc["status"] == "denied", res_rc
                assert "resolved target set changed" in res_rc["error"], res_rc
                assert res_pb["status"] == "denied", res_pb
                assert "resolved target set changed" in res_pb["error"], res_pb
                assert res_up["status"] == "denied", res_up
                assert len(recorded) == 0, recorded
                assert backend.ops == [], backend.ops
                assert conf_path

        try:
            asyncio.run(_driver())
        finally:
            srv.close()

    def test_secret_non_leakage_redact_false_capacity_rollback_and_legacy_compat(
        self, tmp_path: Path, shared_osk_pem: bytes, monkeypatch
    ) -> None:
        from mcp.client.client import Client

        backend = _FakeSftpBackendS41()
        srv, _, audit_path, _ = _make_s41_server(
            tmp_path,
            shared_osk_pem,
            name="s41_secrets",
            inventory_mode="approval",
            approval_mode="hybrid",
            sftp_backend=backend,
            redact_secrets=False,
            policy_overrides={"max_pending_proposals": 100},
        )
        assert srv.output_config.redact_secrets is False
        recorded: list[dict[str, Any]] = []
        _patch_leaf_ssh_s41(monkeypatch, recorded_nodes=recorded, echo_command=False)

        secret = "IntSecret_7788"
        arg_secret = "ArgSecret_9988"

        async def _driver() -> None:
            async def _acc(_c, _p):
                return mcp_types.ElicitResult(action="accept", content={"reason": f"ok {secret}"})

            # 1. Secret non-leakage on redact_secrets=False across accept/decline/cancel/expired/replay
            async with Client(srv.server, elicitation_callback=_acc, mode="auto") as client:
                r1 = await client.session.call_tool(
                    "run_commands",
                    {"nodes_filter": "int1@int@dish", "commands": [f"echo {secret}"]},
                    allow_input_required=True,
                )
                assert isinstance(r1, mcp_types.InputRequiredResult)
                k1 = next(iter(r1.input_requests))
                assert secret not in r1.request_state
                assert secret not in r1.input_requests[k1].params.message
                assert secret not in repr(srv._pending_input_required)

                res_acc = _parse_tool_json(
                    await client.session.call_tool(
                        "run_commands",
                        {"nodes_filter": "int1@int@dish", "commands": [f"echo {secret}"]},
                        input_responses={k1: mcp_types.ElicitResult(action="accept", content={"reason": f"note {secret}"})},
                        request_state=r1.request_state,
                        allow_input_required=True,
                    )
                )
                assert res_acc["status"] == "success"
                assert secret not in json.dumps(res_acc)

                # Decline echoing node secret
                r1_dec = await client.session.call_tool(
                    "sftp_write_file",
                    {"node": "int1@int@dish", "path": "/tmp/s.txt", "content": f"data {secret}"},
                    allow_input_required=True,
                )
                assert isinstance(r1_dec, mcp_types.InputRequiredResult)
                kd = next(iter(r1_dec.input_requests))
                assert secret not in repr(srv._pending_input_required)
                res_dec = _parse_tool_json(
                    await client.session.call_tool(
                        "sftp_write_file",
                        {"node": "int1@int@dish", "path": "/tmp/s.txt", "content": f"data {secret}"},
                        input_responses={kd: mcp_types.ElicitResult(action="decline", content={"reason": f"bad {secret}"})},
                        request_state=r1_dec.request_state,
                        allow_input_required=True,
                    )
                )
                assert res_dec["status"] == "denied"
                assert secret not in json.dumps(res_dec)

                # Axis A add_node with plaintext arg_secret
                r1_add = await client.session.call_tool(
                    "add_node",
                    {
                        "unique_id": "secnode",
                        "host": "10.7.0.1",
                        "port": 22,
                        "protocol": "ssh",
                        "user": "ops",
                        "password": arg_secret,
                    },
                    allow_input_required=True,
                )
                assert isinstance(r1_add, mcp_types.InputRequiredResult)
                ka = next(iter(r1_add.input_requests))
                assert arg_secret not in r1_add.request_state
                assert arg_secret not in r1_add.input_requests[ka].params.message
                assert arg_secret not in repr(srv._pending_input_required)

            audit_txt = audit_path.read_text(encoding="utf-8")
            assert secret not in audit_txt
            assert arg_secret not in audit_txt

            # 2. Round 1 write-ahead audit OSError rolls back pending token
            srv._pending_input_required.clear()
            form_caps = mcp_types.ClientCapabilities(
                elicitation=mcp_types.ElicitationCapability(
                    form=mcp_types.FormElicitationCapability()
                )
            )
            u_ctx = _make_modern_unit_ctx(
                protocol_version="2026-07-28",
                can_send_request=False,
                sess_caps=form_caps,
            )
            with patch.object(srv, "_emit_audit", side_effect=OSError("disk full")):
                err_rb = await srv._authorize_and_elicit_device_execution(
                    ctx=u_ctx,
                    tool_name="run_commands",
                    nodes_filter="int1@int@dish",
                    commands=["configure terminal"],
                )
            assert err_rb["status"] == "error"
            assert len(srv._pending_input_required) == 0

            # 3. Capacity bound (64) -> 65th fails closed (elicitation_busy / cli-signed fallback), TTL recovery & close()
            for i in range(srv.MAX_PENDING_INPUT_REQUIRED_STATES):
                ir_f = await srv._authorize_and_elicit_device_execution(
                    ctx=u_ctx,
                    tool_name="run_commands",
                    nodes_filter="int1@int@dish",
                    commands=[f"configure terminal {i}"],
                )
                assert isinstance(ir_f, mcp_types.InputRequiredResult)
            busy_res = await srv._authorize_and_elicit_device_execution(
                ctx=u_ctx,
                tool_name="run_commands",
                nodes_filter="int1@int@dish",
                commands=["configure terminal overflow"],
            )
            assert busy_res["status"] == "denied"
            assert busy_res["elicitation_busy"] is True
            assert not srv._get_elicit_semaphore(u_ctx).locked()
            assert not srv._get_global_elicit_semaphore().locked()

            staged_fb = srv.update_node("r1", {"port": 5555})
            fb_res = await srv._maybe_resolve_hybrid_elicitation(
                ctx=u_ctx,
                tool_name="update_node",
                staged_response=staged_fb,
                target="r1",
            )
            assert fb_res["status"] == "approval_required"
            assert fb_res["committed"] is False

            # Monotonic expiry reclaims capacity deterministically
            now_m = mcp_server_mod.time.monotonic()
            with patch.object(mcp_server_mod.time, "monotonic", return_value=now_m + 100.0):
                ir_rec = await srv._authorize_and_elicit_device_execution(
                    ctx=u_ctx,
                    tool_name="run_commands",
                    nodes_filter="int1@int@dish",
                    commands=["configure terminal recovered"],
                )
                assert isinstance(ir_rec, mcp_types.InputRequiredResult)

            # 4. Backwards compatibility: legacy 2025-11-25 mode="legacy" still works E2E
            async def _leg_cb(_c, _p):
                return mcp_types.ElicitResult(action="accept", content={"reason": "legacy"})

            async with Client(srv.server, elicitation_callback=_leg_cb, mode="legacy") as leg_c:
                assert leg_c.protocol_version == "2025-11-25"
                r_leg_dev = _parse_tool_json(
                    await leg_c.call_tool(
                        "run_commands",
                        {"nodes_filter": "int1@int@dish", "commands": ["configure terminal"]},
                    )
                )
                r_leg_sftp = _parse_tool_json(
                    await leg_c.call_tool(
                        "sftp_mkdir",
                        {"node": "int1@int@dish", "path": "/tmp/legdir"},
                    )
                )
                r_leg_crud = _parse_tool_json(
                    await leg_c.call_tool("update_node", {"unique_id": "r1", "port": 2299})
                )
                assert r_leg_dev["status"] == "success"
                assert r_leg_sftp["status"] == "success"
                assert r_leg_crud["status"] == "success" and r_leg_crud["committed"] is True

        try:
            asyncio.run(_driver())
        finally:
            srv.close()
            assert len(srv._pending_input_required) == 0
            assert len(srv._consumed_input_required_nonces) == 0
