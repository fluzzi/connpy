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
