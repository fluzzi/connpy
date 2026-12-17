"""SPEC-30 TDD & counterexample suite: scriptable `conn sftp` CLI & `connpy-mcp` SFTP tools."""

from __future__ import annotations

import contextlib
import datetime
import hashlib
import io
import json
import os
import posixpath
import stat
import uuid
from contextlib import redirect_stdout
from pathlib import Path
from types import SimpleNamespace
from typing import Any
from unittest.mock import MagicMock, patch

import grpc
import pytest
import yaml
from Crypto.PublicKey import RSA

import connpy.cli.sftp_handler as sftp_handler_mod
from connpy.cli.ai_handler import (
    _CANONICAL_BOOL_POLICY_FLAGS,
    _CANONICAL_VALUE_POLICY_FLAGS,
    AIHandler,
    _parse_serve_cli_args,
)
from connpy.cli.sftp_handler import classify_sftp_cli_error, parse_octal_mode
from connpy.configfile import configfile
from connpy.connapp import connapp
from connpy.grpc_layer import connpy_pb2_grpc
from connpy.grpc_layer.server import SftpServicer
from connpy.grpc_layer.stubs import SftpStub
from connpy.mcp_core import (
    SFTP_CAPABLE_PROTOCOLS,
    SFTP_MCP_TOOL_TIERS,
    CommandTier,
    PolicyConfig,
    SftpStagingSandbox,
)
from connpy.mcp_core.sftp_staging import (
    StagingDisabledError,
    StagingPathError,
    StagingSymlinkEscapeError,
)
from connpy.mcp_server import ConnpyMCPServer
from connpy.services.exceptions import (
    InvalidConfigurationError,
    KeybagLockedError,
    NodeNotFoundError,
)
from connpy.services.provider import ServiceProvider
from connpy.services.sftp_service import (
    SFTP_CHUNK_SIZE,
    SFTP_COLLISION_CREATE_COPY,
    SFTP_COLLISION_FAIL_IF_EXISTS,
    SFTP_COLLISION_OVERWRITE,
    SftpAlreadyExistsError,
    SftpCancelledError,
    SftpDeadlineExceededError,
    SftpFailedPreconditionError,
    SftpInvalidArgumentError,
    SftpNotFoundError,
    SftpPermissionDeniedError,
    SftpPolicyConfig,
    SftpResourceExhaustedError,
    SftpTransportError,
)

_UTC = datetime.timezone.utc  # noqa: UP017
_SHARED_RSA_PEM: bytes = RSA.generate(2048).export_key()


# ---------------------------------------------------------------------------
# In-Memory SFTP Backend + Real gRPC SftpServicer / SftpStub Test Harness
# ---------------------------------------------------------------------------


class _FakeRemoteSftpBackend:
    """Deterministic in-memory SFTP filesystem honoring frozen SPEC-29 SftpService semantics."""

    def __init__(self, *, home_dir: str = "/home/netops", max_file_size_bytes: int = 8 * 1024 * 1024) -> None:
        self.home_dir = home_dir
        self.policy = SftpPolicyConfig(max_file_size_bytes=max_file_size_bytes)
        self.dirs: set[str] = {"/", "/home", home_dir, "/tmp"}
        self.files: dict[str, bytes] = {}
        self.modes: dict[str, int] = {
            "/": 0o755,
            "/home": 0o755,
            home_dir: 0o700,
            "/tmp": 0o1777,
        }
        self.symlinks: dict[str, str] = {}
        self.fail_download_after_first_chunk: BaseException | None = None
        self.download_calls: list[tuple[str, str]] = []
        self.upload_calls: list[tuple[str, str, int, int]] = []

    def _resolve(self, raw_path: str, *, follow_last: bool = True) -> str:
        p = str(raw_path or "")
        if not p or p == "~":
            base = self.home_dir
        elif p.startswith("~/"):
            base = posixpath.join(self.home_dir, p[2:])
        elif p.startswith("/"):
            base = p
        else:
            base = posixpath.join(self.home_dir, p)
        norm = posixpath.normpath(base)
        if follow_last and norm in self.symlinks:
            return posixpath.normpath(posixpath.join(posixpath.dirname(norm), self.symlinks[norm]))
        return norm

    def _entry(self, path: str, *, name: str | None = None) -> dict:
        nm = name if name is not None else (posixpath.basename(path) or "/")
        is_sym = path in self.symlinks
        is_dir = (path in self.dirs) and not is_sym
        size = len(self.files.get(path, b"")) if not is_dir else 0
        default_mode = 0o755 if is_dir else 0o644
        return {
            "name": nm,
            "path": path,
            "size": size,
            "mode": self.modes.get(path, default_mode),
            "uid": 1000,
            "gid": 1000,
            "mtime": 1700000000,
            "is_dir": is_dir,
            "is_symlink": is_sym,
        }

    def list_dir(
        self,
        _node_id: str,
        path: str = "",
        *,
        include_hidden: bool = False,
        cancel_check: Any = None,
    ) -> dict:
        del cancel_check
        canon = self._resolve(path, follow_last=True)
        if canon not in self.dirs:
            if canon in self.files:
                raise SftpFailedPreconditionError(f"Not a directory: {canon}")
            raise SftpNotFoundError(f"No such directory: {canon}")
        prefix = "/" if canon == "/" else canon + "/"
        entries = []
        seen: set[str] = set()
        for cand in sorted(self.dirs | set(self.files) | set(self.symlinks)):
            if cand == canon or not cand.startswith(prefix):
                continue
            rest = cand[len(prefix) :]
            if "/" in rest or not rest or rest in seen:
                continue
            if not include_hidden and rest.startswith("."):
                continue
            seen.add(rest)
            entries.append(self._entry(cand, name=rest))
        return {"canonical_path": canon, "entries": entries}

    def stat(
        self,
        _node_id: str,
        path: str = "",
        *,
        follow_symlinks: bool = True,
        cancel_check: Any = None,
    ) -> dict:
        del cancel_check
        canon = self._resolve(path, follow_last=follow_symlinks)
        if canon not in self.dirs and canon not in self.files and canon not in self.symlinks:
            raise SftpNotFoundError(f"No such path: {canon}")
        return {"canonical_path": canon, "entry": self._entry(canon)}

    def mkdir(
        self,
        _node_id: str,
        path: str,
        *,
        parents: bool = False,
        mode: int = 0,
        cancel_check: Any = None,
    ) -> dict:
        del cancel_check
        canon = self._resolve(path, follow_last=False)
        if canon in self.dirs or canon in self.files:
            raise SftpAlreadyExistsError(f"Path already exists: {canon}")
        parent = posixpath.dirname(canon)
        if parents:
            cur = ""
            for seg in [s for s in canon.split("/") if s]:
                cur = cur + "/" + seg
                if cur in self.files:
                    raise SftpFailedPreconditionError(f"Parent is a file: {cur}")
                if cur not in self.dirs:
                    self.dirs.add(cur)
                    self.modes[cur] = mode if (cur == canon and mode) else 0o755
        else:
            if parent not in self.dirs:
                raise SftpNotFoundError(f"Parent directory missing: {parent}")
            self.dirs.add(canon)
            self.modes[canon] = mode if mode else 0o755
        return {"canonical_path": canon}

    def remove(
        self,
        _node_id: str,
        path: str,
        *,
        recursive: bool = False,
        cancel_check: Any = None,
    ) -> dict:
        del cancel_check
        canon = self._resolve(path, follow_last=False)
        if canon == "/":
            raise SftpInvalidArgumentError("Refusing to remove root")
        if canon in self.symlinks:
            del self.symlinks[canon]
            return {"removed_path": canon, "removed_count": 1}
        if canon in self.files:
            del self.files[canon]
            self.modes.pop(canon, None)
            return {"removed_path": canon, "removed_count": 1}
        if canon in self.dirs:
            prefix = canon + "/"
            children = [
                p for p in (set(self.files) | self.dirs | set(self.symlinks)) if p.startswith(prefix)
            ]
            if children and not recursive:
                raise SftpFailedPreconditionError(f"Directory not empty: {canon}")
            for child in list(children):
                self.files.pop(child, None)
                self.symlinks.pop(child, None)
                self.dirs.discard(child)
                self.modes.pop(child, None)
            self.dirs.discard(canon)
            self.modes.pop(canon, None)
            return {"removed_path": canon, "removed_count": 1 + len(children)}
        raise SftpNotFoundError(f"No such path: {canon}")

    def rename(
        self,
        _node_id: str,
        old_path: str,
        new_path: str,
        *,
        overwrite: bool = False,
        cancel_check: Any = None,
    ) -> dict:
        del cancel_check
        c_old = self._resolve(old_path, follow_last=False)
        c_new = self._resolve(new_path, follow_last=False)
        if c_old not in self.files and c_old not in self.dirs and c_old not in self.symlinks:
            raise SftpNotFoundError(f"Source does not exist: {c_old}")
        dest_exists = c_new in self.files or c_new in self.dirs or c_new in self.symlinks
        if dest_exists and not overwrite:
            raise SftpAlreadyExistsError(f"Destination exists: {c_new}")
        parent = posixpath.dirname(c_new)
        if parent not in self.dirs:
            raise SftpNotFoundError(f"Destination parent missing: {parent}")
        if c_old in self.files:
            self.files[c_new] = self.files.pop(c_old)
            self.modes[c_new] = self.modes.pop(c_old, 0o644)
        elif c_old in self.symlinks:
            self.symlinks[c_new] = self.symlinks.pop(c_old)
        else:
            self.dirs.discard(c_old)
            self.dirs.add(c_new)
        return {"final_path": c_new, "overwritten": bool(dest_exists)}

    def download(self, node_id: str, path: str, *, cancel_check: Any = None):
        del cancel_check
        self.download_calls.append((node_id, path))
        canon = self._resolve(path, follow_last=True)
        if canon not in self.files:
            if canon in self.dirs:
                raise SftpFailedPreconditionError(f"Cannot download directory: {canon}")
            raise SftpNotFoundError(f"Remote file not found: {canon}")
        payload = self.files[canon]
        entry = self._entry(canon)
        entry["size"] = len(payload)
        if len(payload) == 0:
            yield {"metadata": entry, "data": b"", "offset": 0, "eof": True}
            return
        yield {"metadata": entry, "data": b"", "offset": 0, "eof": False}
        if self.fail_download_after_first_chunk is not None:
            half = min(len(payload), 16)
            yield {"metadata": None, "data": payload[:half], "offset": 0, "eof": False}
            raise self.fail_download_after_first_chunk
        offset = 0
        while offset < len(payload):
            chunk = payload[offset : offset + SFTP_CHUNK_SIZE]
            yield {"metadata": None, "data": chunk, "offset": offset, "eof": False}
            offset += len(chunk)
        yield {"metadata": None, "data": b"", "offset": offset, "eof": True}

    def upload(
        self,
        node_id: str,
        remote_path: str,
        data_iter,
        *,
        collision_mode: int = SFTP_COLLISION_FAIL_IF_EXISTS,
        expected_size: int | None = None,
        mode: int = 0,
        cancel_check: Any = None,
    ) -> dict:
        del cancel_check
        canon = self._resolve(remote_path, follow_last=False)
        parent = posixpath.dirname(canon)
        if parent not in self.dirs:
            raise SftpNotFoundError(f"Upload parent missing: {parent}")
        exists = canon in self.files or canon in self.dirs
        final_path = canon
        if collision_mode == SFTP_COLLISION_FAIL_IF_EXISTS and exists:
            raise SftpAlreadyExistsError(f"Remote file already exists: {canon}")
        if collision_mode == SFTP_COLLISION_OVERWRITE and canon in self.dirs:
            raise SftpFailedPreconditionError("Cannot overwrite directory")
        if collision_mode == SFTP_COLLISION_CREATE_COPY and exists:
            stem, ext = posixpath.splitext(posixpath.basename(canon))
            idx = 1
            while True:
                cand = posixpath.join(parent, f"{stem}_{idx}{ext}")
                if cand not in self.files and cand not in self.dirs:
                    final_path = cand
                    break
                idx += 1

        buf = bytearray()
        if isinstance(data_iter, (bytes, bytearray, memoryview)):
            buf.extend(data_iter)
        else:
            for ch in data_iter:
                if ch:
                    buf.extend(ch)
        if expected_size is not None and len(buf) != expected_size:
            raise SftpInvalidArgumentError(
                f"Upload byte count mismatch: expected {expected_size}, got {len(buf)}"
            )
        if len(buf) > self.policy.max_file_size_bytes:
            raise SftpResourceExhaustedError("Upload exceeds max_file_size_bytes")

        overwritten = final_path in self.files
        self.files[final_path] = bytes(buf)
        if mode:
            self.modes[final_path] = mode
        elif final_path not in self.modes:
            self.modes[final_path] = 0o644
        self.upload_calls.append((node_id, final_path, len(buf), mode))
        return {
            "final_path": final_path,
            "bytes_written": len(buf),
            "overwritten": overwritten,
        }

    def search(
        self,
        _node_id: str,
        root_path: str = "",
        query: str = "",
        *,
        max_depth: int = 4,
        max_results: int = 200,
        timeout_seconds: int = 15,
        include_hidden: bool = False,
        cancel_check: Any = None,
    ) -> dict:
        del timeout_seconds, cancel_check
        canon_root = self._resolve(root_path, follow_last=True)
        if canon_root not in self.dirs:
            raise SftpNotFoundError(f"Search root missing: {canon_root}")
        prefix = "/" if canon_root == "/" else canon_root + "/"
        q_low = query.lower()
        matches = []
        truncated = False
        for cand in sorted(self.dirs | set(self.files) | set(self.symlinks)):
            if not cand.startswith(prefix):
                continue
            rel = cand[len(prefix) :]
            segs = [s for s in rel.split("/") if s]
            if not segs or len(segs) > max_depth:
                continue
            if not include_hidden and any(s.startswith(".") for s in segs):
                continue
            if q_low in posixpath.basename(cand).lower():
                if len(matches) >= max_results:
                    truncated = True
                    break
                matches.append(self._entry(cand))
        return {
            "canonical_root": canon_root,
            "entries": matches,
            "truncated": truncated,
            "directories_scanned": 1,
        }


def _normalize_connections_yaml(nodes_spec: dict[str, dict]) -> dict[str, dict]:
    """Convert flat `node@folder` or untyped node dicts into valid configfile YAML structure."""
    out: dict[str, dict] = {}

    def _conn_entry(raw: dict) -> dict:
        entry = dict(raw)
        entry.setdefault("type", "connection")
        return entry

    def _normalize_folder(raw_folder: dict) -> dict:
        fld: dict[str, Any] = {"type": raw_folder.get("type", "folder")}
        for k, v in raw_folder.items():
            if k == "type" or not isinstance(v, dict):
                continue
            if v.get("type") in ("folder", "subfolder"):
                fld[k] = _normalize_folder(v)
            else:
                fld[k] = _conn_entry(v)
        return fld

    for key, val in nodes_spec.items():
        if not isinstance(val, dict):
            continue
        if val.get("type") in ("folder", "subfolder"):
            existing = out.get(key)
            normalized = _normalize_folder(val)
            if isinstance(existing, dict):
                existing.update(normalized)
            else:
                out[key] = normalized
        elif "@" in key:
            parts = key.split("@")
            if len(parts) == 2:
                nid, folder = parts
                fld = out.setdefault(folder, {"type": "folder"})
                fld[nid] = _conn_entry(val)
            elif len(parts) == 3:
                nid, sub, folder = parts
                fld = out.setdefault(folder, {"type": "folder"})
                sub_d = fld.setdefault(sub, {"type": "subfolder"})
                sub_d[nid] = _conn_entry(val)
            else:
                out[key] = _conn_entry(val)
        else:
            out[key] = _conn_entry(val)
    return out


def _make_config(
    tmp_path: Path,
    nodes_spec: dict[str, dict],
    *,
    config_extra: dict[str, Any] | None = None,
) -> tuple[configfile, bytes]:
    cfg_dir = tmp_path / f"cfg_{uuid.uuid4().hex[:8]}"
    cfg_dir.mkdir(parents=True, mode=0o700)
    pem = _SHARED_RSA_PEM
    key_path = cfg_dir / ".osk"
    key_path.write_bytes(pem)
    os.chmod(key_path, 0o600)
    doc = {
        "config": {
            "defaultdir": str(cfg_dir),
            "key": str(key_path),
            "context": "all",
            "case": False,
            "fzf": False,
        },
        "contexts": {"all": [".*"]},
        "connections": _normalize_connections_yaml(nodes_spec),
        "profiles": {},
    }
    if config_extra:
        doc["config"].update(config_extra)
    cfg_file = cfg_dir / "config.yaml"
    cfg_file.write_text(yaml.safe_dump(doc, sort_keys=False), encoding="utf-8")
    os.chmod(cfg_file, 0o600)
    cfg = configfile(conf=str(cfg_file), key=str(key_path))
    return cfg, pem


@contextlib.contextmanager
def _start_grpc_sftp_stub(backend: _FakeRemoteSftpBackend):
    """Spin up a real loopback gRPC SftpServicer + SftpStub backed by FakeRemoteSftpBackend."""
    from concurrent import futures

    servicer = SftpServicer.__new__(SftpServicer)
    servicer._resolve_service = lambda _ctx: backend  # type: ignore[method-assign]
    executor = futures.ThreadPoolExecutor(max_workers=4, thread_name_prefix="spec30-sftp-grpc")
    srv = grpc.server(executor)
    connpy_pb2_grpc.add_SftpServiceServicer_to_server(servicer, srv)
    port = srv.add_insecure_port("127.0.0.1:0")
    srv.start()
    ch = grpc.insecure_channel(f"127.0.0.1:{port}", options=[("grpc.enable_http_proxy", 0)])
    stub = SftpStub(ch, remote_host=f"127.0.0.1:{port}")
    try:
        yield stub
    finally:
        ch.close()
        stopped = srv.stop(grace=0).wait(timeout=2.0)
        executor.shutdown(wait=bool(stopped), cancel_futures=True)
        assert stopped, "gRPC test server did not stop cleanly within 2.0s"


def _run_cli_sftp(app_obj: connapp, argv: list[str]) -> tuple[int, str, str]:
    from contextlib import redirect_stderr

    parser, _ = app_obj.get_parser()
    ns = parser.parse_args(argv)
    out_buf = io.StringIO()
    err_buf = io.StringIO()
    exit_code = 0
    with redirect_stdout(out_buf), redirect_stderr(err_buf):
        try:
            ns.func(ns)
        except SystemExit as exc:
            exit_code = int(exc.code) if isinstance(exc.code, int) else 1
    return exit_code, out_buf.getvalue(), err_buf.getvalue()


def _fake_elicit_ctx(*, action: str = "accept", reason: str = "approved", user: str | None = None):
    seen_messages: list[str] = []

    async def _elicit(message: str, schema=None):
        del schema
        seen_messages.append(message)
        return SimpleNamespace(action=action, data={"reason": reason})

    req = (
        SimpleNamespace(user=SimpleNamespace(username=user, is_authenticated=True), state=SimpleNamespace())
        if user is not None
        else None
    )
    caps = SimpleNamespace(elicitation=SimpleNamespace(form=True))
    sess = SimpleNamespace(client_params=SimpleNamespace(capabilities=caps))
    ctx = SimpleNamespace(
        elicit=_elicit,
        session=sess,
        client_id="client-1",
        request_context=SimpleNamespace(request=req),
        seen_messages=seen_messages,
    )
    return ctx


# ---------------------------------------------------------------------------
# 1. Backward-Compatibility, Completion, Compatibility Floor & Schemas
# ---------------------------------------------------------------------------


def test_backward_compat_interactive_sftp_and_no_datetime_utc(tmp_path):
    cfg, _ = _make_config(tmp_path, {"r1": {"host": "10.0.0.1", "protocol": "ssh", "user": "ops"}})
    app = connapp(cfg)
    parser, _ = app.get_parser()

    ns_dash_t = parser.parse_args(["node", "-t", "r1"])
    assert ns_dash_t.sftp is True and ns_dash_t.data == "r1"

    ns_long_sftp = parser.parse_args(["node", "--sftp", "r1"])
    assert ns_long_sftp.sftp is True and ns_long_sftp.data == "r1"

    root = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
    spec30_files = [
        "connpy/cli/sftp_handler.py",
        "connpy/connapp.py",
        "connpy/cli/help_text.py",
        "connpy/completion.py",
        "connpy/mcp_core/sftp_staging.py",
        "connpy/mcp_core/policy.py",
        "connpy/mcp_core/__init__.py",
        "connpy/cli/ai_handler.py",
        "connpy/mcp_server.py",
        "connpy/tests/test_completion.py",
        "connpy/tests/test_mcp_profile_b_findings_spec10.py",
        "connpy/tests/test_mcp_elicitation_hybrid_spec11.py",
        "connpy/tests/test_spec30_cli_sftp_and_mcp_tools.py",
    ]
    for rel in spec30_files:
        content = (Path(root) / rel).read_text(encoding="utf-8")
        assert "_UTC = datetime.timezone.utc" in content, f"Missing _UTC in {rel}"
        assert "datetime." + "UTC" not in content, f"Forbidden Python 3.11 UTC in {rel}"


@pytest.mark.asyncio
async def test_mcp_sftp_schemas_hide_ctx_and_inputs(tmp_path):
    cfg, _ = _make_config(tmp_path, {"r1": {"host": "10.0.0.1", "protocol": "ssh", "user": "ops"}})
    srv = ConnpyMCPServer(config=cfg, policy={"device_mode": "readonly"})
    try:
        tools = await srv.server.list_tools()
        by_name = {t.name: t for t in tools}
        tools_map = srv.server._tool_manager._tools
        assert set(SFTP_MCP_TOOL_TIERS) <= set(by_name)
        assert set(SFTP_MCP_TOOL_TIERS) <= set(tools_map)
        for name in SFTP_MCP_TOOL_TIERS:
            t = by_name[name]
            schema = t.model_dump(by_alias=True)["inputSchema"]
            assert "ctx" not in schema.get("properties", {})
            assert "ctx" not in schema.get("required", [])
            assert (
                tools_map[name].fn_metadata.arg_model.model_config.get("hide_input_in_errors")
                is True
            )

        # Second server reuses cached Tool templates without leaking first server's bound methods
        other_dir = tmp_path / "other_inv"
        other_dir.mkdir(exist_ok=True)
        cfg2, _ = _make_config(other_dir, {"other_node": {"host": "10.0.0.99", "protocol": "ssh"}})
        srv2 = ConnpyMCPServer(config=cfg2, policy={"device_mode": "readonly"})
        try:
            res_nodes = await srv2.call_tool("list_nodes", {})
            text_nodes = res_nodes.content[0].text if res_nodes.content else ""
            assert "other_node" in text_nodes
            for first_nid in srv.list_nodes():
                assert first_nid not in text_nodes
            res_dl = await srv2.call_tool(
                "sftp_download", {"node": "other_node", "remote_path": "a.bin"}
            )
            text_dl = res_dl.content[0].text if res_dl.content else ""
            assert "staging" in text_dl.lower() and "not found" not in text_dl.lower()
        finally:
            srv2.close()
    finally:
        srv.close()
        assert not srv._sftp_pool_finalizer.alive


# ---------------------------------------------------------------------------
# 2. Scriptable `conn sftp` CLI (Local + gRPC), Boundary & Rollback Counterexamples
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("transport_mode", ["local", "remote_grpc"])
def test_cli_sftp_all_subcommands_end_to_end_local_and_grpc(tmp_path, monkeypatch, transport_mode):
    cfg, _ = _make_config(
        tmp_path,
        {
            "office": {
                "type": "folder",
                "r1": {"host": "10.0.0.1", "protocol": "ssh", "user": "ops"},
            }
        },
    )
    backend = _FakeRemoteSftpBackend()
    backend.files["/home/netops/zero.bin"] = b""
    big_payload = (b"CHUNK_EDGE_" * 7000)[: (SFTP_CHUNK_SIZE + 1234)]
    backend.files["/home/netops/big.bin"] = big_payload

    local_src = tmp_path / "upload_src.bin"
    local_src.write_bytes(big_payload)
    zero_src = tmp_path / "zero_src.bin"
    zero_src.write_bytes(b"")
    dl_dir = tmp_path / "downloads"
    dl_dir.mkdir()
    monkeypatch.chdir(tmp_path)

    with (
        _start_grpc_sftp_stub(backend)
        if transport_mode == "remote_grpc"
        else contextlib.nullcontext(backend)
    ) as active_backend:
        app = connapp(cfg)
        app.services.mode = "remote" if transport_mode == "remote_grpc" else "local"
        app.services._sftp = active_backend

        # mkdir --parents --mode 0750
        code, out, err = _run_cli_sftp(app, ["sftp", "mkdir", "r1", "sub/dir", "--parents", "--mode", "0750", "--json"])
        assert code == 0 and err == ""
        assert json.loads(out)["mode"] == 0o750

        # put >64 KiB + collision create-copy + 0-byte put
        code, out, _ = _run_cli_sftp(
            app, ["sftp", "put", "r1", str(local_src), "sub/dir/app.bin", "--mode", "0640", "--json"]
        )
        assert code == 0
        j = json.loads(out)
        assert j["bytes_written"] == len(big_payload)
        assert j["sha256"] == hashlib.sha256(big_payload).hexdigest()
        assert backend.modes["/home/netops/sub/dir/app.bin"] == 0o640

        code, out, _ = _run_cli_sftp(
            app, ["sftp", "put", "r1", str(local_src), "sub/dir/app.bin", "--create-copy", "--json"]
        )
        assert code == 0
        assert json.loads(out)["final_path"] == "/home/netops/sub/dir/app_1.bin"

        code, out, _ = _run_cli_sftp(
            app, ["sftp", "put", "r1", str(zero_src), "sub/dir/empty.bin", "--json"]
        )
        assert code == 0 and json.loads(out)["bytes_written"] == 0
        assert backend.files["/home/netops/sub/dir/empty.bin"] == b""

        # ls + stat + find
        code, out, _ = _run_cli_sftp(app, ["sftp", "ls", "r1", "sub/dir", "--json"])
        assert code == 0 and json.loads(out)["count"] == 3

        code, out, _ = _run_cli_sftp(app, ["sftp", "stat", "r1", "sub/dir/app.bin", "--json"])
        assert code == 0 and json.loads(out)["entry"]["size"] == len(big_payload)

        code, out, _ = _run_cli_sftp(
            app,
            ["sftp", "find", "r1", "sub", "app", "--max-depth", "4", "--max-results", "10", "--timeout", "5", "--json"],
        )
        assert code == 0 and json.loads(out)["count"] == 2

        # get into existing directory (0-byte + multi-chunk)
        code, out, _ = _run_cli_sftp(app, ["sftp", "get", "r1", "sub/dir/app.bin", str(dl_dir), "--json"])
        assert code == 0
        assert (dl_dir / "app.bin").read_bytes() == big_payload
        assert json.loads(out)["sha256"] == hashlib.sha256(big_payload).hexdigest()

        code, out, _ = _run_cli_sftp(app, ["sftp", "get", "r1", "zero.bin", str(dl_dir) + "/", "--json"])
        assert code == 0 and (dl_dir / "zero.bin").read_bytes() == b""

        # mv + rm
        code, out, _ = _run_cli_sftp(
            app, ["sftp", "mv", "r1", "sub/dir/app_1.bin", "sub/dir/app_moved.bin", "--json"]
        )
        assert code == 0 and "/home/netops/sub/dir/app_moved.bin" in backend.files

        code, out, _ = _run_cli_sftp(app, ["sftp", "rm", "r1", "sub", "--recursive", "--json"])
        assert code == 0 and json.loads(out)["removed_count"] >= 4


def test_cli_sftp_mode_zero_sentinel_bounds_and_ambiguous_node_fail_closed(tmp_path):
    cfg, _ = _make_config(
        tmp_path,
        {
            "lab": {"type": "folder", "edge": {"host": "10.0.0.1", "protocol": "ssh"}},
            "prod": {"type": "folder", "edge": {"host": "10.0.0.2", "protocol": "ssh"}},
        },
    )
    app = connapp(cfg)
    backend = _FakeRemoteSftpBackend()
    app.services.mode = "local"
    app.services._sftp = backend

    # Zero sentinel rejection in parse_octal_mode + CLI
    for bad_mode in ("0", "000", "0000", "0o000", "4755", "0999", "-1"):
        with pytest.raises(SftpInvalidArgumentError):
            parse_octal_mode(bad_mode)

    local_f = tmp_path / "f.txt"
    local_f.write_text("hi", encoding="utf-8")
    for cmd in (
        ["sftp", "put", "edge@lab", str(local_f), "out.txt", "--mode", "0000", "--json"],
        ["sftp", "mkdir", "edge@lab", "d1", "--mode", "0", "--json"],
        ["sftp", "find", "edge@lab", "q", "--timeout", "1.5", "--json"],
        ["sftp", "find", "edge@lab", "q", "--max-results", "501", "--json"],
        ["sftp", "find", "edge@lab", "a/b", "--json"],
        ["sftp", "ls", "edge", "--json"],  # Ambiguous short node -> exit 2 without fzf/Prompt
    ):
        code, out, err = _run_cli_sftp(app, cmd)
        assert code == 2
        assert "\x1b[" not in out
        assert json.loads(out)["exit_code"] == 2
        assert err.strip()


@pytest.mark.parametrize("transport_mode", ["local", "remote_grpc"])
def test_cli_sftp_get_interrupted_rollback_and_put_boundary_growth_abort(tmp_path, transport_mode):
    cfg, _ = _make_config(tmp_path, {"r1": {"host": "10.0.0.1", "protocol": "ssh"}})
    backend = _FakeRemoteSftpBackend()
    backend.files["/home/netops/fragile.bin"] = b"REMOTE_NEW_BYTES" * 100
    dest = tmp_path / "dest.bin"
    dest.write_bytes(b"ORIGINAL_BYTES")

    with (
        _start_grpc_sftp_stub(backend)
        if transport_mode == "remote_grpc"
        else contextlib.nullcontext(backend)
    ) as active_backend:
        app = connapp(cfg)
        app.services.mode = "remote" if transport_mode == "remote_grpc" else "local"
        app.services._sftp = active_backend

        # Counterexample 1: interrupted download leaves ORIGINAL_BYTES untouched and cleans temp files
        backend.fail_download_after_first_chunk = SftpTransportError("link dropped mid-stream")
        code, out, err = _run_cli_sftp(
            app, ["sftp", "get", "r1", "fragile.bin", str(dest), "--overwrite", "--json"]
        )
        assert code == 9 and err.strip()
        assert json.loads(out)["error_code"] == "TRANSPORT_ERROR"
        assert dest.read_bytes() == b"ORIGINAL_BYTES"
        assert [p.name for p in tmp_path.iterdir() if ".connpy-dl-" in p.name] == []
        backend.fail_download_after_first_chunk = None

        # Counterexample 2: exact 64 KiB boundary growth detected mid-read before commit
        grow_64k = tmp_path / "grow_64k.bin"
        grow_64k.write_bytes(b"A" * SFTP_CHUNK_SIZE)
        orig_read = sftp_handler_mod._read_fd_chunk
        calls = 0

        def _grow_after_first_chunk(fd_arg: int, n: int) -> bytes:
            nonlocal calls
            data = orig_read(fd_arg, n)
            if len(data) == SFTP_CHUNK_SIZE and calls == 0:
                calls += 1
                grow_64k.write_bytes(b"A" * (SFTP_CHUNK_SIZE + 512))
            return data

        with patch("connpy.cli.sftp_handler._read_fd_chunk", side_effect=_grow_after_first_chunk):
            code, out, _ = _run_cli_sftp(
                app, ["sftp", "put", "r1", str(grow_64k), "never_committed.bin", "--json"]
            )
        assert code == 6
        assert json.loads(out)["error_code"] == "FAILED_PRECONDITION"
        assert "/home/netops/never_committed.bin" not in backend.files


def test_cli_sftp_exit_code_matrix_and_connapp_teardown(tmp_path):
    for exc, exp_code in (
        (SftpInvalidArgumentError("x"), 2),
        (SftpNotFoundError("x"), 3),
        (NodeNotFoundError("x"), 3),
        (SftpPermissionDeniedError("x"), 4),
        (SftpAlreadyExistsError("x"), 5),
        (SftpFailedPreconditionError("x"), 6),
        (KeybagLockedError("x"), 6),
        (SftpResourceExhaustedError("x"), 7),
        (SftpDeadlineExceededError("x"), 8),
        (SftpTransportError("x"), 9),
        (SftpCancelledError("x"), 130),
        (RuntimeError("x"), 1),
    ):
        assert classify_sftp_cli_error(exc)[0] == exp_code

    for code_name, exp_code in (
        ("INVALID_ARGUMENT", 2),
        ("NOT_FOUND", 3),
        ("PERMISSION_DENIED", 4),
        ("UNAUTHENTICATED", 4),
        ("ALREADY_EXISTS", 5),
        ("FAILED_PRECONDITION", 6),
        ("RESOURCE_EXHAUSTED", 7),
        ("DEADLINE_EXCEEDED", 8),
        ("UNAVAILABLE", 9),
        ("CANCELLED", 130),
    ):
        err = RuntimeError("rpc")
        err.grpc_code = SimpleNamespace(name=code_name)  # type: ignore[attr-defined]
        assert classify_sftp_cli_error(err)[0] == exp_code

    # Verify connapp.start() finally closes loaded non-mock services._sftp cleanly
    class _FakeClosableSftp:
        def __init__(self) -> None:
            self.closed = 0

        def close(self) -> None:
            self.closed += 1

    cfg, _ = _make_config(tmp_path, {"r1": {"host": "10.0.0.1", "protocol": "ssh"}})
    app = connapp(cfg)
    fake_sftp = _FakeClosableSftp()
    app.services._sftp = fake_sftp
    with contextlib.suppress(SystemExit):
        app.start(["--version"])
    assert fake_sftp.closed == 1


def test_cli_sftp_quiet_suppresses_progress_and_stdout(tmp_path):
    cfg, _ = _make_config(tmp_path, {"r1": {"host": "10.0.0.1", "protocol": "ssh"}})
    backend = _FakeRemoteSftpBackend()
    backend.files["/home/netops/q.bin"] = b"QUIET_DATA"
    app = connapp(cfg)
    app.services.mode = "local"
    app.services._sftp = backend
    dest = tmp_path / "q.bin"
    code, out, err = _run_cli_sftp(app, ["sftp", "get", "r1", "q.bin", str(dest), "--quiet"])
    assert code == 0 and out == "" and err == "" and dest.read_bytes() == b"QUIET_DATA"


# ---------------------------------------------------------------------------
# 3. MCP Axis B Matrix, `protocol: sftp`, Oracle-Free Redaction & Cache Guards
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_mcp_sftp_axis_b_tiers_transversal_guards_and_protocol_sftp(tmp_path):
    cfg, _ = _make_config(
        tmp_path,
        {
            "ssh_node@ops": {"host": "10.0.1.1", "protocol": "ssh", "user": "u1"},
            "sftp_node@ops": {"host": "10.0.1.2", "protocol": "sftp", "user": "u1"},
            "telnet_node@ops": {"host": "10.0.1.3", "protocol": "telnet", "user": "u1"},
            "k8s_node@ops": {"host": "10.0.1.6", "protocol": "kubectl", "user": "u1"},
            "prod_db@prod": {"host": "10.0.2.1", "protocol": "ssh", "user": "u1"},
            "bastion@ops": {"host": "10.0.1.99", "protocol": "ssh", "user": "u1"},
            "behind@ops": {"host": "10.0.1.4", "protocol": "ssh", "user": "u1", "jumphost": "bastion@ops"},
            "k8s_jump@ops": {"host": "10.0.1.5", "protocol": "ssh", "user": "u1", "jumphost": "k8s_node@ops"},
        },
    )
    backend = _FakeRemoteSftpBackend()
    backend.files["/home/netops/hello.txt"] = b"hello world\n"
    provider = ServiceProvider(cfg)
    provider._sftp = backend

    # Default readonly: L0 allowed (including protocol:sftp), L1/L2 denied, telnet denied, bastion denied, deny_target denied
    srv_ro = ConnpyMCPServer(
        config=cfg,
        services=provider,
        policy={"device_mode": "readonly", "deny_target_patterns": ("^prod_db",)},
    )
    try:
        res_ssh = await srv_ro.sftp_list_dir("ssh_node@ops")
        assert res_ssh["status"] == "success"

        res_sftp = await srv_ro.sftp_stat("sftp_node@ops", "hello.txt")
        assert res_sftp["status"] == "success"

        assert (await srv_ro.sftp_list_dir("behind@ops"))["status"] == "success"
        assert (await srv_ro.sftp_list_dir("k8s_jump@ops"))["status"] == "denied"

        assert (await srv_ro.sftp_read_file("sftp_node@ops", "hello.txt"))["status"] == "success"
        assert (await srv_ro.sftp_write_file("ssh_node@ops", "a.txt", "hi"))["status"] == "denied"
        assert (await srv_ro.sftp_mkdir("ssh_node@ops", "d1"))["status"] == "denied"
        assert (await srv_ro.sftp_rename("ssh_node@ops", "hello.txt", "h2.txt"))["status"] == "denied"
        assert (await srv_ro.sftp_remove("ssh_node@ops", "hello.txt"))["status"] == "denied"
        assert (await srv_ro.sftp_list_dir("telnet_node@ops"))["status"] == "error"
        assert (await srv_ro.sftp_list_dir("prod_db@prod"))["status"] == "denied"
        assert (await srv_ro.sftp_list_dir("bastion@ops"))["status"] == "denied"
        assert (await srv_ro.sftp_list_dir("@ops"))["status"] == "error"
    finally:
        srv_ro.close()

    # Configure allows L1 but denies L2; Full + allow_destructive allows L2; deny sftp/ssh blocks sftp_node
    srv_cfg = ConnpyMCPServer(
        config=cfg,
        services=provider,
        policy={
            "device_mode": "configure",
            "allow_destructive": False,
            "allowed_write_folders": ("ops",),
            "deny_write_folders": ("prod",),
        },
    )
    try:
        assert (await srv_cfg.sftp_write_file("sftp_node@ops", "ok.txt", "content"))["status"] == "success"
        assert (await srv_cfg.sftp_write_file("prod_db@prod", "no.txt", "content"))["status"] == "denied"
        assert (await srv_cfg.sftp_remove("sftp_node@ops", "ok.txt"))["status"] == "denied"
    finally:
        srv_cfg.close()

    for blocked_proto in (("sftp",), ("ssh",)):
        srv_block = ConnpyMCPServer(
            config=cfg,
            services=provider,
            policy={"device_mode": "readonly", "denied_protocols": blocked_proto},
        )
        try:
            assert (await srv_block.sftp_list_dir("sftp_node@ops"))["status"] == "denied"
        finally:
            srv_block.close()

    srv_full = ConnpyMCPServer(
        config=cfg,
        services=provider,
        policy={
            "device_mode": "full",
            "allow_destructive": True,
            "allowed_write_folders": ("ops",),
        },
    )
    try:
        assert (await srv_full.sftp_remove("sftp_node@ops", "ok.txt"))["status"] == "success"
    finally:
        srv_full.close()


@pytest.mark.asyncio
async def test_mcp_sftp_read_redacts_omits_oracle_caches_output_and_blocks_reupload(tmp_path):
    cfg, _ = _make_config(
        tmp_path,
        {"r1@lab": {"host": "10.0.0.1", "protocol": "ssh", "user": "ops", "password": "SuperSecretNodePassword99"}},
        config_extra={
            "mcp": {
                "output": {
                    "max_inline_chars": 512,
                    "redact_secrets": False,
                    "cache_dir": str(tmp_path / "out_cache"),
                }
            }
        },
    )
    backend = _FakeRemoteSftpBackend()
    secret_payload = "host=10.0.0.1\npassword=SuperSecretNodePassword99\n"
    backend.files["/home/netops/secret.cfg"] = secret_payload.encode("utf-8")
    backend.files["/home/netops/clean.txt"] = ("CLEAN_LINE\n" * 600).encode("utf-8")
    backend.files["/home/netops/bin.dat"] = b"\x00\x01\xffBINARY"

    provider = ServiceProvider(cfg)
    provider._sftp = backend

    # Even with mcp.output.redact_secrets=False, sftp_read_file MUST redact unconditionally & omit oracle!
    srv = ConnpyMCPServer(
        config=cfg,
        services=provider,
        policy={
            "device_mode": "full",
            "allow_destructive": True,
            "allowed_write_folders": ("lab",),
        },
    )
    try:
        r_sec = await srv.sftp_read_file("r1@lab", "secret.cfg")
        assert r_sec["status"] == "success"
        assert r_sec["redacted"] is True
        assert r_sec["redaction_count"] >= 1
        assert r_sec["sha256"] is None
        assert r_sec["raw_size_omitted"] is True
        assert r_sec["redacted_sha256"] is not None
        assert "SuperSecretNodePassword99" not in r_sec["content"]
        assert r_sec["roundtrip_safe"] is False

        # Re-upload blocked (including lowercase '[redacted]')
        assert (await srv.sftp_write_file("r1@lab", "out.cfg", r_sec["content"]))["status"] == "error"
        assert (await srv.sftp_write_file("r1@lab", "out.cfg", "pw=[redacted]"))["status"] == "error"
        assert (
            await srv.sftp_write_file(
                "r1@lab",
                "out.cfg",
                "intentional=[REDACTED]",
                allow_redacted_placeholders=True,
            )
        )["status"] == "success"

        # Clean large file truncated by OutputCache -> roundtrip_safe=False & reupload blocked, query_output works!
        r_big = await srv.sftp_read_file("r1@lab", "clean.txt")
        assert r_big["status"] == "success"
        assert r_big["redaction_count"] == 0
        assert r_big["truncated"] is True
        assert r_big["roundtrip_safe"] is False
        assert r_big["output_id"] is not None
        q = srv.query_output(r_big["output_id"], grep="CLEAN_LINE")
        assert q["success"] is True and q["matched_lines"] > 0
        diff_res = srv.diff_outputs(r_sec["output_id"], r_big["output_id"])
        assert diff_res["success"] is True
        assert (await srv.sftp_write_file("r1@lab", "bad_trunc.txt", r_big["content"]))["status"] == "error"
        assert (
            await srv.sftp_write_file("r1@lab", "bad_cap.txt", "x\n[CACHE_CAPPED_AT_MAX_FILE_BYTES]")
        )["status"] == "error"

        # Binary and strict sftp_search param bounds fail closed
        assert (await srv.sftp_read_file("r1@lab", "bin.dat"))["status"] == "error"
        assert (await srv.sftp_search("r1@lab", "a", timeout_seconds=True))["status"] == "error"  # type: ignore[arg-type]
        assert (await srv.sftp_search("r1@lab", "a", timeout_seconds=31))["status"] == "error"
        assert (await srv.sftp_search("r1@lab", "a/b"))["status"] == "error"
    finally:
        srv.close()


def test_mcp_sftp_multiscope_hot_reload_evicts_sessions(tmp_path):
    cfg, _ = _make_config(
        tmp_path,
        {
            "n1@lab": {"host": "10.0.0.1", "protocol": "ssh"},
            "n2@lab": {"host": "10.0.0.2", "protocol": "ssh"},
        },
    )
    srv = ConnpyMCPServer(config=cfg, policy={"device_mode": "readonly"})
    try:
        evicted_keys: list[tuple] = []
        evict_all_calls: list[bool] = []
        orig_evict_key = srv._sftp_pool.evict_key
        orig_evict_all = srv._sftp_pool.evict_all
        srv._sftp_pool.evict_key = lambda k: (evicted_keys.append(k), orig_evict_key(k))[1]  # type: ignore[method-assign]
        srv._sftp_pool.evict_all = lambda: (evict_all_calls.append(True), orig_evict_all())[1]  # type: ignore[method-assign]

        # Record a second auth scope without touching ServiceProvider.sftp
        snap = srv.reloader.current_snapshot
        svc_alice = srv._get_sftp_backend(snap, auth_scope=("mcp", "alice"))
        assert isinstance(svc_alice, type(srv._get_sftp_backend(snap)))
        assert "sftp" not in snap.services.__dict__

        # Remove n2@lab via YAML edit + reload -> evict_key called across BOTH scopes!
        doc = yaml.safe_load(Path(cfg.file).read_text(encoding="utf-8"))
        doc["connections"] = _normalize_connections_yaml(
            {"n1@lab": {"host": "10.0.0.1", "protocol": "ssh"}}
        )
        Path(cfg.file).write_text(yaml.safe_dump(doc, sort_keys=False), encoding="utf-8")
        srv.reload_inventory(force=True)
        assert (("local", ""), "n2@lab") in evicted_keys
        assert (("mcp", "alice"), "n2@lab") in evicted_keys

        # Empty connections -> evict_all called cleanly
        doc["connections"] = {}
        Path(cfg.file).write_text(yaml.safe_dump(doc, sort_keys=False), encoding="utf-8")
        srv.reload_inventory(force=True)
        assert evict_all_calls == [True]
    finally:
        srv.close()


# ---------------------------------------------------------------------------
# 4. Opt-In Staging Anti-LFI, `/tmp` Sticky Parent, Per-User `ctx` Round-Trip
# ---------------------------------------------------------------------------


def test_staging_disabled_by_default_even_with_trust_and_precedence(tmp_path, monkeypatch):
    cfg, _ = _make_config(tmp_path, {"r1": {"host": "10.0.0.1", "protocol": "ssh"}})
    assert PolicyConfig.from_sources(config=cfg, trust=True).sftp_staging_dir is None
    with pytest.raises(InvalidConfigurationError):
        PolicyConfig(sftp_staging_dir="")
    with pytest.raises(InvalidConfigurationError):
        PolicyConfig(sftp_staging_dir="/")
    with pytest.raises(InvalidConfigurationError):
        SftpStagingSandbox("")
    with pytest.raises(StagingDisabledError):
        SftpStagingSandbox(None).verify_startup_root()

    # Precedence: CLI/override > Env > YAML > Default
    yaml_stg = str(tmp_path / "yaml_stg")
    env_stg = str(tmp_path / "env_stg")
    cli_stg = str(tmp_path / "cli_stg")
    cfg.config["mcp"] = {"policy": {"sftp_staging_dir": yaml_stg, "sftp_staging_per_user": False}}
    assert PolicyConfig.from_sources(config=cfg).sftp_staging_dir == yaml_stg

    monkeypatch.setenv("CONNPY_MCP_SFTP_STAGING_DIR", env_stg)
    monkeypatch.setenv("CONNPY_MCP_SFTP_STAGING_PER_USER", "true")
    p_env = PolicyConfig.from_sources(config=cfg)
    assert p_env.sftp_staging_dir == env_stg and p_env.sftp_staging_per_user is True

    _, _, _, _, overrides = _parse_serve_cli_args(
        ["--stdio", "--sftp-staging-dir", cli_stg, "--no-sftp-staging-per-user"]
    )
    p_cli = PolicyConfig.from_sources(config=cfg, policy=overrides)
    assert p_cli.sftp_staging_dir == cli_stg and p_cli.sftp_staging_per_user is False
    assert ("sftp_staging_per_user", "--sftp-staging-per-user", "--no-sftp-staging-per-user") in _CANONICAL_BOOL_POLICY_FLAGS
    assert ("sftp_staging_dir", "--sftp-staging-dir") in _CANONICAL_VALUE_POLICY_FLAGS


@pytest.mark.asyncio
async def test_staging_tmp_sticky_parent_symlink_escape_and_per_user_roundtrip(tmp_path):
    cfg, _ = _make_config(tmp_path, {"r1@lab": {"host": "10.0.0.1", "protocol": "ssh", "user": "ops"}})
    backend = _FakeRemoteSftpBackend()
    raw_bin = b"\x00\x01\x02BINARY_" + os.urandom(SFTP_CHUNK_SIZE + 50)
    backend.files["/home/netops/fw.bin"] = raw_bin
    provider = ServiceProvider(cfg)
    provider._sftp = backend

    # /tmp sticky-parent root auto-creation succeeds with 0700 while pre-planted symlink/file fail closed
    tmp_leaf_name = f"connpy_test_stg_{uuid.uuid4().hex}"
    tmp_leaf_path = os.path.join("/tmp", tmp_leaf_name)
    sym_name = f"/tmp/connpy_test_sym_{uuid.uuid4().hex}"
    reg_file_name = f"/tmp/connpy_test_file_{uuid.uuid4().hex}"
    sym_target = tmp_path / "target_dir"
    sym_target.mkdir()
    os.symlink(str(sym_target), sym_name)
    Path(reg_file_name).write_bytes(b"not_a_dir")
    try:
        sb_tmp = SftpStagingSandbox(tmp_leaf_path)
        canon = sb_tmp.verify_startup_root()
        assert canon is not None and (stat.S_IMODE(os.stat(canon).st_mode) & 0o077) == 0

        with pytest.raises(StagingSymlinkEscapeError):
            SftpStagingSandbox(sym_name).verify_startup_root()

        with pytest.raises(StagingPathError) as reg_exc:
            SftpStagingSandbox(reg_file_name).verify_startup_root()
        assert not isinstance(reg_exc.value, StagingSymlinkEscapeError)
    finally:
        with contextlib.suppress(OSError):
            os.unlink(sym_name)
        with contextlib.suppress(OSError):
            os.unlink(reg_file_name)
        with contextlib.suppress(OSError):
            os.rmdir(tmp_leaf_path)

    # Non-sticky world-writable parent fails closed
    unsafe_parent = tmp_path / "world_parent"
    unsafe_parent.mkdir()
    os.chmod(unsafe_parent, 0o777)
    with (
        patch("connpy.mcp_core.sftp_staging.os.getuid", return_value=os.getuid() + 1),
        pytest.raises(StagingPathError),
    ):
        SftpStagingSandbox(str(unsafe_parent / "leaf")).verify_startup_root()

    # Disabled staging fails closed even under trust=True
    srv_disabled = ConnpyMCPServer(config=cfg, services=provider, trust=True)
    try:
        assert (await srv_disabled.sftp_download("r1@lab", "fw.bin"))["status"] == "denied"
        assert (await srv_disabled.sftp_upload("r1@lab", "fw.bin", "out.bin"))["status"] == "denied"
    finally:
        srv_disabled.close()

    # Enabled per-user staging roundtrip + anti-LFI checks + cross-user isolation + no dir on 404
    stg_root = tmp_path / "staging"
    srv = ConnpyMCPServer(
        config=cfg,
        services=provider,
        policy={
            "device_mode": "configure",
            "allowed_write_folders": ("lab",),
            "sftp_staging_dir": str(stg_root),
            "sftp_staging_per_user": True,
        },
    )
    try:
        alice_ctx = _fake_elicit_ctx(user="alice")
        bob_ctx = _fake_elicit_ctx(user="bob")

        # Failed sftp_download creates zero nested subdirs
        res_404 = await srv.sftp_download(
            "r1@lab",
            "does_not_exist.bin",
            staging_relative_path="nested/sub/nope.bin",
            ctx=alice_ctx,
        )
        assert res_404["status"] == "error"
        assert not (stg_root / "alice" / "nested").exists()

        # Alice downloads binary (zero bytes leaked in response!) then uploads cleanly
        dl = await srv.sftp_download("r1@lab", "fw.bin", staging_relative_path="rel/fw.bin", ctx=alice_ctx)
        assert dl["status"] == "success"
        assert "content" not in dl and "data" not in dl
        assert dl["sha256"] == hashlib.sha256(raw_bin).hexdigest()
        assert (stg_root / "alice" / "rel" / "fw.bin").read_bytes() == raw_bin

        up = await srv.sftp_upload("r1@lab", "rel/fw.bin", "fw_copy.bin", ctx=alice_ctx)
        assert up["status"] == "success"
        assert backend.files["/home/netops/fw_copy.bin"] == raw_bin

        # Bob cannot upload Alice's staged file
        up_bob = await srv.sftp_upload("r1@lab", "rel/fw.bin", "bob.bin", ctx=bob_ctx)
        assert up_bob["status"] == "error"

        # Path traversal, external absolute path, and symlink escape fail closed
        for bad_rel in ("../escape.bin", "/etc/passwd", "a\\b.bin"):
            assert (await srv.sftp_upload("r1@lab", bad_rel, "x.bin", ctx=alice_ctx))["status"] == "error"

        os.symlink("/etc/passwd", stg_root / "alice" / "sym.bin")
        assert (await srv.sftp_upload("r1@lab", "sym.bin", "x.bin", ctx=alice_ctx))["status"] == "error"
        assert (await srv.sftp_download("r1@lab", "fw.bin", "sym.bin", overwrite=True, ctx=alice_ctx))["status"] == "error"
        os.symlink(str(sym_target), stg_root / "alice" / "sub_sym")
        assert (await srv.sftp_download("r1@lab", "fw.bin", "sub_sym/fw.bin", ctx=alice_ctx))["status"] == "error"
        assert not (sym_target / "fw.bin").exists()
    finally:
        srv.close()


# ---------------------------------------------------------------------------
# 5. WYSIWYS Form Mode Elicitation, Anti-TOCTOU, Zero FD Leaks, Audit & Explain
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_mcp_sftp_elicitation_wysiwys_toctou_and_zero_fd_leaks(tmp_path):
    cfg, _ = _make_config(tmp_path, {"r1@prod": {"host": "10.0.0.10", "protocol": "ssh", "user": "ops"}})
    backend = _FakeRemoteSftpBackend()
    provider = ServiceProvider(cfg)
    provider._sftp = backend
    stg_root = tmp_path / "stg"
    stg_root.mkdir(mode=0o700)
    (stg_root / "up.bin").write_bytes(b"STAGE_PAYLOAD")
    audit_path = tmp_path / "audit.jsonl"

    srv = ConnpyMCPServer(
        config=cfg,
        services=provider,
        policy={
            "device_mode": "full",
            "allow_destructive": True,
            "elicit_write_folders": ("prod",),
            "sftp_staging_dir": str(stg_root),
            "audit_log_path": str(audit_path),
            "audit_fail_closed": True,
        },
    )
    try:
        # 1. Missing elicitation capability -> denied + 0 FDs leaked
        before_fds = set(os.listdir("/proc/self/fd"))
        no_elicit_ctx = SimpleNamespace(
            session=SimpleNamespace(client_params=SimpleNamespace(capabilities=SimpleNamespace(elicitation=None))),
            client_id="c0",
            request_context=SimpleNamespace(request=None),
        )
        r_nocap = await srv.sftp_upload("r1@prod", "up.bin", "out.bin", ctx=no_elicit_ctx)
        assert r_nocap["status"] == "denied"
        assert set(os.listdir("/proc/self/fd")) == before_fds

        # 2. Decline / cancel / timeout -> denied + 0 FDs leaked
        for act in ("decline", "cancel"):
            r_dec = await srv.sftp_upload(
                "r1@prod", "up.bin", "out.bin", ctx=_fake_elicit_ctx(action=act, reason="nope")
            )
            assert r_dec["status"] == "denied"
            assert set(os.listdir("/proc/self/fd")) == before_fds

        async def _timeout_elicit(message: str, schema=None):
            raise TimeoutError("simulated timeout")

        to_ctx = _fake_elicit_ctx()
        to_ctx.elicit = _timeout_elicit
        srv2 = ConnpyMCPServer(
            config=cfg,
            services=provider,
            policy={
                "device_mode": "full",
                "allow_destructive": True,
                "elicit_write_folders": ("prod",),
                "elicit_timeout_seconds": 1,
                "sftp_staging_dir": str(stg_root),
            },
        )
        try:
            r_to = await srv2.sftp_upload("r1@prod", "up.bin", "out.bin", ctx=to_ctx)
            assert r_to["status"] == "denied"
            assert set(os.listdir("/proc/self/fd")) == before_fds
        finally:
            srv2.close()

        # 3. Approve -> WYSIWYS includes SHA-256/bytes and L2 badge on remove
        ok_ctx = _fake_elicit_ctx(action="accept", reason="change ticket CHG-1")
        r_up = await srv.sftp_upload("r1@prod", "up.bin", "out.bin", ctx=ok_ctx)
        assert r_up["status"] == "success" and r_up["elicitation_approved"] is True
        assert hashlib.sha256(b"STAGE_PAYLOAD").hexdigest() in ok_ctx.seen_messages[0]
        assert backend.files["/home/netops/out.bin"] == b"STAGE_PAYLOAD"

        rm_ctx = _fake_elicit_ctx(action="accept", reason="cleanup")
        r_rm = await srv.sftp_remove("r1@prod", "out.bin", ctx=rm_ctx)
        assert r_rm["status"] == "success"
        assert "L2_DESTRUCTIVE WARNING" in rm_ctx.seen_messages[0]

        # 4. Anti-TOCTOU staging mutation (size change) while elicitation prompt is open -> denied + 0 FD leak
        async def _mutate_during_prompt(message: str, schema=None):
            (stg_root / "up.bin").write_bytes(b"TAMPERED_LONGER_DATA")
            return SimpleNamespace(action="accept", data={"reason": "late"})

        toctou_ctx = _fake_elicit_ctx()
        toctou_ctx.elicit = _mutate_during_prompt
        r_toc = await srv.sftp_upload("r1@prod", "up.bin", "tampered.bin", ctx=toctou_ctx)
        assert r_toc["status"] == "denied"
        assert "/home/netops/tampered.bin" not in backend.files
        assert set(os.listdir("/proc/self/fd")) == before_fds

        # Audit log recorded sftp_write & sftp_delete without raw payload bytes
        audit_text = audit_path.read_text(encoding="utf-8")
        assert '"event_type":"sftp_write"' in audit_text or '"event_type": "sftp_write"' in audit_text
        assert '"event_type":"sftp_delete"' in audit_text or '"event_type": "sftp_delete"' in audit_text
        assert "STAGE_PAYLOAD" not in audit_text and "TAMPERED_LONGER_DATA" not in audit_text
    finally:
        srv.close()


@pytest.mark.asyncio
async def test_mcp_sftp_audit_fail_closed_and_explain_policy_compound_guard(tmp_path):
    cfg, _ = _make_config(
        tmp_path,
        {
            "ops": {
                "type": "folder",
                "s1": {"host": "10.0.0.1", "protocol": "ssh", "user": "ops"},
                "s2": {"host": "10.0.0.2", "protocol": "sftp", "user": "ops"},
            }
        },
    )
    assert SFTP_CAPABLE_PROTOCOLS == frozenset({"ssh", "mosh", "sftp"})
    backend = _FakeRemoteSftpBackend()
    provider = ServiceProvider(cfg)
    provider._sftp = backend

    # audit_fail_closed=True aborts before dialing SFTP backend if audit log becomes unwritable
    audit_file = tmp_path / "fail_closed_audit.jsonl"
    srv_af = ConnpyMCPServer(
        config=cfg,
        services=provider,
        policy={"device_mode": "readonly", "audit_log_path": str(audit_file), "audit_fail_closed": True},
    )
    try:
        with patch.object(srv_af.audit_logger, "verify_writable", side_effect=OSError("disk full")):
            res = await srv_af.sftp_list_dir("s1@ops")
        assert res["status"] == "error"
        assert "not supported" not in res["error"].lower()
    finally:
        srv_af.close()

    # explain_policy & CLI conn ai --mcp explain handle @folder expansion, protocol:sftp, compound shell & raw linux sftp
    srv_exp = ConnpyMCPServer(
        config=cfg,
        policy={
            "device_mode": "full",
            "allow_destructive": True,
            "allow_folder_targets": True,
            "allow_wildcards": True,
            "max_target_nodes": 10,
            "elicit_write_folders": ("ops",),
            "sftp_staging_dir": str(tmp_path / "stg"),
            "sftp_staging_per_user": True,
        },
        dry_run=True,
    )
    try:
        r_ok = srv_exp.explain_policy("@ops", ["sftp_list_dir /etc", "sftp_write_file /tmp/a"])
        assert r_ok["sftp_staging_enabled"] is True
        assert r_ok["sftp_staging_per_user"] is True
        assert len(r_ok["resolved_nodes"]) == 2
        assert r_ok["decision"] == "elicit_required"

        # Compound shell injection fails closed as BLOCKED_INJECTION even in device_mode=full!
        r_inj = srv_exp.explain_policy("s1@ops", ["sftp_list_dir /tmp; reboot"])
        assert r_inj["evaluations"][0]["tier"] == CommandTier.BLOCKED_INJECTION.value
        assert r_inj["evaluations"][0]["decision"] == "denied"

        # Linux shell `sftp user@10.0.0.2` preserves L2_DESTRUCTIVE classification
        r_sh = srv_exp.explain_policy("s1@ops", ["sftp user@10.0.0.2"], os_name="linux")
        assert r_sh["evaluations"][0]["tier"] == CommandTier.L2_DESTRUCTIVE.value
    finally:
        srv_exp.close()

    # End-to-end AIHandler._handle_mcp_explain JSON output with --sftp-staging-* flags
    app = connapp(cfg)
    ai_handler = AIHandler(app)
    args = SimpleNamespace(mcp=["explain", "@ops", "sftp_download /etc/hosts", "--allow-folder-targets", "--allow-wildcards", "--max-target-nodes", "10", "--sftp-staging-dir", str(tmp_path / "cli_stg"), "--sftp-staging-per-user", "--json"], trust=False, ask=None)
    buf = io.StringIO()
    with redirect_stdout(buf):
        ai_handler.configure_mcp(args)
    exp_json = json.loads(buf.getvalue())
    assert exp_json["policy"]["sftp_staging_enabled"] is True
    assert exp_json["policy"]["sftp_staging_per_user"] is True
    assert exp_json["allowed"] is True
    assert len(exp_json["resolved_nodes"]) == 2


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("policy_kwargs", "trust_flag"),
    [
        ({"device_mode": "full", "allow_destructive": True}, False),
        ({}, True),
    ],
)
async def test_mcp_execution_tools_deny_protocol_sftp_even_under_full_and_trust(
    tmp_path,
    policy_kwargs,
    trust_flag,
):
    cfg, _ = _make_config(
        tmp_path,
        {"sftp_node@ops": {"host": "10.0.1.2", "protocol": "sftp", "user": "u1"}},
    )
    provider = ServiceProvider(cfg)
    provider.execution.run_commands = MagicMock(side_effect=AssertionError("run_commands must not run"))
    provider.execution.test_commands = MagicMock(side_effect=AssertionError("test_commands must not run"))
    evil_cmds = ["!id", "put /etc/passwd /tmp/exfil"]
    pb_yaml = yaml.safe_dump(
        {
            "tasks": [
                {
                    "name": "sftp_shell_escape",
                    "action": "run",
                    "nodes": "sftp_node@ops",
                    "commands": evil_cmds,
                    "output": "stdout",
                }
            ]
        },
        sort_keys=False,
    )

    srv = ConnpyMCPServer(
        config=cfg,
        services=provider,
        trust=trust_flag,
        policy=policy_kwargs or None,
    )
    try:
        res_run = srv.run_commands("sftp_node@ops", evil_cmds)
        assert res_run["status"] == "denied"
        assert "sftp" in (res_run.get("error") or "").lower()

        res_test = srv.test_commands("sftp_node@ops", evil_cmds, expected=["uid="])
        assert res_test["status"] == "denied"
        assert "sftp" in (res_test.get("error") or "").lower()

        res_val = srv.validate_playbook(pb_yaml)
        assert res_val["decision"] == "denied" and res_val["valid"] is False

        res_pb = srv.run_playbook(pb_yaml)
        assert res_pb["status"] == "denied"

        # Async FastMCP tool call path (and elicit_write_folders path) also fails closed without invoking execution
        res_call = await srv.call_tool(
            "run_commands",
            {"nodes_filter": "sftp_node@ops", "commands": evil_cmds},
        )
        call_payload = json.loads(res_call.content[0].text)
        assert call_payload["status"] == "denied"

        provider.execution.run_commands.assert_not_called()
        provider.execution.test_commands.assert_not_called()
    finally:
        srv.close()

    # Verify elicit_write_folders path denies protocol='sftp' before prompting or running
    srv_elicit = ConnpyMCPServer(
        config=cfg,
        services=provider,
        policy={"device_mode": "full", "allow_destructive": True, "elicit_write_folders": ("ops",)},
    )
    try:
        el_ctx = _fake_elicit_ctx()
        res_el = await srv_elicit._authorize_and_elicit_device_execution(
            ctx=el_ctx,
            tool_name="run_commands",
            nodes_filter="sftp_node@ops",
            commands=evil_cmds,
        )
        assert res_el["status"] == "denied"
        assert el_ctx.seen_messages == []
        provider.execution.run_commands.assert_not_called()
    finally:
        srv_elicit.close()


@pytest.mark.parametrize(
    ("policy_kwargs", "trust_flag"),
    [
        ({"device_mode": "readonly"}, False),
        ({"device_mode": "full", "allow_destructive": True}, False),
        ({}, True),
    ],
)
def test_mcp_explain_policy_denies_shell_allows_sftp_tools_on_protocol_sftp(
    tmp_path,
    policy_kwargs,
    trust_flag,
):
    cfg, _ = _make_config(
        tmp_path,
        {"sftp_node@ops": {"host": "10.0.1.2", "protocol": "sftp", "user": "u1"}},
    )
    srv = ConnpyMCPServer(
        config=cfg,
        trust=trust_flag,
        policy=policy_kwargs or None,
        dry_run=True,
    )
    try:
        res_mixed = srv.explain_policy("sftp_node@ops", ["!id", "ls", "sftp_list_dir /"])
        assert res_mixed["status"] == "success"
        assert res_mixed["decision"] == "denied"
        assert res_mixed["allowed"] is False

        by_cmd = {ev["command"]: ev for ev in res_mixed["evaluations"]}
        for shell_cmd in ("!id", "ls"):
            assert by_cmd[shell_cmd]["decision"] == "denied"
            assert by_cmd[shell_cmd]["allowed"] is False
            assert by_cmd[shell_cmd]["requires_elicitation"] is False
            assert "sftp" in by_cmd[shell_cmd]["reason"].lower()

        assert by_cmd["sftp_list_dir /"]["decision"] == "allowed"
        assert by_cmd["sftp_list_dir /"]["allowed"] is True

        res_sftp_only = srv.explain_policy(
            "sftp_node@ops",
            ["sftp_list_dir /", "mcp:sftp_stat /etc"],
        )
        assert res_sftp_only["decision"] == "allowed"
        assert res_sftp_only["allowed"] is True
        assert all(
            ev["decision"] == "allowed" and ev["allowed"] is True
            for ev in res_sftp_only["evaluations"]
        )
    finally:
        srv.close()


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("policy_kwargs", "trust_flag"),
    [
        ({"device_mode": "readonly"}, False),
        ({"device_mode": "full", "allow_destructive": True}, False),
        ({}, True),
    ],
)
async def test_mcp_sftp_jumphost_denied_across_execution_and_sftp_tools_even_under_trust(
    tmp_path,
    policy_kwargs,
    trust_flag,
):
    cfg, _ = _make_config(
        tmp_path,
        {
            "sftp_jh@ops": {"host": "10.0.1.99", "protocol": "sftp", "user": "u1"},
            "hop_to_sftp@ops": {
                "host": "10.0.1.97",
                "protocol": "ssh",
                "user": "u1",
                "jumphost": "sftp_jh@ops",
            },
            "behind_sftp_jh@ops": {
                "host": "10.0.1.10",
                "protocol": "ssh",
                "user": "u1",
                "jumphost": "sftp_jh@ops",
            },
            "behind_chain@ops": {
                "host": "10.0.1.11",
                "protocol": "ssh",
                "user": "u1",
                "jumphost": "hop_to_sftp@ops",
            },
        },
    )
    backend = _FakeRemoteSftpBackend()
    list_dir_calls: list[tuple[str, str]] = []
    orig_list_dir = backend.list_dir

    def _spy_list_dir(node_id: str, path: str = "", **kwargs: Any) -> dict:
        list_dir_calls.append((node_id, path))
        return orig_list_dir(node_id, path=path, **kwargs)

    backend.list_dir = _spy_list_dir  # type: ignore[method-assign]
    provider = ServiceProvider(cfg)
    provider._sftp = backend
    provider.execution.run_commands = MagicMock(side_effect=AssertionError("run_commands must not run"))
    provider.execution.test_commands = MagicMock(side_effect=AssertionError("test_commands must not run"))

    srv = ConnpyMCPServer(
        config=cfg,
        services=provider,
        trust=trust_flag,
        policy=policy_kwargs or None,
    )
    try:
        for target_nid in ("behind_sftp_jh@ops", "behind_chain@ops"):
            res_run = srv.run_commands(target_nid, ["hostname"])
            assert res_run["status"] == "denied"
            assert "sftp" in (res_run.get("error") or "").lower()

            res_test = srv.test_commands(target_nid, ["hostname"], expected=[".*"])
            assert res_test["status"] == "denied"

            res_sftp = await srv.sftp_list_dir(target_nid)
            assert res_sftp["status"] == "denied"
            assert "sftp" in (res_sftp.get("error") or "").lower()

            res_exp = srv.explain_policy(target_nid, ["sftp_list_dir /"])
            assert res_exp["decision"] == "denied"
            assert res_exp["allowed"] is False

        provider.execution.run_commands.assert_not_called()
        provider.execution.test_commands.assert_not_called()
        assert list_dir_calls == []
    finally:
        srv.close()
