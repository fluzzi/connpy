"""SPEC-29 comprehensive TDD & counterexample suite: SftpService gRPC + SERVER_GRPC_MAX_WORKERS."""

from __future__ import annotations

import datetime
import json
import os
import posixpath
import stat
import sys
import threading
import time
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import MagicMock, patch

import grpc
import pytest
import yaml

import connpy.grpc_layer.server as grpc_server
from connpy.auth_token_store import TokenStore, mask_cli_display_data
from connpy.cli.server_handler import ServerHandler
from connpy.configfile import configfile
from connpy.connapp import connapp
from connpy.grpc_layer import connpy_pb2, connpy_pb2_grpc
from connpy.grpc_layer.stubs import SftpStub
from connpy.grpc_layer.user_registry import UserRegistry
from connpy.secret_store import (
    KEYBAG_FILENAME,
    SERVER_CONFIG_FILENAME,
    VAULT_KEYSET_FILENAME,
    SecretStore,
    compute_dir_hash16,
    generate_node_unique_id,
)
from connpy.server_config import (
    ALLOWED_SERVER_TOP_LEVEL_KEYS,
    LEGACY_SERVER_TOP_LEVEL_KEYS,
    SERVER_ONLY_SETTING_KEYS,
    ServerConfig,
    ServerConfigError,
    extract_legacy_daemon_keys_from_config_dict,
    strip_legacy_daemon_keys_in_place,
    validate_server_doc,
)
from connpy.services.config_service import ConfigService
from connpy.services.exceptions import (
    ConnpyError,
    InvalidConfigurationError,
    KeybagLockedError,
)
from connpy.services.node_service import NodeService
from connpy.services.provider import ServiceProvider
from connpy.services.sftp_service import (
    ALLOWED_SFTP_CONFIG_KEYS,
    DEFAULT_GRPC_MAX_WORKERS,
    SftpAlreadyExistsError,
    SftpClientSession,
    SftpDeadlineExceededError,
    SftpFailedPreconditionError,
    SftpInvalidArgumentError,
    SftpNotFoundError,
    SftpPermissionDeniedError,
    SftpPolicyConfig,
    SftpProtocolNotSupportedError,
    SftpResourceExhaustedError,
    SftpService,
    SftpSessionPool,
    SftpTransportError,
    build_sftp_ssh_argv,
    resolve_grpc_max_workers,
    resolve_sftp_policy_config,
    validate_grpc_max_workers,
    validate_sftp_config_section,
    validate_sftp_path,
)
from connpy.services.user_service import UserService

_UTC = datetime.timezone.utc  # noqa: UP017
_FAST_KDF = {"time_cost": 1, "memory_cost": 8192, "parallelism": 1}
_TEST_PW = "CorrectHorseVault29!"


# ---------------------------------------------------------------------------
# Pure-Python Fake SSH + Binary SFTPv3 Server Harness (Zero Root)
# ---------------------------------------------------------------------------

_FAKE_SSH_SCRIPT = r"""
import errno
import json
import os
import posixpath
import signal
import stat
import struct
import subprocess
import sys
import time

SSH_FXP_INIT = 1
SSH_FXP_VERSION = 2
SSH_FXP_OPEN = 3
SSH_FXP_CLOSE = 4
SSH_FXP_READ = 5
SSH_FXP_WRITE = 6
SSH_FXP_LSTAT = 7
SSH_FXP_FSTAT = 8
SSH_FXP_OPENDIR = 11
SSH_FXP_READDIR = 12
SSH_FXP_REMOVE = 13
SSH_FXP_MKDIR = 14
SSH_FXP_RMDIR = 15
SSH_FXP_REALPATH = 16
SSH_FXP_STAT = 17
SSH_FXP_RENAME = 18
SSH_FXP_READLINK = 19
SSH_FXP_STATUS = 101
SSH_FXP_HANDLE = 102
SSH_FXP_DATA = 103
SSH_FXP_NAME = 104
SSH_FXP_ATTRS = 105
SSH_FXP_EXTENDED = 200

SSH_FX_OK = 0
SSH_FX_EOF = 1
SSH_FX_NO_SUCH_FILE = 2
SSH_FX_PERMISSION_DENIED = 3
SSH_FX_FAILURE = 4
SSH_FX_OP_UNSUPPORTED = 8

SSH_FXF_READ = 0x00000001
SSH_FXF_WRITE = 0x00000002
SSH_FXF_CREAT = 0x00000008
SSH_FXF_TRUNC = 0x00000010
SSH_FXF_EXCL = 0x00000020

SSH_FILEXFER_ATTR_SIZE = 0x00000001
SSH_FILEXFER_ATTR_UIDGID = 0x00000002
SSH_FILEXFER_ATTR_PERMISSIONS = 0x00000004
SSH_FILEXFER_ATTR_ACMODTIME = 0x00000008

def _enc_str(val):
    raw = val.encode("utf-8") if isinstance(val, str) else bytes(val)
    return struct.pack(">I", len(raw)) + raw

def _dec_bytes(buf, off):
    (slen,) = struct.unpack_from(">I", buf, off)
    off += 4
    return bytes(buf[off:off + slen]), off + slen

def _dec_str(buf, off):
    raw, off = _dec_bytes(buf, off)
    return raw.decode("utf-8", errors="replace"), off

def _dec_attrs(buf, off):
    (flags,) = struct.unpack_from(">I", buf, off)
    off += 4
    perm = None
    if flags & SSH_FILEXFER_ATTR_SIZE:
        off += 8
    if flags & SSH_FILEXFER_ATTR_UIDGID:
        off += 8
    if flags & SSH_FILEXFER_ATTR_PERMISSIONS:
        (perm,) = struct.unpack_from(">I", buf, off)
        off += 4
    if flags & SSH_FILEXFER_ATTR_ACMODTIME:
        off += 8
    return flags, perm, off

def _enc_attrs(st):
    flags = (
        SSH_FILEXFER_ATTR_SIZE
        | SSH_FILEXFER_ATTR_UIDGID
        | SSH_FILEXFER_ATTR_PERMISSIONS
        | SSH_FILEXFER_ATTR_ACMODTIME
    )
    return struct.pack(
        ">IQIIIII",
        flags,
        int(st.st_size),
        int(st.st_uid),
        int(st.st_gid),
        int(st.st_mode),
        int(st.st_atime),
        int(st.st_mtime),
    )

def _send_pkt(msg_type, payload):
    pkt = struct.pack(">IB", 1 + len(payload), msg_type) + payload
    sys.stdout.buffer.write(pkt)
    sys.stdout.buffer.flush()

def _send_status(req_id, code, msg=""):
    _send_pkt(SSH_FXP_STATUS, struct.pack(">II", req_id, code) + _enc_str(msg) + _enc_str("en"))

def _read_exact(n):
    buf = bytearray()
    while len(buf) < n:
        chunk = sys.stdin.buffer.read(n - len(buf))
        if not chunk:
            return None
        buf.extend(chunk)
    return bytes(buf)

def _read_pkt():
    hdr = _read_exact(4)
    if hdr is None:
        return None
    (plen,) = struct.unpack(">I", hdr)
    body = _read_exact(plen)
    if body is None:
        return None
    return body[0], body[1:]

def _askpass(prompt):
    ap = os.environ.get("SSH_ASKPASS", "")
    if not ap:
        return None
    res = subprocess.run([ap, prompt], capture_output=True, text=True)
    if res.returncode != 0:
        return None
    return res.stdout.rstrip("\r\n")

def _errno_to_fx(exc):
    if exc.errno in (errno.ENOENT, errno.ENOTDIR):
        return SSH_FX_NO_SUCH_FILE
    if exc.errno in (errno.EACCES, errno.EPERM):
        return SSH_FX_PERMISSION_DENIED
    return SSH_FX_FAILURE

def main():
    cfg_path = os.environ["CONNPY_FAKE_SSH_CFG"]
    with open(cfg_path, "r", encoding="utf-8") as fh:
        cfg = json.load(fh)

    target = sys.argv[-2] if sys.argv[-1] == "sftp" else sys.argv[-1]
    user = ""
    host = target
    if "@" in target:
        user, host = target.split("@", 1)

    log_path = cfg.get("argv_log")
    if log_path:
        with open(log_path, "a", encoding="utf-8") as lf:
            lf.write(json.dumps({"argv": sys.argv, "pid": os.getpid(), "user": user, "host": host}) + "\n")

    pid_log = cfg.get("pid_log")
    if pid_log:
        with open(pid_log, "a", encoding="utf-8") as pf:
            pf.write(f"{os.getpid()}\n")

    hosts = cfg.get("hosts", {})
    hcfg = hosts.get(host, cfg.get("default_host", {}))
    mode = hcfg.get("mode", "sftp")

    if mode == "refused":
        sys.stderr.write(f"ssh: connect to host {host} port 22: Connection refused\n")
        sys.stderr.flush()
        return 255

    if mode == "subsystem_failed":
        sys.stderr.write("subsystem request failed on channel 0\n")
        sys.stderr.flush()
        return 255

    if mode == "motd":
        sys.stdout.buffer.write(b"Welcome to Network OS v1.0\r\n")
        sys.stdout.buffer.flush()
        return 0

    if mode == "stderr_flood":
        sec = hcfg.get("leak_secret", "SuperSecretLeak999")
        sys.stderr.write((f"debug: secret={sec} " * 4000) + "\n")
        sys.stderr.flush()
        # Proceed to SFTP unless fail_after_flood
        if hcfg.get("fail_after_flood"):
            sys.stderr.write("Permission denied (publickey,password).\n")
            sys.stderr.flush()
            return 255

    if hcfg.get("ask_key_passphrase"):
        _ = _askpass("Enter passphrase for key '/tmp/id_ed25519': ")

    for hop_prompt in hcfg.get("hop_prompts", []):
        hop_pw = _askpass(hop_prompt["prompt"])
        if hop_pw != hop_prompt["expected"]:
            sys.stderr.write("Permission denied (publickey,password).\n")
            sys.stderr.flush()
            return 255

    expected_users = hcfg.get("users")
    if expected_users is not None:
        exp_pw = expected_users.get(user)
        if exp_pw is None:
            _askpass(f"{user}@{host}'s password: ")
            sys.stderr.write("Permission denied (publickey,password).\n")
            sys.stderr.flush()
            return 255
        if exp_pw != "__PUBKEY__":
            max_prompts = int(hcfg.get("prompts_per_conn", 2))
            authed = False
            for _ in range(max_prompts):
                got = _askpass(f"{user}@{host}'s password: ")
                if got is None:
                    break
                if got == exp_pw:
                    authed = True
                    break
            if not authed:
                sys.stderr.write("Permission denied (publickey,password).\n")
                sys.stderr.flush()
                return 255

    # Binary SFTPv3 server loop
    root_dir = os.path.realpath(hcfg["root_dir"])
    home_virtual = os.path.realpath(hcfg.get("home_dir", root_dir))
    supports_posix_rename = bool(hcfg.get("supports_posix_rename", True))
    max_read_chunk = int(hcfg.get("max_read_chunk", 65536))
    read_delay = float(hcfg.get("read_delay", 0.0))
    readdir_delay = float(hcfg.get("readdir_delay", 0.0))
    grow_bytes_after_stat = int(hcfg.get("grow_bytes_after_stat", 0))
    fail_rename_targets = set(hcfg.get("fail_rename_targets", []))
    fail_remove_prefixes = tuple(hcfg.get("fail_remove_prefixes", []))

    def _to_real(vpath):
        norm = posixpath.normpath(vpath or home_virtual)
        if norm == "/":
            return "/"
        return norm

    init_pkt = _read_pkt()
    if init_pkt is None or init_pkt[0] != SSH_FXP_INIT:
        return 1

    ext_payload = b""
    if supports_posix_rename:
        ext_payload = _enc_str("posix-rename@openssh.com") + _enc_str("1")
    _send_pkt(SSH_FXP_VERSION, struct.pack(">I", 3) + ext_payload)

    handles = {}
    next_hid = 1

    while True:
        pkt = _read_pkt()
        if pkt is None:
            break
        mtype, payload = pkt
        (req_id,) = struct.unpack_from(">I", payload, 0)
        off = 4

        try:
            if mtype == SSH_FXP_REALPATH:
                raw_p, _ = _dec_str(payload, off)
                if raw_p in ("", "."):
                    target_p = home_virtual
                elif raw_p.startswith("/"):
                    target_p = posixpath.normpath(raw_p)
                else:
                    target_p = posixpath.normpath(posixpath.join(home_virtual, raw_p))
                resolved = os.path.realpath(target_p)
                _send_pkt(
                    SSH_FXP_NAME,
                    struct.pack(">II", req_id, 1)
                    + _enc_str(resolved)
                    + _enc_str(resolved)
                    + struct.pack(">I", 0),
                )

            elif mtype in (SSH_FXP_STAT, SSH_FXP_LSTAT):
                p, _ = _dec_str(payload, off)
                rp = _to_real(p)
                st = os.stat(rp) if mtype == SSH_FXP_STAT else os.lstat(rp)
                _send_pkt(SSH_FXP_ATTRS, struct.pack(">I", req_id) + _enc_attrs(st))

            elif mtype == SSH_FXP_READLINK:
                p, _ = _dec_str(payload, off)
                tgt = os.readlink(_to_real(p))
                _send_pkt(
                    SSH_FXP_NAME,
                    struct.pack(">II", req_id, 1)
                    + _enc_str(tgt)
                    + _enc_str(tgt)
                    + struct.pack(">I", 0),
                )

            elif mtype == SSH_FXP_OPENDIR:
                p, _ = _dec_str(payload, off)
                rp = _to_real(p)
                names = os.listdir(rp)
                hid = f"d{next_hid}".encode("ascii")
                next_hid += 1
                handles[hid] = {"kind": "dir", "path": rp, "entries": [".", ".."] + names, "pos": 0}
                _send_pkt(SSH_FXP_HANDLE, struct.pack(">I", req_id) + _enc_str(hid))

            elif mtype == SSH_FXP_READDIR:
                if readdir_delay > 0:
                    time.sleep(readdir_delay)
                hid, _ = _dec_bytes(payload, off)
                hobj = handles.get(hid)
                if not hobj or hobj["kind"] != "dir":
                    _send_status(req_id, SSH_FX_FAILURE, "Invalid dir handle")
                    continue
                pos = hobj["pos"]
                ents = hobj["entries"]
                if pos >= len(ents):
                    _send_status(req_id, SSH_FX_EOF, "EOF")
                    continue
                batch = ents[pos:pos + 32]
                hobj["pos"] = pos + len(batch)
                out = struct.pack(">II", req_id, len(batch))
                for name in batch:
                    full = os.path.join(hobj["path"], name) if name not in (".", "..") else hobj["path"]
                    st = os.lstat(full)
                    out += _enc_str(name) + _enc_str(name) + _enc_attrs(st)
                _send_pkt(SSH_FXP_NAME, out)

            elif mtype == SSH_FXP_OPEN:
                p, off = _dec_str(payload, off)
                (pflags,) = struct.unpack_from(">I", payload, off)
                off += 4
                flags_bits, perm, _ = _dec_attrs(payload, off)
                rp = _to_real(p)
                o_flags = 0
                if (pflags & SSH_FXF_READ) and (pflags & SSH_FXF_WRITE):
                    o_flags |= os.O_RDWR
                elif pflags & SSH_FXF_WRITE:
                    o_flags |= os.O_WRONLY
                else:
                    o_flags |= os.O_RDONLY
                if pflags & SSH_FXF_CREAT:
                    o_flags |= os.O_CREAT
                if pflags & SSH_FXF_TRUNC:
                    o_flags |= os.O_TRUNC
                if pflags & SSH_FXF_EXCL:
                    o_flags |= os.O_EXCL
                fd = os.open(rp, o_flags, 0o644)
                if (pflags & SSH_FXF_CREAT) and (flags_bits & SSH_FILEXFER_ATTR_PERMISSIONS):
                    os.chmod(rp, perm)
                hid = f"f{next_hid}".encode("ascii")
                next_hid += 1
                handles[hid] = {"kind": "file", "fd": fd, "path": rp, "grew": False}
                _send_pkt(SSH_FXP_HANDLE, struct.pack(">I", req_id) + _enc_str(hid))

            elif mtype == SSH_FXP_READ:
                if read_delay > 0:
                    time.sleep(read_delay)
                hid, off = _dec_bytes(payload, off)
                offset, length = struct.unpack_from(">QI", payload, off)
                hobj = handles.get(hid)
                if not hobj or hobj["kind"] != "file":
                    _send_status(req_id, SSH_FX_FAILURE, "Invalid file handle")
                    continue
                if grow_bytes_after_stat > 0 and not hobj["grew"]:
                    hobj["grew"] = True
                    with open(hobj["path"], "ab") as gfh:
                        gfh.write(b"G" * grow_bytes_after_stat)
                data = os.pread(hobj["fd"], min(length, max_read_chunk), offset)
                if not data:
                    _send_status(req_id, SSH_FX_EOF, "EOF")
                else:
                    _send_pkt(SSH_FXP_DATA, struct.pack(">I", req_id) + _enc_str(data))

            elif mtype == SSH_FXP_WRITE:
                hid, off = _dec_bytes(payload, off)
                (offset,) = struct.unpack_from(">Q", payload, off)
                off += 8
                data, _ = _dec_bytes(payload, off)
                hobj = handles.get(hid)
                if not hobj or hobj["kind"] != "file":
                    _send_status(req_id, SSH_FX_FAILURE, "Invalid file handle")
                    continue
                os.pwrite(hobj["fd"], data, offset)
                _send_status(req_id, SSH_FX_OK, "OK")

            elif mtype == SSH_FXP_CLOSE:
                hid, _ = _dec_bytes(payload, off)
                hobj = handles.pop(hid, None)
                if hobj and hobj["kind"] == "file":
                    os.close(hobj["fd"])
                _send_status(req_id, SSH_FX_OK, "OK")

            elif mtype == SSH_FXP_MKDIR:
                p, off = _dec_str(payload, off)
                flags_bits, perm, _ = _dec_attrs(payload, off)
                rp = _to_real(p)
                if os.path.lexists(rp):
                    _send_status(req_id, SSH_FX_FAILURE, "File already exists")
                    continue
                os.mkdir(rp, 0o755)
                if flags_bits & SSH_FILEXFER_ATTR_PERMISSIONS:
                    os.chmod(rp, perm)
                _send_status(req_id, SSH_FX_OK, "OK")

            elif mtype == SSH_FXP_REMOVE:
                p, _ = _dec_str(payload, off)
                rp = _to_real(p)
                base = posixpath.basename(rp)
                if any(base.startswith(px) for px in fail_remove_prefixes):
                    _send_status(req_id, SSH_FX_FAILURE, "Injected remove failure")
                    continue
                os.unlink(rp)
                _send_status(req_id, SSH_FX_OK, "OK")

            elif mtype == SSH_FXP_RMDIR:
                p, _ = _dec_str(payload, off)
                os.rmdir(_to_real(p))
                _send_status(req_id, SSH_FX_OK, "OK")

            elif mtype == SSH_FXP_RENAME:
                old_p, off = _dec_str(payload, off)
                new_p, _ = _dec_str(payload, off)
                old_rp = _to_real(old_p)
                new_rp = _to_real(new_p)
                if posixpath.basename(new_rp) in fail_rename_targets and not posixpath.basename(old_rp).startswith("."):
                    _send_status(req_id, SSH_FX_FAILURE, "Injected rename failure")
                    continue
                if os.path.lexists(new_rp):
                    _send_status(req_id, SSH_FX_FAILURE, "Target already exists")
                    continue
                os.rename(old_rp, new_rp)
                _send_status(req_id, SSH_FX_OK, "OK")

            elif mtype == SSH_FXP_EXTENDED:
                ext_name, off = _dec_str(payload, off)
                if ext_name == "posix-rename@openssh.com" and supports_posix_rename:
                    old_p, off = _dec_str(payload, off)
                    new_p, _ = _dec_str(payload, off)
                    os.replace(_to_real(old_p), _to_real(new_p))
                    _send_status(req_id, SSH_FX_OK, "OK")
                else:
                    _send_status(req_id, SSH_FX_OP_UNSUPPORTED, "Unsupported")
            else:
                _send_status(req_id, SSH_FX_OP_UNSUPPORTED, "Unsupported")
        except OSError as exc:
            _send_status(req_id, _errno_to_fx(exc), str(exc))

    for hobj in list(handles.values()):
        if hobj["kind"] == "file":
            try:
                os.close(hobj["fd"])
            except OSError:
                pass
    return 0

if __name__ == "__main__":
    raise SystemExit(main())
"""


def _install_fake_ssh(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    hosts_cfg: dict,
    *,
    default_host: dict | None = None,
) -> dict[str, Path]:
    bin_dir = tmp_path / "fake_bin"
    bin_dir.mkdir(exist_ok=True)
    ssh_exe = bin_dir / "ssh"
    ssh_exe.write_text(f"#!{sys.executable}\n{_FAKE_SSH_SCRIPT}", encoding="utf-8")
    os.chmod(ssh_exe, 0o755)

    argv_log = tmp_path / "ssh_argv.jsonl"
    pid_log = tmp_path / "ssh_pids.txt"
    cfg_path = tmp_path / "fake_ssh_cfg.json"
    cfg_path.write_text(
        json.dumps(
            {
                "argv_log": str(argv_log),
                "pid_log": str(pid_log),
                "hosts": hosts_cfg,
                "default_host": default_host or {},
            }
        ),
        encoding="utf-8",
    )
    monkeypatch.setenv("CONNPY_FAKE_SSH_CFG", str(cfg_path))
    monkeypatch.setenv("PATH", f"{bin_dir}{os.pathsep}{os.environ.get('PATH', '/usr/bin:/bin')}")
    return {"argv_log": argv_log, "pid_log": pid_log, "cfg_path": cfg_path, "ssh_exe": ssh_exe}


def _read_argv_log(path: Path) -> list[dict]:
    if not path.exists():
        return []
    return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines() if line.strip()]


def _read_pids(path: Path) -> list[int]:
    if not path.exists():
        return []
    return [int(ln.strip()) for ln in path.read_text(encoding="utf-8").splitlines() if ln.strip()]


def _is_pid_alive(pid: int) -> bool:
    try:
        os.kill(pid, 0)
        return True
    except OSError:
        return False


def _wait_until(predicate, *, timeout: float = 2.0, interval: float = 0.02) -> None:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if predicate():
            return
        time.sleep(interval)
    assert predicate()


def _make_node_cfg(tmp_path: Path, connections: dict, profiles: dict | None = None) -> configfile:
    cfg_dir = tmp_path / f"cfg_{time.monotonic_ns()}"
    cfg_dir.mkdir(parents=True, mode=0o700)
    os.chmod(cfg_dir, 0o700)
    cfg_file = cfg_dir / "config.yaml"
    doc = {
        "config": {"case": False, "idletime": 30, "fzf": False},
        "connections": connections,
        "profiles": profiles
        or {
            "default": {
                "host": "",
                "protocol": "ssh",
                "port": "",
                "user": "",
                "password": "",
                "options": "",
                "logs": "",
                "tags": "",
                "jumphost": "",
            }
        },
    }
    cfg_file.write_text(yaml.safe_dump(doc, sort_keys=False), encoding="utf-8")
    os.chmod(cfg_file, 0o600)
    return configfile(conf=str(cfg_file))


def _write_0600_yaml(path: Path, data: dict) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(yaml.safe_dump(data, sort_keys=False), encoding="utf-8")
    os.chmod(path, 0o600)


# ---------------------------------------------------------------------------
# 1. Worker Pool, server.yaml Merge, Fail-Closed Env & ServiceProvider Wiring
# ---------------------------------------------------------------------------


def test_worker_pool_config_precedence_and_fail_closed(tmp_path, monkeypatch):
    assert grpc_server.SERVER_GRPC_MAX_WORKERS == 32
    assert DEFAULT_GRPC_MAX_WORKERS == 32
    assert "grpc_max_workers" in ALLOWED_SERVER_TOP_LEVEL_KEYS
    assert "sftp" in ALLOWED_SERVER_TOP_LEVEL_KEYS
    assert "grpc_max_workers" in SERVER_ONLY_SETTING_KEYS
    assert "sftp" in SERVER_ONLY_SETTING_KEYS
    assert LEGACY_SERVER_TOP_LEVEL_KEYS == frozenset({"require_auth", "sso"})
    assert ALLOWED_SFTP_CONFIG_KEYS == frozenset(
        {"max_file_size_bytes", "idle_ttl_seconds", "max_sessions_per_user", "max_total_sessions"}
    )

    srv_dir = tmp_path / "srv_cfg"
    srv_dir.mkdir(mode=0o700)
    sc = ServerConfig(str(srv_dir), raise_on_error=True)

    # Omitted grpc_max_workers & sftp stay omitted in normalized server.yaml
    saved = sc.save(
        {
            "schema_version": 1,
            "min_security_version": 1,
            "require_auth": False,
            "tls": {},
            "sso": {"providers": {}},
        }
    )
    assert "grpc_max_workers" not in saved
    assert "sftp" not in saved
    assert validate_server_doc(saved, server_root=str(srv_dir), check_keybag_header=False) == saved
    assert resolve_grpc_max_workers(server_config=sc) == 32
    assert resolve_sftp_policy_config(server_config=sc) == SftpPolicyConfig()

    # State-A server.yaml overrides default, env overrides State-A server.yaml
    sc.save({**saved, "grpc_max_workers": 48, "sftp": {"max_file_size_bytes": 1_048_576}})
    assert resolve_grpc_max_workers(server_config=sc) == 48
    assert resolve_sftp_policy_config(server_config=sc).max_file_size_bytes == 1_048_576

    monkeypatch.setenv("CONNPY_GRPC_MAX_WORKERS", "64")
    monkeypatch.setenv("CONNPY_SFTP_MAX_FILE_BYTES", "2097152")
    monkeypatch.setenv("CONNPY_SFTP_IDLE_TTL_SECONDS", "90.5")
    monkeypatch.setenv("CONNPY_SFTP_MAX_SESSIONS_PER_USER", "4")
    monkeypatch.setenv("CONNPY_SFTP_MAX_TOTAL_SESSIONS", "16")
    assert resolve_grpc_max_workers(server_config=sc) == 64
    pol = resolve_sftp_policy_config(server_config=sc)
    assert pol.max_file_size_bytes == 2_097_152
    assert pol.idle_ttl_seconds == 90.5
    assert pol.max_sessions_per_user == 4
    assert pol.max_total_sessions == 16

    # Empty env string behaves as unset
    monkeypatch.setenv("CONNPY_GRPC_MAX_WORKERS", "")
    assert resolve_grpc_max_workers(server_config=sc) == 48

    # Invalid counterexamples fail closed
    for bad_w in (True, False, 16.5, "16", 3, 257, 0, -1):
        with pytest.raises(ServerConfigError):
            validate_grpc_max_workers(bad_w, error_cls=ServerConfigError)

    for bad_sftp in (
        "not-a-dict",
        {"unknown": 1},
        {"max_file_size_bytes": True},
        {"max_file_size_bytes": 1023},
        {"max_file_size_bytes": 10_737_418_241},
        {"idle_ttl_seconds": float("nan")},
        {"idle_ttl_seconds": float("inf")},
        {"idle_ttl_seconds": 4.9},
        {"idle_ttl_seconds": 3600.1},
        {"max_sessions_per_user": 0},
        {"max_sessions_per_user": 65},
        {"max_total_sessions": 0},
        {"max_total_sessions": 257},
        {"max_sessions_per_user": 16, "max_total_sessions": 8},
        {"max_sessions_per_user": 40},  # > default 32
    ):
        with pytest.raises(ServerConfigError):
            validate_sftp_config_section(bad_sftp, error_cls=ServerConfigError)

    # Personal config.yaml with misplaced keys is ignored, stripped by migrate, rejected by ConfigService
    mig_dir = tmp_path / "mig_sftp"
    mig_dir.mkdir(mode=0o700)
    _write_0600_yaml(
        mig_dir / "config.yaml",
        {
            "config": {
                "grpc_max_workers": 128,
                "sftp": {"max_file_size_bytes": 2048},
                "theme": "dark",
            },
            "connections": {},
            "profiles": {},
        },
    )
    extracted, present = extract_legacy_daemon_keys_from_config_dict(
        yaml.safe_load((mig_dir / "config.yaml").read_text(encoding="utf-8"))
    )
    assert "grpc_max_workers" in present and "sftp" in present
    assert "grpc_max_workers" not in extracted and "sftp" not in extracted

    sc_b = ServerConfig(str(mig_dir), raise_on_error=True)
    assert sc_b.state == "B"
    monkeypatch.delenv("CONNPY_GRPC_MAX_WORKERS", raising=False)
    monkeypatch.delenv("CONNPY_SFTP_MAX_FILE_BYTES", raising=False)
    assert resolve_grpc_max_workers(server_config=sc_b) == 32
    assert resolve_sftp_policy_config(server_config=sc_b).max_file_size_bytes == 536_870_912

    csvc = ConfigService(configfile(conf=str(mig_dir / "config.yaml")))
    assert "grpc_max_workers" not in csvc.get_settings()
    assert "sftp" not in csvc.get_settings()
    with pytest.raises(InvalidConfigurationError):
        csvc.update_setting("grpc_max_workers", 16)
    with pytest.raises(InvalidConfigurationError):
        csvc.update_setting("sftp", {"max_file_size_bytes": 2048})

    strip_probe = {"grpc_max_workers": 16, "sftp": {}, "theme": "dark"}
    assert strip_legacy_daemon_keys_in_place(strip_probe) is True
    assert strip_probe == {"theme": "dark"}


@pytest.mark.parametrize(
    ("env_k", "env_v"),
    [
        ("CONNPY_GRPC_MAX_WORKERS", "   "),
        ("CONNPY_GRPC_MAX_WORKERS", "3"),
        ("CONNPY_GRPC_MAX_WORKERS", "257"),
        ("CONNPY_GRPC_MAX_WORKERS", "1_6"),
        ("CONNPY_GRPC_MAX_WORKERS", "abc"),
        ("CONNPY_SFTP_MAX_FILE_BYTES", "512"),
        ("CONNPY_SFTP_IDLE_TTL_SECONDS", "nan"),
        ("CONNPY_SFTP_IDLE_TTL_SECONDS", "inf"),
        ("CONNPY_SFTP_MAX_SESSIONS_PER_USER", "0"),
        ("CONNPY_SFTP_MAX_TOTAL_SESSIONS", "999"),
    ],
)
def test_sftp_and_worker_env_fail_closed_before_socket_bind(
    tmp_path, monkeypatch, env_k: str, env_v: str
):
    srv_dir = tmp_path / "env_fail"
    srv_dir.mkdir(mode=0o700)
    cfg = configfile(conf=str(srv_dir / "config.yaml"))
    monkeypatch.setenv(env_k, env_v)
    with (
        patch("connpy.grpc_layer.server.grpc.server") as srv_mock,
        pytest.raises(InvalidConfigurationError),
    ):
        grpc_server.serve(cfg, port=0, bind_host="127.0.0.1")
    srv_mock.assert_not_called()


def test_server_handler_cli_merge_and_provider_sftp_property_setter(tmp_path):
    srv_dir = tmp_path / "cli_srv"
    srv_dir.mkdir(mode=0o700)
    sc = ServerConfig(str(srv_dir), raise_on_error=True)
    sc.save(
        {
            "schema_version": 1,
            "min_security_version": 1,
            "require_auth": False,
            "tls": {},
            "sso": {"providers": {}},
            "sftp": {
                "idle_ttl_seconds": 120.0,
                "max_sessions_per_user": 4,
                "max_total_sessions": 16,
            },
        }
    )
    app = SimpleNamespace(
        config=configfile(conf=str(srv_dir / "config.yaml")),
        services=SimpleNamespace(mode="local", users=None),
        _deferred_remote_init_error=None,
    )
    handler = ServerHandler(app)

    # Valid CLI update merges max_file_size_bytes without clobbering sibling sftp keys
    handler.dispatch(
        SimpleNamespace(
            server_action=None,
            grpc_max_workers="24",
            sftp_max_file_bytes="2097152",
        )
    )
    reloaded = ServerConfig(str(srv_dir), raise_on_error=True)
    assert reloaded.config["grpc_max_workers"] == 24
    assert reloaded.config["sftp"] == {
        "idle_ttl_seconds": 120.0,
        "max_sessions_per_user": 4,
        "max_total_sessions": 16,
        "max_file_size_bytes": 2097152,
    }
    assert mask_cli_display_data(reloaded.config)["sftp"] == reloaded.config["sftp"]

    # Counterexample: invalid CLI value leaves server.yaml on disk untouched
    before_bytes = (srv_dir / SERVER_CONFIG_FILENAME).read_bytes()
    with pytest.raises(SystemExit):
        handler.dispatch(SimpleNamespace(server_action=None, grpc_max_workers="1_0"))
    with pytest.raises(SystemExit):
        handler.dispatch(SimpleNamespace(server_action=None, sftp_max_file_bytes="500"))
    assert (srv_dir / SERVER_CONFIG_FILENAME).read_bytes() == before_bytes

    # Remote ServiceProvider.sftp setter/property & local ServiceProvider.sftp lazy + close
    dp, _ = connapp(app.config).get_parser()
    parsed_cli = dp.parse_args(["server", "--grpc-max-workers", "16", "--sftp-max-file-bytes", "4096"])
    assert parsed_cli.grpc_max_workers == "16"
    assert parsed_cli.sftp_max_file_bytes == "4096"

    with (
        patch("grpc.ssl_channel_credentials", return_value=MagicMock()),
        patch("grpc.metadata_call_credentials", return_value=MagicMock()),
        patch("grpc.composite_channel_credentials", return_value=MagicMock()),
        patch("grpc.secure_channel", return_value=MagicMock()),
        patch("grpc.intercept_channel", return_value=MagicMock()),
    ):
        rem_prov = ServiceProvider(app.config, mode="remote", remote_host="127.0.0.1:8048")
        assert isinstance(rem_prov.sftp, SftpStub)
        rem_prov.close()

    loc_prov = ServiceProvider(app.config, mode="local")
    sftp_svc = loc_prov.sftp
    assert isinstance(sftp_svc, SftpService)
    loc_prov.close()
    assert sftp_svc._pool._closed is True


# ---------------------------------------------------------------------------
# 2. Non-Blocking Askpass Broker, Argv Scrubbing, Backpressure & Pool Rollback
# ---------------------------------------------------------------------------


def test_askpass_liveness_passphrase_fallthrough_aaa_budget_and_argv_scrub(
    tmp_path, monkeypatch
):
    remote_root = tmp_path / "remote_root"
    remote_root.mkdir(mode=0o700)
    (remote_root / "hello.txt").write_bytes(b"ok")

    info = _install_fake_ssh(
        tmp_path,
        monkeypatch,
        hosts_cfg={
            "refused.host": {"mode": "refused"},
            "pubkey.host": {"root_dir": str(remote_root), "users": {"alice": "__PUBKEY__"}},
            "passphrase.host": {
                "root_dir": str(remote_root),
                "ask_key_passphrase": True,
                "users": {"alice": "SecretPass1"},
            },
            "budget.host": {
                "root_dir": str(remote_root),
                "prompts_per_conn": 1,
                "users": {"alice": "RightPass"},
            },
            "subsys.host": {"mode": "subsystem_failed"},
            "motd.host": {"mode": "motd"},
            "flood.host": {
                "root_dir": str(remote_root),
                "mode": "stderr_flood",
                "leak_secret": "SecretPassLeak99",
                "fail_after_flood": True,
                "users": {"alice": "OtherPass"},
            },
        },
    )

    cfg = _make_node_cfg(
        tmp_path,
        connections={
            "refused_n": {"host": "refused.host", "protocol": "ssh", "user": "alice", "type": "connection"},
            "pubkey_n": {
                "host": "pubkey.host",
                "protocol": "ssh",
                "user": "alice",
                "options": "-t -X -x -Y -i ~/.ssh/id_test",
                "type": "connection",
            },
            "passphrase_n": {
                "host": "passphrase.host",
                "protocol": "ssh",
                "user": "alice",
                "password": "SecretPass1",
                "type": "connection",
            },
            "budget_n": {
                "host": "budget.host",
                "protocol": "ssh",
                "user": "alice",
                "password": ["Wrong1", "Wrong2", "Wrong3"],
                "tags": {"max_total_auth_attempts": 2, "max_auth_prompts": 1},
                "type": "connection",
            },
            "subsys_n": {"host": "subsys.host", "protocol": "ssh", "user": "alice", "type": "connection"},
            "motd_n": {"host": "motd.host", "protocol": "ssh", "user": "alice", "type": "connection"},
            "flood_n": {
                "host": "flood.host",
                "protocol": "ssh",
                "user": "alice",
                "password": "SecretPassLeak99",
                "type": "connection",
            },
        },
    )
    svc = SftpService(cfg)
    try:
        before_ask_dirs = {p for p in Path("/tmp").glob("cnp-ask-*")}

        # 0-askpass Connection refused finishes fast with 0 leaked askpass dirs & 0 active slots
        t0 = time.monotonic()
        with pytest.raises(SftpTransportError):
            svc.list_dir("refused_n", "")
        assert (time.monotonic() - t0) < 2.0
        assert svc._pool.snapshot_stats()["total_active"] == 0

        # 0-askpass pubkey auth + argv TTY scrubbing
        res_pk = svc.list_dir("pubkey_n", "")
        assert [e["name"] for e in res_pk["entries"]] == ["hello.txt"]
        inv = _read_argv_log(info["argv_log"])[-1]["argv"]
        assert "-t" not in inv and "-X" not in inv and "-x" not in inv and "-Y" not in inv
        assert inv[1:5] == ["-o", "RequestTTY=no", "-o", "BatchMode=no"]
        assert inv[-5:] == ["-T", "-s", "--", "alice@pubkey.host", "sftp"]
        assert "IdentitiesOnly=yes" in inv
        assert "ForwardAgent=no" in inv

        # Also verify allow_unsafe_options scrubbing removes -tt, -N, and RequestTTY=force
        from connpy.core import node as core_node

        unsafe_node = core_node(
            "unsafe_n",
            host="pubkey.host",
            protocol="ssh",
            user="alice",
            options="-tt -tt -o RequestTTY=force -X -N -i ~/.ssh/id_test",
            allow_unsafe_options=True,
        )
        unsafe_argv = build_sftp_ssh_argv(unsafe_node, connect_timeout=5)
        assert "-tt" not in unsafe_argv and "-X" not in unsafe_argv and "-N" not in unsafe_argv
        assert not any("requesttty=force" in a.lower() for a in unsafe_argv)
        assert unsafe_argv[1:5] == ["-o", "RequestTTY=no", "-o", "BatchMode=no"]
        assert unsafe_argv[-5:] == ["-T", "-s", "--", "alice@pubkey.host", "sftp"]

        # Key-passphrase fallthrough stays alive in broker and answers password prompt
        res_pp = svc.list_dir("passphrase_n", "")
        assert [e["name"] for e in res_pp["entries"]] == ["hello.txt"]

        # Cumulative AAA budget exhausted across candidate rotations
        with pytest.raises(SftpResourceExhaustedError, match="HOST_BUDGET_EXHAUSTED"):
            svc.list_dir("budget_n", "")

        # Subsystem disabled & MOTD ASCII garbage
        with pytest.raises(SftpFailedPreconditionError):
            svc.list_dir("subsys_n", "")
        with pytest.raises(SftpTransportError):
            svc.list_dir("motd_n", "")

        # >128 KiB stderr flood never deadlocks and redacts known secrets
        with pytest.raises(SftpPermissionDeniedError) as exc_flood:
            svc.list_dir("flood_n", "")
        assert "SecretPassLeak99" not in str(exc_flood.value)

        # Zero active slot leaks and zero leftover /tmp/cnp-ask-* dirs
        assert svc._pool.snapshot_stats()["total_active"] == 0
        after_ask_dirs = {p for p in Path("/tmp").glob("cnp-ask-*")}
        assert after_ask_dirs <= before_ask_dirs
    finally:
        svc.close()


def test_jumphost_disambiguation_mosh_fallback_and_protocol_rejection(tmp_path, monkeypatch):
    remote_root = tmp_path / "mosh_root"
    remote_root.mkdir(mode=0o700)
    (remote_root / "mosh.txt").write_bytes(b"via-mosh")

    info = _install_fake_ssh(
        tmp_path,
        monkeypatch,
        hosts_cfg={
            "target.corp": {
                "root_dir": str(remote_root),
                "hop_prompts": [{"prompt": "jump@bastion.corp's password:", "expected": "JumpPass1"}],
                "users": {"netops": "TargetPass1"},
            },
            "badjump.corp": {
                "root_dir": str(remote_root),
                "hop_prompts": [{"prompt": "jump@bastion.corp's password:", "expected": "JumpPass1"}],
                "users": {"netops": "TargetPass1"},
            },
            "mosh.corp": {
                "root_dir": str(remote_root),
                "users": {"moshu": "MoshPass1"},
            },
        },
    )

    cfg = _make_node_cfg(
        tmp_path,
        connections={
            "bastion": {
                "host": "bastion.corp",
                "protocol": "ssh",
                "port": "2222",
                "user": "jump",
                "password": "JumpPass1",
                "type": "connection",
            },
            "target_via_jump": {
                "host": "target.corp",
                "protocol": "ssh",
                "user": "netops",
                "password": "TargetPass1",
                "jumphost": "bastion",
                "type": "connection",
            },
            "badjump_n": {
                "host": "badjump.corp",
                "protocol": "ssh",
                "user": "netops",
                "password": "TargetPass1",
                "jumphost": "bastion",
                "type": "connection",
            },
            "mosh_n": {
                "host": "mosh.corp",
                "protocol": "mosh",
                "port": "2202",
                "user": "moshu",
                "password": "MoshPass1",
                "tags": {"mosh_ssh_options": "-i ~/.ssh/mosh_key"},
                "type": "connection",
            },
            "telnet_n": {"host": "10.0.0.9", "protocol": "telnet", "type": "connection"},
            "local_n": {"host": "bash", "protocol": "local", "type": "connection"},
            "docker_n": {"host": "ctr1", "protocol": "docker", "type": "connection"},
            "kube_n": {"host": "pod1", "protocol": "kubectl", "type": "connection"},
            "ssm_n": {"host": "i-12345", "protocol": "ssm", "type": "connection"},
            "unknown_n": {"host": "10.0.0.10", "protocol": "gopher", "type": "connection"},
        },
    )

    # Verify build_sftp_ssh_argv scrubs mosh/ssh -t too
    svc = SftpService(cfg)
    try:
        assert svc.list_dir("target_via_jump", "")["entries"][0]["name"] == "mosh.txt"
        inv_jump = _read_argv_log(info["argv_log"])[-1]["argv"]
        assert any("ProxyCommand=" in a for a in inv_jump)

        # Wrong hop password denies auth; empty/missing hop password triggers JUMP_AUTH_FAILED
        cfg.connections["bastion"]["password"] = "WrongJump"
        with pytest.raises(SftpPermissionDeniedError):
            svc.list_dir("badjump_n", "")

        cfg.connections["bastion"]["password"] = ""
        with pytest.raises(SftpPermissionDeniedError, match="JUMP_AUTH_FAILED"):
            svc.list_dir("badjump_n", "")

        # Verify build_sftp_ssh_argv scrubs mosh/ssh -t directly
        from connpy.core import node as core_node
        mosh_node = core_node(
            "m_test",
            host="mosh.corp",
            protocol="mosh",
            user="moshu",
            tags={"mosh_ssh_options": "-t -X -i ~/.ssh/k"},
        )
        m_argv = build_sftp_ssh_argv(mosh_node, connect_timeout=5)
        assert "-t" not in m_argv and "-X" not in m_argv
        assert "-o" in m_argv and "RequestTTY=no" in m_argv
        assert m_argv[-2:] == ["moshu@mosh.corp", "sftp"]

        # Mosh -> SSH SFTPv3 fallback preserving mosh_ssh_options & port
        res_mosh = svc.list_dir("mosh_n", "")
        assert res_mosh["entries"][0]["name"] == "mosh.txt"
        inv_mosh = _read_argv_log(info["argv_log"])[-1]["argv"]
        assert "-p" in inv_mosh and "2202" in inv_mosh and "-i" in inv_mosh

        # Non-existent remote path -> SftpNotFoundError
        with pytest.raises(SftpNotFoundError):
            svc.stat("mosh_n", "no_such_file.txt")

        for nid in ("telnet_n", "local_n", "docker_n", "kube_n", "ssm_n"):
            with pytest.raises(SftpProtocolNotSupportedError):
                svc.list_dir(nid, "")
        with pytest.raises(SftpInvalidArgumentError):
            svc.list_dir("unknown_n", "")
    finally:
        svc.close()

    # Non-regression: NodeService.connect_node(..., sftp=True) still delegates to node.interact()
    nsvc = NodeService(cfg, enforce_context=False)
    with patch.object(getattr(core_node, "cls", core_node), "interact") as mock_interact:
        nsvc.connect_node("mosh_n", sftp=True)
    mock_interact.assert_called_once()


# ---------------------------------------------------------------------------
# 3. Path Sentinels, mode==0, Rename Swap Rollback, Upload/Download & Search
# ---------------------------------------------------------------------------


def test_path_validation_sentinels_and_mode_zero_umask(tmp_path, monkeypatch):
    for bad in ("a\x00b", "a\nb", "a\rb", "/", "//", "///", ".", ".."):
        with pytest.raises(SftpInvalidArgumentError):
            validate_sftp_path(bad, allow_empty=False, forbid_root_or_dot=True)

    for bad_home in ("/", "//", "/tmp/..", "/a/b/../../", "~", "~/sub/..", "."):
        with pytest.raises(SftpInvalidArgumentError):
            validate_sftp_path(
                bad_home,
                home_dir="/home/alice",
                allow_empty=False,
                forbid_root_or_dot=True,
                forbid_home=True,
            )

    remote_root = tmp_path / "perm_root"
    remote_root.mkdir(mode=0o755)
    _install_fake_ssh(
        tmp_path,
        monkeypatch,
        hosts_cfg={"perm.host": {"root_dir": str(remote_root), "users": {"u": "__PUBKEY__"}}},
    )
    cfg = _make_node_cfg(
        tmp_path,
        connections={"n1": {"host": "perm.host", "protocol": "ssh", "user": "u", "type": "connection"}},
    )
    svc = SftpService(cfg)
    try:
        # Sentinel guards on remove & rename against real home_dir
        for sentinel in ("~", "~/sub/..", ".", "//", "/tmp/.."):
            with pytest.raises(SftpInvalidArgumentError):
                svc.remove("n1", sentinel, recursive=True)
            with pytest.raises(SftpInvalidArgumentError):
                svc.rename("n1", sentinel, "moved")

        # mode == 0 omits SSH_FILEXFER_ATTR_PERMISSIONS -> usable umask (never 0o000!)
        svc.mkdir("n1", "umask_dir", mode=0)
        assert stat.S_IMODE(os.stat(remote_root / "umask_dir").st_mode) != 0
        svc.mkdir("n1", "explicit_dir", mode=0o750)
        assert stat.S_IMODE(os.stat(remote_root / "explicit_dir").st_mode) == 0o750

        svc.upload("n1", "umask_dir/f0.txt", b"hello", mode=0)
        assert stat.S_IMODE(os.stat(remote_root / "umask_dir/f0.txt").st_mode) != 0
        svc.upload("n1", "umask_dir/f1.txt", b"secret", mode=0o640)
        assert stat.S_IMODE(os.stat(remote_root / "umask_dir/f1.txt").st_mode) == 0o640
    finally:
        svc.close()


def test_rename_counterexamples_and_backup_swap_rollback_isolation(tmp_path, monkeypatch):
    remote_root = tmp_path / "ren_root"
    remote_root.mkdir(mode=0o700)
    (remote_root / "a").mkdir()
    (remote_root / "a" / "src.txt").write_bytes(b"NEW_DATA")
    (remote_root / "a" / "dst.txt").write_bytes(b"OLD_DATA")
    (remote_root / "a" / "dir_target").mkdir()

    # Case 1: rename fail_rename_targets=["dst.txt"] -> raw_rename(src, dst) fails -> bak restores dst!
    _install_fake_ssh(
        tmp_path,
        monkeypatch,
        hosts_cfg={
            "swap_fail.host": {
                "root_dir": str(remote_root),
                "supports_posix_rename": False,
                "fail_rename_targets": ["dst.txt"],
                "users": {"u": "__PUBKEY__"},
            },
            "bak_rm_fail.host": {
                "root_dir": str(remote_root),
                "supports_posix_rename": False,
                "fail_remove_prefixes": [".dst.txt.connpy-bak-"],
                "users": {"u": "__PUBKEY__"},
            },
        },
    )
    cfg = _make_node_cfg(
        tmp_path,
        connections={
            "swap_fail": {"host": "swap_fail.host", "protocol": "ssh", "user": "u", "type": "connection"},
            "bak_rm_fail": {"host": "bak_rm_fail.host", "protocol": "ssh", "user": "u", "type": "connection"},
        },
    )
    svc = SftpService(cfg)
    try:
        # Self-rename guard preserves file
        with pytest.raises(SftpInvalidArgumentError):
            svc.rename("swap_fail", "a/./src.txt", "a/src.txt")
        assert (remote_root / "a" / "src.txt").read_bytes() == b"NEW_DATA"

        # Dir onto existing file -> FAILED_PRECONDITION; file onto existing dir -> FAILED_PRECONDITION
        with pytest.raises(SftpFailedPreconditionError):
            svc.rename("swap_fail", "a/dir_target", "a/dst.txt", overwrite=True)
        with pytest.raises(SftpFailedPreconditionError):
            svc.rename("swap_fail", "a/src.txt", "a/dir_target", overwrite=True)

        # overwrite=False -> ALREADY_EXISTS
        with pytest.raises(SftpAlreadyExistsError):
            svc.rename("swap_fail", "a/src.txt", "a/dst.txt", overwrite=False)

        # Backup-swap rollback: raw_rename(src, dst) fails -> bak restores dst to OLD_DATA
        with pytest.raises(SftpFailedPreconditionError):
            svc.rename("swap_fail", "a/src.txt", "a/dst.txt", overwrite=True)
        assert (remote_root / "a" / "dst.txt").read_bytes() == b"OLD_DATA"
        assert (remote_root / "a" / "src.txt").read_bytes() == b"NEW_DATA"
        # Clean up leftover bak if any before next case
        for p in (remote_root / "a").glob("*.connpy-bak-*"):
            p.unlink()

        # Post-commit bak removal failure MUST NOT overwrite committed dst.txt!
        res = svc.rename("bak_rm_fail", "a/src.txt", "a/dst.txt", overwrite=True)
        assert res["overwritten"] is True
        assert (remote_root / "a" / "dst.txt").read_bytes() == b"NEW_DATA"
        assert not (remote_root / "a" / "src.txt").exists()
    finally:
        svc.close()


def test_download_short_reads_zero_byte_growing_cap_and_upload_rollback_cases(
    tmp_path, monkeypatch
):
    remote_root = tmp_path / "xfer_root"
    remote_root.mkdir(mode=0o700)
    (remote_root / "empty.bin").write_bytes(b"")
    big_payload = os.urandom(200 * 1024 + 777)
    (remote_root / "big.bin").write_bytes(big_payload)
    (remote_root / "grow.bin").write_bytes(b"A" * 512)
    (remote_root / "existing.txt").write_bytes(b"ORIGINAL")

    _install_fake_ssh(
        tmp_path,
        monkeypatch,
        hosts_cfg={
            "short.host": {
                "root_dir": str(remote_root),
                "max_read_chunk": 16384,
                "users": {"u": "__PUBKEY__"},
            },
            "grow.host": {
                "root_dir": str(remote_root),
                "grow_bytes_after_stat": 2048,
                "users": {"u": "__PUBKEY__"},
            },
        },
    )
    cfg = _make_node_cfg(
        tmp_path,
        connections={
            "short_n": {"host": "short.host", "protocol": "ssh", "user": "u", "type": "connection"},
            "grow_n": {"host": "grow.host", "protocol": "ssh", "user": "u", "type": "connection"},
        },
    )
    policy = SftpPolicyConfig(max_file_size_bytes=256 * 1024)
    svc = SftpService(cfg, policy=policy)
    try:
        # 0-byte download
        empty_chunks = list(svc.download("short_n", "empty.bin"))
        assert len(empty_chunks) == 1
        assert empty_chunks[0]["eof"] is True
        assert empty_chunks[0]["data"] == b""
        assert empty_chunks[0]["metadata"]["size"] == 0

        # >200 KiB download with 16 KiB short reads
        big_chunks = list(svc.download("short_n", "big.bin"))
        assert big_chunks[0]["metadata"]["size"] == len(big_payload)
        assert big_chunks[0]["eof"] is False
        assert big_chunks[-1]["eof"] is True
        data_chunks = [c["data"] for c in big_chunks if c["data"]]
        assert all(len(d) <= 16384 for d in data_chunks)
        assert b"".join(data_chunks) == big_payload

        # Growing file exceeding max_file_size_bytes mid-stream
        small_svc = SftpService(cfg, policy=SftpPolicyConfig(max_file_size_bytes=1024))
        try:
            with pytest.raises(SftpResourceExhaustedError):
                list(small_svc.download("grow_n", "grow.bin"))
        finally:
            small_svc.close()

        # Upload collision modes: FAIL_IF_EXISTS, CREATE_COPY, OVERWRITE
        with pytest.raises(SftpAlreadyExistsError):
            svc.upload("short_n", "existing.txt", b"SHOULD_NOT_WRITE", collision_mode=0)
        assert (remote_root / "existing.txt").read_bytes() == b"ORIGINAL"

        res_copy = svc.upload("short_n", "existing.txt", b"COPY_DATA", collision_mode=2)
        assert posixpath.basename(res_copy["final_path"]) == "existing_1.txt"
        assert (remote_root / "existing_1.txt").read_bytes() == b"COPY_DATA"
        assert (remote_root / "existing.txt").read_bytes() == b"ORIGINAL"

        res_ow = svc.upload("short_n", "existing.txt", b"REPLACED", collision_mode=1)
        assert res_ow["overwritten"] is True
        assert (remote_root / "existing.txt").read_bytes() == b"REPLACED"

        # Counterexample (a): cancelled mid-upload leaves 0 .connpy-part-* & existing.txt intact
        cancel_flag = {"cancelled": False}

        def _cancelling_chunks():
            yield b"PARTIAL_1"
            cancel_flag["cancelled"] = True
            yield b"PARTIAL_2"

        with pytest.raises(SftpTransportError):
            svc.upload(
                "short_n",
                "existing.txt",
                _cancelling_chunks(),
                collision_mode=1,
                expected_size=20,
                cancel_check=lambda: cancel_flag["cancelled"],
            )
        assert not list(remote_root.glob("*.connpy-part-*"))
        assert (remote_root / "existing.txt").read_bytes() == b"REPLACED"

        # Counterexample (b): mid-stream max_file_size_bytes overflow cleans up stage & preserves target
        over_svc = SftpService(cfg, policy=SftpPolicyConfig(max_file_size_bytes=1024))
        try:
            with pytest.raises(SftpResourceExhaustedError):
                over_svc.upload(
                    "short_n",
                    "existing.txt",
                    [b"X" * 600, b"Y" * 600],
                    collision_mode=1,
                    expected_size=None,
                )
        finally:
            over_svc.close()
        assert not list(remote_root.glob("*.connpy-part-*"))
        assert (remote_root / "existing.txt").read_bytes() == b"REPLACED"

        # Counterexample (c): expected_size mismatch cleans up stage & preserves target
        with pytest.raises(SftpInvalidArgumentError):
            svc.upload(
                "short_n",
                "existing.txt",
                [b"ONLY_TEN_B"],
                collision_mode=1,
                expected_size=999,
            )
        assert not list(remote_root.glob("*.connpy-part-*"))
        assert (remote_root / "existing.txt").read_bytes() == b"REPLACED"
    finally:
        svc.close()


def test_search_symlink_cycle_timeout_and_recursive_remove_symlink_safety(tmp_path, monkeypatch):
    remote_root = tmp_path / "search_root"
    remote_root.mkdir(mode=0o700)
    (remote_root / "sub").mkdir()
    (remote_root / "sub" / "deep").mkdir()
    (remote_root / "sub" / "report_a.log").write_bytes(b"1")
    (remote_root / "sub" / "deep" / "report_b.LOG").write_bytes(b"2")
    (remote_root / ".secret.log").write_bytes(b"3")
    outside_dir = tmp_path / "outside_protected"
    outside_dir.mkdir(mode=0o700)
    (outside_dir / "keep_me.txt").write_bytes(b"SAFE")
    # Symlink cycles & escape links
    os.symlink("..", remote_root / "sub" / "loop")
    os.symlink(str(outside_dir), remote_root / "sub" / "escape")

    _install_fake_ssh(
        tmp_path,
        monkeypatch,
        hosts_cfg={
            "search.host": {"root_dir": str(remote_root), "users": {"u": "__PUBKEY__"}},
            "slow.host": {
                "root_dir": str(remote_root),
                "readdir_delay": 0.4,
                "users": {"u": "__PUBKEY__"},
            },
        },
    )
    cfg = _make_node_cfg(
        tmp_path,
        connections={
            "search_n": {"host": "search.host", "protocol": "ssh", "user": "u", "type": "connection"},
            "slow_n": {"host": "slow.host", "protocol": "ssh", "user": "u", "type": "connection"},
        },
    )
    svc = SftpService(cfg)
    try:
        # Symlink cycle finishes finitely with 0 traversals into outside_dir or loop
        res_sub = svc.search("search_n", "", "report", max_depth=4, max_results=50)
        names = [e["name"] for e in res_sub["entries"]]
        assert names == ["report_a.log", "report_b.LOG"]
        assert "keep_me.txt" not in names

        # Glob + include_hidden
        res_glob = svc.search("search_n", "", "*.log", max_depth=4, include_hidden=True)
        assert sorted(e["name"] for e in res_glob["entries"]) == [
            ".secret.log",
            "report_a.log",
            "report_b.LOG",
        ]

        # max_depth=1 excludes depth-2 children
        res_d1 = svc.search("search_n", "", "report", max_depth=1)
        assert res_d1["entries"] == []

        # max_results truncation
        res_trunc = svc.search("search_n", "", "*.log", max_depth=4, max_results=1, include_hidden=True)
        assert len(res_trunc["entries"]) == 1 and res_trunc["truncated"] is True

        # Invalid bounds
        with pytest.raises(SftpInvalidArgumentError):
            svc.search("search_n", "", "x", max_depth=17)
        with pytest.raises(SftpInvalidArgumentError):
            svc.search("search_n", "", "x", max_results=501)
        with pytest.raises(SftpInvalidArgumentError):
            svc.search("search_n", "", "x", timeout_seconds=61)

        # Timeout exceeded -> DEADLINE_EXCEEDED
        with pytest.raises(SftpDeadlineExceededError):
            svc.search("slow_n", "", "report", timeout_seconds=1)

        # Non-empty dir remove(recursive=False) -> FAILED_PRECONDITION
        with pytest.raises(SftpFailedPreconditionError):
            svc.remove("search_n", "sub", recursive=False)

        # remove(recursive=True) deletes sub/ & unlinks escape symlink WITHOUT touching outside_dir!
        rm_res = svc.remove("search_n", "sub", recursive=True)
        assert rm_res["removed_count"] >= 4
        assert not (remote_root / "sub").exists()
        assert (outside_dir / "keep_me.txt").read_bytes() == b"SAFE"
    finally:
        svc.close()


# ---------------------------------------------------------------------------
# 4. Multi-User E2E TLS (upload + download), Vault Lock, Rotation & Eviction Race
# ---------------------------------------------------------------------------


def test_e2e_tls_multiuser_sftp_vault_lock_rotation_and_eviction_race(tmp_path, monkeypatch):
    alice_root = tmp_path / "alice_remote"
    bob_root = tmp_path / "bob_remote"
    alice_root.mkdir(mode=0o700)
    bob_root.mkdir(mode=0o700)
    (alice_root / "alice_only.txt").write_bytes(b"ALICE_INIT")
    (bob_root / "bob_only.txt").write_bytes(b"BOB_INIT")

    info = _install_fake_ssh(
        tmp_path,
        monkeypatch,
        hosts_cfg={
            "10.10.1.1": {"root_dir": str(alice_root), "users": {"u1": "PwAlice1", "u1b": "PwAlice2"}},
            "10.10.2.2": {"root_dir": str(bob_root), "users": {"u2": "PwBob1"}},
            "10.10.3.3": {
                "root_dir": str(alice_root),
                "read_delay": 0.45,
                "users": {"u1": "__PUBKEY__"},
            },
        },
    )

    srv_dir = tmp_path / "e2e_srv"
    srv_dir.mkdir(mode=0o700)
    sc = ServerConfig(str(srv_dir), raise_on_error=True)
    sc.save(
        {
            "schema_version": 1,
            "min_security_version": 1,
            "require_auth": True,
            "tls": {},
            "sso": {"providers": {}},
        }
    )

    usvc = UserService(str(srv_dir))
    usvc.create_user("alice", "AlicePass123!")
    usvc.create_user("bob", "BobPass123!")

    # Configure alice with an enc:v2 vault so we can test locked-vault bypass!
    alice_dir = srv_dir / "users" / "alice"
    alice_dir.mkdir(parents=True, mode=0o700, exist_ok=True)
    os.chmod(alice_dir, 0o700)
    alice_cfg_path = alice_dir / "config.yaml"
    _write_0600_yaml(
        alice_cfg_path,
        {
            "config": {"case": False, "idletime": 30, "fzf": False, "min_security_version": 2},
            "connections": {},
            "profiles": {"default": {}},
        },
    )
    bundle = SecretStore.build_initial_migration_bundle(
        dir_hash16=compute_dir_hash16(str(alice_dir)),
        passphrase=_TEST_PW,
        kdf_params=_FAST_KDF,
        include_keyring_slot=False,
    )
    (alice_dir / KEYBAG_FILENAME).write_text(
        json.dumps(bundle["keybag_dict"], indent=2), encoding="utf-8"
    )
    os.chmod(alice_dir / KEYBAG_FILENAME, 0o600)
    (alice_dir / VAULT_KEYSET_FILENAME).write_text(
        bundle["keyset_public_id"] + "\n", encoding="utf-8"
    )
    os.chmod(alice_dir / VAULT_KEYSET_FILENAME, 0o600)
    alice_cfg = configfile(conf=str(alice_cfg_path))
    alice_cfg.secret_store.unlock_with_passphrase(_TEST_PW, cache_session=False)

    alice_uid = generate_node_unique_id()
    enc_pw1 = alice_cfg.secret_store.encrypt("PwAlice1", owner_scope=f"node:{alice_uid}", field_type="node.password")
    alice_cfg._connections_add(
        id="router1",
        host="10.10.1.1",
        protocol="ssh",
        user="u1",
        password=enc_pw1,
        unique_id=alice_uid,
    )
    alice_cfg._connections_add(
        id="slow_router",
        host="10.10.3.3",
        protocol="ssh",
        user="u1",
        password="",
        unique_id=generate_node_unique_id(),
    )
    alice_cfg._saveconfig(str(alice_cfg_path))

    # Bob owns a different "router1" pointing to bob_root
    bob_cfg_path = srv_dir / "users" / "bob" / "config.yaml"
    bob_cfg = configfile(conf=str(bob_cfg_path))
    bob_cfg._connections_add(
        id="router1",
        host="10.10.2.2",
        protocol="ssh",
        user="u2",
        password="PwBob1",
        unique_id=generate_node_unique_id(),
    )
    bob_cfg._saveconfig(str(bob_cfg_path))

    bound_ports: list[int] = []
    created_sftp_servicers: list[grpc_server.SftpServicer] = []
    captured_registries: list[UserRegistry] = []
    orig_grpc_srv = grpc.server
    orig_sftp_cls = grpc_server.SftpServicer
    orig_reg_cls = UserRegistry

    def _cap_srv(*args, **kwargs):
        s = orig_grpc_srv(*args, **kwargs)
        orig_add = s.add_secure_port

        def _add_cap(addr, creds):
            p = orig_add(addr, creds)
            bound_ports.append(p)
            return p

        s.add_secure_port = _add_cap
        return s

    def _cap_sftp(*args, **kwargs):
        inst = orig_sftp_cls(*args, **kwargs)
        created_sftp_servicers.append(inst)
        return inst

    def _cap_reg(*args, **kwargs):
        inst = orig_reg_cls(*args, **kwargs)
        captured_registries.append(inst)
        return inst

    srv_cfg_obj = configfile(conf=str(srv_dir / "config.yaml"))
    with (
        patch("connpy.grpc_layer.server.grpc.server", side_effect=_cap_srv),
        patch("connpy.grpc_layer.server.SftpServicer", side_effect=_cap_sftp),
        patch("connpy.grpc_layer.user_registry.UserRegistry", side_effect=_cap_reg),
    ):
        e2e_srv = grpc_server.serve(srv_cfg_obj, port=0, bind_host="127.0.0.1")

    try:
        port = bound_ports[0]
        sftp_servicer = created_sftp_servicers[0]
        registry = captured_registries[0]
        cert_pem = (srv_dir / "certs" / "ca.crt").read_bytes()

        # Unlock alice's live provider secret_store on the server
        alice_live_prov = registry.get_provider("alice")
        alice_live_prov.config.secret_store.unlock_with_passphrase(_TEST_PW, cache_session=False)

        raw_ch = grpc.secure_channel(
            f"127.0.0.1:{port}",
            grpc.ssl_channel_credentials(root_certificates=cert_pem),
            options=[("grpc.enable_http_proxy", 0)],
        )
        try:
            # 1. Unauthenticated calls to ALL 8 RPCs abort with UNAUTHENTICATED
            unauth_stub = connpy_pb2_grpc.SftpServiceStub(raw_ch)
            for call in (
                lambda: unauth_stub.list_dir(connpy_pb2.SftpListDirRequest(node_id="router1")),
                lambda: unauth_stub.stat(connpy_pb2.SftpStatRequest(node_id="router1")),
                lambda: unauth_stub.mkdir(connpy_pb2.SftpMkdirRequest(node_id="router1", path="d")),
                lambda: unauth_stub.remove(connpy_pb2.SftpRemoveRequest(node_id="router1", path="f")),
                lambda: unauth_stub.rename(connpy_pb2.SftpRenameRequest(node_id="router1", old_path="a", new_path="b")),
                lambda: list(unauth_stub.download(connpy_pb2.SftpDownloadRequest(node_id="router1", path="f"))),
                lambda: unauth_stub.upload(iter([connpy_pb2.SftpUploadChunk(header=connpy_pb2.SftpUploadHeader(node_id="router1", remote_path="f"))])),
                lambda: unauth_stub.search(connpy_pb2.SftpSearchRequest(node_id="router1")),
            ):
                with pytest.raises(grpc.RpcError) as exc_u:
                    call()
                assert exc_u.value.code() == grpc.StatusCode.UNAUTHENTICATED

            # Login alice & bob -> build client channels via ServiceProvider(mode="remote")
            auth_stub = connpy_pb2_grpc.AuthServiceStub(raw_ch)
            alice_tok = auth_stub.login(connpy_pb2.LoginRequest(username="alice", password="AlicePass123!")).token
            bob_tok = auth_stub.login(connpy_pb2.LoginRequest(username="bob", password="BobPass123!")).token

            alice_client_dir = tmp_path / "cli_alice"
            alice_client_dir.mkdir(mode=0o700)
            (alice_client_dir / "ca.crt").write_bytes(cert_pem)
            _write_0600_yaml(
                alice_client_dir / "config.yaml",
                {
                    "config": {"tls": {"ca_cert": str(alice_client_dir / "ca.crt")}},
                    "connections": {},
                    "profiles": {},
                },
            )
            bob_client_dir = tmp_path / "cli_bob"
            bob_client_dir.mkdir(mode=0o700)
            (bob_client_dir / "ca.crt").write_bytes(cert_pem)
            _write_0600_yaml(
                bob_client_dir / "config.yaml",
                {
                    "config": {"tls": {"ca_cert": str(bob_client_dir / "ca.crt")}},
                    "connections": {},
                    "profiles": {},
                },
            )

            monkeypatch.delenv("CONNPY_TOKEN", raising=False)
            monkeypatch.setattr(
                TokenStore,
                "_get_secure_keyring_backend",
                staticmethod(lambda: None),
            )
            alice_cli_cfg = configfile(conf=str(alice_client_dir / "config.yaml"))
            bob_cli_cfg = configfile(conf=str(bob_client_dir / "config.yaml"))
            TokenStore.for_config(alice_cli_cfg).save_token(
                alice_tok, f"grpcs://127.0.0.1:{port}", force_backend="file"
            )
            TokenStore.for_config(bob_cli_cfg).save_token(
                bob_tok, f"grpcs://127.0.0.1:{port}", force_backend="file"
            )
            alice_prov = ServiceProvider(
                alice_cli_cfg,
                mode="remote",
                remote_host=f"127.0.0.1:{port}",
            )
            bob_prov = ServiceProvider(
                bob_cli_cfg,
                mode="remote",
                remote_host=f"127.0.0.1:{port}",
            )

            try:
                # 2. Authenticated multi-user E2E upload (stream_unary) & download (unary_stream)
                up_alice = alice_prov.sftp.upload("router1", "uploaded_alice.bin", b"ALICE_STREAM_DATA" * 6000)
                assert up_alice["bytes_written"] == len(b"ALICE_STREAM_DATA" * 6000)
                assert (alice_root / "uploaded_alice.bin").read_bytes() == b"ALICE_STREAM_DATA" * 6000
                assert not (bob_root / "uploaded_alice.bin").exists()

                dl_alice = b"".join(c["data"] for c in alice_prov.sftp.download("router1", "uploaded_alice.bin"))
                assert dl_alice == b"ALICE_STREAM_DATA" * 6000

                # Bob's "router1" is strictly isolated
                bob_list = [e["name"] for e in bob_prov.sftp.list_dir("router1", "")["entries"]]
                assert bob_list == ["bob_only.txt"]
                with pytest.raises(ConnpyError) as exc_bob_dl:
                    list(bob_prov.sftp.download("router1", "uploaded_alice.bin"))
                assert exc_bob_dl.value.grpc_code == grpc.StatusCode.NOT_FOUND

                # Single server-wide pool holds sessions for both alice and bob
                stats = sftp_servicer._pool.snapshot_stats()
                assert stats["total_idle"] == 2
                assert stats["user_idle"] == {("user", "alice"): 1, ("user", "bob"): 1}

                # 3. Generator-aware @handle_errors on SftpStub.download translates mid-stream errors
                with pytest.raises(ConnpyError) as exc_missing:
                    list(alice_prov.sftp.download("router1", "does_not_exist.bin"))
                assert exc_missing.value.grpc_code == grpc.StatusCode.NOT_FOUND

                # 4. Mid-stream client cancel during upload cleans up .connpy-part-* via uncancellable finally
                send_started = threading.Event()
                release_send = threading.Event()

                def _cancel_mid_upload():
                    yield connpy_pb2.SftpUploadChunk(
                        header=connpy_pb2.SftpUploadHeader(
                            node_id="router1",
                            remote_path="alice_only.txt",
                            collision_mode=1,
                            expected_size=200_000,
                        ),
                        chunk_data=b"Z" * 65_536,
                    )
                    send_started.set()
                    release_send.wait(timeout=5.0)

                auth_stub_sftp = connpy_pb2_grpc.SftpServiceStub(alice_prov._channel)
                up_future = auth_stub_sftp.upload.future(_cancel_mid_upload())
                assert send_started.wait(timeout=5.0)
                _wait_until(
                    lambda: any("connpy-part" in p.name for p in alice_root.iterdir()),
                    timeout=3.0,
                )
                up_future.cancel()
                release_send.set()
                with pytest.raises((grpc.RpcError, grpc.FutureCancelledError)):
                    up_future.result(timeout=5.0)
                _wait_until(lambda: not list(alice_root.glob("*.connpy-part-*")), timeout=3.0)
                assert not list(alice_root.glob("*.connpy-part-*"))
                assert (alice_root / "alice_only.txt").read_bytes() == b"ALICE_INIT"

                # 5. Locked-vault bypass counterexample (without changing disk mtimes!)
                assert any(e["name"] == "alice_only.txt" for e in alice_prov.sftp.list_dir("router1", "")["entries"])
                alice_pid_before_lock = [
                    e["pid"] for e in _read_argv_log(info["argv_log"]) if e["host"] == "10.10.1.1"
                ][-1]
                assert _is_pid_alive(alice_pid_before_lock)
                assert sftp_servicer._pool.snapshot_stats()["user_idle"].get(("user", "alice"), 0) == 1
                alice_live_prov.config.secret_store.lock(local_only=True)
                with pytest.raises(KeybagLockedError) as exc_locked:
                    alice_prov.sftp.list_dir("router1", "")
                assert exc_locked.value.grpc_code == grpc.StatusCode.FAILED_PRECONDITION
                assert sftp_servicer._pool.snapshot_stats()["user_idle"].get(("user", "alice"), 0) == 0
                _wait_until(lambda: not _is_pid_alive(alice_pid_before_lock), timeout=2.0)
                # Bob's idle session remains untouched, Alice's SSH process was evicted & killed
                assert sftp_servicer._pool.snapshot_stats()["user_idle"].get(("user", "bob"), 0) == 1
                assert not _is_pid_alive(alice_pid_before_lock)

                # Unlock again & verify password rotation invalidates node_fingerprint
                alice_live_prov.config.secret_store.unlock_with_passphrase(_TEST_PW, cache_session=False)
                assert any(e["name"] == "alice_only.txt" for e in alice_prov.sftp.list_dir("router1", "")["entries"])
                old_alice_pid = [
                    e["pid"] for e in _read_argv_log(info["argv_log"]) if e["host"] == "10.10.1.1"
                ][-1]
                assert _is_pid_alive(old_alice_pid)

                # Rotate password in alice's config.yaml
                enc_pw2 = alice_live_prov.config.secret_store.encrypt(
                    "PwAlice2",
                    owner_scope=f"node:{alice_uid}",
                    field_type="node.password",
                )
                alice_live_prov.config.transactional_update(
                    lambda c: c.connections["router1"].update({"user": "u1b", "password": enc_pw2})
                )
                registry.get_provider("alice").config.secret_store.unlock_with_passphrase(_TEST_PW, cache_session=False)
                assert any(e["name"] == "alice_only.txt" for e in alice_prov.sftp.list_dir("router1", "")["entries"])
                _wait_until(lambda: not _is_pid_alive(old_alice_pid), timeout=2.0)
                assert not _is_pid_alive(old_alice_pid)

                # 6. In-flight eviction race counterexample & lock-free callback proof
                (alice_root / "slow.bin").write_bytes(b"S" * 1024)
                lock_held_in_cb: list[bool] = []
                registry.register_evict_callback(lambda _u: lock_held_in_cb.append(registry._lock.locked()))

                dl_started = threading.Event()
                dl_chunks: list[bytes] = []

                def _slow_dl():
                    for ch in alice_prov.sftp.download("slow_router", "slow.bin"):
                        dl_started.set()
                        if ch["data"]:
                            dl_chunks.append(ch["data"])

                t_dl = threading.Thread(target=_slow_dl)
                t_dl.start()
                assert dl_started.wait(timeout=5.0)
                slow_pid = [
                    e["pid"] for e in _read_argv_log(info["argv_log"]) if e["host"] == "10.10.3.3"
                ][-1]

                # Evict alice while slow_router download holds an active lease
                registry.evict("alice")
                assert lock_held_in_cb and all(v is False for v in lock_held_in_cb)
                t_dl.join(timeout=5.0)
                assert b"".join(dl_chunks) == b"S" * 1024
                _wait_until(lambda: not _is_pid_alive(slow_pid), timeout=2.0)
                # Lease release detected bumped _scope_gen -> killed slow_pid & 0 idle sessions for alice!
                assert not _is_pid_alive(slow_pid)
                assert sftp_servicer._pool.snapshot_stats()["user_idle"].get(("user", "alice"), 0) == 0
            finally:
                alice_prov.close()
                bob_prov.close()
        finally:
            raw_ch.close()
    finally:
        e2e_srv.stop(grace=0)

    # All spawned SSH processes reaped cleanly on server.stop()
    _wait_until(lambda: all(not _is_pid_alive(p) for p in _read_pids(info["pid_log"])), timeout=2.0)
    assert all(not _is_pid_alive(p) for p in _read_pids(info["pid_log"]))


def test_pool_reservation_rollback_on_dial_failure_and_lru_eviction(tmp_path):
    pool = SftpSessionPool(
        policy=SftpPolicyConfig(
            max_file_size_bytes=4096,
            idle_ttl_seconds=60.0,
            max_sessions_per_user=1,
            max_total_sessions=2,
        ),
        start_reaper=False,
    )
    try:
        def _boom():
            raise SftpTransportError("dial failed")

        for _ in range(3):
            with (
                pytest.raises(SftpTransportError),
                pool.acquire(("user", "alice"), "n1", "fp1", _boom),
            ):
                pass
        # Failed dials must NEVER leak active slots
        assert pool.snapshot_stats()["total_active"] == 0

        # Active slot exhaustion raises SftpResourceExhaustedError when idle == 0
        held = threading.Event()
        entered = threading.Event()
        sess_mock = MagicMock(spec=SftpClientSession)
        sess_mock.is_alive.return_value = True

        def _hold():
            with pool.acquire(("user", "alice"), "n1", "fp1", lambda: sess_mock):
                entered.set()
                held.wait(timeout=3.0)

        t = threading.Thread(target=_hold)
        t.start()
        assert entered.wait(timeout=2.0)
        with (
            pytest.raises(SftpResourceExhaustedError),
            pool.acquire(("user", "alice"), "n2", "fp2", lambda: sess_mock),
        ):
            pass
        held.set()
        t.join(timeout=2.0)
        assert pool.snapshot_stats()["total_idle"] == 1
    finally:
        pool.close_all()


def test_password_rotation_invalidates_node_fingerprint_without_registry_evict(
    tmp_path, monkeypatch
):
    remote_root = tmp_path / "rot_root"
    remote_root.mkdir(mode=0o700)
    (remote_root / "ok.txt").write_bytes(b"1")
    info = _install_fake_ssh(
        tmp_path,
        monkeypatch,
        hosts_cfg={
            "rot.host": {"root_dir": str(remote_root), "users": {"u1": "Pw1", "u2": "Pw2"}},
        },
    )
    cfg = _make_node_cfg(
        tmp_path,
        connections={
            "r1": {
                "host": "rot.host",
                "protocol": "ssh",
                "user": "u1",
                "password": "Pw1",
                "type": "connection",
            }
        },
    )
    svc = SftpService(cfg)
    try:
        assert svc.list_dir("r1", "")["entries"][0]["name"] == "ok.txt"
        pids1 = _read_pids(info["pid_log"])
        assert len(pids1) == 1 and _is_pid_alive(pids1[0])

        # Mutate password in-memory (no registry evict) -> fingerprint mismatch evicts old idle SSH
        cfg.connections["r1"]["user"] = "u2"
        cfg.connections["r1"]["password"] = "Pw2"
        assert svc.list_dir("r1", "")["entries"][0]["name"] == "ok.txt"
        pids2 = _read_pids(info["pid_log"])
        assert len(pids2) == 2
        _wait_until(lambda: not _is_pid_alive(pids1[0]), timeout=2.0)
        assert not _is_pid_alive(pids1[0])
        assert _is_pid_alive(pids2[1])
    finally:
        svc.close()
