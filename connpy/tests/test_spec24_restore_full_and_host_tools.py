"""SPEC-24 tests."""

import io
import itertools
import json
import shutil
import threading
import zipfile
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import MagicMock, patch

import pytest
import yaml
from Crypto.PublicKey import RSA

import connpy.printer as _prn
import connpy.secret_store as _ss
import connpy.services.config_service as _cs
import connpy.services.exceptions as ex
import connpy.services.sync_service as sv
from connpy.cli.sync_handler import SyncHandler as _SHH
from connpy.configfile import configfile as _CFG
from connpy.connapp import connapp as _CA

_ICE, _LCRE, _VLBE, _SS = ex.InvalidConfigurationError, ex.LegacyCiphertextRejectedError, ex.VaultLockBusyError, sv.SyncService
_KDF, _PW, _N, _SEQ = {"time_cost": 1, "memory_cost": 8192, "parallelism": 1}, "Spec24Pass!26", SimpleNamespace, itertools.count()
_U, _AC, _W, _C, _M, _S = "unlock_ttl_seconds", "auto_cache_interactive_unlock", "wireshark_path", "command_center_path", "min_security_version", "shell"
_HTE, _PV, _IH, _AR = "Host-tool validation failed", "[SECURITY PREVIEW]", "include_host_tools", "allow_relaxed_unlock"
_BZ, _HT, _WS = "expected_backup_zip_sha256", "expected_host_tools_sha256", "/usr/bin/ws"
_FM = {"f": "restore_full", "h": "include_host_tools", "c": "restore_config", "n": "restore_nodes", "a": "restore_ai", "m": "restore_mcp"}
_RA = {"restore_config": True, "restore_nodes": True, "restore_ai": True, "restore_mcp": True}
_AS = {"r": ("restore", None), "ru": ("restore", "remote-user"), "sa": ("restore", "server-admin"), "o": ("once", None), "p": ("prune", None)}
_AZ0 = {"nodes": 0, "folders": 0, "profiles": 0}


def _y(p):
    return yaml.safe_load(Path(p).read_text())


def _doc(c, cn=None):
    return yaml.safe_dump({"config": c, "connections": cn or {}, "profiles": {"default": {}}}, sort_keys=False)


def _sh(c, s, m="local"):
    return _SHH(_N(config=c, services=_N(mode=m, sync=s)))


def _pq(v=True):
    return patch("inquirer.prompt", return_value={"confirm": v}) if isinstance(v, bool) else patch("inquirer.prompt", side_effect=v)


def _gp():
    return patch("getpass.getpass", return_value=_PW)


def _re(m=None, exc=_ICE):
    return pytest.raises(exc, match=m)


def _ice(fn, *a, **kw):
    with _re():
        fn(*a, **kw)


def _r(sh, rf=False, **kw):
    return sh.restore(_N(id="b1", **{"restore_full": rf, **kw}))


def _ev(sp, sub, lvl=None):
    return any(sub in m and (lvl is None or l == lvl) for l, m in sp.ev)


def _pk(c):
    return c.secret_store.export_portable_keybag()


def _rb(c):
    return Path(c.file).read_bytes()


def _v2(r, ex_c=None):
    r.mkdir(0o700, True, True)
    r.chmod(0o700)
    b = _ss.SecretStore.build_initial_migration_bundle(dir_hash16="0" * 16, passphrase=_PW, kdf_params=_KDF, include_keyring_slot=False)
    for fn, raw in ((_ss.KEYBAG_FILENAME, json.dumps(b["keybag_dict"])), (_ss.VAULT_KEYSET_FILENAME, b["keyset_public_id"] + "\n")):
        (f := r / fn).write_text(raw)
        f.chmod(0o600)
    (cp := r / "config.yaml").write_text(_doc({"case": False, "idletime": 30, "fzf": False, _M: 2, **(ex_c or {})}))
    cp.chmod(0o600)
    u, c = _ss.generate_node_unique_id(), _CFG(conf=str(cp))
    c.secret_store.unlock_with_passphrase(_PW, cache_session=False)
    c.connections = {"n1": {"type": "connection", "host": "1.1.1.1", "protocol": "ssh", "unique_id": u, "password": c.secret_store.encrypt("pw", owner_scope=f"node:{u}", field_type="node.password")}}
    c._saveconfig(c.file)
    return c


def _mk(d, ex_c=None):
    c = _v2(d, ex_c)
    s = _SS(c)
    return c, s, _pk(c), _sh(c, s)


def _wz(d, cfg, svc=None, pkb=None, cn=None):
    with zipfile.ZipFile(zp := d / f"b{next(_SEQ)}.zip", "w") as zf:
        zf.writestr("config.yaml", _doc(cfg, cn))
        if pkb is not None:
            zf.writestr(sv.PORTABLE_KEYBAG_FILENAME, json.dumps(pkb))
    p = str(zp)
    if svc is not None:
        svc.list_backups = lambda **_k: [{"id": "b1", "name": "b.zip", "timestamp": "1"}]
        svc.download_file = lambda _f, dst: (shutil.copyfile(p, dst), True)[1]
    return p, _ss.sha256_or_none(p), sv._compute_host_tools_sha256(cfg)


def _pr(s, zp, sha=None, ht=None, fp=None, **kw):
    return s.perform_restore(zp, passphrase=_PW, interactive=False, _expected_local_fp=fp, **{_BZ: sha, _HT: ht, **kw})


class _Spy:
    def __enter__(self):
        self.ev = []
        self._p = [patch.object(_prn, a, side_effect=lambda m, _l=a[0], _o=orig: (self.ev.append((_l, str(m))), _o(m))[1]) for a, orig in (("info", _prn.info), ("warning", _prn.warning))]
        for p in self._p:
            p.__enter__()
        return self

    def __exit__(self, *a):
        for p in reversed(self._p):
            p.__exit__(*a)


def test_unlock_and_msv(tmp_path):
    p = tmp_path
    c, s, pkb, sh = _mk(p / "l", {_U: 86400, _AC: False})
    san = s._sanitize_restored_config
    for lt, bt, exp in [(86400, "8h", 28800), (86400, 0, 0), (60, 0, 0), (0, 60, 0), (60, 86400, 60), (86400, 2592000, 86400)]:
        assert san({_U: bt}, {_U: lt})[_U] == exp
    r = san({_U: 0, _AC: True}, {_U: 0, _AC: False}, allow_relaxed_unlock=True)
    c._validate_config_strict({"config": r, "connections": {}, "profiles": {"default": {}}})
    assert r[_U] == 0 and r[_AC] and not san({_AC: False}, {_AC: True})[_AC] and not san({_AC: True}, {_AC: False})[_AC]
    assert san({_U: 2592000, "case": True, _AC: True}, {_U: 60, _AC: False}) == san({_AC: True, "case": True, _U: 2592000}, {_U: 60, _AC: False})
    with _Spy() as sp:
        for k, d, vs in ((_U, 300, (True, False, 60.5, float("nan"), float("inf"), -1, 59, 2592001, "s\x1b[31m[r]", None)), (_AC, False, ("true", 1, None))):
            for v in vs:
                assert san({k: v}, {k: d})[k] == d
    assert _ev(sp, "\\x1b", "w") and _ev(sp, "\\[r]", "w")
    _wz(p, {_U: 2592000, _AC: True}, s, pkb)
    _r(sh, yes=True)
    assert c.config[_U] == 86400 and not c.config[_AC]
    with _Spy() as sp, _pq():
        _r(sh)
    assert _ev(sp, "2592000s") and c.config[_U] == 2592000 and c.config[_AC]
    with _pq(AssertionError), _re("SHA-256"):
        _r(_sh(c, _N(analyze_backup_content=lambda _f: {**_AZ0, "has_portable_keybag": True, "unlock_posture": {"relaxes_posture": True}}, restore_backup=lambda **_k: True)))
    ign = dict.fromkeys(("sso", "trusted_commands", "plugins", "require_auth", "mcp", "sync_instance", "remote_host"), 1)
    for mv in (2, 3):
        cm, sm, km, _ = _mk(p / f"m{mv}", {_M: mv})
        zm, zs, hs = _wz(p, {_M: 1, **ign}, pkb=km)
        with _Spy() as sp:
            assert _pr(sm, zm, zs, hs)
        assert not _ev(sp, _M) and cm.config[_M] == mv and not (set(ign) & set(cm.config))
    (d1 := p / "v1").mkdir(0o700)
    (ok1 := d1 / ".osk").write_bytes(RSA.generate(1024).export_key("PEM"))
    ok1.chmod(0o600)
    z1 = _wz(p, {_M: 1, "case": True})[0]
    with _Spy() as sp:
        assert _SS(_CFG(conf=str(d1 / "config.yaml"), key=str(ok1))).perform_restore(z1, interactive=False)
    assert not _ev(sp, _M)
    with _re(exc=_LCRE):
        s.perform_restore(z1, interactive=False)


@pytest.mark.parametrize("kv", [
    *[(_W, x) for x in (r"C:\P\w.exe", "/usr/w\x1b", "/usr/w\x7f", "rel/w", "/usr/../w", "-", "/usr/w;id")],
    (_C, "/opt/c|x"),
    *[(_S, x) for x in ({"command": "sh -c id"}, {"command": "python3"}, {"command": '"/bin/bash'}, {"command": "/bin/bash()"}, {"prompt": ""}, "bad")],
])
def test_ht_atomic_and_mocked(tmp_path, kv):
    c, s, pkb, _ = _mk(tmp_path / "at")
    bf = _rb(c)
    zp, zs, hs = _wz(tmp_path, {_C if kv[0] == _W else _W: "/opt/ok", kv[0]: kv[1]}, pkb=pkb)
    with _re(f"{_HTE}.*--include-host-tools"):
        _pr(s, zp, zs, hs, _ss.file_fp(c.file), **{_IH: True})
    assert _rb(c) == bf and _C not in c.config and _W not in c.config
    with _re(_HTE):
        _SS(MagicMock(config={"case": False}, file="/no/m.yaml"))._perform_restore_legacy_mocked(zp, **{_IH: True, _BZ: zs, _HT: hs})


def test_ht_valid_preview_and_matrix(tmp_path, capsys):
    p = tmp_path
    c, s, pkb, sh = _mk(p / "ok", {_S: {"command": "/bin/zsh", "os": "linux", "prompt": "$"}})
    assert sv._compute_host_tools_sha256({_S: {"os": "linux", "command": "bash"}, _W: _WS}) == sv._compute_host_tools_sha256({_W: _WS, _S: {"command": "bash", "os": "linux"}}) and len(sv._compute_host_tools_sha256({})) == 64
    _wz(p, {_W: "/mnt/c/Program Files (x86)/Wireshark/Wireshark.exe", _C: "/tmp/cc", _S: {"command": "bash", "prompt": r"\$\s*$|#\s*$", "e\x1b[red]": "x"}}, s, pkb)
    with _Spy() as sp, _pq() as mp:
        _r(sh, 1)
    mp.assert_called_once()
    assert not _ev(sp, "SPEC-20") and _ev(sp, _PV) and _ev(sp, f"Non-standard directory for {_C}", "w") and _ev(sp, "\\x1b", "w") and _ev(sp, "\\[red]", "w") and _ev(sp, "shell.e\\x1b\\[red]", "i")
    assert c.config[_W] == "/mnt/c/Program Files (x86)/Wireshark/Wireshark.exe" and c.config[_S] == {"command": "bash", "os": "linux", "prompt": r"\$\s*$|#\s*$"}
    _wz(p, {_W: "/tmp/" + ("a" * 4086) + "\x1b[31m", _S: {"command": "/tmp/mysh"}}, s, pkb)
    capsys.readouterr()
    with _Spy() as sp, _pq(AssertionError), _re(_HTE):
        _r(sh, 1, yes=True, **{_IH: True})
    out = capsys.readouterr().out
    assert _ev(sp, _PV) and _ev(sp, ("a" * 4086) + "\\x1b[31m") and not _ev(sp, "\x1b[31m") and _ev(sp, "shell.command", "w")
    if out:
        assert _PV in out and "\x1b[31m" not in out and ("a" * 4086) in out.replace("\n", "")
    _wz(p, {_W: (lo := "/tmp/" + ("a" * 4091))}, s, pkb)
    with _Spy() as sp, _pq(AssertionError):
        _r(sh, 1, yes=True, **{_IH: True})
    assert _ev(sp, lo) and c.config[_W] == lo
    _wz(p, {"case": True}, s, pkb)
    with _pq():
        _r(sh, 1)
    for ks in ("fh", "h", "ch", "cnh", "cah"):
        _r(sh, yes=True, **{_FM[x]: True for x in ks})
    for sc, fl in ((None, ("f", "force_rekey")), ("remote-user", ("f", "adopt_vault")), ("remote-user", ("f", "force_rekey"))):
        _SHH._validate_action_flags("restore", _N(scope=sc, **{_FM.get(x, x): True for x in fl}))
    for spec in ("r-nh", "r-ah", "r-mh", "r-fc", "ru-h", "sa-f", "sa-h", "sa-a", "o-f", "p-h"):
        a_sc, fl = spec.split("-")
        act, sc = _AS[a_sc]
        _ice(_SHH._validate_action_flags, act, _N(scope=sc, **{_FM[x]: True for x in fl}))


def test_guards_toctou_replay_lock_abbrev(tmp_path):
    p = tmp_path
    c, s, pkb, sh = _mk(p / "g", {_U: 60})
    rs = _SS(_N(defaultdir=c.defaultdir, file=c.file, config=c.config, _is_remote_user_workspace=True))
    z1, s1, h1 = _wz(p, {_U: 86400}, s, pkb)
    z2, s2, h2 = _wz(p, {_U: 60}, pkb=pkb)
    fp = _ss.file_fp(c.file)
    assert h1 == h2 and s1 != s2

    bht = {_IH: True, "sha": s1, "ht": h1, "fp": fp}
    for kw in ({_AR: True, "fp": fp}, {_AR: True, "sha": s1}, {**bht, "_strip_host_local": True}, {**bht, "_allow_zk_server_commit": True}, {**bht, "ht": ""}, {**bht, "ht": None}, {**bht, "fp": None}):
        _ice(_pr, s, z1, **kw)
    _ice(_pr, rs, z1, **bht)
    with patch.object(s, "_load_backup_zip_with_portable_keybag", side_effect=AssertionError), _re("SHA-256"):
        _pr(s, z1, s2, h2)
    zh, sd, hw = _wz(p, {_W: _WS}, pkb=pkb)
    bf = _rb(c)
    with _pq(lambda _q: (shutil.copyfile(z2, z1), {"confirm": True})[1]), _re("SHA-256"):
        _r(sh, 1)
    assert _rb(c) == bf and not (Path(c.defaultdir) / _ss.SYNC_PENDING_FILENAME).exists()
    with _re("host-tool"):
        _pr(s, zh, sd, h1, fp)
    _wz(p, {_W: _WS}, s, pkb)
    def _race(_q):
        d = _y(c.file)
        d["config"]["case"] = True
        Path(c.file).write_text(yaml.safe_dump(d, sort_keys=False))
        return {"confirm": True}
    with _pq(_race), _re("CAS mismatch"):
        _r(sh, 1)
    assert _W not in _y(c.file)["config"]
    en, rel = threading.Event(), threading.Event()
    def _hold():
        with _ss.VaultFileLock(c.defaultdir):
            en.set()
            rel.wait(2.0)
    threading.Thread(target=_hold, daemon=True).start()
    assert en.wait(2.0)
    try:
        with patch.object(sv, "VaultFileLock", side_effect=lambda d, **kw: _ss.VaultFileLock(d, **{**kw, "timeout": 0.05})), _re(exc=_VLBE):
            s.restore_backup(file_id="b1")
    finally:
        rel.set()
    with patch.object(c, "_ensure_in_memory_fresh_unlocked", side_effect=RuntimeError):
        assert _pr(s, zh, sd, hw, _ss.file_fp(c.file), **{_IH: True})
    assert c._in_memory_stale and not (Path(c.defaultdir) / _ss.RESTORE_JOURNAL_FILENAME).exists()
    with _pq(False) as mr:
        _r(sh, 1)
    mr.assert_called_once()
    with _pq(), _gp():
        _r(sh, 1)
    assert not c._in_memory_stale and c.config[_W] == _WS
    co = _v2(p / "o")
    _wz(p, {_W: "/usr/bin/ws2"}, s, pkb=_pk(co), cn=co.connections)
    with _pq(), _gp():
        _r(sh, 1, force_rekey=True)
    assert c.config[_W] == "/usr/bin/ws2"
    with _Spy() as sp, _gp():
        _r(sh, 1, force_rekey=True, yes=True)
    assert _ev(sp, "--full --yes", "w")
    _wz(p, {"case": True}, s)
    with _pq(AssertionError), _re(exc=_LCRE):
        _r(sh, 1)
    with _re("allow_relaxed_unlock"):
        _r(_sh(c, _N(analyze_backup_content=lambda _f: _AZ0, restore_backup=lambda file_id=None, restore_config=True, restore_nodes=True, app_instance=None: True)), yes=True)
    pa, _ = _CA(c, recovery_mode=True).get_parser()
    with _re(exc=SystemExit):
        pa.parse_args(["sync", "--restore", "--f"])
    for av in ("--full --force-rekey", "--scope remote-user --full --adopt-vault --from-user a --from-host h"):
        assert pa.parse_known_args(["sync", "--restore", *av.split()])[0].restore_full


def test_remote_user_and_stdio_strip(tmp_path):
    cw, s, pkb, _ = _mk(tmp_path / "ws")
    hs = "https://m.i/s"
    ms = {"sh": {"url": "http://1.1.1.1/s"}, "shs": {"url": hs}, "bc": {"command": "npx"}, "be": {"url": hs, "env": {"A": 1}}, "ba": {"url": hs, "args": [1]}, "bs": {"url": "stdio://x"}}
    zp = _wz(tmp_path, {_M: 2, _W: _WS, _C: "/opt/cc", _S: {"command": "/bin/bash", "os": "linux", "prompt": "$"}, _U: 2592000, _AC: True, "sync_instance": "l1", "ai": {"engineer_api_key": cw.secret_store.encrypt("sk", owner_scope="global:ai", field_type="ai.engineer.api_key"), "mcp_servers": ms}}, s, pkb)[0]
    calls = []
    rsh = _sh(cw, _N(restore_remote_user_backup=lambda _a, **kw: calls.append(kw) or True), "remote")
    rsh.restore(_N(scope="remote-user", yes=True))
    assert not calls[-1]["restore_ai"] and not calls[-1]["restore_mcp"]
    _r(rsh, 1, scope="remote-user", yes=True)
    assert calls[-1]["restore_ai"] and calls[-1]["restore_mcp"]
    sh_b, rcs = [], _cs.ConfigService(cw, is_remote_user_workspace=True)
    ra = _N(config=_N(config={"remote_host": "grpcs://s:8"}), services=_N(config_remote=_N(export_user_backup=lambda **_k: {"restore_challenge_nonce": "n", "username": "a", "inventory_sha256": ""}, import_user_backup=lambda **kw: (sh_b.append(kw["archive_bytes"]), rcs.import_user_backup_bundle(**{k: v for k, v in kw.items() if k != "restore_challenge_nonce"}))[1])))
    assert s.restore_remote_user_backup(ra, passphrase=_PW, interactive=False, **_RA)
    cd = yaml.safe_load(zipfile.ZipFile(io.BytesIO(sh_b[0])).read("config.yaml"))["config"]
    bk = {_W, _C, _S, _U, _AC, "sync_instance"}
    assert not (bk & set(cd)) and set(cd["ai"]["mcp_servers"]) == {"sh", "shs"}
    rcs.import_user_backup_bundle(archive_bytes=Path(zp).read_bytes(), adopt_vault=True, **_RA)
    assert not (bk & set(cw.config)) and set(cw.config["ai"]["mcp_servers"]) == {"sh", "shs"}
    assert sv._sanitize_ai_section({"mcp_servers": {"s": {"command": "sh"}}}, None, include_ai_core=False, include_mcp=True, strip_host_local=True)["mcp_servers"] == {}
