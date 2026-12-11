"""Verification & counterexample tests for startup cache optimization and `connpy shell` fast-path."""

from __future__ import annotations

import asyncio
import io
import json
import os
import sys
from contextlib import nullcontext
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import MagicMock, patch

import pytest
import yaml

import connpy.__main__ as connpy_main
import connpy.configfile  # noqa: F401
from connpy.cli import shell_fastpath as sfp
from connpy.configfile import configfile
from connpy.core import node
from connpy.secret_store import (
    KEYBAG_FILENAME,
    MIGRATE_JOURNAL_FILENAME,
    RESTORE_JOURNAL_FILENAME,
    SYNC_PENDING_FILENAME,
    SecretStore,
)
from connpy.services.exceptions import (
    ConnpyError,
    InvalidConfigurationError,
    KeybagIntegrityError,
)

_CFG_MOD = sys.modules["connpy.configfile"]
_CFG_CLS = configfile.cls


def _write_v2_vault(d: Path, *, corrupt_yaml: bytes | None = None, sync_enabled: bool = False) -> Path:
    d.mkdir(parents=True, exist_ok=True)
    os.chmod(d, 0o700)
    bundle = SecretStore.build_initial_migration_bundle(
        dir_hash16="0" * 16,
        passphrase="TestPassphrase2026!",
        kdf_params={"time_cost": 1, "memory_cost": 8192, "parallelism": 1},
        include_keyring_slot=False,
    )
    kb = d / KEYBAG_FILENAME
    kb.write_text(json.dumps(bundle["keybag_dict"]), encoding="utf-8")
    os.chmod(kb, 0o600)
    cfg_path = d / "config.yaml"
    if corrupt_yaml is not None:
        cfg_path.write_bytes(corrupt_yaml)
    else:
        doc = {
            "config": {
                "case": False,
                "idletime": 30,
                "fzf": False,
                "sync": sync_enabled,
                "min_security_version": 2,
                "service_mode": "remote",
                "remote_host": "grpcs://127.0.0.1:8048",
                "shell": {"command": "/bin/sh", "os": "linux", "prompt": r"\$\s*$"},
                "theme": {"info": "#88c0d0"},
            },
            "connections": {},
            "profiles": {"default": {"host": "", "protocol": "ssh", "port": "", "user": "", "password": "", "options": "", "logs": "", "tags": "", "jumphost": ""}},
        }
        cfg_path.write_text(yaml.dump(doc, default_flow_style=False, sort_keys=False), encoding="utf-8")
    os.chmod(cfg_path, 0o600)
    return cfg_path


def test_enc_v2_cache_hit_skips_yaml_parse_and_rewrite_even_when_older_mtime(tmp_path: Path):
    cfg_path = _write_v2_vault(tmp_path / "v2_cache")
    cache_path = cfg_path.parent / ".config.cache.json"

    c1 = configfile(conf=str(cfg_path), key=str(cfg_path.parent / ".osk"))
    assert c1.config["min_security_version"] == 2
    assert cache_path.exists()

    # Force cache mtime <= yaml mtime to prove SHA-256 gate ignores stale mtime ordering
    yaml_mtime = os.path.getmtime(cfg_path)
    os.utime(cache_path, (yaml_mtime - 60, yaml_mtime - 60))

    with patch.object(_CFG_MOD, "_fast_yaml_safe_load", wraps=_CFG_MOD._fast_yaml_safe_load) as spy_parse, \
         patch.object(_CFG_CLS, "_atomic_write_text_unlocked", wraps=_CFG_CLS._atomic_write_text_unlocked, autospec=True) as spy_write:
        c2 = configfile(conf=str(cfg_path), key=str(cfg_path.parent / ".osk"))
    assert spy_parse.call_count == 0
    assert spy_write.call_count == 0
    assert c2.config["remote_host"] == "grpcs://127.0.0.1:8048"

    # Updated YAML -> SHA mismatch forces YAML reload and cache refresh
    updated = cfg_path.read_text(encoding="utf-8").replace("8048", "9048")
    cfg_path.write_text(updated, encoding="utf-8")
    with patch.object(_CFG_MOD, "_fast_yaml_safe_load", wraps=_CFG_MOD._fast_yaml_safe_load) as spy_parse:
        c3 = configfile(conf=str(cfg_path), key=str(cfg_path.parent / ".osk"))
    assert spy_parse.call_count == 1
    assert c3.config["remote_host"] == "grpcs://127.0.0.1:9048"


def test_skip_cache_read_vs_no_wipe_guards(tmp_path: Path):
    vdir = tmp_path / "guards"
    cfg_path = _write_v2_vault(vdir)
    c1 = configfile(conf=str(cfg_path), key=str(vdir / ".osk"))
    assert (vdir / ".config.cache.json").exists()

    # 1. recovery_mode=True skips cache fast-path
    with patch.object(_CFG_MOD, "_fast_yaml_safe_load", wraps=_CFG_MOD._fast_yaml_safe_load) as spy_parse:
        rec = configfile(conf=str(cfg_path), key=str(vdir / ".osk"), recovery_mode=True)
    assert spy_parse.call_count == 1 and rec._recovery_mode is True

    # 2. Active migrate/restore journal skips cache fast-path in _loadconfig
    for jname in (MIGRATE_JOURNAL_FILENAME, RESTORE_JOURNAL_FILENAME):
        jpath = vdir / jname
        jpath.write_text("{}", encoding="utf-8")
        try:
            with patch.object(_CFG_MOD, "_assert_no_active_journals_locked"), \
                 patch.object(_CFG_MOD, "_fast_yaml_safe_load", wraps=_CFG_MOD._fast_yaml_safe_load) as spy_parse:
                c1._loadconfig(str(cfg_path))
            assert spy_parse.call_count == 1
        finally:
            jpath.unlink()

    # 3. Corrupt YAML with keybag present raises InvalidConfigurationError with ZERO wipe
    bad_dir_syntax = tmp_path / "bad_syntax"
    bad_bytes = b":::invalid_yaml: [\n"
    bad_cfg_syntax = _write_v2_vault(bad_dir_syntax, corrupt_yaml=bad_bytes)
    with pytest.raises(InvalidConfigurationError):
        configfile(conf=str(bad_cfg_syntax), key=str(bad_dir_syntax / ".osk"))
    assert bad_cfg_syntax.read_bytes() == bad_bytes

    bad_dir_struct = tmp_path / "bad_struct"
    bad_struct_bytes = b"config: not_a_dict\nconnections: {}\nprofiles: {}\n"
    bad_cfg_struct = _write_v2_vault(bad_dir_struct, corrupt_yaml=bad_struct_bytes)
    with pytest.raises(InvalidConfigurationError):
        configfile(conf=str(bad_cfg_struct), key=str(bad_dir_struct / ".osk"))
    assert bad_cfg_struct.read_bytes() == bad_struct_bytes


def test_fast_yaml_loader_uses_csafeloader_equivalence_and_monkeypatch(monkeypatch):
    if hasattr(yaml, "CSafeLoader"):
        assert _CFG_MOD._YAML_SAFE_LOADER is yaml.CSafeLoader
    assert _CFG_MOD._YAML_SAFE_LOADER is not getattr(yaml, "CLoader", None)

    sample = (
        "base: &b\n  host: 10.0.0.1\n  port: 22\n  flag: true\n"
        "node: *b\nnote: \"hola \\u2605\"\n"
    )
    assert _CFG_MOD._fast_yaml_safe_load(sample) == yaml.safe_load(sample)
    assert _CFG_MOD._fast_yaml_safe_load("") is None

    seen: list[str] = []
    orig = yaml.safe_load

    def _custom_safe_load(stream):
        seen.append("patched")
        return orig(stream)

    monkeypatch.setattr(_CFG_MOD.yaml, "safe_load", _custom_safe_load)
    assert _CFG_MOD._fast_yaml_safe_load("k: v")["k"] == "v"
    assert seen == ["patched"]


@pytest.mark.parametrize(
    "raw_min,has_kb,has_v2_tok,expect_active,expect_err,expect_scan",
    [
        (1, False, False, False, False, True),
        (1, False, True, False, True, True),
        (1, True, False, True, False, False),
        (1, True, True, True, False, False),
        (2, False, False, False, True, False),
        (2, False, True, False, True, False),
        (2, True, False, True, False, False),
        (2, True, True, True, False, False),
    ],
)
def test_v2_security_active_short_circuit_matrix(
    tmp_path: Path, raw_min: int, has_kb: bool, has_v2_tok: bool, expect_active: bool, expect_err: bool, expect_scan: bool
):
    cdir = tmp_path / "m"
    cdir.mkdir()
    kb = cdir / KEYBAG_FILENAME
    if has_kb:
        bundle = SecretStore.build_initial_migration_bundle(
            dir_hash16="0" * 16,
            passphrase="TestPassphrase2026!",
            kdf_params={"time_cost": 1, "memory_cost": 8192, "parallelism": 1},
            include_keyring_slot=False,
        )
        kb.write_text(json.dumps(bundle["keybag_dict"]), encoding="utf-8")
        os.chmod(kb, 0o600)

    inst = object.__new__(_CFG_CLS)
    inst.defaultdir = str(cdir)
    inst.file = str(cdir / "config.yaml")
    inst.keybag_path = str(kb)
    inst.secret_store = SecretStore(str(cdir), keybag_path=str(kb))
    inst._config_dict = {"min_security_version": raw_min}
    inst._connections_dict = {"r1": {"password": "enc:v2:abc"}} if has_v2_tok else {}
    inst._profiles_dict = {}

    with patch.object(inst, "_has_any_enc_v2_tokens", return_value=has_v2_tok) as spy_scan:
        if expect_err:
            with pytest.raises(KeybagIntegrityError):
                inst._compute_is_v2_security_active_uncached()
        else:
            assert inst._compute_is_v2_security_active_uncached() is expect_active
        assert spy_scan.called is expect_scan


@pytest.mark.parametrize(
    "argv,recovery,expected",
    [
        (["shell"], False, True),
        (["shell", "-c", "/bin/zsh"], False, True),
        (["shell", "--command", "/bin/sh", "--capture", "x.log", "-d"], False, True),
        (["--config-dir", "/tmp/cfg", "shell"], False, True),
        (["--config-dir=/tmp/cfg", "shell", "-h"], False, True),
        (["--allow-insecure-legacy", "shell"], False, True),
        (["--allow-insecure-legacy", "--config-dir", "/tmp/c", "shell", "--debug"], False, True),
        (["shell"], True, False),
        (["--", "shell"], False, False),
        (["-h", "shell"], False, False),
        (["--config-dir", "shell"], False, False),
        (["--allow-ins", "shell"], False, False),
        (["node", "shell"], False, False),
        ([], False, False),
        (["status"], False, False),
    ],
)
def test_is_shell_fastpath_argv_matrix(argv, recovery, expected):
    assert sfp.is_shell_fastpath_argv(argv, recovery_mode=recovery) is expected


def test_shell_fastpath_zero_eager_rpc_flags_errors_and_lazy_copilot(tmp_path: Path, capsys):
    vdir = tmp_path / "shell_fp"
    cfg_path = _write_v2_vault(vdir, sync_enabled=False)

    # Ensure --help runs cleanly through fast-path without instantiating connapp or ServiceProvider
    with patch("connpy.__main__.connapp", side_effect=AssertionError("eager connapp")), \
         patch("connpy.services.provider.ServiceProvider", side_effect=AssertionError("eager ServiceProvider")), \
         patch("connpy.auth_token_store.TokenStore.resolve_token", side_effect=AssertionError("eager keyring")), \
         patch("connpy.services.sync_service.SyncService", side_effect=AssertionError("eager SyncService")), \
         patch.object(sys, "argv", ["connpy", "--config-dir", str(vdir), "shell", "--help"]):
        with pytest.raises(SystemExit) as ex_help:
            connpy_main.main()
        assert ex_help.value.code == 0
    help_out = capsys.readouterr().out
    assert "--command" in help_out and "--capture" in help_out and "--debug" in help_out

    # Real fast-path dispatch with remote service_mode=remote: 0 ServiceProvider/connapp/keyring/SyncService
    dispatched: list[tuple[object, object]] = []

    def _fake_dispatch(self, args):
        dispatched.append((self.app, args))

    with patch("connpy.__main__.connapp", side_effect=AssertionError("eager connapp")), \
         patch("connpy.services.provider.ServiceProvider", side_effect=AssertionError("eager ServiceProvider")), \
         patch("connpy.auth_token_store.TokenStore.resolve_token", side_effect=AssertionError("eager keyring")), \
         patch("connpy.services.sync_service.SyncService", side_effect=AssertionError("eager SyncService")), \
         patch("connpy.cli.shell_fastpath.printer.apply_theme", wraps=sfp.printer.apply_theme) as spy_theme, \
         patch.object(sfp.ShellHandler, "dispatch", _fake_dispatch), \
         patch.object(sys, "argv", ["connpy", "--allow-insecure-legacy", "--config-dir", str(vdir), "shell", "-c", "/bin/sh", "--capture", str(tmp_path / "c.log"), "-d"]):
        connpy_main.main()

    assert len(dispatched) == 1
    app_stub, parsed = dispatched[0]
    assert app_stub.services is None
    assert app_stub.config._allow_insecure_legacy is True
    assert parsed.command_override == "/bin/sh"
    assert parsed.capture_file == str(tmp_path / "c.log")
    assert parsed.debug is True
    assert spy_theme.called

    # KeyboardInterrupt -> 130, ConnpyError -> 1, no connpy.ai import when absent
    saved_ai = sys.modules.pop("connpy.ai", None)
    try:
        conf = configfile(conf=str(cfg_path), key=str(vdir / ".osk"))
        with patch.object(sfp.ShellHandler, "dispatch", side_effect=KeyboardInterrupt):
            with pytest.raises(SystemExit) as ex_k:
                sfp.run_shell_fastpath(conf, ["shell"])
            assert ex_k.value.code == 130
        with patch.object(sfp.ShellHandler, "dispatch", side_effect=ConnpyError("boom")):
            with pytest.raises(SystemExit) as ex_c:
                sfp.run_shell_fastpath(conf, ["shell"])
            assert ex_c.value.code == 1
        assert "connpy.ai" not in sys.modules
    finally:
        if saved_ai is not None:
            sys.modules["connpy.ai"] = saved_ai

    # O(1) .sync.pending drain check: only triggers when sync=True AND retryable pending exists
    cfg_sync_path = _write_v2_vault(tmp_path / "sync_drain", sync_enabled=True)
    conf_sync = configfile(conf=str(cfg_sync_path), key=str(cfg_sync_path.parent / ".osk"))
    (tmp_path / "sync_drain" / SYNC_PENDING_FILENAME).write_text(
        json.dumps({"token": "0" * 32, "retryable": True}), encoding="utf-8"
    )
    with patch("connpy.services.sync_service.SyncService") as mock_sync_cls:
        mock_sync_cls.return_value.check_login_status.return_value = True
        with patch("connpy.cli.shell_fastpath.threading.Thread") as mock_thr:
            sfp._maybe_trigger_fastpath_sync_drain(conf_sync)
            mock_thr.return_value.start.assert_called_once()


def test_lazy_copilot_remote_failure_nonfatal_and_local_mode():
    from connpy.cli.terminal_ui import CopilotInterface

    fake_cfg_remote = SimpleNamespace(
        config={"service_mode": "remote", "remote_host": "grpcs://127.0.0.1:8048"},
        _allow_insecure_legacy=True,
    )
    n_remote = node("local-shell", "/bin/sh", protocol="local", config=fake_cfg_remote)
    n_remote.mylog = io.BytesIO()
    owned: list = []
    handler = n_remote._build_local_copilot_handler(ai_service=None, _owned_providers=owned)
    stream = SimpleNamespace(stop_reading=lambda: None, start_reading=lambda: None)
    seen_errors: list[str | None] = []

    async def _run_ui(self, **_kw):
        res = await _kw["on_ai_call"](b"", "hi", None, {"name": "local-shell"})
        seen_errors.append(res.get("error"))
        return ("exit", [], "")

    r_fd, w_fd = os.pipe()
    try:
        with patch.object(CopilotInterface, "run_session", _run_ui), \
             patch("connpy.core.copilot_terminal_mode", nullcontext), \
             patch("connpy.services.provider.ServiceProvider", side_effect=RuntimeError("offline")):
            asyncio.run(handler(b"", {"name": "local-shell"}, stream, w_fd))
    finally:
        os.close(r_fd)
        os.close(w_fd)
    assert seen_errors == ["offline"] and owned == []

    fake_cfg_local = SimpleNamespace(config={"service_mode": "local"})
    n_local = node("local-shell", "/bin/sh", protocol="local", config=fake_cfg_local)
    n_local.mylog = io.BytesIO()
    handler_loc = n_local._build_local_copilot_handler(ai_service=None, _owned_providers=owned)
    mock_ai = MagicMock()
    mock_ai.aask_copilot = MagicMock(
        return_value=asyncio.sleep(0, result={"commands": ["id"], "guide": "ok", "notes": "", "risk_level": "low"})
    )

    async def _run_loc(self, **_kw):
        res = await _kw["on_ai_call"](b"", "hi", None, {"name": "local-shell"})
        assert res["commands"] == ["id"]
        return ("exit", [], "")

    r_fd2, w_fd2 = os.pipe()
    try:
        with patch.object(CopilotInterface, "run_session", _run_loc), \
             patch("connpy.core.copilot_terminal_mode", nullcontext), \
             patch("connpy.services.ai_service.AIService", return_value=mock_ai) as spy_ai_cls:
            asyncio.run(handler_loc(b"", {"name": "local-shell"}, stream, w_fd2))
            first_count = spy_ai_cls.call_count  # CopilotInterface.__init__ + lazy core.py init = 2
            asyncio.run(handler_loc(b"", {"name": "local-shell"}, stream, w_fd2))
            # Second Ctrl+Space reuses cached resolved_ai_service in core.py (only CopilotInterface.__init__ adds +1)
            assert first_count == 2 and spy_ai_cls.call_count == 3
    finally:
        os.close(r_fd2)
        os.close(w_fd2)
