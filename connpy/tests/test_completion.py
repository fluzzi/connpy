"""Tests for connpy.completion module."""
import argparse
import ast
import datetime
import os
import shutil
import site
import subprocess
import sys
from pathlib import Path
from unittest.mock import patch

import pytest

import connpy.completion as completion_mod
from connpy.cli.ai_handler import (
    _ExplainArgumentParser,
    _ProposalsArgumentParser,
    _ServeArgumentParser,
)
from connpy.cli.help_text import get_instructions
from connpy.completion import (
    _build_tree,
    _get_plugins,
    _is_value_taking_node,
    get_cwd,
    load_txt_cache,
    resolve_completion,
)
from connpy.connapp import connapp

_UTC = datetime.timezone.utc  # noqa: UP017


# =========================================================================
# load_txt_cache tests
# =========================================================================

class TestLoadTxtCache:
    def test_load_existing_cache(self, tmp_path):
        """Loads lines from a file correctly."""
        os.chmod(tmp_path, 0o700)
        cache_file = tmp_path / "cache.txt"
        cache_file.write_text("node1\nnode2\nnode3@folder")
        os.chmod(cache_file, 0o600)

        result = load_txt_cache(str(cache_file))
        assert result == ["node1", "node2", "node3@folder"]

    def test_load_nonexistent_cache(self, tmp_path):
        """Returns empty list if file is missing."""
        result = load_txt_cache(str(tmp_path / "missing.txt"))
        assert result == []


# =========================================================================
# get_cwd tests
# =========================================================================

class TestGetCwd:
    def test_current_dir(self, tmp_path, monkeypatch):
        """Lists files in current directory."""
        monkeypatch.chdir(tmp_path)
        (tmp_path / "file1.txt").touch()
        (tmp_path / "file2.py").touch()
        subdir = tmp_path / "subdir"
        subdir.mkdir()

        result = get_cwd(["run", "run"])
        # Should list files
        assert any("file1.txt" in r for r in result)
        assert any("subdir/" in r for r in result)

    def test_specific_path(self, tmp_path, monkeypatch):
        """Lists files matching a partial path."""
        monkeypatch.chdir(tmp_path)
        (tmp_path / "script.yaml").touch()
        (tmp_path / "script2.yaml").touch()

        result = get_cwd(["run", "script"])
        assert any("script" in r for r in result)

    def test_folder_only(self, tmp_path, monkeypatch):
        """folderonly=True returns only directories."""
        monkeypatch.chdir(tmp_path)
        (tmp_path / "file.txt").touch()
        subdir = tmp_path / "mydir"
        subdir.mkdir()

        result = get_cwd(["export", "export"], folderonly=True)
        files_in_result = [r for r in result if "file.txt" in r]
        assert len(files_in_result) == 0
        dirs_in_result = [r for r in result if "mydir" in r]
        assert len(dirs_in_result) > 0

    def test_empty_and_malformed_words_guard(self):
        assert get_cwd([]) == [] and get_cwd(None) == [] and get_cwd([123]) == []


# =========================================================================
# Tree completions tests
# =========================================================================

class TestTreeCompletions:
    def test_config_auth_completions(self):
        from connpy.completion import _build_tree, resolve_completion
        tree = _build_tree([], [], [], {}, "/tmp")
        # Test config completions
        config_completions = resolve_completion(["config", ""], tree)
        assert "--engineer-auth" in config_completions
        assert "--architect-auth" in config_completions
        assert "--shell-command" in config_completions
        assert "--shell-prompt" in config_completions
        assert "--shell-os" in config_completions
        assert "--max-auth-prompts" in config_completions
        assert "--max-total-auth-attempts" in config_completions
        assert "--max-hop-host-attempts" in config_completions
        assert "--max-global-user-attempts" in config_completions
        assert "--disable-fallback-on-insecure-hostkey" in config_completions
        assert "--ca-cert" in config_completions

        # Resolve when --engineer-auth is chosen in config
        auth_comp = resolve_completion(["config", "--engineer-auth", ""], tree)
        assert isinstance(auth_comp, list)

        # Resolve file paths when --ca-cert is chosen (must NOT suggest nodes or other flags)
        with patch.object(completion_mod, "get_cwd", return_value=["ca.crt", "certs/"]):
            ca_comp = resolve_completion(["config", "--ca-cert", ""], tree)
        assert ca_comp == ["ca.crt", "certs/"]
        assert "--theme" not in ca_comp

        # Loop back check for --ca-cert (and --ca-cert=VALUE)
        ca_loop = resolve_completion(["config", "--ca-cert", "/tmp/ca.crt", ""], tree)
        assert "--theme" in ca_loop
        assert "--ca-cert" not in ca_loop
        ca_eq_loop = resolve_completion(["config", "--ca-cert=/tmp/ca.crt", ""], tree)
        assert "--theme" in ca_eq_loop
        assert "--ca-cert" not in ca_eq_loop

        # Resolve boolean values for --disable-fallback-on-insecure-hostkey
        assert resolve_completion(
            ["config", "--disable-fallback-on-insecure-hostkey", ""],
            tree,
        ) == ["true", "false"]

        # Loop back check:
        # e.g., connpy config --engineer-auth some_val
        # should loop back and resolve to config options
        loop_back_comp = resolve_completion(["config", "--engineer-auth", "some_val", ""], tree)
        assert "--architect-auth" in loop_back_comp
        assert "--engineer-auth" not in loop_back_comp
        assert "--shell-command" in loop_back_comp

        auth_budget_loop_back = resolve_completion(["config", "--max-auth-prompts", "3", ""], tree)
        assert "--max-total-auth-attempts" in auth_budget_loop_back
        assert "--disable-fallback-on-insecure-hostkey" in auth_budget_loop_back

    def test_shell_completions(self):
        from connpy.completion import _build_tree, resolve_completion
        tree = _build_tree([], [], [], {}, "/tmp")
        shell_completions = resolve_completion(["shell", ""], tree)
        assert "--command" in shell_completions
        assert "--capture" in shell_completions
        assert "--debug" in shell_completions
        assert "--help" in shell_completions
        # Short flags must NOT be recommended
        assert "-c" not in shell_completions
        assert "-d" not in shell_completions
        assert "-h" not in shell_completions

    def test_ai_auth_completions(self):
        from connpy.completion import _build_tree, resolve_completion
        tree = _build_tree([], [], [], {}, "/tmp")
        # Test ai completions
        ai_completions = resolve_completion(["ai", ""], tree)
        assert "--engineer-auth" in ai_completions
        assert "--architect-auth" in ai_completions

        # Resolve after choosing option
        auth_comp = resolve_completion(["ai", "--engineer-auth", ""], tree)
        assert isinstance(auth_comp, list)

        # Loop back check:
        # e.g., connpy ai --engineer-auth some_val
        # should loop back and resolve to ai options, excluding --engineer-auth
        loop_back_comp = resolve_completion(["ai", "--engineer-auth", "some_val", ""], tree)
        assert "--architect-auth" in loop_back_comp
        assert "--engineer-auth" not in loop_back_comp

    def test_sixwindmcp_plugin_completions(self, tmp_path):
        from connpy.completion import resolve_completion, get_cwd
        import importlib.util
        
        # Load the testremote/remote_plugins/sixwindmcp.py plugin
        plugin_path = os.path.join(
            os.path.dirname(os.path.dirname(os.path.dirname(__file__))),
            "testremote", "remote_plugins", "sixwindmcp.py"
        )
        if not os.path.exists(plugin_path):
            synth = tmp_path / "sixwindmcp.py"
            synth.write_text(
                "def _connpy_tree(info=None):\n"
                "    loop = {'__exclude_used__': True, 'start': None, 'stop': None, '--path': None}\n"
                "    loop['--set-path'] = {'__extra__': lambda w: get_cwd(w, '--set-path'), '*': loop}\n"
                "    return loop\n",
                encoding="utf-8",
            )
            plugin_path = str(synth)
        spec = importlib.util.spec_from_file_location("sixwindmcp", plugin_path)
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        module.get_cwd = get_cwd
        
        plugin_node = module._connpy_tree()
        assert "--set-path" in plugin_node
        assert "--path" in plugin_node
        assert "start" in plugin_node
        
        tree = {"sixwindmcp": plugin_node}
        
        # Test resolution when --set-path is chosen
        res = resolve_completion(["sixwindmcp", "--set-path", ""], tree)
        assert isinstance(res, list)
        
        # Loop back check:
        # e.g., connpy sixwindmcp --set-path /tmp start
        # should loop back and resolve to plugin options
        loop_back_comp = resolve_completion(["sixwindmcp", "--set-path", "/tmp", ""], tree)
        assert "start" in loop_back_comp
        assert "stop" in loop_back_comp


class TestUserCompletions:
    def test_user_command_options(self):
        from connpy.completion import _build_tree, resolve_completion
        tree = _build_tree([], [], [], {}, "/tmp")
        
        # Test options at the "user" level
        user_completions = resolve_completion(["user", ""], tree)
        assert "--add" in user_completions
        assert "--del" in user_completions
        assert "--rm" in user_completions
        assert "--show" in user_completions
        assert "--regen-password" in user_completions
        assert "--list" in user_completions
        assert "--ls" in user_completions

    def test_user_action_completed_users(self, tmp_path):
        from connpy.completion import _build_tree, resolve_completion
        import yaml
        
        # Create users directory and mock registry
        os.chmod(tmp_path, 0o700)
        users_dir = tmp_path / "users"
        users_dir.mkdir(mode=0o700)
        os.chmod(users_dir, 0o700)
        registry_file = users_dir / "registry.yaml"

        registry_data = {
            "users": {
                "fluzzi": {"password_hash": "hash1"},
                "john": {"password_hash": "hash2"}
            }
        }
        with open(registry_file, "w") as f:
            yaml.dump(registry_data, f)
        os.chmod(registry_file, 0o600)
            
        tree = _build_tree([], [], [], {}, str(tmp_path))
        
        # Resolve after --del, --rm, --show, --regen-password
        for action in ["--del", "--rm", "--show", "--regen-password"]:
            completions = resolve_completion(["user", action, ""], tree)
            assert "fluzzi" in completions
            assert "john" in completions
            
        # --add username completed options
        add_completions = resolve_completion(["user", "--add", "newguy", ""], tree)
        assert "--path" in add_completions

    def test_login_logout_completions(self):
        from connpy.completion import _build_tree, resolve_completion
        tree = _build_tree([], [], [], {}, "/tmp")
        
        # Test login option resolution
        login_completions = resolve_completion(["login", ""], tree)
        assert "--help" in login_completions
        
        # Test logout option resolution
        logout_completions = resolve_completion(["logout", ""], tree)
        assert "--help" in logout_completions


class TestSsoCompletions:
    def test_sso_command_options(self):
        from connpy.completion import _build_tree, resolve_completion
        tree = _build_tree([], [], [], {}, "/tmp")
        
        # Test options at the "sso" level
        sso_completions = resolve_completion(["sso", ""], tree)
        assert "--add" in sso_completions
        assert "--del" in sso_completions
        assert "--rm" in sso_completions
        assert "--show" in sso_completions
        assert "--list" in sso_completions
        assert "--ls" in sso_completions

    def test_sso_action_completed_providers(self, tmp_path):
        from connpy.completion import _build_tree, resolve_completion
        import yaml
        
        # Create mock config.yaml with SSO providers
        os.chmod(tmp_path, 0o700)
        config_file = tmp_path / "config.yaml"
        config_data = {
            "config": {
                "sso": {
                    "providers": {
                        "google": {"username_claim": "email"},
                        "authelia": {"username_claim": "sub"}
                    }
                }
            }
        }
        with open(config_file, "w") as f:
            yaml.dump(config_data, f)
        os.chmod(config_file, 0o600)
            
        tree = _build_tree([], [], [], {}, str(tmp_path))
        
        # Resolve after --del, --rm, --show, --add
        for action in ["--del", "--rm", "--show", "--add"]:
            completions = resolve_completion(["sso", action, ""], tree)
            assert "google" in completions
            assert "authelia" in completions


class TestPluginUpdateCompletion:
    def test_plugin_update_first_arg_suggests_plugins(self, tmp_path):
        from connpy.completion import _build_tree, resolve_completion
        
        # Create a mock user plugin
        plugins_dir = tmp_path / "plugins"
        plugins_dir.mkdir(parents=True, exist_ok=True)
        (plugins_dir / "my_custom_plugin.py").touch()
        
        # Build tree with plugin mock dict
        plugins = {"my_custom_plugin": str(plugins_dir / "my_custom_plugin.py")}
        tree = _build_tree([], [], [], plugins, str(tmp_path))
        
        # First argument of --update should suggest my_custom_plugin
        completions = resolve_completion(["plugin", "--update", ""], tree)
        assert "my_custom_plugin" in completions
        
        # Second argument should suggest file paths (calling get_cwd)
        # Type "plugin --update my_custom_plugin "
        file_completions = resolve_completion(["plugin", "--update", "my_custom_plugin", ""], tree)
        assert isinstance(file_completions, list)


def _sub_act(parser: argparse.ArgumentParser):
    return next((a for a in parser._actions if isinstance(a, argparse._SubParsersAction)), None)


def _flags(p: argparse.ArgumentParser, incl=()):
    acts, longs, shorts = [], set(), set()
    for a in p._actions:
        if not a.option_strings or (a.help is argparse.SUPPRESS and not any(o in incl for o in a.option_strings)):
            continue
        acts.append(a)
        for o in a.option_strings:
            (longs if o.startswith("--") else shorts if len(o) == 2 and o[0] == "-" and o[1] != "-" else set()).add(o)
    return acts, longs, shorts


def _walk(tree: dict, pfx: list[str]) -> dict:
    cur = tree
    for t in pfx:
        cur = cur[t] if t in cur else cur["*"]
    assert isinstance(cur, dict)
    return cur


def _arity(tree: dict, pfx: list[str], act: argparse.Action, flg: str) -> None:
    rc, nd = resolve_completion, _walk(tree, pfx)
    vn, _nv = nd[flg], lambda xs: not any(c.startswith("--") for c in xs)
    if isinstance(act, argparse._HelpAction) or act.dest == "help_flag" or getattr(act, "const", None) == "version":
        assert vn is None and not _is_value_taking_node(nd, vn) and rc(pfx + [flg, ""], tree) == []
    elif isinstance(act, (argparse._StoreTrueAction, argparse._StoreFalseAction, argparse._StoreConstAction, argparse.BooleanOptionalAction)) or act.nargs == 0:
        assert not _is_value_taking_node(nd, vn) and rc(pfx + [f"{flg}=bad", ""], tree) == []
    elif act.nargs == "?":
        assert isinstance(vn, dict) and vn.get("__takes_value__") == "optional" and _is_value_taking_node(nd, vn)
        assert rc(pfx + [flg, ""], tree) and rc(pfx + [flg, "v", ""], tree)
    elif act.nargs == argparse.REMAINDER:
        assert isinstance(vn, dict) and vn.get("__takes_value__") is True and _is_value_taking_node(nd, vn) and "serve" in rc(pfx + [flg, ""], tree)
    elif act.choices is not None and act.nargs in (None, 1):
        ch = [str(c) for c in act.choices]
        assert _is_value_taking_node(nd, vn) and rc(pfx + [flg, ""], tree) == ch and rc(pfx + [flg, "__bad__", ""], tree) == [] and rc(pfx + [f"{flg}=__bad__", ""], tree) == []
        after = rc(pfx + [flg, ch[0], ""], tree)
        assert "--help" in after and (not nd.get("__exclude_used__") or flg not in after)
    elif act.nargs in (None, 1):
        assert _is_value_taking_node(nd, vn) and _nv(rc(pfx + [flg, ""], tree))
        after = rc(pfx + [flg, "v", ""], tree)
        assert "--help" in after and (not nd.get("__exclude_used__") or flg not in after)
    elif act.nargs in (2, "+"):
        assert _is_value_taking_node(nd, vn) and _nv(rc(pfx + [flg, ""], tree))
        if act.nargs == 2 or flg in ("--mcp-add", "--add", "--edit", "--mod"):
            assert _nv(rc(pfx + [flg, "v1", ""], tree))
            after = rc(pfx + [flg, "v1", "user" if flg == "--set-role" else "v2", ""], tree)
        else:
            after = rc(pfx + [flg, "v1", ""], tree)
        assert "--help" in after and (not nd.get("__exclude_used__") or flg not in after)
    else:
        raise AssertionError(f"Unhandled action: {act!r}")


def _parser_ctx(populated_config, tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    dp, _ = (app := connapp(populated_config)).get_parser()
    builtins = {k: v for k, v in _sub_act(dp).choices.items() if k not in app.plugins.plugin_parsers}
    tree = _build_tree(["router1"], ["@office"], ["default"], {}, str(tmp_path))
    sec, srv, sftp_sub, hist_sub, snip_sub = (
        _sub_act(builtins["security"]),
        _sub_act(builtins["server"]),
        _sub_act(builtins["sftp"]),
        _sub_act(builtins["history"]),
        _sub_act(builtins["snippet"]),
    )
    parsers = [
        (dp, [], ()),
        *[(sp, [c], ()) for c, sp in builtins.items()],
        *[(sp, ["security", c], {"--server"} if c == "migrate" else ()) for c, sp in sec.choices.items()],
        *[(sp, ["server", c], ()) for c, sp in srv.choices.items()],
        *[(sp, ["sftp", c], ()) for c, sp in sftp_sub.choices.items()],
        *[(sp, ["sftp", c, "router1"], ()) for c, sp in sftp_sub.choices.items()],
        *[(sp, ["history", c], ()) for c, sp in hist_sub.choices.items()],
        *[(sp, ["snippet", c], ()) for c, sp in snip_sub.choices.items()],
        (_ServeArgumentParser(), ["ai", "--mcp", "serve"], ()),
        (_ServeArgumentParser(), ["ai", "--mcp", "print-config"], ()),
        (_ExplainArgumentParser(), ["ai", "--mcp", "explain"], ()),
        (_ExplainArgumentParser(), ["ai", "--mcp", "explain", "router1"], ()),
        (_ExplainArgumentParser(), ["ai", "--mcp", "explain", "router1", "show ver"], ()),
    ]
    return builtins, sec, srv, parsers, tree


class TestArgparseCompletionParity:
    def test_subcommand_alias_and_short_flag_parity(self, populated_config, tmp_path, monkeypatch):
        builtins, sec, srv, parsers, tree = _parser_ctx(populated_config, tmp_path, monkeypatch)
        rc, aliases = resolve_completion, {"mv", "cp", "ls"}
        assert len(set(builtins) - aliases) == 26
        root_c = rc([""], tree)
        assert set(builtins) - aliases <= set(root_c) and all(a in tree and a not in root_c for a in aliases)
        sftp_sub = _sub_act(builtins["sftp"])
        hist_sub = _sub_act(builtins["history"])
        snip_sub = _sub_act(builtins["snippet"])
        assert len(sec.choices) == 12 and len(srv.choices) == 6 and len(sftp_sub.choices) == 8
        assert len(hist_sub.choices) == 4 and len(snip_sub.choices) == 3
        assert set(sec.choices) <= set(rc(["security", ""], tree)) and set(srv.choices) <= set(rc(["server", ""], tree))
        assert set(sftp_sub.choices) <= set(rc(["sftp", ""], tree))
        assert set(hist_sub.choices) <= set(rc(["history", ""], tree))
        assert set(snip_sub.choices) <= set(rc(["snippet", ""], tree))
        for p, pfx, incl in parsers:
            comp, nd = rc(pfx + [""], tree), _walk(tree, pfx)
            assert all(sf in nd and sf not in comp for sf in _flags(p, incl)[2])

    def test_bidirectional_long_flag_name_and_arity_parity(self, populated_config, tmp_path, monkeypatch):
        builtins, _, srv, parsers, tree = _parser_ctx(populated_config, tmp_path, monkeypatch)
        rc = resolve_completion

        def _chk(p, pfx, incl=()):
            acts, longs, _ = _flags(p, incl)
            assert {c for c in rc(pfx + [""], tree) if c.startswith("--")} == longs
            for a in acts:
                for o in a.option_strings:
                    if o.startswith("--"):
                        _arity(tree, pfx, a, o)

        for p, pfx, incl in parsers:
            _chk(p, pfx, incl)
        for c in ("list", "ls"):
            _chk(builtins[c], [c, "nodes"])
            la, _, _ = _flags(builtins[c])
            for r in ("profiles", "folders"):
                comp = rc([c, r, ""], tree)
                nd = _walk(tree, [c, r])
                assert {x for x in comp if x.startswith("--")} == {"--filter", "--json", "--help"}
                assert "--wide" not in comp and "-l" not in nd and "--format" not in comp
                for a in la:
                    for o in a.option_strings:
                        if o in ("--filter", "--json", "--help"):
                            _arity(tree, [c, r], a, o)
        _chk(srv.choices["bind-sso"], ["server", "bind-sso", "alice"])
        pa, plong, pshort = _flags(_ProposalsArgumentParser())
        pl, pt = rc(["ai", "--mcp", "proposals", "list", ""], tree), rc(["ai", "--mcp", "proposals", "approve", "p1", ""], tree)
        pl_l, pt_l = {c for c in pl if c.startswith("--")}, {c for c in pt if c.startswith("--")}
        assert (pl_l | pt_l) == plong and pshort == {"-h", "-y"}
        assert "-h" in _walk(tree, ["ai", "--mcp", "proposals", "list"]) and "-h" not in pl
        assert {"-h", "-y"} <= set(_walk(tree, ["ai", "--mcp", "proposals", "approve", "p1"])) and "-h" not in pt and "-y" not in pt
        for a in pa:
            for o in (o for o in a.option_strings if o.startswith("--")):
                for pfx, ls in ((["ai", "--mcp", "proposals", "list"], pl_l), (["ai", "--mcp", "proposals", "approve", "p1"], pt_l)):
                    if o in ls:
                        _arity(tree, pfx, a, o)


class TestPluginSelectorsAndClosureSafety:
    def test_all_9_plugin_selectors(self, tmp_path):
        import json
        os.chmod(tmp_path, 0o700)
        for d in ("plugins", "shared_plugins", "remote_plugins"):
            (tmp_path / d).mkdir(mode=0o700)
            os.chmod(tmp_path / d, 0o700)
        for f in ("plugins/loc_en.py", "plugins/loc_dis.py.bkp", "shared_plugins/shen.py", "shared_plugins/shdis.py.bkp", "remote_plugins/remen.py", "remote_plugins/rempref.py", "remote_plugins/remdis.py.bkp"):
            (p := tmp_path / f).write_text("#\n", encoding="utf-8")
            os.chmod(p, 0o600)
        (pref := tmp_path / "plugin_preferences.json").write_text(json.dumps({"rempref": "remote", "bad": 123}), encoding="utf-8")
        os.chmod(pref, 0o644)

        d, gp, rc = str(tmp_path), _get_plugins, resolve_completion
        assert gp("--enable", d) == ["loc_dis"] and set(gp("--disable", d)) == {"loc_en", "rempref"}
        assert set(gp("--del", d)) == {"loc_en", "rempref", "loc_dis"} and set(gp("--update", d)) == {"loc_en", "rempref", "loc_dis"}
        assert gp("shared_enable", d) == ["shdis"] and gp("shared_disable", d) == ["shen"] and gp("shared_all", d) == ["shdis", "shen"]
        assert gp("remote_enable", d) == ["remdis", "remen"] and gp("remote_disable", d) == ["remen", "rempref"] and gp("remote_all", d) == ["remdis", "remen", "rempref"]

        tree = _build_tree([], [], [], {}, d)
        assert rc(["plugin", "--remote", "--enable", ""], tree) == ["remdis", "remen"] and rc(["plugin", "--remote", "--disable", ""], tree) == ["remen", "rempref"]
        assert rc(["plugin", "--shared", "--enable", ""], tree) == ["shdis"] and rc(["plugin", "--shared", "--disable", ""], tree) == ["shen"]

        for i, (m, txt, sym) in enumerate([(0o600, "{bad", 0), (0o600, '["rem"]', 0), (0o600, '{"rem": 1}', 0), (0o666, '{"rem": "remote"}', 0), (0o600, '{"rem": "remote"}', 1)]):
            (sub := tmp_path / f"f{i}").mkdir(mode=0o700)
            (sub / "remote_plugins").mkdir(mode=0o700)
            (sub / "remote_plugins" / "rem.py").write_text("#\n", encoding="utf-8")
            p2 = sub / "plugin_preferences.json"
            tgt = (sub / "r.json") if sym else p2
            tgt.write_text(txt, encoding="utf-8")
            os.chmod(tgt, m)
            if sym:
                p2.symlink_to(tgt)
            assert gp("--disable", str(sub)) == [] and gp("remote_enable", str(sub)) == ["rem"]

    @pytest.mark.parametrize("cmd,opt,fo", [("server --tls-cert", "--tls-cert", False), ("server --tls-key", "--tls-key", False), ("server --engineer-auth", "--engineer-auth", False), ("config --engineer-auth", "--engineer-auth", False), ("config --architect-auth", "--architect-auth", False), ("config --ca-cert", "--ca-cert", False), ("config --configfolder", "--configfolder", True), ("security enroll-k8s --kek-dir", "--kek-dir", True), ("user --add a --path", "--path", True), ("--config-dir", "--config-dir", True)])
    def test_closure_binding_passes_exact_option_to_get_cwd(self, cmd, opt, fo):
        calls, tree = [], _build_tree([], [], [], {}, "/tmp")
        with patch.object(completion_mod, "get_cwd", side_effect=lambda w, o=None, f=False: calls.append((o, f)) or ["/x"]):
            assert resolve_completion(cmd.split() + [""], tree) == ["/x"]
        assert calls == [(opt, fo)]


def _chk_cases(cases, tree=None):
    tree = tree or _build_tree(["r1", "r2", "router1"], ["@office"], ["default"], {}, "/tmp")
    for cmd, ein, eout in cases:
        res = resolve_completion(cmd.split() + [""], tree)
        if not ein and not eout:
            assert res == []
        for x in ein.split():
            assert x in res
        for x in (([t.split("=", 1)[0] for t in cmd.split() if t.startswith("--")] + eout.split()[1:]) if eout.startswith("!") else eout.split()):
            assert x not in res


class TestStatefulMultiFlagLoops:
    def test_root_global_flags_loop_and_enter_subcommands(self):
        _chk_cases([("--config-dir /c --allow-insecure-legacy", "node server router1", "!"), ("--allow-insecure-legacy --config-dir=/c node", "--debug --sftp --version router1", "!")])

    def test_login_and_config_multiflag_loops(self):
        _chk_cases([("login --with-token --create-token ci --expires-days 30", "--permanent --save --print --allow-file-store", "!"), ("login --permanent alice --save", "--print --allow-file-store", "!"), ("config --unlock-ttl 24h --auto-cache-unlock true --sync-instance w --sync-retention 5", "--theme --help", "!")])

    def test_security_multiflag_loops_and_server_exclusion(self):
        _chk_cases([("security --server", "migrate unlock enroll-k8s", "!"), ("security --server migrate", "--reject-pending-proposals --resume", "--server"), ("security migrate --reject-pending-proposals", "--server --json", "!"), ("security unlock --ttl 1h", "--no-cache --recovery", "!"), ("security enroll-k8s --kek-dir /k", "--server --help", "!")])

    def test_server_setter_exclusivity_vs_subcommands_and_bind_sso(self, tmp_path):
        os.chmod(tmp_path, 0o700)
        (tmp_path / "users").mkdir(mode=0o700)
        for rel, body in (("users/registry.yaml", "users:\n  alice: {}\n"), ("server.yaml", "sso:\n  providers:\n    okta: {}\n")):
            (f := tmp_path / rel).write_text(body, encoding="utf-8")
            os.chmod(f, 0o600)
        tree, rc = _build_tree([], [], [], {}, str(tmp_path)), resolve_completion
        _chk_cases([("server --require-auth true", "--tls-cert --mcp-add show migrate bind-sso", "!"), ("server --mcp-add s http://x", "--clear-ai show", "!")], tree)
        assert "alice" in rc(["server", "bind-sso", ""], tree) and "okta" in rc(["server", "bind-sso", "alice", "--provider", ""], tree)
        ap = rc(["server", "bind-sso", "alice", "--provider", "okta", ""], tree)
        assert "--sub" in ap and "--iss" in ap and "--provider" not in ap
        assert "alice" in rc(["server", "rename-legacy-user", ""], tree) and rc(["server", "rename-legacy-user", "alice", ""], tree) == ["--help"]

    def test_plugin_copy_move_sync_ai_shell_list_bulk_user_loops(self, populated_config):
        _chk_cases([
            ("plugin --sync", "--remote --help", "--shared"), ("plugin --enable p", "--remote --shared --help", ""),
            ("copy --strip-secrets r1", "r2 @office", "--strip-secrets r1"), ("copy r1 r2", "--strip-secrets --help", ""),
            ("move r1", "r2 @office", "r1"), ("sync --once --scope remote-user --sync-instance w --dry-run", "--yes --from-user", "!"),
            ("sync --restore", "--full --include-host-tools --config", "--restore"), ("sync --restore --full", "--include-host-tools --yes", "--full"),
            ("ai --list --all --session s --debug", "--delete --help", "!"), ("ai --mcp serve --host 0.0.0.0 -p 8080", "--sse --help", "! --port"),
            ("api --start", "--help", ""), ("api --restart", "--help", ""), ("shell --command u --debug", "--capture --help", "!"),
            ("list --json nodes --filter r.*", "--format --help", "!"), ("list nodes --filter router.*", "--format --json --wide --help", "!"),
            ("ls nodes -l", "--json --filter --help", "--wide"),
            ("ls profiles", "--filter --json --help", "--wide --format"),
            ("run r1 --resolve --confirm-over 2 -y", "--json --help", "--yes --confirm-over"),
            ("ai --mcp print-config --host 0.0.0.0 -p 8080", "--sse --help", "! --port"),
            ("bulk --file b.txt", "--help", "!"), ("user --add a --admin --path /s", "--help", "--admin --path"), ("user --admin --path /s --add a", "--help", "!"),
        ])
        t_exp = _build_tree(["router1"], ["@office"], [], {}, "/tmp")
        before_target = resolve_completion(["ai", "--mcp", "explain", ""], t_exp)
        assert {"router1", "@office", "--json", "--os", "--device-mode"} <= set(before_target)
        after_target = resolve_completion(["ai", "--mcp", "explain", "router1", ""], t_exp)
        assert {"--json", "--os", "--device-mode", "--help"} <= set(after_target)
        assert "router1" not in after_target and "@office" not in after_target
        after_intermixed_os = resolve_completion(["ai", "--mcp", "explain", "router1", "--os", "junos", ""], t_exp)
        assert "--json" in after_intermixed_os and "--os" not in after_intermixed_os
        assert "router1" not in after_intermixed_os and "@office" not in after_intermixed_os
        after_cmd = resolve_completion(["ai", "--mcp", "explain", "router1", "show ver", ""], t_exp)
        assert {"--json", "--os", "--device-mode", "--help"} <= set(after_cmd)
        assert resolve_completion(["ai", "--mcp", "explain", "router1", "show ver", "extra", ""], t_exp) == []
        assert "--json" not in resolve_completion(["ai", "--mcp", "explain", "router1", "--json", "show ver", ""], t_exp)
        assert resolve_completion(["ai", "--mcp", "explain", "router1", "--json", "show ver", ""], t_exp) == resolve_completion(
            ["ai", "--mcp", "explain", "router1", "show ver", "--json", ""], t_exp
        )
        dp, _ = connapp(populated_config).get_parser()
        with pytest.raises(SystemExit):
            dp.parse_args(["list", "nodes", "router.*"])
        assert resolve_completion(["list", "nodes", "router.*", ""], _build_tree(["router1"], [], [], {}, "/tmp")) == []


class TestCompletionCounterexamplesAndInvariants:
    def test_opt_eq_val_positive_and_fail_closed_counterexamples(self):
        rc = resolve_completion
        _chk_cases([("config __extra__", "", ""), ("ai __extra__", "", ""), ("--debug=x", "", ""), ("security --server=x", "", ""), ("server --json=x", "", ""), ("sync --yes=1", "", ""), ("sync --scope=bogus", "", ""), ("sync --scope=local", "--once", "!"), ("--config-dir=/x node", "--debug", ""), ("config --sync-instance=w", "--theme", "!"), ("run r1 ls --color=auto", "--help", "")])
        _chk_cases([("sync --full=1", "", ""), ("sync --include-host-tools=1", "", "")])
        pt = {"p": {"__exclude_used__": True, "--mode": ["fast", "safe"], "--path": lambda w: ["/tmp"], "start": None}}
        assert rc(["p", "--mode=bogus", ""], pt) == []
        m_ok, p_ok = rc(["p", "--mode=fast", ""], pt), rc(["p", "--path=/tmp", ""], pt)
        assert {"--path", "start"} <= set(m_ok) and "--mode" not in m_ok and {"--mode", "start"} <= set(p_ok) and "--path" not in p_ok

    def test_alias_groups_cross_exclusion(self):
        _chk_cases([("node -d", "--sftp", "--debug --version"), ("login -s", "--save", "--status"), ("sync status", "--once", "--status"), ("ai --list", "--all", "--list-sessions"), ("ai --mcp serve -p 80", "--sse", "--port"), ("ai --mcp serve -h h", "--sse", "--host"), ("ai --mcp serve --http", "--sse", "--streamable-http")])

    def test_malformed_inputs_exception_isolation_cycles_and_excess_positionals(self):
        tree, rc = _build_tree(["r1", "r2"], ["@office"], [], {}, "/tmp"), resolve_completion
        for c in ("login u1 u2", "copy a b c", "move a b c", "server rename-legacy-user a b c"):
            assert rc(c.split() + [""], tree) == []
        assert rc([], tree) == [] and rc(None, tree) == [] and rc(["node", 123, ""], tree) == [] and rc(["node", ""], None) == []
        adv = {123: None, "--ok": None, "__extra__": [9, None, "x", "x"], "be": {"__extra__": lambda _w: (_ for _ in ()).throw(RuntimeError()), "--s": None}, "bl": lambda _w: (_ for _ in ()).throw(ValueError())}
        assert rc([""], adv) == ["--ok", "be", "bl", "x"] and rc(["be", ""], adv) == ["--s"] and rc(["bl", ""], adv) == []
        assert "--help" in rc(["sync"] + ["--dry-run"] * 60 + [""], tree)
        cyc = {}
        cyc["--x"] = cyc
        assert rc(["--x"] * 60 + [""], cyc) == ["--x"]

    def test_main_bash_vs_zsh_formatting_and_readonly_io(self, tmp_path, monkeypatch, capsys):
        os.chmod(tmp_path, 0o700)
        (cfg := tmp_path / ".config" / "conn").mkdir(parents=True, mode=0o700)
        os.chmod(tmp_path / ".config", 0o700)
        os.chmod(cfg, 0o700)
        monkeypatch.setenv("HOME", str(tmp_path))
        ro = open
        with patch("connpy.completion.os.unlink", side_effect=AssertionError), patch("connpy.completion.os.replace", side_effect=AssertionError), patch("builtins.open", side_effect=lambda f, m="r", *a, **k: (_ for _ in ()).throw(AssertionError) if any(c in str(m) for c in "wax+") else ro(f, m, *a, **k)):
            for sh, exp in (("bash", "'--scope '"), ("zsh", "--scope")):
                monkeypatch.setattr(completion_mod.sys, "argv", ["c", sh, "3", "connpy", "sync", "--sco"])
                completion_mod.main()
                assert capsys.readouterr().out.strip() == exp

    def test_utc_constant_and_two_part_import_laziness_proof(self):
        assert completion_mod._UTC is datetime.timezone.utc and _UTC is datetime.timezone.utc  # noqa: UP017
        cpath = os.path.abspath(completion_mod.__file__)
        with open(cpath, encoding="utf-8") as fh:
            t_ast = ast.parse(fh.read(), filename=cpath)
        allowed = {"datetime", "grp", "hashlib", "os", "pwd", "stat", "sys", "types", "contextlib"}
        for n in t_ast.body:
            if isinstance(n, ast.Import):
                assert all(a.name.split(".", 1)[0] in allowed for a in n.names)
            elif isinstance(n, ast.ImportFrom):
                assert (n.module or "").split(".", 1)[0] in allowed
        probe = f"import importlib.util, sys; s = importlib.util.spec_from_file_location('sc', {cpath!r}); m = importlib.util.module_from_spec(s); s.loader.exec_module(m); t = m._build_tree(['r1'], [], [], {{}}, '/tmp'); assert '--theme' in m.resolve_completion(['config', '--unlock-ttl', '1h', ''], t); assert not ({{'connpy.services','connpy.connapp','connpy.configfile','argparse','yaml','rich','grpc','litellm'}} & set(sys.modules))"
        subprocess.run([sys.executable, "-c", probe], check=True, capture_output=True, text=True)

    def test_sftp_subcommand_and_staging_flag_completion(self, tmp_path, monkeypatch):
        monkeypatch.chdir(tmp_path)
        (tmp_path / "payload.bin").write_text("hi", encoding="utf-8")
        (tmp_path / "stage_dir").mkdir()
        tree = _build_tree(["r1@lab"], ["@lab"], ["default"], {}, str(tmp_path))

        sub_c = resolve_completion(["sftp", ""], tree)
        assert {"ls", "stat", "get", "put", "find", "mkdir", "rm", "mv"} <= set(sub_c)
        assert "r1@lab" in resolve_completion(["sftp", "ls", ""], tree)
        assert "payload.bin" in resolve_completion(["sftp", "put", "r1@lab", ""], tree)
        assert "payload.bin" not in resolve_completion(["sftp", "put", "r1@lab", "payload.bin", ""], tree)
        assert "payload.bin" in resolve_completion(["sftp", "get", "r1@lab", "/etc/hosts", ""], tree)
        assert "stage_dir/" in resolve_completion(["ai", "--mcp", "serve", "--sftp-staging-dir", ""], tree)
        assert "--sftp-staging-per-user" in resolve_completion(["ai", "--mcp", "serve", ""], tree)
        assert "--no-sftp-staging-per-user" in resolve_completion(["ai", "--mcp", "explain", ""], tree)


def _run_bash_completion(
    tmp_path: Path,
    comp_words: list[str],
    comp_cword: int,
    *,
    cwd: Path | None = None,
    nodes: tuple[str, ...] = (),
    strict: bool = True,
) -> tuple[list[str], Path]:
    bash_bin = shutil.which("bash")
    assert bash_bin is not None

    fake_home = tmp_path / "home"
    fake_home.mkdir(mode=0o700, exist_ok=True)
    os.chmod(fake_home, 0o700)
    cfg_dir = fake_home / ".config" / "conn"
    cfg_dir.mkdir(parents=True, mode=0o700, exist_ok=True)
    os.chmod(fake_home / ".config", 0o700)
    os.chmod(cfg_dir, 0o700)
    if nodes:
        nodes_cache = cfg_dir / ".fzf_nodes_cache.txt"
        nodes_cache.write_text("\n".join(nodes) + "\n", encoding="utf-8")
        os.chmod(nodes_cache, 0o600)

    repo_root = str(Path(__file__).resolve().parents[2])
    env = os.environ.copy()
    env.setdefault("PYTHONUSERBASE", site.getuserbase())
    env["HOME"] = str(fake_home)
    existing_pp = env.get("PYTHONPATH", "")
    env["PYTHONPATH"] = f"{repo_root}{os.pathsep}{existing_pp}" if existing_pp else repo_root
    py_dir = os.path.dirname(sys.executable)
    existing_path = env.get("PATH", "")
    path_parts = existing_path.split(os.pathsep) if existing_path else []
    if not path_parts or path_parts[0] != py_dir:
        env["PATH"] = f"{py_dir}{os.pathsep}{existing_path}" if existing_path else py_dir

    script = get_instructions("bashcompletion")
    strict_line = "set -euo pipefail\n" if strict else ""
    harness = (
        f"{strict_line}"
        f"{script}\n"
        'COMP_WORDS=("$@")\n'
        f"COMP_CWORD={comp_cword}\n"
        "COMPREPLY=()\n"
        "_connpy_autocomplete\n"
        "rc=$?\n"
        "printf '%d\\0' \"$rc\" \"${#COMPREPLY[@]}\"\n"
        "if [ \"${#COMPREPLY[@]}\" -gt 0 ]; then\n"
        "  printf '%s\\0' \"${COMPREPLY[@]}\"\n"
        "fi\n"
    )
    res = subprocess.run(
        [bash_bin, "-c", harness, "--", *comp_words],
        cwd=str(cwd or tmp_path),
        env=env,
        capture_output=True,
        check=False,
    )
    assert res.returncode == 0, res.stderr.decode("utf-8", errors="replace")
    assert res.stderr == b"", res.stderr.decode("utf-8", errors="replace")

    parts = res.stdout.split(b"\0")
    assert parts[-1] == b""
    fields = [p.decode("utf-8") for p in parts[:-1]]
    assert len(fields) >= 2
    rc = int(fields[0])
    count = int(fields[1])
    compreply = fields[2:]
    assert rc == 0
    assert len(compreply) == count
    return compreply, fake_home


class TestShellCompletionScripts:
    """End-to-end regression tests for generated bash and zsh completion scripts."""

    def test_bash_completion_template_structure_syntax_and_complete_opts(self):
        script = get_instructions("bashcompletion")
        assert "python3 -m connpy.completion bash" in script
        assert "connpy-completion-helper" not in script
        assert "local IFS=$'\\t\\n'" in script
        assert "complete -o nospace -o nosort -F _connpy_autocomplete conn" in script
        assert "complete -o nospace -o nosort -F _connpy_autocomplete connpy" in script

        bash_bin = shutil.which("bash")
        assert bash_bin is not None
        syntax_chk = subprocess.run(
            [bash_bin, "-n"],
            input=script,
            text=True,
            capture_output=True,
            check=False,
        )
        assert syntax_chk.returncode == 0, syntax_chk.stderr
        assert syntax_chk.stderr == ""

        complete_chk = subprocess.run(
            [bash_bin, "-c", f"{script}\ncomplete -p conn\ncomplete -p connpy\n"],
            text=True,
            capture_output=True,
            check=False,
        )
        assert complete_chk.returncode == 0, complete_chk.stderr
        lines = [line for line in complete_chk.stdout.splitlines() if line.strip()]
        assert len(lines) == 2
        for line in lines:
            assert "-o nospace" in line
            assert "-o nosort" in line

    def test_bash_completion_multiple_candidates_and_special_chars(self, tmp_path: Path):
        compreply, _ = _run_bash_completion(tmp_path, ["connpy", "config", ""], 2)
        assert len(compreply) > 1
        assert all("\n" not in item and "\t" not in item for item in compreply)
        assert "--theme " in compreply
        assert "--ca-cert " in compreply
        assert "--completion " in compreply

        decoy_dir = tmp_path / "decoy"
        decoy_dir.mkdir()
        (decoy_dir / "edge1@lab").touch()
        node_reply, _ = _run_bash_completion(
            tmp_path,
            ["connpy", ""],
            1,
            cwd=decoy_dir,
            nodes=("router1@dc1", "router2@dc1", "edge[1]@lab"),
        )
        assert "router1@dc1 " in node_reply
        assert "router2@dc1 " in node_reply
        assert "edge[1]@lab " in node_reply

    def test_bash_completion_files_and_directories_nospace(self, tmp_path: Path):
        work = tmp_path / "work"
        work.mkdir()
        (work / "alpha_dir").mkdir()
        (work / "alpha_file.yaml").touch()
        (work / "my file.yaml").touch()

        compreply, _ = _run_bash_completion(tmp_path, ["connpy", "import", ""], 2, cwd=work)
        assert len(compreply) >= 3
        assert "alpha_dir/" in compreply
        assert "alpha_file.yaml " in compreply
        assert "my file.yaml " in compreply

    def test_bash_completion_partial_prefix_midline_and_no_matches(self, tmp_path: Path):
        partial, _ = _run_bash_completion(tmp_path, ["connpy", "sync", "--s"], 2)
        assert len(partial) > 1
        assert all(item.startswith("--s") for item in partial)
        assert "--scope " in partial
        assert "--status " in partial

        midline, _ = _run_bash_completion(tmp_path, ["connpy", "sync", "--sco", "--dry-run"], 2)
        assert midline == ["--scope "]

        empty, _ = _run_bash_completion(
            tmp_path, ["connpy", "config", "--nonexistent-xyz"], 2, strict=True
        )
        assert empty == []

    def test_bash_completion_tilde_expansion_and_restoration(self, tmp_path: Path):
        fake_home = tmp_path / "home"
        fake_home.mkdir(mode=0o700)
        os.chmod(fake_home, 0o700)
        (tmp_path / "home_other").mkdir(mode=0o700)
        (fake_home / "tilde_dir").mkdir()
        (fake_home / "tilde_file.yaml").touch()

        prefixed, _ = _run_bash_completion(tmp_path, ["connpy", "import", "~/tilde_"], 2)
        assert set(prefixed) == {"~/tilde_dir/", "~/tilde_file.yaml "}

        listed, _ = _run_bash_completion(tmp_path, ["connpy", "import", "~/"], 2)
        assert "~/tilde_dir/" in listed
        assert "~/tilde_file.yaml " in listed
        assert not any(item.startswith(str(fake_home)) for item in listed)

        bare_tilde, _ = _run_bash_completion(tmp_path, ["connpy", "import", "~"], 2)
        assert "~/" in bare_tilde
        assert "~_other/" not in bare_tilde

    def test_zsh_completion_template_and_syntax(self):
        script = get_instructions("zshcompletion")
        assert "python3 -m connpy.completion zsh" in script
        assert "connpy-completion-helper" not in script
        assert "COMP_WORDS=( $words )" not in script
        assert '"${(@)words[1,cur_idx]}"' in script
        assert '"${(@)comp_words}"' in script
        assert '(@ps:\\t:)' in script
        assert 'home_dir=~' in script
        assert 'last_word="${home_dir}${cur#\\~}"' in script
        assert 'string="~${string#"$home_dir"}"' in script
        assert "compadd -Q -S '' -- \"$string\"" in script
        assert "compadd -Q -S ' ' -- \"$string\"" in script
        assert "compdef _connpy_autocomplete conn" in script
        assert "compdef _connpy_autocomplete connpy" in script

        zsh_bin = shutil.which("zsh")
        if zsh_bin is not None:
            syntax_chk = subprocess.run(
                [zsh_bin, "-n"],
                input=script,
                text=True,
                capture_output=True,
                check=False,
            )
            assert syntax_chk.returncode == 0, syntax_chk.stderr
            assert syntax_chk.stderr == ""
