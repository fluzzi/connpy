"""Tests for connpy.completion module."""

import argparse
import ast
import datetime
import importlib.util
import json
import os
import subprocess
import sys
from unittest.mock import patch

import yaml

import connpy.completion as completion_mod
from connpy.cli.ai_handler import _ProposalsArgumentParser, _ServeArgumentParser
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
# Helpers for argparse introspection parity
# =========================================================================


def _get_subparsers_action(parser: argparse.ArgumentParser) -> argparse._SubParsersAction | None:
    for action in parser._actions:
        if isinstance(action, argparse._SubParsersAction):
            return action
    return None


def _collect_parser_flags(
    parser: argparse.ArgumentParser,
    *,
    include_suppressed_flags: set[str] | None = None,
):
    """Return (actions, long_flags, short_flags) for non-suppressed parser option actions."""
    include_suppressed = include_suppressed_flags or set()
    actions = []
    long_flags: set[str] = set()
    short_flags: set[str] = set()
    for action in parser._actions:
        if not action.option_strings:
            continue
        if action.help is argparse.SUPPRESS and not any(
            opt in include_suppressed for opt in action.option_strings
        ):
            continue
        actions.append(action)
        for opt in action.option_strings:
            if opt.startswith("--"):
                long_flags.add(opt)
            elif len(opt) == 2 and opt[0] == "-" and opt[1] != "-":
                short_flags.add(opt)
    return actions, long_flags, short_flags


def _walk_tree_node(tree: dict, prefix: list[str]) -> dict:
    cur = tree
    for tok in prefix:
        if tok in cur:
            cur = cur[tok]
        elif "*" in cur:
            cur = cur["*"]
        else:
            raise KeyError(f"Prefix token {tok!r} not navigable in {prefix!r}")
    assert isinstance(cur, dict), f"Expected dict at {prefix!r}, got {type(cur).__name__}"
    return cur


def _classify_action_arity(action: argparse.Action) -> str:
    if (
        isinstance(action, argparse._HelpAction)
        or action.dest == "help_flag"
        or getattr(action, "const", None) == "version"
    ):
        return "terminal_0arg"
    if (
        isinstance(
            action,
            (
                argparse._StoreTrueAction,
                argparse._StoreFalseAction,
                argparse._StoreConstAction,
                argparse.BooleanOptionalAction,
            ),
        )
        or action.nargs == 0
    ):
        return "bool_0arg"
    if action.nargs == "?":
        return "optional"
    if action.nargs == argparse.REMAINDER:
        return "remainder"
    if action.choices is not None and action.nargs in (None, 1):
        return "choice"
    if action.nargs in (None, 1):
        return "single_value"
    if action.nargs == 2 or action.nargs == "+":
        return "multi_value"
    raise AssertionError(f"Unhandled argparse action arity: {action!r}")


def _assert_action_arity_parity(
    tree: dict,
    prefix: list[str],
    action: argparse.Action,
    flag: str,
) -> None:
    node_dict = _walk_tree_node(tree, prefix)
    assert flag in node_dict, f"{flag} missing from tree at {prefix!r}"
    kind = _classify_action_arity(action)
    val_node = node_dict[flag]

    if kind == "terminal_0arg":
        assert val_node is None, f"{prefix!r} {flag}: expected None, got {val_node!r}"
        assert _is_value_taking_node(node_dict, val_node) is False
        assert resolve_completion(prefix + [flag, ""], tree) == []
    elif kind == "bool_0arg":
        assert _is_value_taking_node(node_dict, val_node) is False, (
            f"{prefix!r} {flag}: 0-arg flag erroneously classified as value-taking"
        )
        assert resolve_completion(prefix + [f"{flag}=bad", ""], tree) == []
    elif kind == "optional":
        assert isinstance(val_node, dict) and val_node.get("__takes_value__") == "optional"
        assert _is_value_taking_node(node_dict, val_node) is True
        assert len(resolve_completion(prefix + [flag, ""], tree)) >= 1
        assert len(resolve_completion(prefix + [flag, "val", ""], tree)) >= 1
    elif kind == "remainder":
        assert isinstance(val_node, dict) and val_node.get("__takes_value__") is True
        assert _is_value_taking_node(node_dict, val_node) is True
        assert "serve" in resolve_completion(prefix + [flag, ""], tree)
    elif kind == "choice":
        expected_choices = [str(c) for c in action.choices]
        assert _is_value_taking_node(node_dict, val_node) is True
        assert resolve_completion(prefix + [flag, ""], tree) == expected_choices
        assert resolve_completion(prefix + [flag, "__invalid_choice__", ""], tree) == []
        assert resolve_completion(prefix + [f"{flag}=__invalid_choice__", ""], tree) == []
        after = resolve_completion(prefix + [flag, expected_choices[0], ""], tree)
        assert "--help" in after
        if node_dict.get("__exclude_used__"):
            assert flag not in after
    elif kind == "single_value":
        assert _is_value_taking_node(node_dict, val_node) is True
        val_comp = resolve_completion(prefix + [flag, ""], tree)
        assert not any(c.startswith("--") for c in val_comp), (
            f"{prefix!r} {flag}: value slot leaked flags {val_comp!r}"
        )
        after = resolve_completion(prefix + [flag, "sample_val", ""], tree)
        assert "--help" in after
        if node_dict.get("__exclude_used__"):
            assert flag not in after
    elif kind == "multi_value":
        assert _is_value_taking_node(node_dict, val_node) is True
        slot1 = resolve_completion(prefix + [flag, ""], tree)
        assert not any(c.startswith("--") for c in slot1), (
            f"{prefix!r} {flag}: first value slot leaked flags {slot1!r}"
        )
        needs_two = (
            action.nargs == 2
            or flag in ("--mcp-add", "--add", "--edit", "--mod")
        )
        if needs_two:
            slot2 = resolve_completion(prefix + [flag, "sample_val", ""], tree)
            assert not any(c.startswith("--") for c in slot2), (
                f"{prefix!r} {flag}: second value slot leaked flags {slot2!r}"
            )
            second_val = "user" if flag == "--set-role" else "sample_val2"
            after = resolve_completion(prefix + [flag, "sample_val", second_val, ""], tree)
        else:
            after = resolve_completion(prefix + [flag, "sample_val", ""], tree)
        assert "--help" in after
        if node_dict.get("__exclude_used__") and not (
            len(prefix) == 1 and prefix[0] == "user" and flag == "--add"
        ):
            assert flag not in after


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

    def test_empty_and_malformed_words_guard(self, tmp_path, monkeypatch):
        """Empty, None, non-str, and tuple inputs behave safely without exceptions."""
        monkeypatch.chdir(tmp_path)
        (tmp_path / "item.txt").touch()

        assert get_cwd([]) == []
        assert get_cwd(None) == []
        assert get_cwd([123]) == []
        assert get_cwd(["run", 456]) == []
        assert isinstance(get_cwd(("run", "run")), list)
        assert isinstance(get_cwd(("run", "~/nonexistent_connpy_dir_xyz")), list)


# =========================================================================
# Tree completions tests
# =========================================================================


class TestTreeCompletions:
    def test_config_auth_completions(self):
        tree = _build_tree([], [], [], {}, "/tmp")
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

        auth_comp = resolve_completion(["config", "--engineer-auth", ""], tree)
        assert isinstance(auth_comp, list)

        assert resolve_completion(
            ["config", "--disable-fallback-on-insecure-hostkey", ""],
            tree,
        ) == ["true", "false"]

        loop_back_comp = resolve_completion(["config", "--engineer-auth", "some_val", ""], tree)
        assert "--architect-auth" in loop_back_comp
        assert "--engineer-auth" not in loop_back_comp
        assert "--shell-command" in loop_back_comp

        auth_budget_loop_back = resolve_completion(["config", "--max-auth-prompts", "3", ""], tree)
        assert "--max-total-auth-attempts" in auth_budget_loop_back
        assert "--disable-fallback-on-insecure-hostkey" in auth_budget_loop_back

    def test_shell_completions(self):
        tree = _build_tree([], [], [], {}, "/tmp")
        shell_completions = resolve_completion(["shell", ""], tree)
        assert "--command" in shell_completions
        assert "--capture" in shell_completions
        assert "--debug" in shell_completions
        assert "--help" in shell_completions
        assert "-c" not in shell_completions
        assert "-d" not in shell_completions
        assert "-h" not in shell_completions

    def test_ai_auth_completions(self):
        tree = _build_tree([], [], [], {}, "/tmp")
        ai_completions = resolve_completion(["ai", ""], tree)
        assert "--engineer-auth" in ai_completions
        assert "--architect-auth" in ai_completions

        auth_comp = resolve_completion(["ai", "--engineer-auth", ""], tree)
        assert isinstance(auth_comp, list)

        loop_back_comp = resolve_completion(["ai", "--engineer-auth", "some_val", ""], tree)
        assert "--architect-auth" in loop_back_comp
        assert "--engineer-auth" not in loop_back_comp

    def test_sixwindmcp_plugin_completions(self, tmp_path):
        plugin_path = os.path.join(
            os.path.dirname(os.path.dirname(os.path.dirname(__file__))),
            "testremote",
            "remote_plugins",
            "sixwindmcp.py",
        )
        if not os.path.exists(plugin_path):
            synth_plugin = tmp_path / "sixwindmcp.py"
            synth_plugin.write_text(
                "def _connpy_tree(info=None):\n"
                "    loop = {'__exclude_used__': True, 'start': None, 'stop': None, '--path': None}\n"
                "    loop['--set-path'] = {'__extra__': lambda w: get_cwd(w, '--set-path'), '*': loop}\n"
                "    return loop\n",
                encoding="utf-8",
            )
            plugin_path = str(synth_plugin)

        spec = importlib.util.spec_from_file_location("sixwindmcp", plugin_path)
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        module.get_cwd = get_cwd

        plugin_node = module._connpy_tree()
        assert "--set-path" in plugin_node
        assert "--path" in plugin_node
        assert "start" in plugin_node

        tree = {"sixwindmcp": plugin_node}

        res = resolve_completion(["sixwindmcp", "--set-path", ""], tree)
        assert isinstance(res, list)

        loop_back_comp = resolve_completion(["sixwindmcp", "--set-path", "/tmp", ""], tree)
        assert "start" in loop_back_comp
        assert "stop" in loop_back_comp


class TestUserCompletions:
    def test_user_command_options(self):
        tree = _build_tree([], [], [], {}, "/tmp")
        user_completions = resolve_completion(["user", ""], tree)
        assert "--add" in user_completions
        assert "--del" in user_completions
        assert "--rm" in user_completions
        assert "--show" in user_completions
        assert "--regen-password" in user_completions
        assert "--list" in user_completions
        assert "--ls" in user_completions

    def test_user_action_completed_users(self, tmp_path):
        os.chmod(tmp_path, 0o700)
        users_dir = tmp_path / "users"
        users_dir.mkdir(mode=0o700)
        os.chmod(users_dir, 0o700)
        registry_file = users_dir / "registry.yaml"

        registry_data = {
            "users": {
                "fluzzi": {"password_hash": "hash1"},
                "john": {"password_hash": "hash2"},
            }
        }
        with open(registry_file, "w", encoding="utf-8") as f:
            yaml.dump(registry_data, f)
        os.chmod(registry_file, 0o600)

        tree = _build_tree([], [], [], {}, str(tmp_path))

        for action in ["--del", "--rm", "--show", "--regen-password"]:
            completions = resolve_completion(["user", action, ""], tree)
            assert "fluzzi" in completions
            assert "john" in completions

        add_completions = resolve_completion(["user", "--add", "newguy", ""], tree)
        assert "--path" in add_completions

    def test_login_logout_completions(self):
        tree = _build_tree([], [], [], {}, "/tmp")
        login_completions = resolve_completion(["login", ""], tree)
        assert "--help" in login_completions

        logout_completions = resolve_completion(["logout", ""], tree)
        assert "--help" in logout_completions


class TestSsoCompletions:
    def test_sso_command_options(self):
        tree = _build_tree([], [], [], {}, "/tmp")
        sso_completions = resolve_completion(["sso", ""], tree)
        assert "--add" in sso_completions
        assert "--del" in sso_completions
        assert "--rm" in sso_completions
        assert "--show" in sso_completions
        assert "--list" in sso_completions
        assert "--ls" in sso_completions

    def test_sso_action_completed_providers(self, tmp_path):
        os.chmod(tmp_path, 0o700)
        config_file = tmp_path / "config.yaml"
        config_data = {
            "config": {
                "sso": {
                    "providers": {
                        "google": {"username_claim": "email"},
                        "authelia": {"username_claim": "sub"},
                    }
                }
            }
        }
        with open(config_file, "w", encoding="utf-8") as f:
            yaml.dump(config_data, f)
        os.chmod(config_file, 0o600)

        tree = _build_tree([], [], [], {}, str(tmp_path))

        for action in ["--del", "--rm", "--show", "--add"]:
            completions = resolve_completion(["sso", action, ""], tree)
            assert "google" in completions
            assert "authelia" in completions


class TestPluginUpdateCompletion:
    def test_plugin_update_first_arg_suggests_plugins(self, tmp_path):
        plugins_dir = tmp_path / "plugins"
        plugins_dir.mkdir(parents=True, exist_ok=True)
        (plugins_dir / "my_custom_plugin.py").touch()

        plugins = {"my_custom_plugin": str(plugins_dir / "my_custom_plugin.py")}
        tree = _build_tree([], [], [], plugins, str(tmp_path))

        completions = resolve_completion(["plugin", "--update", ""], tree)
        assert "my_custom_plugin" in completions

        file_completions = resolve_completion(["plugin", "--update", "my_custom_plugin", ""], tree)
        assert isinstance(file_completions, list)


# =========================================================================
# SPEC-23: Bidirectional Argparse Name + Action-Arity Parity
# =========================================================================


class TestArgparseCompletionParity:
    def test_subcommand_alias_and_short_flag_parity(self, populated_config, tmp_path, monkeypatch):
        monkeypatch.chdir(tmp_path)
        app = connapp(populated_config)
        defaultparser, _ = app.get_parser()
        sub_act = _get_subparsers_action(defaultparser)
        assert sub_act is not None

        plugin_names = set(app.plugins.plugin_parsers.keys())
        builtin_choices = {k: v for k, v in sub_act.choices.items() if k not in plugin_names}
        aliases = {"mv", "cp", "ls"}
        expected_subcommands = set(builtin_choices.keys()) - aliases
        assert len(expected_subcommands) == 22

        tree = _build_tree(["router1"], ["@office"], ["default"], {}, str(tmp_path))
        root_comp = resolve_completion([""], tree)
        for subcmd in expected_subcommands:
            assert subcmd in root_comp, f"Subcommand {subcmd!r} missing from root completion"
        for alias in aliases:
            assert alias in tree
            assert alias not in root_comp

        # Short flags hidden from suggestions yet navigable in tree
        _, _, root_shorts = _collect_parser_flags(defaultparser)
        for sf in root_shorts:
            assert sf in tree
            assert sf not in root_comp

        # Nested subcommands (security x 12, server x 6)
        sec_sub = _get_subparsers_action(builtin_choices["security"])
        srv_sub = _get_subparsers_action(builtin_choices["server"])
        assert sec_sub is not None and len(sec_sub.choices) == 12
        assert srv_sub is not None and len(srv_sub.choices) == 6
        sec_comp = resolve_completion(["security", ""], tree)
        for sec_cmd in sec_sub.choices:
            assert sec_cmd in sec_comp
        srv_comp = resolve_completion(["server", ""], tree)
        for srv_cmd in srv_sub.choices:
            assert srv_cmd in srv_comp

        # Short flags across all 22 subcommands, 18 nested subcommands, ai --mcp serve & proposals
        seen_subparsers: set[int] = set()
        for subcmd, subp in builtin_choices.items():
            if id(subp) in seen_subparsers:
                continue
            seen_subparsers.add(id(subp))
            _, _, sub_shorts = _collect_parser_flags(subp)
            sub_node = _walk_tree_node(tree, [subcmd])
            sub_comp = resolve_completion([subcmd, ""], tree)
            for sf in sub_shorts:
                assert sf in sub_node, f"Short flag {sf} missing in {subcmd}"
                assert sf not in sub_comp, f"Short flag {sf} leaked in {subcmd} suggestions"

        for sec_cmd, sec_p in sec_sub.choices.items():
            _, _, sec_shorts = _collect_parser_flags(
                sec_p, include_suppressed_flags={"--server"} if sec_cmd == "migrate" else None
            )
            sec_node = _walk_tree_node(tree, ["security", sec_cmd])
            sec_sub_comp = resolve_completion(["security", sec_cmd, ""], tree)
            for sf in sec_shorts:
                assert sf in sec_node
                assert sf not in sec_sub_comp

        for srv_cmd, srv_p in srv_sub.choices.items():
            _, _, srv_shorts = _collect_parser_flags(srv_p)
            srv_node = _walk_tree_node(tree, ["server", srv_cmd])
            srv_sub_comp = resolve_completion(["server", srv_cmd, ""], tree)
            for sf in srv_shorts:
                assert sf in srv_node
                assert sf not in srv_sub_comp

        _, _, serve_shorts = _collect_parser_flags(_ServeArgumentParser())
        serve_node = _walk_tree_node(tree, ["ai", "--mcp", "serve"])
        serve_comp = resolve_completion(["ai", "--mcp", "serve", ""], tree)
        assert serve_shorts == {"-p", "-h"}
        for sf in serve_shorts:
            assert sf in serve_node
            assert sf not in serve_comp

        _, _, prop_shorts = _collect_parser_flags(_ProposalsArgumentParser())
        prop_list_node = _walk_tree_node(tree, ["ai", "--mcp", "proposals", "list"])
        prop_target_node = _walk_tree_node(tree, ["ai", "--mcp", "proposals", "approve", "p1"])
        assert "-h" in prop_list_node and "-h" in prop_target_node and "-y" in prop_target_node
        assert "-h" not in resolve_completion(["ai", "--mcp", "proposals", "list", ""], tree)
        assert "-h" not in resolve_completion(
            ["ai", "--mcp", "proposals", "approve", "p1", ""], tree
        )
        assert "-y" not in resolve_completion(
            ["ai", "--mcp", "proposals", "approve", "p1", ""], tree
        )
        assert prop_shorts == {"-h", "-y"}

    def test_bidirectional_long_flag_name_and_arity_parity(
        self, populated_config, tmp_path, monkeypatch
    ):
        monkeypatch.chdir(tmp_path)
        app = connapp(populated_config)
        defaultparser, _ = app.get_parser()
        sub_act = _get_subparsers_action(defaultparser)
        assert sub_act is not None

        plugin_names = set(app.plugins.plugin_parsers.keys())
        builtin_choices = {k: v for k, v in sub_act.choices.items() if k not in plugin_names}
        tree = _build_tree(["router1"], ["@office"], ["default"], {}, str(tmp_path))

        # 1. Root defaultparser
        root_actions, root_expected_long, _ = _collect_parser_flags(defaultparser)
        root_actual_long = {c for c in resolve_completion([""], tree) if c.startswith("--")}
        assert root_actual_long == root_expected_long
        for action in root_actions:
            for opt in action.option_strings:
                if opt.startswith("--"):
                    _assert_action_arity_parity(tree, [], action, opt)

        # 2. All 22 built-in subcommands (+ aliases mv/cp/ls)
        for subcmd, subp in builtin_choices.items():
            sub_actions, expected_long, _ = _collect_parser_flags(subp)
            actual_long = {c for c in resolve_completion([subcmd, ""], tree) if c.startswith("--")}
            assert actual_long == expected_long, f"Long-flag drift on {subcmd!r}"
            if subcmd in ("list", "ls"):
                for res_type in ("profiles", "nodes", "folders"):
                    res_long = {
                        c
                        for c in resolve_completion([subcmd, res_type, ""], tree)
                        if c.startswith("--")
                    }
                    assert res_long == expected_long
            for action in sub_actions:
                for opt in action.option_strings:
                    if opt.startswith("--"):
                        _assert_action_arity_parity(tree, [subcmd], action, opt)
                        if subcmd in ("list", "ls"):
                            _assert_action_arity_parity(tree, [subcmd, "nodes"], action, opt)

        # 3. All 12 security nested subcommands (including security migrate --server)
        sec_sub = _get_subparsers_action(builtin_choices["security"])
        assert sec_sub is not None
        for sec_cmd, sec_p in sec_sub.choices.items():
            suppressed_incl = {"--server"} if sec_cmd == "migrate" else None
            sec_actions, expected_long, _ = _collect_parser_flags(
                sec_p, include_suppressed_flags=suppressed_incl
            )
            actual_long = {
                c
                for c in resolve_completion(["security", sec_cmd, ""], tree)
                if c.startswith("--")
            }
            assert actual_long == expected_long, f"Long-flag drift on security {sec_cmd!r}"
            for action in sec_actions:
                for opt in action.option_strings:
                    if opt.startswith("--"):
                        _assert_action_arity_parity(tree, ["security", sec_cmd], action, opt)

        # 4. All 6 server nested subcommands
        srv_sub = _get_subparsers_action(builtin_choices["server"])
        assert srv_sub is not None
        for srv_cmd, srv_p in srv_sub.choices.items():
            srv_actions, expected_long, _ = _collect_parser_flags(srv_p)
            actual_long = {
                c
                for c in resolve_completion(["server", srv_cmd, ""], tree)
                if c.startswith("--")
            }
            assert actual_long == expected_long, f"Long-flag drift on server {srv_cmd!r}"
            for action in srv_actions:
                for opt in action.option_strings:
                    if opt.startswith("--"):
                        _assert_action_arity_parity(tree, ["server", srv_cmd], action, opt)
                        if srv_cmd == "bind-sso":
                            _assert_action_arity_parity(
                                tree, ["server", "bind-sso", "alice"], action, opt
                            )

        # 5. ai --mcp serve
        serve_parser = _ServeArgumentParser()
        serve_actions, serve_expected_long, _ = _collect_parser_flags(serve_parser)
        serve_actual_long = {
            c
            for c in resolve_completion(["ai", "--mcp", "serve", ""], tree)
            if c.startswith("--")
        }
        assert serve_actual_long == serve_expected_long
        for action in serve_actions:
            for opt in action.option_strings:
                if opt.startswith("--"):
                    _assert_action_arity_parity(tree, ["ai", "--mcp", "serve"], action, opt)

        # 6. ai --mcp proposals (list ∪ approve <id>)
        prop_parser = _ProposalsArgumentParser()
        prop_actions, prop_expected_long, _ = _collect_parser_flags(prop_parser)
        prop_list_long = {
            c
            for c in resolve_completion(["ai", "--mcp", "proposals", "list", ""], tree)
            if c.startswith("--")
        }
        prop_target_long = {
            c
            for c in resolve_completion(["ai", "--mcp", "proposals", "approve", "prop-1", ""], tree)
            if c.startswith("--")
        }
        assert (prop_list_long | prop_target_long) == prop_expected_long
        for action in prop_actions:
            for opt in action.option_strings:
                if not opt.startswith("--"):
                    continue
                if opt in prop_list_long:
                    _assert_action_arity_parity(
                        tree, ["ai", "--mcp", "proposals", "list"], action, opt
                    )
                if opt in prop_target_long:
                    _assert_action_arity_parity(
                        tree, ["ai", "--mcp", "proposals", "approve", "prop-1"], action, opt
                    )


# =========================================================================
# SPEC-23: Plugin Action Selectors & Closure-Binding Safety
# =========================================================================


class TestPluginSelectorsAndClosureSafety:
    def test_all_9_plugin_selectors(self, tmp_path):
        os.chmod(tmp_path, 0o700)

        plugins_dir = tmp_path / "plugins"
        plugins_dir.mkdir(mode=0o700)
        os.chmod(plugins_dir, 0o700)
        (plugins_dir / "loc_en.py").write_text("# local enabled\n", encoding="utf-8")
        (plugins_dir / "loc_dis.py.bkp").write_text("# local disabled\n", encoding="utf-8")

        shared_dir = tmp_path / "shared_plugins"
        shared_dir.mkdir(mode=0o700)
        os.chmod(shared_dir, 0o700)
        (shared_dir / "shen.py").write_text("# shared enabled\n", encoding="utf-8")
        (shared_dir / "shdis.py.bkp").write_text("# shared disabled\n", encoding="utf-8")
        os.chmod(shared_dir / "shen.py", 0o600)
        os.chmod(shared_dir / "shdis.py.bkp", 0o600)

        remote_dir = tmp_path / "remote_plugins"
        remote_dir.mkdir(mode=0o700)
        os.chmod(remote_dir, 0o700)
        (remote_dir / "remen.py").write_text("# remote cached enabled\n", encoding="utf-8")
        (remote_dir / "rempref.py").write_text("# remote preferred\n", encoding="utf-8")
        (remote_dir / "remdis.py.bkp").write_text("# remote disabled\n", encoding="utf-8")

        prefs_path = tmp_path / "plugin_preferences.json"
        prefs_path.write_text(json.dumps({"rempref": "remote"}), encoding="utf-8")
        os.chmod(prefs_path, 0o600)

        assert _get_plugins("--enable", str(tmp_path)) == ["loc_dis"]
        assert set(_get_plugins("--disable", str(tmp_path))) == {"loc_en", "rempref"}
        assert set(_get_plugins("--del", str(tmp_path))) == {"loc_en", "rempref", "loc_dis"}
        assert set(_get_plugins("--update", str(tmp_path))) == {"loc_en", "rempref", "loc_dis"}

        assert _get_plugins("shared_enable", str(tmp_path)) == ["shdis"]
        assert _get_plugins("shared_disable", str(tmp_path)) == ["shen"]
        assert _get_plugins("shared_all", str(tmp_path)) == ["shdis", "shen"]

        assert _get_plugins("remote_enable", str(tmp_path)) == ["remdis", "remen"]
        assert _get_plugins("remote_disable", str(tmp_path)) == ["remen", "rempref"]
        assert _get_plugins("remote_all", str(tmp_path)) == ["remdis", "remen", "rempref"]

        # Verify live tree integration for --remote and --shared scopes
        tree = _build_tree([], [], [], {}, str(tmp_path))
        assert resolve_completion(["plugin", "--remote", "--enable", ""], tree) == ["remdis", "remen"]
        assert resolve_completion(["plugin", "--remote", "--disable", ""], tree) == [
            "remen",
            "rempref",
        ]
        assert resolve_completion(["plugin", "--remote", "--del", ""], tree) == [
            "remdis",
            "remen",
            "rempref",
        ]
        assert resolve_completion(["plugin", "--remote", "--update", ""], tree) == [
            "remdis",
            "remen",
            "rempref",
        ]
        assert resolve_completion(["plugin", "--shared", "--enable", ""], tree) == ["shdis"]
        assert resolve_completion(["plugin", "--shared", "--disable", ""], tree) == ["shen"]
        assert resolve_completion(["plugin", "--shared", "--del", ""], tree) == ["shdis", "shen"]

    def test_closure_binding_passes_exact_option_to_get_cwd(self):
        seen_calls: list[tuple[list[str], str | None, bool]] = []

        def _spy_get_cwd(words, option=None, folderonly=False):
            seen_calls.append((list(words), option, folderonly))
            return ["/tmp/mocked_path"]

        tree = _build_tree([], [], [], {}, "/tmp")
        with patch.object(completion_mod, "get_cwd", side_effect=_spy_get_cwd):
            cases = [
                (["server", "--tls-cert", ""], "--tls-cert", False),
                (["server", "--tls-key", ""], "--tls-key", False),
                (["server", "--tls-client-ca-cert", ""], "--tls-client-ca-cert", False),
                (["server", "--engineer-auth", ""], "--engineer-auth", False),
                (["server", "--architect-auth", ""], "--architect-auth", False),
                (["config", "--engineer-auth", ""], "--engineer-auth", False),
                (["config", "--architect-auth", ""], "--architect-auth", False),
                (["config", "--configfolder", ""], "--configfolder", True),
                (["security", "enroll-k8s", "--kek-dir", ""], "--kek-dir", True),
                (["user", "--add", "alice", "--path", ""], "--path", True),
                (["user", "--path", ""], "--path", True),
                (["--config-dir", ""], "--config-dir", True),
            ]
            for words, expected_opt, expected_folderonly in cases:
                seen_calls.clear()
                res = resolve_completion(words, tree)
                assert res == ["/tmp/mocked_path"]
                assert seen_calls == [(words, expected_opt, expected_folderonly)]


# =========================================================================
# SPEC-23: Stateful __exclude_used__ Multi-Flag Loops
# =========================================================================


class TestStatefulMultiFlagLoops:
    def test_root_global_flags_loop_and_enter_subcommands(self):
        tree = _build_tree(["router1"], ["@office"], ["default"], {}, "/tmp")

        after_cfg = resolve_completion(["--config-dir", "/tmp/cfg", ""], tree)
        assert "--config-dir" not in after_cfg
        assert "--allow-insecure-legacy" in after_cfg
        assert "node" in after_cfg
        assert "server" in after_cfg
        assert "router1" in after_cfg

        after_both = resolve_completion(
            ["--config-dir", "/tmp/cfg", "--allow-insecure-legacy", ""], tree
        )
        assert "--config-dir" not in after_both
        assert "--allow-insecure-legacy" not in after_both
        assert "sync" in after_both

        # Enter node subcommand after global flags
        node_after_global = resolve_completion(
            ["--allow-insecure-legacy", "--config-dir=/tmp/cfg", "node", ""], tree
        )
        assert "--debug" in node_after_global
        assert "--sftp" in node_after_global
        assert "router1" in node_after_global

    def test_login_and_config_multiflag_loops(self):
        tree = _build_tree([], [], [], {}, "/tmp")

        # login: chained tokens + positional username -> login_after_user
        login_c1 = resolve_completion(
            ["login", "--with-token", "--create-token", "ci", "--expires-days", "30", ""], tree
        )
        assert "--with-token" not in login_c1
        assert "--create-token" not in login_c1
        assert "--expires-days" not in login_c1
        assert "--permanent" in login_c1
        assert "--save" in login_c1
        assert "--print" in login_c1
        assert "--allow-file-store" in login_c1

        login_after_user = resolve_completion(
            ["login", "--permanent", "alice", "--save", ""], tree
        )
        assert "--permanent" not in login_after_user
        assert "--save" not in login_after_user
        assert "--print" in login_after_user
        assert "--allow-file-store" in login_after_user

        # config: newly added flags + value flags loop cleanly
        cfg_c1 = resolve_completion(
            [
                "config",
                "--unlock-ttl",
                "24h",
                "--auto-cache-unlock",
                "true",
                "--sync-instance",
                "work",
                "--sync-retention",
                "10",
                "",
            ],
            tree,
        )
        assert "--unlock-ttl" not in cfg_c1
        assert "--auto-cache-unlock" not in cfg_c1
        assert "--sync-instance" not in cfg_c1
        assert "--sync-retention" not in cfg_c1
        assert "--theme" in cfg_c1
        assert "--help" in cfg_c1

    def test_security_multiflag_loops_and_server_exclusion(self):
        tree = _build_tree([], [], [], {}, "/tmp")

        sec_after_srv = resolve_completion(["security", "--server", ""], tree)
        assert "--server" not in sec_after_srv
        assert "migrate" in sec_after_srv
        assert "unlock" in sec_after_srv
        assert "enroll-k8s" in sec_after_srv

        # --server passed before migrate is excluded inside migrate too
        mig_after_srv = resolve_completion(["security", "--server", "migrate", ""], tree)
        assert "--server" not in mig_after_srv
        assert "--reject-pending-proposals" in mig_after_srv
        assert "--resume" in mig_after_srv

        # Inside migrate without leading --server, --server & --reject-pending-proposals loop
        mig_direct = resolve_completion(
            ["security", "migrate", "--reject-pending-proposals", ""], tree
        )
        assert "--reject-pending-proposals" not in mig_direct
        assert "--server" in mig_direct
        assert "--json" in mig_direct

        unl_comp = resolve_completion(["security", "unlock", "--ttl", "1h", ""], tree)
        assert "--ttl" not in unl_comp
        assert "--no-cache" in unl_comp
        assert "--recovery" in unl_comp

        k8s_comp = resolve_completion(
            ["security", "enroll-k8s", "--kek-dir", "/etc/kek", ""], tree
        )
        assert "--kek-dir" not in k8s_comp
        assert "--server" in k8s_comp

    def test_server_setter_exclusivity_vs_subcommands_and_bind_sso(self, tmp_path):
        os.chmod(tmp_path, 0o700)
        users_dir = tmp_path / "users"
        users_dir.mkdir(mode=0o700)
        (users_dir / "registry.yaml").write_text("users:\n  alice: {}\n", encoding="utf-8")
        os.chmod(users_dir / "registry.yaml", 0o600)
        (tmp_path / "server.yaml").write_text(
            "sso:\n  providers:\n    okta: {}\n", encoding="utf-8"
        )
        os.chmod(tmp_path / "server.yaml", 0o600)

        tree = _build_tree([], [], [], {}, str(tmp_path))

        # After setting a setter flag, ALL 6 subcommands disappear
        after_setter = resolve_completion(["server", "--require-auth", "true", ""], tree)
        assert "--require-auth" not in after_setter
        assert "--tls-cert" in after_setter
        assert "--mcp-add" in after_setter
        for sub in (
            "show",
            "init-vault",
            "migrate",
            "restore-recover",
            "bind-sso",
            "rename-legacy-user",
        ):
            assert sub not in after_setter

        # --json alone still allows 'show', but not other 5 subcommands
        after_json = resolve_completion(["server", "--json", ""], tree)
        assert "show" in after_json
        assert "--require-auth" in after_json
        assert "migrate" not in after_json

        # --json followed by show excludes --json
        after_json_show = resolve_completion(["server", "--json", "show", ""], tree)
        assert "--json" not in after_json_show
        assert "--help" in after_json_show

        # --mcp-add takes NAME SPEC then returns to setter flags only
        after_mcp = resolve_completion(
            ["server", "--mcp-add", "srv1", "https://mcp.local", ""], tree
        )
        assert "--mcp-add" not in after_mcp
        assert "--clear-ai" in after_mcp
        assert "show" not in after_mcp

        # bind-sso positional user + flags loop
        bind_users = resolve_completion(["server", "bind-sso", ""], tree)
        assert "alice" in bind_users
        assert "--provider" in bind_users

        bind_provs = resolve_completion(["server", "bind-sso", "alice", "--provider", ""], tree)
        assert "okta" in bind_provs

        bind_after_prov = resolve_completion(
            ["server", "bind-sso", "alice", "--provider", "okta", ""], tree
        )
        assert "--provider" not in bind_after_prov
        assert "alice" not in bind_after_prov
        assert "--sub" in bind_after_prov
        assert "--iss" in bind_after_prov

        # rename-legacy-user 2-positional chain
        assert "alice" in resolve_completion(["server", "rename-legacy-user", ""], tree)
        assert resolve_completion(["server", "rename-legacy-user", "alice", ""], tree) == [
            "--help"
        ]
        assert resolve_completion(
            ["server", "rename-legacy-user", "alice", "alice_new", ""], tree
        ) == ["--help"]

    def test_plugin_copy_move_sync_ai_shell_list_bulk_user_loops(self):
        tree = _build_tree(["r1", "r2"], ["@office"], ["default"], {}, "/tmp")

        # plugin
        after_sync = resolve_completion(["plugin", "--sync", ""], tree)
        assert "--remote" in after_sync
        assert "--shared" not in after_sync
        after_enable = resolve_completion(["plugin", "--enable", "p1", ""], tree)
        assert "--remote" in after_enable
        assert "--shared" in after_enable
        after_add = resolve_completion(["plugin", "--add", "p1", "p1.py", ""], tree)
        assert "--remote" in after_add
        assert "--shared" in after_add

        # copy / move
        cp_after_flag = resolve_completion(["copy", "--strip-secrets", "r1", ""], tree)
        assert "--strip-secrets" not in cp_after_flag
        assert "r1" not in cp_after_flag
        assert "r2" in cp_after_flag
        assert "@office" in cp_after_flag

        cp_after_dst = resolve_completion(["copy", "r1", "r2", ""], tree)
        assert "--strip-secrets" in cp_after_dst
        assert "--help" in cp_after_dst

        mv_after_src = resolve_completion(["move", "r1", ""], tree)
        assert "r1" not in mv_after_src
        assert "r2" in mv_after_src
        assert "@office" in mv_after_src
        assert resolve_completion(["mv", "r1", "r2", ""], tree) == ["--help"]

        # sync
        sync_comp = resolve_completion(
            ["sync", "--once", "--scope", "remote-user", "--sync-instance", "work", "--dry-run", ""],
            tree,
        )
        assert "--once" not in sync_comp
        assert "--scope" not in sync_comp
        assert "--sync-instance" not in sync_comp
        assert "--dry-run" not in sync_comp
        assert "--yes" in sync_comp
        assert "--from-user" in sync_comp

        # ai & ai --mcp serve
        ai_comp = resolve_completion(
            ["ai", "--list", "--all", "--session", "s1", "--debug", ""], tree
        )
        assert "--list" not in ai_comp
        assert "--all" not in ai_comp
        assert "--session" not in ai_comp
        assert "--debug" not in ai_comp
        assert "--delete" in ai_comp

        serve_comp = resolve_completion(
            ["ai", "--mcp", "serve", "--host", "0.0.0.0", "-p", "8080", ""], tree
        )
        assert "--host" not in serve_comp
        assert "--port" not in serve_comp
        assert "--sse" in serve_comp

        # shell
        shell_comp = resolve_completion(["shell", "--command", "uptime", "--debug", ""], tree)
        assert "--command" not in shell_comp
        assert "--debug" not in shell_comp
        assert "--capture" in shell_comp
        assert "--help" in shell_comp

        # list / ls
        ls_comp = resolve_completion(
            ["list", "--json", "nodes", "--filter", "r.*", ""], tree
        )
        assert "--json" not in ls_comp
        assert "--filter" not in ls_comp
        assert "--format" in ls_comp
        assert "--help" in ls_comp
        assert "--format" not in resolve_completion(["ls", "--format", "{name}", ""], tree)

        # bulk
        bulk_comp = resolve_completion(["bulk", "--file", "nodes.txt", ""], tree)
        assert bulk_comp == ["--help"]

        # user (--admin / --path both before and after --add)
        user_after = resolve_completion(
            ["user", "--add", "alice", "--admin", "--path", "/srv/alice", ""], tree
        )
        assert user_after == ["--help"]
        user_before = resolve_completion(
            ["user", "--admin", "--path", "/srv/alice", "--add", "alice", ""], tree
        )
        assert user_before == ["--help"]


# =========================================================================
# SPEC-23: Counterexamples, --opt=val, Alias Cross-Exclusion & Invariants
# =========================================================================


class TestCompletionCounterexamplesAndInvariants:
    def test_opt_eq_val_positive_and_fail_closed_counterexamples(self):
        tree = _build_tree(["r1"], ["@office"], ["default"], {}, "/tmp")

        # 0-arg boolean / store_const flags given =val MUST fail closed
        assert resolve_completion(["--debug=x", ""], tree) == []
        assert resolve_completion(["--allow-insecure-legacy=1", ""], tree) == []
        assert resolve_completion(["security", "--server=x", ""], tree) == []
        assert resolve_completion(["sync", "--yes=1", ""], tree) == []
        assert resolve_completion(["copy", "--strip-secrets=1", ""], tree) == []
        assert resolve_completion(["profile", "--show=default", ""], tree) == []
        assert resolve_completion(["plugin", "--remote=1", ""], tree) == []
        assert resolve_completion(["server", "--json=1", ""], tree) == []
        assert resolve_completion(["run", "--generate=out.yaml", ""], tree) == []

        # Invalid choice given via =val MUST fail closed
        assert resolve_completion(["sync", "--scope=bogus", ""], tree) == []
        assert resolve_completion(["config", "--completion=fish", ""], tree) == []

        # Valid choice / value via =val loops & excludes opt_name
        sync_after_scope = resolve_completion(["sync", "--scope=local", ""], tree)
        assert "--scope" not in sync_after_scope
        assert "--once" in sync_after_scope

        node_after_cfg = resolve_completion(["--config-dir=/x", "node", ""], tree)
        assert "--debug" in node_after_cfg

        cfg_after_inst = resolve_completion(["config", "--sync-instance=work", ""], tree)
        assert "--sync-instance" not in cfg_after_inst
        assert "--theme" in cfg_after_inst

        run_after_opt = resolve_completion(["run", "r1", "cmd", "--analyze=prompt", ""], tree)
        assert "--analyze" not in run_after_opt
        assert "--help" in run_after_opt

        # Arbitrary pass-through flags like --color=auto inside run wildcard command loop
        run_passthrough = resolve_completion(["run", "r1", "ls", "--color=auto", ""], tree)
        assert "--help" in run_passthrough

        # Third-party plugin list / callable value leaves with =val
        plugin_tree = {
            "myplug": {
                "__exclude_used__": True,
                "--mode": ["fast", "safe"],
                "--path": lambda w: ["/tmp"],
                "--verbose": None,
                "start": None,
            }
        }
        mode_ok = resolve_completion(["myplug", "--mode=fast", ""], plugin_tree)
        assert "--mode" not in mode_ok
        assert "--path" in mode_ok
        assert "start" in mode_ok
        assert resolve_completion(["myplug", "--mode=bogus", ""], plugin_tree) == []

        path_ok = resolve_completion(["myplug", "--path=/tmp", ""], plugin_tree)
        assert "--path" not in path_ok
        assert "--mode" in path_ok
        assert "start" in path_ok

    def test_alias_groups_cross_exclusion(self):
        tree = _build_tree(["r1"], ["@office"], ["default"], {}, "/tmp")

        assert "--debug" not in resolve_completion(["node", "-d", ""], tree)
        assert "--sftp" not in resolve_completion(["node", "-t", ""], tree)
        assert "--debug" not in resolve_completion(["-d", ""], tree)
        assert "--status" not in resolve_completion(["login", "-s", ""], tree)
        assert "--status" not in resolve_completion(["sync", "status", ""], tree)
        assert "--list-sessions" not in resolve_completion(["ai", "--list", ""], tree)
        assert "--trust" not in resolve_completion(["ai", "-y", ""], tree)
        assert "--delete-session" not in resolve_completion(["ai", "--delete", "s1", ""], tree)
        assert "--port" not in resolve_completion(
            ["ai", "--mcp", "serve", "-p", "8080", ""], tree
        )
        assert "--host" not in resolve_completion(
            ["ai", "--mcp", "serve", "-h", "127.0.0.1", ""], tree
        )
        assert "--streamable-http" not in resolve_completion(
            ["ai", "--mcp", "serve", "--http", ""], tree
        )
        assert "--yes" not in resolve_completion(
            ["ai", "--mcp", "proposals", "approve", "p1", "-y", ""], tree
        )
        assert "--test" not in resolve_completion(["run", "r1", "-t", "ok", ""], tree)

    def test_malformed_inputs_exception_isolation_cycles_and_excess_positionals(self):
        tree = _build_tree(["r1"], ["@office"], ["default"], {}, "/tmp")

        # Malformed inputs
        assert resolve_completion([], tree) == []
        assert resolve_completion(None, tree) == []
        assert resolve_completion(["node", 123, ""], tree) == []
        assert resolve_completion(["node", ""], None) == []

        # Non-str dict keys, non-str __extra__ items, and raising callables
        def _bad_extra(_w):
            raise RuntimeError("boom")

        def _bad_leaf(_w):
            raise ValueError("leaf boom")

        adversarial_tree = {
            123: None,
            "--good": None,
            "__extra__": [456, None, "extra_ok", "extra_ok"],
            "bad_extra": {"__extra__": _bad_extra, "--survives": None},
            "bad_leaf": _bad_leaf,
        }
        assert resolve_completion([""], adversarial_tree) == [
            "--good",
            "bad_extra",
            "bad_leaf",
            "extra_ok",
        ]
        assert resolve_completion(["bad_extra", ""], adversarial_tree) == ["--survives"]
        assert resolve_completion(["bad_leaf", ""], adversarial_tree) == []

        # 60-step cyclic chains must terminate in O(|words|) with 0 RecursionError
        assert "--help" in resolve_completion(["sync"] + ["--dry-run"] * 60 + [""], tree)
        self_cycle: dict = {}
        self_cycle["--x"] = self_cycle
        assert resolve_completion(["--x"] * 60 + [""], self_cycle) == ["--x"]

        # Excess positional bounds
        assert resolve_completion(["login", "u1", "u2", ""], tree) == []
        assert resolve_completion(["copy", "a", "b", "c", ""], tree) == []
        assert resolve_completion(["move", "a", "b", "c", ""], tree) == []
        assert resolve_completion(["server", "rename-legacy-user", "a", "b", "c", ""], tree) == []

    def test_main_bash_vs_zsh_formatting_and_readonly_io(self, tmp_path, monkeypatch, capsys):
        os.chmod(tmp_path, 0o700)
        cfg_dir = tmp_path / ".config" / "conn"
        cfg_dir.mkdir(parents=True, mode=0o700)
        os.chmod(tmp_path / ".config", 0o700)
        os.chmod(cfg_dir, 0o700)

        (cfg_dir / ".fzf_nodes_cache.txt").write_text("router1\n", encoding="utf-8")
        os.chmod(cfg_dir / ".fzf_nodes_cache.txt", 0o600)

        monkeypatch.setenv("HOME", str(tmp_path))

        real_open = open

        def _readonly_open(file, mode="r", *args, **kwargs):
            if any(flag in str(mode) for flag in ("w", "a", "x", "+")):
                raise AssertionError(f"completion.main() must never open {file!r} with mode {mode!r}")
            return real_open(file, mode, *args, **kwargs)

        with (
            patch("connpy.completion.os.unlink", side_effect=AssertionError("must never unlink")),
            patch("builtins.open", side_effect=_readonly_open),
        ):
            monkeypatch.setattr(
                completion_mod.sys,
                "argv",
                ["completion.py", "bash", "3", "connpy", "sync", "--sco"],
            )
            completion_mod.main()
            bash_out = capsys.readouterr().out.strip()
            assert bash_out == "'--scope '"

            monkeypatch.setattr(
                completion_mod.sys,
                "argv",
                ["completion.py", "zsh", "3", "connpy", "sync", "--sco"],
            )
            completion_mod.main()
            zsh_out = capsys.readouterr().out.strip()
            assert zsh_out == "--scope"

    def test_utc_constant_and_two_part_import_laziness_proof(self):
        assert completion_mod._UTC is datetime.timezone.utc  # noqa: UP017
        assert _UTC is datetime.timezone.utc  # noqa: UP017

        # Part (a): AST inspection of top-level imports in connpy/completion.py
        completion_path = os.path.abspath(completion_mod.__file__)
        with open(completion_path, encoding="utf-8") as fh:
            tree_ast = ast.parse(fh.read(), filename=completion_path)

        allowed_top_modules = {
            "datetime",
            "grp",
            "hashlib",
            "os",
            "pwd",
            "stat",
            "sys",
            "types",
            "contextlib",
        }
        for node in tree_ast.body:
            if isinstance(node, ast.Import):
                for alias in node.names:
                    top_mod = alias.name.split(".", 1)[0]
                    assert top_mod in allowed_top_modules, f"Forbidden top-level import: {alias.name}"
            elif isinstance(node, ast.ImportFrom):
                top_mod = (node.module or "").split(".", 1)[0]
                assert top_mod in allowed_top_modules, (
                    f"Forbidden top-level from-import: {node.module}"
                )

        # Part (b): Standalone subprocess load via importlib.util.spec_from_file_location
        probe = (
            "import importlib.util, sys\n"
            f"spec = importlib.util.spec_from_file_location('standalone_completion', {completion_path!r})\n"
            "mod = importlib.util.module_from_spec(spec)\n"
            "spec.loader.exec_module(mod)\n"
            "tree = mod._build_tree(['r1'], [], [], {}, '/tmp')\n"
            "res = mod.resolve_completion(['config', '--unlock-ttl', '1h', ''], tree)\n"
            "assert '--theme' in res and '--unlock-ttl' not in res\n"
            "for forbidden in (\n"
            "    'connpy.services', 'connpy.connapp', 'connpy.configfile',\n"
            "    'argparse', 'yaml', 'rich', 'grpc', 'litellm',\n"
            "):\n"
            "    assert forbidden not in sys.modules, f'Loaded forbidden module: {forbidden}'\n"
        )
        proc = subprocess.run(
            [sys.executable, "-c", probe],
            check=True,
            capture_output=True,
            text=True,
        )
        assert proc.returncode == 0
