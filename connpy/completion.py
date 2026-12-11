#!/usr/bin/env python3
import datetime
import grp
import hashlib
import os
import pwd
import stat
import sys
import types
from contextlib import suppress

_UTC = datetime.timezone.utc  # noqa: UP017


def _is_unsafe_non_owner_writable(st: os.stat_result) -> bool:
    mode = stat.S_IMODE(st.st_mode)
    if (mode & 0o002) != 0:
        return True
    if (mode & 0o020) == 0:
        return False
    try:
        uid = os.getuid()
        if st.st_uid != uid or st.st_gid != os.getgid():
            return True
        grp_entry = grp.getgrgid(st.st_gid)
        pw_entry = pwd.getpwuid(st.st_uid)
        members = list(grp_entry.gr_mem)
        return bool(members and members != [pw_entry.pw_name])
    except (KeyError, OSError):
        return True


def _read_safe_fd_text(
    filepath: str,
    *,
    require_0600: bool,
    allow_root_owner: bool = False,
) -> str | None:
    """TOCTOU- & FIFO-free reader validating immediate parent dir, O_NOFOLLOW|O_NONBLOCK, and fstat(fd)."""
    if not isinstance(filepath, str) or not filepath:
        return None
    abs_path = os.path.abspath(filepath)
    parent_dir = os.path.dirname(abs_path) or "/"
    try:
        parent_st = os.lstat(parent_dir)
    except OSError:
        return None

    uid = os.getuid()
    allowed_uids = (uid, 0) if allow_root_owner else (uid,)
    parent_unsafe_perm = _is_unsafe_non_owner_writable(parent_st)
    if (
        stat.S_ISLNK(parent_st.st_mode)
        or not stat.S_ISDIR(parent_st.st_mode)
        or parent_st.st_uid not in allowed_uids
        or parent_unsafe_perm
    ):
        if (
            stat.S_ISDIR(parent_st.st_mode)
            and not stat.S_ISLNK(parent_st.st_mode)
            and parent_st.st_uid == uid
            and parent_unsafe_perm
        ):
            sys.stderr.write(
                f"connpy: warning: ignoring {filepath} in directory {parent_dir} with unsafe "
                "group/world permissions; run any 'connpy' command to migrate permissions automatically.\n"
            )
        return None

    open_flags = (
        os.O_RDONLY
        | getattr(os, "O_NOFOLLOW", 0)
        | getattr(os, "O_NONBLOCK", 0)
    )
    try:
        fd = os.open(filepath, open_flags)
    except OSError:
        return None

    fd_owned = True
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode) or st.st_uid not in allowed_uids:
            return None
        mode = stat.S_IMODE(st.st_mode)
        if require_0600:
            if (mode & 0o077) != 0:
                if mode in (0o644, 0o664):
                    sys.stderr.write(
                        f"connpy: warning: ignoring {filepath} with mode {mode:04o} "
                        "(expected 0600); run any 'connpy' command to migrate permissions automatically.\n"
                    )
                return None
        elif _is_unsafe_non_owner_writable(st):
            return None

        with os.fdopen(fd, "r", encoding="utf-8") as fp:
            fd_owned = False
            return fp.read()
    except (OSError, UnicodeDecodeError):
        return None
    finally:
        if fd_owned:
            with suppress(OSError):
                os.close(fd)


def load_txt_cache(filepath):
    content = _read_safe_fd_text(filepath, require_0600=False)
    if content is None:
        return []
    return content.splitlines()

def get_cwd(words, option=None, folderonly=False):
    import glob

    if not isinstance(words, (list, tuple)) or not words or not isinstance(words[-1], str):
        return []

    last_word = words[-1]
    # Expand tilde to home directory if present (preserving list mutation for main() prefix match)
    if last_word.startswith("~"):
        expanded = os.path.expanduser(last_word)
        if isinstance(words, list):
            words[-1] = expanded
        last_word = expanded

    # If option is not provided, try to infer it from the first word
    if option is None and words:
        option = words[0]

    if last_word == option:
        path = "./*"
    else:
        path = last_word + "*"

    pathstrings = glob.glob(path)
    for i in range(len(pathstrings)):
        if os.path.isdir(pathstrings[i]):
            pathstrings[i] += "/"
    pathstrings = [s.removeprefix("./") for s in pathstrings]
    if folderonly:
        pathstrings = [s for s in pathstrings if os.path.isdir(s)]
    return pathstrings

def _get_plugins(which, defaultdir):
    import json
    import re as _re

    core_path = os.path.dirname(os.path.realpath(__file__)) + "/core_plugins"
    remote_path = os.path.join(defaultdir, "remote_plugins")
    shared_path = os.path.join(defaultdir, "shared_plugins")

    pref_path = os.path.join(defaultdir, "plugin_preferences.json")
    raw_prefs = _read_safe_fd_text(pref_path, require_0600=False)
    try:
        preferences = json.loads(raw_prefs) if raw_prefs is not None else {}
        if not isinstance(preferences, dict):
            preferences = {}
    except Exception:  # noqa: BLE001
        preferences = {}

    def get_plugins_from_directory(directory, *, verify_safe: bool = False, strict_0700: bool = False):
        enabled_files = []
        disabled_files = []
        all_plugins = {}
        if not os.path.lexists(directory):
            return enabled_files, disabled_files, all_plugins
        try:
            d_st = os.lstat(directory)
        except OSError:
            return enabled_files, disabled_files, all_plugins
        if (
            verify_safe
            and (
                stat.S_ISLNK(d_st.st_mode)
                or not stat.S_ISDIR(d_st.st_mode)
                or d_st.st_uid != os.getuid()
                or (strict_0700 and (d_st.st_mode & 0o077) != 0)
            )
        ):
            return enabled_files, disabled_files, all_plugins
        if not stat.S_ISDIR(d_st.st_mode):
            return enabled_files, disabled_files, all_plugins
        for file in os.listdir(directory):
            fpath = os.path.join(directory, file)
            if file.endswith(".py"):
                name = os.path.splitext(file)[0]
                if verify_safe:
                    if not _re.fullmatch(r"[a-z]{1,15}", name):
                        continue
                    if _read_safe_fd_text(fpath, require_0600=False, allow_root_owner=False) is None:
                        continue
                enabled_files.append(name)
                all_plugins[name] = fpath
            elif file.endswith(".py.bkp"):
                name = os.path.splitext(os.path.splitext(file)[0])[0]
                if verify_safe:
                    if not _re.fullmatch(r"[a-z]{1,15}", name):
                        continue
                    if _read_safe_fd_text(fpath, require_0600=False, allow_root_owner=False) is None:
                        continue
                disabled_files.append(name)
        return enabled_files, disabled_files, all_plugins

    user_enabled, user_disabled, user_all_plugins = get_plugins_from_directory(defaultdir + "/plugins")
    _core_enabled, _core_disabled, core_all_plugins = get_plugins_from_directory(core_path)
    shared_enabled, shared_disabled, shared_all_plugins = get_plugins_from_directory(
        shared_path, verify_safe=True, strict_0700=True
    )
    _remote_enabled, _remote_disabled, remote_all_plugins = get_plugins_from_directory(remote_path)

    # Priority: User Local > Shared (non-shadowed) > Core Local > Remote (unless preferred)
    final_all_plugins = core_all_plugins.copy()
    for name, path in shared_all_plugins.items():
        if name not in final_all_plugins and name not in user_disabled:
            final_all_plugins[name] = path
    final_all_plugins.update(user_all_plugins)

    for name, path in remote_all_plugins.items():
        if name not in final_all_plugins or preferences.get(name) == "remote":
            final_all_plugins[name] = path

    enabled_files = list(set(user_enabled + [k for k, v in remote_all_plugins.items() if preferences.get(k) == "remote"]))
    disabled_files = list(set(user_disabled))

    if which == "--disable":
        return enabled_files
    elif which == "--enable":
        return disabled_files
    elif which in ["--del", "--update"]:
        return enabled_files + disabled_files
    elif which == "shared_disable":
        return sorted(set(shared_enabled))
    elif which == "shared_enable":
        return sorted(set(shared_disabled))
    elif which == "shared_all":
        return sorted(set(shared_enabled) | set(shared_disabled))
    elif which == "remote_disable":
        return sorted(set(_remote_enabled))
    elif which == "remote_enable":
        return sorted(
            set(_remote_disabled)
            | {k for k in _remote_enabled if preferences.get(k) != "remote"}
        )
    elif which == "remote_all":
        return sorted(set(_remote_enabled) | set(_remote_disabled))
    elif which == "all":
        return final_all_plugins
    return []


def _get_users(configdir):
    import yaml
    registry_file = os.path.join(configdir, "users", "registry.yaml")
    raw_text = _read_safe_fd_text(registry_file, require_0600=True)
    if raw_text is None:
        return []
    try:
        data = yaml.safe_load(raw_text) or {}
        if isinstance(data, dict) and isinstance(data.get("users"), dict):
            return list(data["users"].keys())
    except Exception:  # noqa: BLE001, S110
        pass
    return []


def _get_sso_providers(configdir):
    import yaml

    server_file = os.path.join(configdir, "server.yaml")
    if os.path.lexists(server_file):
        raw_text = _read_safe_fd_text(server_file, require_0600=True, allow_root_owner=False)
        if raw_text is None:
            return []
        try:
            data = yaml.safe_load(raw_text) or {}
            if isinstance(data, dict):
                sso = data.get("sso", {})
                if isinstance(sso, dict):
                    providers = sso.get("providers", {})
                    if isinstance(providers, dict):
                        return list(providers.keys())
        except Exception:  # noqa: BLE001, S110
            pass
        return []

    post_markers = (
        ".server_migrated",
        "server.keybag.json",
        ".server.vault.keyset",
        "shared_plugins",
        ".server_migrate.journal.json",
    )
    if any(os.path.lexists(os.path.join(configdir, m)) for m in post_markers):
        return []

    # Guarded State B pre-migration fallback
    config_file = os.path.join(configdir, "config.yaml")
    raw_text = _read_safe_fd_text(config_file, require_0600=True, allow_root_owner=False)
    if raw_text is None:
        return []
    try:
        data = yaml.safe_load(raw_text) or {}
        config_data = data.get("config", {})
        if isinstance(config_data, dict):
            sso = config_data.get("sso", {})
            if isinstance(sso, dict):
                providers = sso.get("providers", {})
                if isinstance(providers, dict):
                    return list(providers.keys())
    except Exception:  # noqa: BLE001, S110
        pass
    return []



def _build_tree(nodes, folders, profiles, plugins, configdir):
    """Build the declarative CLI navigation tree.

    Structure:
    - dict:     keys are completions + subnavigation.
                 "__extra__" adds dynamic data.
                 "__exclude_used__" filters already-typed words.
                 "__alias_groups__" cross-excludes equivalent option aliases.
                 "__takes_value__" marks explicit value-slot vs 0-arg transition parity.
                 "*" absorbs unknown positional words and loops to a specific node.
    - list:     static choice completions.
    - callable: dynamic completions (called with `words`, returns list).
    - None:     no further completions.
    """
    def _nodes(w=None):
        return list(nodes)

    def _folders(w=None):
        return list(folders)

    def _profiles(w=None):
        return list(profiles)

    def _nodes_folders(w=None):
        return list(nodes) + list(folders)

    def _users(w=None):
        return _get_users(configdir)

    def _sso_providers(w=None):
        return _get_sso_providers(configdir)

    def _val_slot(next_node, *, extra=None):
        slot = {"__takes_value__": True, "*": next_node}
        if extra is not None:
            slot["__extra__"] = extra
        return slot

    def _choice_slot(choices, next_node, *, allow_any: bool = False):
        slot = {"__takes_value__": True}
        for choice in choices:
            slot[choice] = next_node
        if allow_any:
            slot["*"] = next_node
        return slot

    def _cwd_slot(option: str, next_node, *, folderonly: bool = False):
        return {
            "__takes_value__": True,
            "__extra__": lambda w, _opt=option, _fo=folderonly: get_cwd(w, _opt, _fo),
            "*": next_node,
        }

    # --- list / ls ---
    list_nodes = {"__exclude_used__": True, "--help": None, "-h": None}
    list_nodes.update({
        "--format": _val_slot(list_nodes),
        "--filter": _val_slot(list_nodes),
        "--json": list_nodes,
    })

    list_folders = {"__exclude_used__": True, "--help": None, "-h": None}
    list_folders.update({
        "--format": _val_slot(list_folders),
        "--filter": _val_slot(list_folders),
        "--json": list_folders,
    })

    list_profiles = {"__exclude_used__": True, "--help": None, "-h": None}
    list_profiles.update({
        "--format": _val_slot(list_profiles),
        "--filter": _val_slot(list_profiles),
        "--json": list_profiles,
    })

    ls_state = {
        "__exclude_used__": True,
        "profiles": list_profiles,
        "nodes": list_nodes,
        "folders": list_folders,
        "--help": None,
        "-h": None,
    }
    ls_state.update({
        "--format": _val_slot(ls_state),
        "--filter": _val_slot(ls_state),
        "--json": ls_state,
    })

    # --- export / import ---
    export_dict = {"--help": None, "-h": None}
    export_dict.update({
        "*": export_dict,
        "__extra__": lambda w: get_cwd(w, "export", True)
        + [f for f in folders if not any(x in f for x in w[1:-1])],
    })

    import_dict = {"--help": None, "-h": None}
    import_dict.update({
        "*": import_dict,
        "__extra__": lambda w: get_cwd(w, "import"),
    })

    # --- run ---
    run_after_node = {
        "__exclude_used__": True,
        "__alias_groups__": [("--test", "-t"), ("--generate", "-g")],
        "--help": None,
        "-h": None,
    }
    run_analyze_after = {
        "__takes_value__": "optional",
        "__exclude_used__": True,
        "__alias_groups__": [("--test", "-t"), ("--generate", "-g")],
        "--help": None,
        "-h": None,
        "*": run_after_node,
    }
    run_after_node.update({
        "--test": _val_slot(run_after_node),
        "-t": _val_slot(run_after_node),
        "--analyze": run_analyze_after,
        "--preflight-ai": run_after_node,
        "--json": run_after_node,
        "--no-redact": run_after_node,
        "*": run_after_node,
    })
    run_analyze_after.update({
        "--test": _val_slot(run_after_node),
        "-t": _val_slot(run_after_node),
        "--preflight-ai": run_after_node,
        "--json": run_after_node,
        "--no-redact": run_after_node,
    })

    run_dict = {
        "__exclude_used__": True,
        "__alias_groups__": [("--test", "-t"), ("--generate", "-g")],
        "--analyze": run_analyze_after,
        "--help": None,
        "-h": None,
        "__extra__": lambda w: get_cwd(w, "run") + list(nodes),
        "*": run_after_node,
    }
    run_dict["--test"] = _val_slot(run_dict)
    run_dict["-t"] = _val_slot(run_dict)
    run_dict["--preflight-ai"] = run_dict
    run_dict["--json"] = run_dict
    run_dict["--no-redact"] = run_dict
    for _gen_opt in ("--generate", "-g", "--generate-ai"):
        run_dict[_gen_opt] = {
            "__takes_value__": False,
            "__extra__": lambda w, _o=_gen_opt: get_cwd(w, _o),
            "*": run_after_node,
            "--help": None,
            "-h": None,
        }

    # --- ai --mcp serve / proposals ---
    serve_dict = {
        "__exclude_used__": True,
        "__alias_groups__": [
            ("--port", "-p"),
            ("--host", "-h"),
            ("--http", "--streamable-http"),
        ],
        "--help": None,
    }
    serve_dict.update({
        "--sse": serve_dict,
        "--stdio": serve_dict,
        "--http": serve_dict,
        "--streamable-http": serve_dict,
        "--port": _val_slot(serve_dict),
        "-p": _val_slot(serve_dict),
        "--host": _val_slot(serve_dict),
        "-h": _val_slot(serve_dict),
        "--trust": serve_dict,
        "--no-trust": serve_dict,
        "--inventory-mode": _choice_slot(["readonly", "approval", "readwrite"], serve_dict),
        "--approval-mode": _choice_slot(["cli-signed", "hybrid"], serve_dict),
        "--allow-inventory-delete": serve_dict,
        "--no-allow-inventory-delete": serve_dict,
        "--backup-dir": _cwd_slot("--backup-dir", serve_dict, folderonly=True),
        "--backup-keep": _val_slot(serve_dict),
        "--device-mode": _choice_slot(["readonly", "configure", "full"], serve_dict),
        "--allow-destructive": serve_dict,
        "--no-allow-destructive": serve_dict,
        "--max-target-nodes": _val_slot(serve_dict),
        "--allow-folder-targets": serve_dict,
        "--no-allow-folder-targets": serve_dict,
        "--allow-wildcards": serve_dict,
        "--no-allow-wildcards": serve_dict,
        "--block-jumphosts": serve_dict,
        "--no-block-jumphosts": serve_dict,
        "--allow-jumphost-targets": serve_dict,
        "--audit-log": {
            "__takes_value__": True,
            "stderr": serve_dict,
            "__extra__": lambda w: get_cwd(w, "--audit-log"),
            "*": serve_dict,
        },
        "--audit-fail-closed": serve_dict,
        "--no-audit-fail-closed": serve_dict,
        "--proposal-dir": _cwd_slot("--proposal-dir", serve_dict, folderonly=True),
        "--proposal-key-file": _cwd_slot("--proposal-key-file", serve_dict),
        "--proposal-ttl": _val_slot(serve_dict),
        "--max-pending-proposals": _val_slot(serve_dict),
        "--allow-os-retag": serve_dict,
        "--no-allow-os-retag": serve_dict,
        "--elicit-write-folders": _val_slot(serve_dict, extra=_folders),
        "--elicit-timeout": _val_slot(serve_dict),
    })

    proposals_list_dict = {"__exclude_used__": True, "--help": None, "-h": None}
    proposals_list_dict.update({
        "--status": _choice_slot(
            [
                "pending",
                "pending_unlock",
                "applying",
                "approved",
                "rejected",
                "expired",
                "failed",
            ],
            proposals_list_dict,
        ),
        "--json": proposals_list_dict,
        "--proposal-dir": _cwd_slot("--proposal-dir", proposals_list_dict, folderonly=True),
        "--proposal-key-file": _cwd_slot("--proposal-key-file", proposals_list_dict),
        "--allow-os-retag": proposals_list_dict,
        "--no-allow-os-retag": proposals_list_dict,
    })

    proposals_target_dict = {
        "__exclude_used__": True,
        "__alias_groups__": [("--yes", "-y")],
        "--help": None,
        "-h": None,
    }
    proposals_target_dict.update({
        "--json": proposals_target_dict,
        "--yes": proposals_target_dict,
        "-y": proposals_target_dict,
        "--reason": _val_slot(proposals_target_dict),
        "--proposal-dir": _cwd_slot("--proposal-dir", proposals_target_dict, folderonly=True),
        "--proposal-key-file": _cwd_slot("--proposal-key-file", proposals_target_dict),
        "--backup-dir": _cwd_slot("--backup-dir", proposals_target_dict, folderonly=True),
        "--backup-keep": _val_slot(proposals_target_dict),
        "--audit-log": {
            "__takes_value__": True,
            "stderr": proposals_target_dict,
            "__extra__": lambda w: get_cwd(w, "--audit-log"),
            "*": proposals_target_dict,
        },
        "--audit-fail-closed": proposals_target_dict,
        "--no-audit-fail-closed": proposals_target_dict,
        "--allow-os-retag": proposals_target_dict,
        "--no-allow-os-retag": proposals_target_dict,
        "*": proposals_target_dict,
    })

    proposals_dict = {
        "list": proposals_list_dict,
        "show": {"*": proposals_target_dict, "--help": None, "-h": None},
        "approve": {"*": proposals_target_dict, "--help": None, "-h": None},
        "reject": {"*": proposals_target_dict, "--help": None, "-h": None},
        "--help": None,
        "-h": None,
    }

    mcp_dict = {
        "__takes_value__": True,
        "list": None,
        "add": {"*": {"*": {"*": None}}},
        "remove": {"*": None},
        "enable": {"*": None},
        "disable": {"*": None},
        "serve": serve_dict,
        "proposals": proposals_dict,
        "--help": None,
        "-h": None,
    }

    # --- ai ---
    ai_dict = {
        "__exclude_used__": True,
        "__alias_groups__": [
            ("--trust", "-y"),
            ("--list", "--list-sessions"),
            ("--delete", "--delete-session"),
        ],
        "--help": None,
        "-h": None,
    }
    for opt in (
        "--engineer-model",
        "--engineer-api-key",
        "--architect-model",
        "--architect-api-key",
        "--session",
        "--delete",
        "--delete-session",
    ):
        ai_dict[opt] = _val_slot(ai_dict)
    ai_dict["--engineer-auth"] = _cwd_slot("--engineer-auth", ai_dict)
    ai_dict["--architect-auth"] = _cwd_slot("--architect-auth", ai_dict)
    for opt in ("--debug", "--trust", "-y", "--list", "--list-sessions", "--all", "--resume"):
        ai_dict[opt] = ai_dict
    ai_dict["--mcp"] = mcp_dict
    ai_dict["*"] = ai_dict

    # --- config ---
    config_dict = {"__exclude_used__": True, "--help": None, "-h": None}
    for opt in (
        "--allow-uppercase",
        "--fzf",
        "--sync-remote",
        "--disable-fallback-on-insecure-hostkey",
        "--auto-cache-unlock",
    ):
        config_dict[opt] = _choice_slot(["true", "false"], config_dict)
    for opt in ("--completion", "--fzf-wrapper"):
        config_dict[opt] = _choice_slot(["bash", "zsh"], config_dict)
    config_dict["--service-mode"] = _choice_slot(["local", "remote"], config_dict)
    for opt in (
        "--keepalive",
        "--engineer-model",
        "--engineer-api-key",
        "--architect-model",
        "--architect-api-key",
        "--theme",
        "--remote",
        "--trusted-commands",
        "--shell-command",
        "--shell-prompt",
        "--shell-os",
        "--max-auth-prompts",
        "--max-total-auth-attempts",
        "--max-hop-host-attempts",
        "--max-global-user-attempts",
        "--unlock-ttl",
        "--sync-instance",
        "--sync-retention",
    ):
        config_dict[opt] = _val_slot(config_dict)
    config_dict["--configfolder"] = _cwd_slot("--configfolder", config_dict, folderonly=True)
    config_dict["--engineer-auth"] = _cwd_slot("--engineer-auth", config_dict)
    config_dict["--architect-auth"] = _cwd_slot("--architect-auth", config_dict)

    # --- shell ---
    shell_dict = {
        "__exclude_used__": True,
        "__alias_groups__": [("--command", "-c"), ("--debug", "-d")],
        "--help": None,
        "-h": None,
    }
    shell_dict.update({
        "--command": _val_slot(shell_dict),
        "-c": _val_slot(shell_dict),
        "--capture": _cwd_slot("--capture", shell_dict),
        "--debug": shell_dict,
        "-d": shell_dict,
    })

    # --- user ---
    user_done = {"__exclude_used__": True, "--help": None, "-h": None}
    add_user_opts = {"__exclude_used__": True, "--help": None, "-h": None}
    add_user_opts["--admin"] = add_user_opts
    add_user_opts["--path"] = _cwd_slot("--path", add_user_opts, folderonly=True)

    user_dict = {
        "__exclude_used__": True,
        "__alias_groups__": [("--del", "--rm"), ("--list", "--ls")],
        "--add": _val_slot(add_user_opts),
        "--del": _val_slot(user_done, extra=_users),
        "--rm": _val_slot(user_done, extra=_users),
        "--show": _val_slot(user_done, extra=_users),
        "--regen-password": _val_slot(user_done, extra=_users),
        "--set-role": _val_slot(_choice_slot(["user", "admin"], user_done), extra=_users),
        "--list": user_done,
        "--ls": user_done,
        "--help": None,
        "-h": None,
    }
    user_dict["--admin"] = user_dict
    user_dict["--path"] = _cwd_slot("--path", user_dict, folderonly=True)

    # --- server ---
    srv_show_dict = {"__exclude_used__": True, "--help": None, "-h": None}
    srv_show_dict["--json"] = srv_show_dict

    srv_init_dict = {"__exclude_used__": True, "--help": None, "-h": None}
    srv_init_dict["--enroll-keyring"] = srv_init_dict

    srv_mig_dict = {"__exclude_used__": True, "--help": None, "-h": None}
    for opt in (
        "--include-shared-ai",
        "--include-shared-plugins",
        "--enroll-keyring",
        "--yes",
        "--resume",
        "--rollback",
    ):
        srv_mig_dict[opt] = srv_mig_dict

    srv_rrec_dict = {"__exclude_used__": True, "--help": None, "-h": None}
    for opt in ("--resume", "--rollback"):
        srv_rrec_dict[opt] = srv_rrec_dict

    bind_sso_after_user = {"__exclude_used__": True, "--help": None, "-h": None}
    bind_sso_after_user.update({
        "--provider": _val_slot(bind_sso_after_user, extra=_sso_providers),
        "--sub": _val_slot(bind_sso_after_user),
        "--iss": _val_slot(bind_sso_after_user),
    })

    srv_bind_sso_dict = {
        "__exclude_used__": True,
        "__extra__": _users,
        "*": bind_sso_after_user,
        "--help": None,
        "-h": None,
    }
    srv_bind_sso_dict.update({
        "--provider": _val_slot(srv_bind_sso_dict, extra=_sso_providers),
        "--sub": _val_slot(srv_bind_sso_dict),
        "--iss": _val_slot(srv_bind_sso_dict),
    })

    srv_ren_done = {"__exclude_used__": True, "--help": None, "-h": None}
    srv_ren_after_old = {"__exclude_used__": True, "*": srv_ren_done, "--help": None, "-h": None}
    srv_ren_dict = {
        "__exclude_used__": True,
        "__extra__": _users,
        "*": srv_ren_after_old,
        "--help": None,
        "-h": None,
    }

    server_flags_dict = {"__exclude_used__": True, "--help": None, "-h": None}
    server_flags_dict.update({
        "--json": server_flags_dict,
        "--clear-ai": server_flags_dict,
        "--require-auth": _choice_slot(["true", "false"], server_flags_dict, allow_any=True),
        "--allow-remote-admin-backup": _choice_slot(["true", "false"], server_flags_dict, allow_any=True),
        "--tls-require-client-cert": _choice_slot(["true", "false"], server_flags_dict, allow_any=True),
        "--tls-cert": _cwd_slot("--tls-cert", server_flags_dict),
        "--tls-key": _cwd_slot("--tls-key", server_flags_dict),
        "--tls-client-ca-cert": _cwd_slot("--tls-client-ca-cert", server_flags_dict),
        "--engineer-auth": _cwd_slot("--engineer-auth", server_flags_dict),
        "--architect-auth": _cwd_slot("--architect-auth", server_flags_dict),
        "--server-instance": _val_slot(server_flags_dict),
        "--engineer-model": _val_slot(server_flags_dict),
        "--engineer-api-key": _val_slot(server_flags_dict),
        "--architect-model": _val_slot(server_flags_dict),
        "--architect-api-key": _val_slot(server_flags_dict),
        "--trusted-commands": _val_slot(server_flags_dict),
        "--mcp-add": _val_slot(_val_slot(server_flags_dict)),
        "--mcp-remove": _val_slot(server_flags_dict),
    })

    server_after_json = dict(server_flags_dict)
    server_after_json["show"] = srv_show_dict

    server_dict = dict(server_flags_dict)
    server_dict.update({
        "--json": server_after_json,
        "show": srv_show_dict,
        "init-vault": srv_init_dict,
        "migrate": srv_mig_dict,
        "restore-recover": srv_rrec_dict,
        "bind-sso": srv_bind_sso_dict,
        "rename-legacy-user": srv_ren_dict,
    })

    # --- sso ---
    sso_done = {"__exclude_used__": True, "--help": None, "-h": None}
    sso_dict = {
        "__exclude_used__": True,
        "__alias_groups__": [("--del", "--rm"), ("--list", "--ls")],
        "--add": _val_slot(sso_done, extra=_sso_providers),
        "--del": _val_slot(sso_done, extra=_sso_providers),
        "--rm": _val_slot(sso_done, extra=_sso_providers),
        "--show": _val_slot(sso_done, extra=_sso_providers),
        "--list": sso_done,
        "--ls": sso_done,
        "--help": None,
        "-h": None,
    }

    # --- move / copy ---
    def _unused_nodes_folders(w):
        used = set(w[1:-1])
        return [x for x in list(nodes) + list(folders) if x not in used]

    mv_after_dst = {"__exclude_used__": True, "--help": None, "-h": None}
    mv_after_src = {
        "__exclude_used__": True,
        "__extra__": _unused_nodes_folders,
        "*": mv_after_dst,
        "--help": None,
        "-h": None,
    }
    mv_state = {
        "__exclude_used__": True,
        "__extra__": _nodes,
        "*": mv_after_src,
        "--help": None,
        "-h": None,
    }

    cp_after_dst = {"__exclude_used__": True, "--help": None, "-h": None}
    cp_after_dst["--strip-secrets"] = cp_after_dst
    cp_after_src = {
        "__exclude_used__": True,
        "__extra__": _unused_nodes_folders,
        "*": cp_after_dst,
        "--help": None,
        "-h": None,
    }
    cp_after_src["--strip-secrets"] = cp_after_src
    cp_state = {
        "__exclude_used__": True,
        "__extra__": _nodes,
        "*": cp_after_src,
        "--help": None,
        "-h": None,
    }
    cp_state["--strip-secrets"] = cp_state

    # --- bulk ---
    bulk_done = {"__takes_value__": False, "--help": None, "-h": None}
    bulk_dict = {
        "__exclude_used__": True,
        "__alias_groups__": [("--file", "-f")],
        "--file": _cwd_slot("--file", bulk_done),
        "-f": _cwd_slot("-f", bulk_done),
        "--help": None,
        "-h": None,
    }

    # --- api ---
    api_done = {"__takes_value__": False, "--help": None, "-h": None}
    api_opt_port = {"__takes_value__": "optional", "*": api_done, "--help": None, "-h": None}
    api_dict = {
        "--start": api_opt_port,
        "-s": api_opt_port,
        "--debug": api_opt_port,
        "-d": api_opt_port,
        "--restart": api_done,
        "-r": api_done,
        "--stop": api_done,
        "-x": api_done,
        "--help": None,
        "-h": None,
    }

    # --- context ---
    ctx_done = {"__takes_value__": False, "--help": None, "-h": None}
    ctx_val_loop = {"__takes_value__": False, "--help": None, "-h": None}
    ctx_val_loop["*"] = ctx_val_loop
    ctx_pos_loop = {
        "__exclude_used__": True,
        "--rm": ctx_done,
        "--del": ctx_done,
        "--set": ctx_done,
        "--show": ctx_done,
        "-r": ctx_done,
        "-s": ctx_done,
        "--help": None,
        "-h": None,
    }
    ctx_name_expected = {"__takes_value__": False, "*": ctx_done, "--help": None, "-h": None}
    context_dict = {
        "__exclude_used__": True,
        "--add": _val_slot(_val_slot(ctx_val_loop)),
        "-a": _val_slot(_val_slot(ctx_val_loop)),
        "--edit": _val_slot(_val_slot(ctx_val_loop)),
        "--mod": _val_slot(_val_slot(ctx_val_loop)),
        "-e": _val_slot(_val_slot(ctx_val_loop)),
        "--rm": ctx_name_expected,
        "--del": ctx_name_expected,
        "-r": ctx_name_expected,
        "--set": ctx_name_expected,
        "--show": ctx_name_expected,
        "-s": ctx_name_expected,
        "--ls": ctx_done,
        "*": ctx_pos_loop,
        "--help": None,
        "-h": None,
    }

    # --- plugin ---
    plugin_done = {"__exclude_used__": True, "--help": None, "-h": None}
    plugin_after_action = {
        "__exclude_used__": True,
        "--remote": plugin_done,
        "--shared": plugin_done,
        "--help": None,
        "-h": None,
    }
    plugin_after_sync = {
        "__exclude_used__": True,
        "--remote": plugin_done,
        "--help": None,
        "-h": None,
    }

    def _make_plugin_ops(en_k, dis_k, all_k, next_node, *, include_sync=False):
        ops = {
            "--add": _val_slot(_cwd_slot("--add", next_node)),
            "--update": _val_slot(
                _cwd_slot("--update", next_node),
                extra=lambda w, _k=all_k: _get_plugins(_k, configdir),
            ),
            "--del": _val_slot(
                next_node,
                extra=lambda w, _k=all_k: _get_plugins(_k, configdir),
            ),
            "--enable": _val_slot(
                next_node,
                extra=lambda w, _k=en_k: _get_plugins(_k, configdir),
            ),
            "--disable": _val_slot(
                next_node,
                extra=lambda w, _k=dis_k: _get_plugins(_k, configdir),
            ),
            "--list": next_node,
        }
        if include_sync:
            ops["--sync"] = plugin_done
        return ops

    plugin_remote = {"__exclude_used__": True, "--help": None, "-h": None}
    plugin_remote.update(
        _make_plugin_ops(
            "remote_enable",
            "remote_disable",
            "remote_all",
            plugin_done,
            include_sync=True,
        )
    )
    plugin_shared = {"__exclude_used__": True, "--help": None, "-h": None}
    plugin_shared.update(
        _make_plugin_ops("shared_enable", "shared_disable", "shared_all", plugin_done)
    )
    plugin_dict = {
        "__exclude_used__": True,
        "--sync": plugin_after_sync,
        "--remote": plugin_remote,
        "--shared": plugin_shared,
        "--help": None,
        "-h": None,
    }
    plugin_dict.update(
        _make_plugin_ops("--enable", "--disable", "--del", plugin_after_action)
    )

    # --- security ---
    sec_mig_dict = {"__exclude_used__": True, "--help": None, "-h": None}
    for opt in ("--resume", "--rollback", "--reject-pending-proposals", "--json", "--server"):
        sec_mig_dict[opt] = sec_mig_dict

    sec_rep_dict = {"__exclude_used__": True, "--help": None, "-h": None}
    for opt in ("--strip-secrets", "--yes", "--json"):
        sec_rep_dict[opt] = sec_rep_dict

    sec_st_dict = {"__exclude_used__": True, "--help": None, "-h": None}
    for opt in ("--json", "--server"):
        sec_st_dict[opt] = sec_st_dict

    sec_ver_dict = {"__exclude_used__": True, "--help": None, "-h": None}
    for opt in ("--json", "--server"):
        sec_ver_dict[opt] = sec_ver_dict

    sec_unl_dict = {"__exclude_used__": True, "--help": None, "-h": None}
    sec_unl_dict["--ttl"] = _val_slot(sec_unl_dict)
    for opt in ("--no-cache", "--recovery", "--server"):
        sec_unl_dict[opt] = sec_unl_dict

    sec_lock_dict = {"__exclude_used__": True, "--help": None, "-h": None}
    sec_lock_dict["--server"] = sec_lock_dict

    sec_ekr_dict = {"__exclude_used__": True, "--help": None, "-h": None}
    sec_ekr_dict["--server"] = sec_ekr_dict

    sec_k8s_dict = {"__exclude_used__": True, "--help": None, "-h": None}
    sec_k8s_dict["--kek-dir"] = _cwd_slot("--kek-dir", sec_k8s_dict, folderonly=True)
    sec_k8s_dict["--server"] = sec_k8s_dict

    sec_pw_dict = {"__exclude_used__": True, "--help": None, "-h": None}
    sec_pw_dict["--server"] = sec_pw_dict

    sec_rot_dict = {"__exclude_used__": True, "--help": None, "-h": None}
    sec_rot_dict["--server"] = sec_rot_dict

    sec_ret_dict = {"__exclude_used__": True, "--help": None, "-h": None}
    sec_ret_dict["--yes"] = sec_ret_dict

    sec_rr_dict = {"__exclude_used__": True, "--help": None, "-h": None}
    for opt in ("--resume", "--rollback", "--abandon", "--yes", "--json"):
        sec_rr_dict[opt] = sec_rr_dict

    security_dict = {
        "__exclude_used__": True,
        "status": sec_st_dict,
        "verify": sec_ver_dict,
        "unlock": sec_unl_dict,
        "lock": sec_lock_dict,
        "enroll-keyring": sec_ekr_dict,
        "enroll-k8s": sec_k8s_dict,
        "passwd": sec_pw_dict,
        "rotate-recovery": sec_rot_dict,
        "migrate": sec_mig_dict,
        "repair-ids": sec_rep_dict,
        "retire-legacy": sec_ret_dict,
        "restore-recover": sec_rr_dict,
        "--help": None,
        "-h": None,
    }
    security_dict["--server"] = security_dict

    # --- login / logout ---
    login_after_user = {
        "__exclude_used__": True,
        "__alias_groups__": [("--status", "-s")],
        "--help": None,
        "-h": None,
    }
    for opt in (
        "--status",
        "-s",
        "--with-token",
        "--list-tokens",
        "--permanent",
        "--save",
        "--print",
        "--allow-file-store",
    ):
        login_after_user[opt] = login_after_user
    for opt in ("--create-token", "--revoke-token", "--expires-days"):
        login_after_user[opt] = _val_slot(login_after_user)

    login_dict = {
        "__exclude_used__": True,
        "__alias_groups__": [("--status", "-s")],
        "*": login_after_user,
        "--help": None,
        "-h": None,
    }
    for opt in (
        "--status",
        "-s",
        "--with-token",
        "--list-tokens",
        "--permanent",
        "--save",
        "--print",
        "--allow-file-store",
    ):
        login_dict[opt] = login_dict
    for opt in ("--create-token", "--revoke-token", "--expires-days"):
        login_dict[opt] = _val_slot(login_dict)

    # --- sync ---
    sync_dict = {
        "__exclude_used__": True,
        "__alias_groups__": [("--status", "status")],
        "--help": None,
        "-h": None,
    }
    for opt in (
        "--login",
        "--logout",
        "--status",
        "status",
        "--list",
        "--once",
        "--restore",
        "--prune",
        "--remote-to-local",
        "--local-to-remote",
        "--start",
        "--stop",
        "--clear-pending",
        "--force-rekey",
        "--nodes",
        "--config",
        "--ai",
        "--mcp",
        "--allow-high-kdf-cost",
        "--dry-run",
        "--adopt-vault",
        "--replace",
        "--merge",
        "--yes",
    ):
        sync_dict[opt] = sync_dict
    sync_dict["--scope"] = _choice_slot(["local", "remote-user", "server-admin"], sync_dict)
    sync_dict["--profile-collision"] = _choice_slot(
        ["fail", "keep-local", "take-remote"], sync_dict
    )
    for opt in (
        "--id",
        "--sync-instance",
        "--server-instance",
        "--from-user",
        "--from-host",
        "--keep",
    ):
        sync_dict[opt] = _val_slot(sync_dict)

    # --- profile ---
    profile_done = {"__takes_value__": False, "--help": None, "-h": None}
    profile_pos = {"__takes_value__": False, "__extra__": _profiles, "*": profile_done}
    profile_after_name = {
        "__takes_value__": False,
        "--add": profile_done,
        "--rm": profile_done,
        "--del": profile_done,
        "--edit": profile_done,
        "--mod": profile_done,
        "--show": profile_done,
        "-a": profile_done,
        "-r": profile_done,
        "-e": profile_done,
        "-s": profile_done,
        "--help": None,
        "-h": None,
    }
    profile_dict = {
        "__extra__": _profiles,
        "*": profile_after_name,
        "--add": {"__takes_value__": False, "*": profile_done},
        "-a": {"__takes_value__": False, "*": profile_done},
        "--rm": profile_pos,
        "--del": profile_pos,
        "-r": profile_pos,
        "--edit": profile_pos,
        "--mod": profile_pos,
        "-e": profile_pos,
        "--show": profile_pos,
        "-s": profile_pos,
        "--help": None,
        "-h": None,
    }

    # --- node & root connect ---
    node_done = {"__takes_value__": False, "--help": None, "-h": None}
    node_after_pos = {
        "__exclude_used__": True,
        "__alias_groups__": [("--debug", "-d"), ("--sftp", "-t")],
        "--help": None,
        "-h": None,
    }
    for opt in ("--debug", "-d", "--sftp", "-t"):
        node_after_pos[opt] = node_after_pos

    node_connect_dict = {
        "__exclude_used__": True,
        "__alias_groups__": [("--debug", "-d"), ("--sftp", "-t")],
        "__extra__": _nodes_folders,
        "*": node_after_pos,
        "--help": None,
        "-h": None,
    }
    for opt in ("--debug", "-d", "--sftp", "-t"):
        node_connect_dict[opt] = node_connect_dict

    node_dict = {
        "__exclude_used__": True,
        "__alias_groups__": [("--debug", "-d"), ("--sftp", "-t"), ("--version", "-v")],
        "__extra__": _nodes_folders,
        "*": node_after_pos,
        "--version": None,
        "-v": None,
        "--add": {"__takes_value__": False, "__extra__": _folders, "*": node_done},
        "-a": {"__takes_value__": False, "__extra__": _folders, "*": node_done},
        "--del": {"__takes_value__": False, "__extra__": _nodes_folders, "*": node_done},
        "--rm": {"__takes_value__": False, "__extra__": _nodes_folders, "*": node_done},
        "-r": {"__takes_value__": False, "__extra__": _nodes_folders, "*": node_done},
        "--mod": {"__takes_value__": False, "__extra__": _nodes, "*": node_done},
        "--edit": {"__takes_value__": False, "__extra__": _nodes, "*": node_done},
        "-e": {"__takes_value__": False, "__extra__": _nodes, "*": node_done},
        "--show": {"__takes_value__": False, "__extra__": _nodes, "*": node_done},
        "-s": {"__takes_value__": False, "__extra__": _nodes, "*": node_done},
        "--debug": node_connect_dict,
        "-d": node_connect_dict,
        "--sftp": node_connect_dict,
        "-t": node_connect_dict,
        "--help": None,
        "-h": None,
    }

    def _root_extra(w=None):
        return list(nodes) + list(folders) + (list(plugins.keys()) if plugins else [])

    connect_flags_all = ("--debug", "-d", "--sftp", "-t")
    connect_after_node = {
        "__exclude_used__": True,
        "__alias_groups__": [("--debug", "-d"), ("--sftp", "-t")],
        "--help": None,
        "-h": None,
    }
    for f in connect_flags_all:
        connect_after_node[f] = connect_after_node

    connect_dict = {
        "__exclude_used__": True,
        "__alias_groups__": [("--debug", "-d"), ("--sftp", "-t")],
        "__extra__": _root_extra,
        "*": connect_after_node,
        "--help": None,
        "-h": None,
    }
    for f in connect_flags_all:
        connect_dict[f] = connect_dict

    root_crud_done = {"__takes_value__": False, "--help": None, "-h": None}
    root_profile_crud = {
        "__takes_value__": False,
        "__extra__": _profiles,
        "*": root_crud_done,
    }
    root_add_node = {
        "__takes_value__": False,
        "profile": root_profile_crud,
        "__extra__": _folders,
        "*": root_crud_done,
    }
    root_del_node = {
        "__takes_value__": False,
        "profile": root_profile_crud,
        "__extra__": _nodes_folders,
        "*": root_crud_done,
    }
    root_mod_node = {
        "__takes_value__": False,
        "profile": root_profile_crud,
        "__extra__": _nodes,
        "*": root_crud_done,
    }

    root_dict = {
        "__exclude_used__": True,
        "__alias_groups__": [("--debug", "-d"), ("--sftp", "-t"), ("--version", "-v")],
        "__extra__": _root_extra,
        "*": connect_after_node,
        "--debug": connect_dict,
        "-d": connect_dict,
        "--sftp": connect_dict,
        "-t": connect_dict,
        "--version": None,
        "-v": None,
        "--add": root_add_node,
        "-a": root_add_node,
        "--del": root_del_node,
        "--rm": root_del_node,
        "-r": root_del_node,
        "--edit": root_mod_node,
        "--mod": root_mod_node,
        "-e": root_mod_node,
        "--show": root_mod_node,
        "-s": root_mod_node,
        "--help": None,
        "-h": None,
        "node": node_dict,
        "profile": profile_dict,
        "move": mv_state,
        "mv": mv_state,
        "copy": cp_state,
        "cp": cp_state,
        "list": ls_state,
        "ls": ls_state,
        "bulk": bulk_dict,
        "run": run_dict,
        "export": export_dict,
        "import": import_dict,
        "ai": ai_dict,
        "api": api_dict,
        "context": context_dict,
        "plugin": plugin_dict,
        "security": security_dict,
        "server": server_dict,
        "user": user_dict,
        "sso": sso_dict,
        "login": login_dict,
        "logout": {"--help": None, "-h": None},
        "config": config_dict,
        "shell": shell_dict,
        "sync": sync_dict,
    }
    root_dict["--config-dir"] = _cwd_slot("--config-dir", root_dict, folderonly=True)
    root_dict["--allow-insecure-legacy"] = root_dict
    return root_dict


def _is_value_taking_node(parent_dict: dict, val_node) -> bool:
    """Return True if val_node consumes a following/inline value rather than being a 0-arg transition."""
    if val_node is None:
        return False
    if isinstance(val_node, list) or callable(val_node):
        return True
    if isinstance(val_node, dict):
        if "__takes_value__" in val_node:
            return bool(val_node["__takes_value__"])
        if val_node is parent_dict or bool(val_node.get("__exclude_used__")):
            return False
        return not any(isinstance(k, str) and k.startswith("--") for k in val_node)
    return False


def resolve_completion(words, tree):
    """Navigate the tree following typed words, properly handling dynamic state loops."""
    if not isinstance(words, (list, tuple)) or len(words) == 0 or tree is None:
        return []

    current = tree
    for word in words[:-1]:
        if not isinstance(current, dict) or not isinstance(word, str):
            return []
        if not word.startswith("__") and word in current:
            current = current[word]
        elif word.startswith("--") and "=" in word:
            opt_name, opt_val = word.split("=", 1)
            if not opt_name.startswith("__") and opt_name in current:
                val_node = current[opt_name]
                if not _is_value_taking_node(current, val_node):
                    return []
                if isinstance(val_node, dict):
                    if (
                        opt_val in val_node
                        and not opt_val.startswith("__")
                        and opt_val != "*"
                    ):
                        current = val_node[opt_val]
                    elif "*" in val_node:
                        current = val_node["*"]
                    else:
                        return []
                elif isinstance(val_node, list):
                    if opt_val not in val_node:
                        return []
                elif not callable(val_node):
                    return []
            elif "*" in current:
                current = current["*"]
            else:
                return []
        elif "*" in current:
            current = current["*"]
        else:
            return []

    results = []
    if isinstance(current, dict):
        results = [
            k
            for k in current
            if isinstance(k, str)
            and not k.startswith("__")
            and not k.startswith("*")
            and not (len(k) == 2 and k in ("mv", "cp", "ls"))
            and not (len(k) == 2 and k[0] == "-" and k[1] != "-")
        ]

        if current.get("__exclude_used__"):
            used_tokens = {w for w in words[:-1] if isinstance(w, str)}
            for w in words[:-1]:
                if isinstance(w, str) and w.startswith("--") and "=" in w:
                    used_tokens.add(w.split("=", 1)[0])
            for group in current.get("__alias_groups__", ()) or ():
                if not isinstance(group, (list, tuple, set, frozenset)):
                    continue
                group_set = {g for g in group if isinstance(g, str)}
                if used_tokens & group_set:
                    used_tokens.update(group_set)
            results = [r for r in results if r not in used_tokens]

        extra = current.get("__extra__")
        if callable(extra):
            try:
                extra_vals = extra(words)
            except Exception:  # noqa: BLE001
                extra_vals = []
            if isinstance(extra_vals, (list, tuple, set)):
                results.extend(x for x in extra_vals if isinstance(x, str))
        elif isinstance(extra, (list, tuple, set)):
            results.extend(x for x in extra if isinstance(x, str))
    elif isinstance(current, list):
        results = [x for x in current if isinstance(x, str)]
    elif callable(current):
        try:
            called = current(words)
        except Exception:  # noqa: BLE001
            called = []
        if isinstance(called, (list, tuple, set)):
            results = [x for x in called if isinstance(x, str)]

    return list(dict.fromkeys(results))


def main():
    from connpy.auth_token_store import read_safe_folder_pointer

    home = os.path.expanduser("~")
    defaultdir = os.path.join(home, ".config", "conn")
    configdir = read_safe_folder_pointer(
        defaultdir,
        fallback_to_default=True,
        warn_stderr=True,
    )
    cachefile = os.path.join(configdir, ".config.cache.json")

    nodes = load_txt_cache(os.path.join(configdir, ".fzf_nodes_cache.txt"))
    folders = load_txt_cache(os.path.join(configdir, ".folders_cache.txt"))
    profiles = load_txt_cache(os.path.join(configdir, ".profiles_cache.txt"))
    plugins = _get_plugins("all", configdir)

    info = {}
    info["config"] = None
    info["nodes"] = nodes
    info["folders"] = folders
    info["profiles"] = profiles
    info["plugins"] = plugins
    app = sys.argv[1]
    if app in ["bash", "zsh"]:
        positions = [2,4]
    else:
        positions = [1,3]
    wordsnumber = int(sys.argv[positions[0]])
    words = sys.argv[positions[1]:]

    # --- Plugin completion ---
    # Try new tree API first: _connpy_tree integrates into the main tree.
    # Fall back to legacy _connpy_completion for older plugins.
    if wordsnumber >= 3 and plugins and words[0] in plugins:
        plugin_path = plugins[words[0]]
        builtin_core_dir = os.path.realpath(os.path.join(os.path.dirname(__file__), "core_plugins"))
        real_plugin_path = os.path.realpath(plugin_path)
        try:
            is_builtin_core = (
                os.path.commonpath([builtin_core_dir, real_plugin_path]) == builtin_core_dir
                and real_plugin_path != builtin_core_dir
            )
        except ValueError:
            is_builtin_core = False

        source_from_fd = _read_safe_fd_text(
            plugin_path,
            require_0600=False,
            allow_root_owner=is_builtin_core,
        )
        if source_from_fd is None:
            sys.exit()

        try:
            module = types.ModuleType("module.name")
            module.__file__ = plugin_path
            exec(compile(source_from_fd, plugin_path, "exec"), module.__dict__)  # noqa: S102
            module.get_cwd = get_cwd
        except Exception:  # noqa: BLE001
            sys.exit()

        # New API: _connpy_tree → integrate into main tree and use resolver
        if hasattr(module, "_connpy_tree"):
            plugin_node = module._connpy_tree(info)
            tree = _build_tree(nodes, folders, profiles, plugins, configdir)
            tree[words[0]] = plugin_node
            strings = resolve_completion(words, tree)

        # Legacy API: _connpy_completion → delegate entirely (read-only SHA-256 cache verification; 0 os.unlink)
        elif hasattr(module, "_connpy_completion"):
            import json
            yaml_path = os.path.join(configdir, "config.yaml")
            raw_yaml = _read_safe_fd_text(yaml_path, require_0600=True)
            yaml_sha = (
                hashlib.sha256(raw_yaml.encode("utf-8")).hexdigest()
                if raw_yaml is not None
                else None
            )
            raw_cache = _read_safe_fd_text(cachefile, require_0600=True)
            parsed_cfg = None
            if raw_cache is not None:
                try:
                    cache_obj = json.loads(raw_cache)
                except Exception:  # noqa: BLE001
                    cache_obj = None
                if isinstance(cache_obj, dict):
                    if cache_obj.get("schema_version") == 2:
                        if (
                            yaml_sha is not None
                            and cache_obj.get("config_sha256") == yaml_sha
                            and isinstance(cache_obj.get("config"), dict)
                        ):
                            parsed_cfg = {
                                "config": cache_obj["config"],
                                "connections": cache_obj.get("connections", {}),
                                "profiles": cache_obj.get("profiles", {}),
                            }
                    elif raw_yaml is None and isinstance(cache_obj.get("config"), dict):
                        # Legacy v1 cache fallback only when config.yaml is unavailable
                        parsed_cfg = cache_obj
            if parsed_cfg is None and raw_yaml is not None:
                try:
                    import yaml
                    parsed_cfg = yaml.safe_load(raw_yaml)
                except Exception:  # noqa: BLE001
                    parsed_cfg = None
            info["config"] = parsed_cfg if isinstance(parsed_cfg, dict) else {}
            try:
                plugin_completion = module._connpy_completion
                strings = plugin_completion(wordsnumber, words, info)
            except Exception:  # noqa: BLE001
                sys.exit()
        else:
            sys.exit()

    # --- Tree-based completion ---
    else:
        tree = _build_tree(nodes, folders, profiles, plugins, configdir)
        strings = resolve_completion(words, tree)

    current_word = words[-1] if len(words) > 0 else ""
    matches = [s for s in strings if s.startswith(current_word)]

    if app == "bash":
        strings = [s if s.endswith('/') else f"'{s} '" for s in matches]
    else:
        strings = matches
        
    print('\t'.join(strings))

if __name__ == '__main__':
    sys.exit(main())
