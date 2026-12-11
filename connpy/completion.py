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
    # Expand tilde to home directory if present
    if words[-1].startswith("~"):
        words[-1] = os.path.expanduser(words[-1])
    
    # If option is not provided, try to infer it from the first word
    if option is None and words:
        option = words[0]

    if words[-1] == option:
        path = './*'
    else:
        path = words[-1] + "*"

    pathstrings = glob.glob(path)
    for i in range(len(pathstrings)):
        if os.path.isdir(pathstrings[i]):
            pathstrings[i] += '/'
    pathstrings = [s.removeprefix('./') for s in pathstrings]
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
                 "*" absorbs unknown positional words and loops to a specific node.
    - list:     static choice completions.
    - callable: dynamic completions (called with `words`, returns list).
    - None:     no further completions.
    """
    _nodes = lambda w=None: list(nodes)
    _folders = lambda w=None: list(folders)
    _profiles = lambda w=None: list(profiles)
    _nodes_folders = lambda w=None: list(nodes) + list(folders)

    _profile_values = {"__extra__": _profiles}

    # --- Stateful/Looping Nodes ---
    
    # list nodes / folders / profiles
    list_nodes = {"__exclude_used__": True}
    list_nodes.update({
        "--format": {"*": list_nodes},
        "--filter": {"*": list_nodes},
        "--json": list_nodes,
        "*": list_nodes,
    })
    list_folders = {"__exclude_used__": True}
    list_folders["--json"] = list_folders
    list_profiles = {"__exclude_used__": True}
    list_profiles["--json"] = list_profiles

    # export / import / run loops
    export_dict = {"--help": None, "-h": None}
    export_dict.update({
        "*": export_dict,
        "__extra__": lambda w: get_cwd(w, "export", True) + [f for f in folders if not any(x in f for x in w[1:-1])]
    })
    
    import_dict = {"--help": None, "-h": None}
    import_dict.update({
        "*": import_dict,
        "__extra__": lambda w: get_cwd(w, "import")
    })

    # --- Run Loop ---
    # After the first positional argument (Node filter or YAML file), 
    # we stop suggesting nodes and only allow flags or commands.
    run_after_node = {"--help": None, "-h": None}
    run_after_node.update({
        "--test": {"*": run_after_node},
        "-t": {"*": run_after_node},
        "--analyze": {"*": run_after_node},
        "--preflight-ai": run_after_node,
        "--json": run_after_node,
        "--no-redact": run_after_node,
        "*": run_after_node  # Consume commands
    })

    run_dict = {
        "--generate": {"__extra__": lambda w: get_cwd(w, "--generate")},
        "-g": {"__extra__": lambda w: get_cwd(w, "-g")},
        "--generate-ai": {"__extra__": lambda w: get_cwd(w, "--generate-ai")},
        "--analyze": {"*": run_after_node},
        "--preflight-ai": run_after_node,
        "--json": run_after_node,
        "--no-redact": run_after_node,
        "--test": {"*": None},
        "-t": {"*": None},
        "--help": None,
        "-h": None,
        "__extra__": lambda w: get_cwd(w, "run") + list(nodes),
        "*": run_after_node
    }

    # State Machine Definitions
    serve_dict = {"__exclude_used__": True}
    serve_dict.update({
        "--sse": serve_dict,
        "--stdio": serve_dict,
        "--http": serve_dict,
        "--streamable-http": serve_dict,
        "--port": {"*": serve_dict},
        "--host": {"*": serve_dict},
        "--trust": serve_dict,
        "--no-trust": serve_dict,
        "--inventory-mode": {
            "readonly": serve_dict,
            "approval": serve_dict,
            "readwrite": serve_dict,
        },
        "--approval-mode": {
            "cli-signed": serve_dict,
            "hybrid": serve_dict,
        },
        "--allow-inventory-delete": serve_dict,
        "--no-allow-inventory-delete": serve_dict,
        "--backup-dir": {"__extra__": lambda w: get_cwd(w, "--backup-dir", True), "*": serve_dict},
        "--backup-keep": {"*": serve_dict},
        "--device-mode": {
            "readonly": serve_dict,
            "configure": serve_dict,
            "full": serve_dict,
        },
        "--allow-destructive": serve_dict,
        "--no-allow-destructive": serve_dict,
        "--max-target-nodes": {"*": serve_dict},
        "--allow-folder-targets": serve_dict,
        "--no-allow-folder-targets": serve_dict,
        "--allow-wildcards": serve_dict,
        "--no-allow-wildcards": serve_dict,
        "--block-jumphosts": serve_dict,
        "--no-block-jumphosts": serve_dict,
        "--allow-jumphost-targets": serve_dict,
        "--audit-log": {
            "stderr": serve_dict,
            "__extra__": lambda w: get_cwd(w, "--audit-log"),
            "*": serve_dict,
        },
        "--audit-fail-closed": serve_dict,
        "--no-audit-fail-closed": serve_dict,
        "--proposal-dir": {
            "__extra__": lambda w: get_cwd(w, "--proposal-dir", True),
            "*": serve_dict,
        },
        "--proposal-key-file": {
            "__extra__": lambda w: get_cwd(w, "--proposal-key-file"),
            "*": serve_dict,
        },
        "--proposal-ttl": {"*": serve_dict},
        "--max-pending-proposals": {"*": serve_dict},
        "--allow-os-retag": serve_dict,
        "--no-allow-os-retag": serve_dict,
        "--elicit-write-folders": {
            "__extra__": _folders,
            "*": serve_dict,
        },
        "--elicit-timeout": {"*": serve_dict},
        "--help": None,
        "-h": None,
    })

    proposals_list_dict = {"__exclude_used__": True}
    proposals_list_dict.update({
        "--status": {
            "pending": proposals_list_dict,
            "pending_unlock": proposals_list_dict,
            "applying": proposals_list_dict,
            "approved": proposals_list_dict,
            "rejected": proposals_list_dict,
            "expired": proposals_list_dict,
            "failed": proposals_list_dict,
        },
        "--json": proposals_list_dict,
        "--proposal-dir": {
            "__extra__": lambda w: get_cwd(w, "--proposal-dir", True),
            "*": proposals_list_dict,
        },
        "--proposal-key-file": {
            "__extra__": lambda w: get_cwd(w, "--proposal-key-file"),
            "*": proposals_list_dict,
        },
        "--allow-os-retag": proposals_list_dict,
        "--no-allow-os-retag": proposals_list_dict,
        "--help": None,
        "-h": None,
    })

    proposals_target_dict = {"__exclude_used__": True}
    proposals_target_dict.update({
        "--json": proposals_target_dict,
        "--yes": proposals_target_dict,
        "-y": proposals_target_dict,
        "--reason": {"*": proposals_target_dict},
        "--proposal-dir": {
            "__extra__": lambda w: get_cwd(w, "--proposal-dir", True),
            "*": proposals_target_dict,
        },
        "--proposal-key-file": {
            "__extra__": lambda w: get_cwd(w, "--proposal-key-file"),
            "*": proposals_target_dict,
        },
        "--backup-dir": {
            "__extra__": lambda w: get_cwd(w, "--backup-dir", True),
            "*": proposals_target_dict,
        },
        "--backup-keep": {"*": proposals_target_dict},
        "--audit-log": {
            "stderr": proposals_target_dict,
            "__extra__": lambda w: get_cwd(w, "--audit-log"),
            "*": proposals_target_dict,
        },
        "--audit-fail-closed": proposals_target_dict,
        "--no-audit-fail-closed": proposals_target_dict,
        "--allow-os-retag": proposals_target_dict,
        "--no-allow-os-retag": proposals_target_dict,
        "--help": None,
        "-h": None,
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
        "list": None,
        "add": {"*": {"*": {"*": None}}}, # name url [os]
        "remove": {"*": None},
        "enable": {"*": None},
        "disable": {"*": None},
        "serve": serve_dict,
        "proposals": proposals_dict,
        "--help": None, "-h": None
    }

    ai_dict = {"__exclude_used__": True, "--help": None, "-h": None}
    for opt in ["--engineer-model", "--engineer-api-key", "--architect-model", "--architect-api-key"]:
        ai_dict[opt] = {"*": ai_dict} # takes value, loops back
    ai_dict["--engineer-auth"] = {"__extra__": lambda w: get_cwd(w, "--engineer-auth"), "*": ai_dict}
    ai_dict["--architect-auth"] = {"__extra__": lambda w: get_cwd(w, "--architect-auth"), "*": ai_dict}
    for opt in ["--debug", "--trust", "--list", "--list-sessions", "--session", "--resume", "--delete", "--delete-session", "-y"]:
        ai_dict[opt] = ai_dict # takes no value, loops back
    ai_dict["--mcp"] = mcp_dict
    ai_dict["*"] = ai_dict

    config_dict = {
        "--allow-uppercase": ["true", "false"],
        "--fzf": ["true", "false"],
        "--completion": ["bash", "zsh"],
        "--fzf-wrapper": ["bash", "zsh"],
        "--service-mode": ["local", "remote"],
        "--sync-remote": ["true", "false"],
        "--sync-instance": {"*": None},
        "--sync-retention": {"*": None},
        "--disable-fallback-on-insecure-hostkey": ["true", "false"],
        "--help": None, "-h": None,
    }
    for opt in [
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
    ]:
        config_dict[opt] = {"*": config_dict}
    config_dict["--configfolder"] = {"__extra__": lambda w: get_cwd(w, "--configfolder", True), "*": config_dict}
    config_dict["--engineer-auth"] = {"__extra__": lambda w: get_cwd(w, "--engineer-auth"), "*": config_dict}
    config_dict["--architect-auth"] = {"__extra__": lambda w: get_cwd(w, "--architect-auth"), "*": config_dict}

    shell_dict = {
        "--command": {"*": None},
        "-c": {"*": None},
        "--capture": {"__extra__": lambda w: get_cwd(w, "--capture")},
        "--debug": None,
        "-d": None,
        "--help": None,
        "-h": None
    }

    _users = lambda w=None: _get_users(configdir)

    _add_user_opts = {
        "--admin": {"--path": {"__extra__": lambda w: get_cwd(w, "--path", True), "*": None}, "--admin": None},
        "--path": {"__extra__": lambda w: get_cwd(w, "--path", True), "*": {"--admin": None}},
    }
    user_dict = {
        "--add": {"*": _add_user_opts},
        "--del": {"__extra__": _users},
        "--rm": {"__extra__": _users},
        "--show": {"__extra__": _users},
        "--regen-password": {"__extra__": _users},
        "--set-role": {"__extra__": _users, "*": ["user", "admin"]},
        "--list": None,
        "--ls": None,
        "--help": None, "-h": None
    }

    server_dict = {
        "show": {"--json": None, "--help": None, "-h": None},
        "init-vault": {"--enroll-keyring": None, "--help": None, "-h": None},
        "migrate": {
            "--include-shared-ai": None,
            "--include-shared-plugins": None,
            "--enroll-keyring": None,
            "--yes": None,
            "--resume": None,
            "--rollback": None,
            "--help": None, "-h": None,
        },
        "restore-recover": {
            "--resume": None,
            "--rollback": None,
            "--help": None, "-h": None,
        },
        "bind-sso": {
            "__extra__": _users,
            "--provider": None,
            "--sub": None,
            "--iss": None,
            "--help": None, "-h": None,
        },
        "rename-legacy-user": {
            "__extra__": _users,
            "--help": None, "-h": None,
        },
        "--require-auth": ["true", "false"],
        "--allow-remote-admin-backup": ["true", "false"],
        "--server-instance": None,
        "--tls-cert": {"__extra__": lambda w: get_cwd(w, "--tls-cert")},
        "--tls-key": {"__extra__": lambda w: get_cwd(w, "--tls-key")},
        "--tls-client-ca-cert": {"__extra__": lambda w: get_cwd(w, "--tls-client-ca-cert")},
        "--tls-require-client-cert": ["true", "false"],
        "--engineer-model": None,
        "--engineer-api-key": None,
        "--engineer-auth": None,
        "--architect-model": None,
        "--architect-api-key": None,
        "--architect-auth": None,
        "--trusted-commands": None,
        "--mcp-add": None,
        "--mcp-remove": None,
        "--clear-ai": None,
        "--json": None,
        "--help": None, "-h": None,
    }

    _sso_providers = lambda w=None: _get_sso_providers(configdir)

    sso_dict = {
        "--add": {"__extra__": _sso_providers, "*": None},
        "--del": {"__extra__": _sso_providers},
        "--rm": {"__extra__": _sso_providers},
        "--show": {"__extra__": _sso_providers},
        "--list": None,
        "--ls": None,
        "--help": None, "-h": None
    }

    mv_state = {"__extra__": _nodes, "--help": None, "-h": None}
    cp_state = {"__extra__": _nodes, "--help": None, "-h": None}
    ls_state = {
        "profiles": list_profiles,
        "nodes": list_nodes,
        "folders": list_folders,
    }

    # --- Connect (default command) ---
    # Long flags are offered; short forms (-d/-t) only used for navigation.
    # Two states: before node (offer nodes + remaining long flags)
    #             after node  (offer only remaining long flags, no more nodes)
    _connect_flags_long = ["--debug", "--sftp"]
    connect_flags_all  = ["--debug", "-d", "--sftp", "-t"]

    # Post-node: only offer remaining long flags
    connect_after_node = {"__exclude_used__": True}
    for f in connect_flags_all:
        connect_after_node[f] = connect_after_node

    # Pre-node: offer nodes + remaining long flags, consume node → post-node state
    connect_dict = {"__exclude_used__": True}
    connect_dict["__extra__"] = lambda w: (
        list(nodes) + list(folders) + (list(plugins.keys()) if plugins else [])
    )
    connect_dict["*"] = connect_after_node
    for f in connect_flags_all:
        connect_dict[f] = connect_dict

    # --- Main Tree ---
    return {
        # Root: offer nodes + long flags; after a node go to post-node state
        "__extra__": lambda w: list(nodes) + list(folders) + (list(plugins.keys()) if plugins else []),
        "*": connect_after_node,

        "--debug": connect_dict,
        "-d":      connect_dict,
        "--sftp":  connect_dict,
        "-t":      connect_dict,

        "--add": {"profile": _profile_values},
        "--del": {"profile": _profile_values, "__extra__": _nodes_folders},
        "--rm":  {"profile": _profile_values, "__extra__": _nodes_folders},
        "--edit": {"profile": _profile_values, "__extra__": _nodes},
        "--mod":  {"profile": _profile_values, "__extra__": _nodes},
        "--show": {"profile": _profile_values, "__extra__": _nodes},
        "--help": None,

        "-a": {"profile": _profile_values},
        "-r": {"profile": _profile_values, "__extra__": _nodes_folders},
        "-e": {"profile": _profile_values, "__extra__": _nodes},
        "-s": {"profile": _profile_values, "__extra__": _nodes},

        "profile": {
            "--add": None, "--rm": _profiles, "--del": _profiles,
            "--edit": _profiles, "--mod": _profiles, "--show": _profiles,
            "--help": None,
            "-a": None, "-r": _profiles, "-e": _profiles, "-s": _profiles, "-h": None,
        },
        "move": mv_state,
        "mv":   mv_state,
        "copy": cp_state,
        "cp":   cp_state,
        
        "list": ls_state,
        "ls":   ls_state,
        
        "bulk": {"--file": None, "--help": None, "-f": None, "-h": None},
        "run": run_dict,
        "export": export_dict,
        "import": import_dict,
        "ai": ai_dict,
        
        "api": {
            "--start": None, "--restart": None, "--stop": None, "--debug": None,
            "--help": None,
            "-s": None, "-r": None, "-x": None, "-d": None, "-h": None,
        },
        "context": {
            "--add": None, "--rm": None, "--del": None,
            "--ls": None, "--set": None,
            "--show": None, "--edit": None, "--mod": None,
            "--help": None,
            "-a": None, "-r": None, "-s": None, "-e": None, "-h": None,
        },
        "plugin": {
            "--add": {"*": lambda w: get_cwd(w, "--add")},
            "--update": {
                "__extra__": lambda w: _get_plugins("--update", configdir),
                "*": lambda w: get_cwd(w, "--update")
            },
            "--del": lambda w: _get_plugins("--del", configdir),
            "--enable": lambda w: _get_plugins("--enable", configdir),
            "--disable": lambda w: _get_plugins("--disable", configdir),
            "--shared": {
                "--add": {"*": lambda w: get_cwd(w, "--add")},
                "--update": {
                    "__extra__": lambda w: _get_plugins("shared_all", configdir),
                    "*": lambda w: get_cwd(w, "--update"),
                },
                "--del": lambda w: _get_plugins("shared_all", configdir),
                "--enable": lambda w: _get_plugins("shared_enable", configdir),
                "--disable": lambda w: _get_plugins("shared_disable", configdir),
                "--list": None,
                "--help": None, "-h": None,
            },
            "--remote": None,
            "--list": None, "--help": None,
            "-h": None,
        },
        "security": {
            "--server": None,
            "status": {"--server": None, "--json": None, "--help": None},
            "verify": {"--server": None, "--json": None, "--help": None},
            "unlock": {"--server": None, "--ttl": None, "--no-cache": None, "--recovery": None, "--help": None},
            "lock": {"--server": None, "--help": None},
            "enroll-keyring": {"--server": None, "--help": None},
            "enroll-k8s": {"--server": None, "--kek-dir": {"__extra__": lambda w: get_cwd(w, "--kek-dir", True)}, "--help": None},
            "passwd": {"--server": None, "--help": None},
            "rotate-recovery": {"--server": None, "--help": None},
            "migrate": {"--resume": None, "--rollback": None, "--json": None, "--help": None},
            "repair-ids": {"--strip-secrets": None, "--yes": None, "--json": None, "--help": None},
            "retire-legacy": {"--yes": None, "--help": None},
            "restore-recover": {"--resume": None, "--rollback": None, "--abandon": None, "--yes": None, "--json": None, "--help": None},
        },
        "server": server_dict,
        "user": user_dict,
        "sso": sso_dict,
        "login": {
            "--status": None, "-s": None,
            "--create-token": None, "--list-tokens": None,
            "--revoke-token": None, "--expires-days": None,
            "--help": None, "-h": None, "*": None
        },
        "logout": {"--help": None, "-h": None},
        "config": config_dict,
        "shell": shell_dict,
        "sync": {
            "--login": None, "--logout": None,
            "--status": None, "status": None, "--list": None,
            "--once": None, "--restore": None, "--prune": None,
            "--remote-to-local": None, "--local-to-remote": None,
            "--start": None, "--stop": None,
            "--clear-pending": None, "--force-rekey": None,
            "--id": None, "--nodes": None, "--config": None,
            "--ai": None, "--mcp": None,
            "--scope": ["local", "remote-user", "server-admin"],
            "--sync-instance": None, "--server-instance": None,
            "--from-user": None, "--from-host": None,
            "--allow-high-kdf-cost": None, "--dry-run": None,
            "--keep": None, "--adopt-vault": None,
            "--replace": None, "--merge": None,
            "--profile-collision": ["fail", "keep-local", "take-remote"],
            "--yes": None,
            "--help": None, "-h": None,
        },
    }


def resolve_completion(words, tree):
    """Navigate the tree following typed words, properly handling dynamic state loops."""
    current = tree
    for word in words[:-1]:
        if isinstance(current, dict):
            if word in current:
                current = current[word]
            elif "*" in current:
                current = current["*"]
            else:
                return []
        else:
            return []

    results = []
    if isinstance(current, dict):
        results = [k for k in current 
                   if not k.startswith("__") 
                   and not k.startswith("*") 
                   and not (len(k) == 2 and k in ["mv", "cp", "ls"])
                   and not (len(k) == 2 and k[0] == "-" and k[1] != "-")]
        
        if current.get("__exclude_used__"):
             results = [r for r in results if r not in words[:-1]]
             
        extra = current.get("__extra__")
        if callable(extra):
            results.extend(extra(words))
        elif isinstance(extra, list):
            results.extend(extra)
    elif isinstance(current, list):
        results = list(current)
    elif callable(current):
        results = list(current(words))

    return results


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
