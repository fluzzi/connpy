#!/usr/bin/env python3
import os
import sys


def load_txt_cache(filepath):
    try:
        with open(filepath, "r") as f:
            return f.read().splitlines()
    except FileNotFoundError:
        return []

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
    # Path to core_plugins relative to this script
    core_path = os.path.dirname(os.path.realpath(__file__)) + "/core_plugins"
    remote_path = os.path.join(defaultdir, "remote_plugins")

    # Load preferences
    import json
    pref_path = os.path.join(defaultdir, "plugin_preferences.json")
    try:
        with open(pref_path) as f:
            preferences = json.load(f)
    except Exception:  # noqa: BLE001
        preferences = {}

    # Load service mode
    # We try to infer if we are in remote mode by checking config.yaml or .folder
    # but for completion usually we just want to know if remote cache exists.
    # However, to be strict we should check preferences.

    def get_plugins_from_directory(directory):
        enabled_files = []
        disabled_files = []
        all_plugins = {}
        # Iterate over all files in the specified folder
        if os.path.exists(directory):
            for file in os.listdir(directory):
                # Check if the file is a Python file
                if file.endswith('.py'):
                    name = os.path.splitext(file)[0]
                    enabled_files.append(name)
                    all_plugins[name] = os.path.join(directory, file)
                # Check if the file is a Python backup file
                elif file.endswith('.py.bkp'):
                    name = os.path.splitext(os.path.splitext(file)[0])[0]
                    disabled_files.append(name)
        return enabled_files, disabled_files, all_plugins

    # Get plugins from all directories
    user_enabled, user_disabled, user_all_plugins = get_plugins_from_directory(defaultdir + "/plugins")
    _core_enabled, _core_disabled, core_all_plugins = get_plugins_from_directory(core_path)
    _remote_enabled, _remote_disabled, remote_all_plugins = get_plugins_from_directory(remote_path)

    # Calculate final paths respecting priorities and preferences
    # Priority: User Local > Core Local > Remote (unless preferred)
    
    # Start with core
    final_all_plugins = core_all_plugins.copy()
    # Override with user local
    final_all_plugins.update(user_all_plugins)
    
    # For remote, we only use them if:
    # 1. They don't exist locally OR
    # 2. Preference is explicitly 'remote'
    for name, path in remote_all_plugins.items():
        if name not in final_all_plugins or preferences.get(name) == "remote":
            final_all_plugins[name] = path

    # Combine enabled/disabled for the helper commands (excluding core plugins from management autocomplete)
    enabled_files = list(set(user_enabled + [k for k,v in remote_all_plugins.items() if preferences.get(k) == "remote"]))
    disabled_files = list(set(user_disabled))

    # Return based on the command
    if which == "--disable":
        return enabled_files
    elif which == "--enable":
        return disabled_files
    elif which in ["--del", "--update"]:
        all_files = enabled_files + disabled_files
        return all_files
    elif which == "all":
        return final_all_plugins


def _get_users(configdir):
    import yaml
    registry_file = os.path.join(configdir, "users", "registry.yaml")
    if not os.path.exists(registry_file):
        return []
    try:
        with open(registry_file, "r") as f:
            data = yaml.safe_load(f) or {}
            if isinstance(data, dict) and "users" in data:
                return list(data["users"].keys())
    except Exception:  # noqa: BLE001, S110
        pass
    return []


def _get_sso_providers(configdir):
    import yaml
    config_file = os.path.join(configdir, "config.yaml")
    if not os.path.exists(config_file):
        return []
    try:
        with open(config_file, "r") as f:
            data = yaml.safe_load(f) or {}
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

    user_dict = {
        "--add": {"*": {"--path": {"__extra__": lambda w: get_cwd(w, "--path", True), "*": None}}},
        "--del": {"__extra__": _users},
        "--rm": {"__extra__": _users},
        "--show": {"__extra__": _users},
        "--regen-password": {"__extra__": _users},
        "--list": None,
        "--ls": None,
        "--help": None, "-h": None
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
            "--del":     lambda w: _get_plugins("--del", configdir),
            "--enable":  lambda w: _get_plugins("--enable", configdir),
            "--disable": lambda w: _get_plugins("--disable", configdir),
            "--list": None, "--help": None,
            "-h": None,
        },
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
            "--status": None, "--list": None,
            "--once": None, "--restore": None,
            "--start": None, "--stop": None,
            "--id": None, "--nodes": None, "--config": None,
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
    home = os.path.expanduser("~")
    defaultdir = home + '/.config/conn'
    pathfile = defaultdir + '/.folder'
    try:
        with open(pathfile, "r") as f:
            configdir = f.read().strip()
    except (OSError, FileNotFoundError):
        configdir = defaultdir
    cachefile = configdir + '/.config.cache.json'
    
    nodes = load_txt_cache(configdir + '/.fzf_nodes_cache.txt')
    folders = load_txt_cache(configdir + '/.folders_cache.txt')
    profiles = load_txt_cache(configdir + '/.profiles_cache.txt')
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
        import importlib.util
        plugin_path = plugins[words[0]]
        try:
            spec = importlib.util.spec_from_file_location("module.name", plugin_path)
            module = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(module)
            module.get_cwd = get_cwd
        except Exception:  # noqa: BLE001
            sys.exit()

        # New API: _connpy_tree → integrate into main tree and use resolver
        if hasattr(module, "_connpy_tree"):
            plugin_node = module._connpy_tree(info)
            tree = _build_tree(nodes, folders, profiles, plugins, configdir)
            tree[words[0]] = plugin_node
            strings = resolve_completion(words, tree)

        # Legacy API: _connpy_completion → delegate entirely
        elif hasattr(module, "_connpy_completion"):
            import json
            try:
                with open(cachefile, "r") as jsonconf:
                    info["config"] = json.load(jsonconf)
            except Exception:  # noqa: BLE001
                try:
                    import yaml
                    with open(configdir + '/config.yaml', "r") as yamlconf:
                        info["config"] = yaml.safe_load(yamlconf)
                except Exception:  # noqa: BLE001
                    info["config"] = {}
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
