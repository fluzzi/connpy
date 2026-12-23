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
_TREE_META_KEYS = frozenset({"__extra__", "__takes_value__", "__alias_groups__", "__exclude_used__"})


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
        loaded = json.loads(raw_prefs) if raw_prefs is not None else {}
        preferences = (
            {k: v for k, v in loaded.items() if isinstance(k, str) and isinstance(v, str)}
            if isinstance(loaded, dict)
            else {}
        )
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
                 "*" absorbs unknown positional words and loops to a specific node.
    - list:     static choice completions.
    - callable: dynamic completions (called with `words`, returns list).
    - None:     no further completions.
    """
    _nodes = lambda w=None: list(nodes)
    _folders = lambda w=None: list(folders)
    _profiles = lambda w=None: list(profiles)
    _nodes_folders = lambda w=None: list(nodes) + list(folders)

    def V(nxt, *, extra=None):
        return {"__takes_value__": True, "*": nxt, **({"__extra__": extra} if extra is not None else {})}

    def C(choices, nxt, *, allow_any=False):
        return {"__takes_value__": True, **{c: nxt for c in choices}, **({"*": nxt} if allow_any else {})}

    def D(opt, nxt, *, folderonly=False):
        return {"__takes_value__": True, "__extra__": (lambda w, _o=opt, _f=folderonly: get_cwd(w, _o, _f)), "*": nxt}

    def _audit(nxt):
        return {"__takes_value__": True, "stderr": nxt, "__extra__": (lambda w: get_cwd(w, "--audit-log")), "*": nxt}

    def _loop(aliases=()):
        return {"__exclude_used__": True, "--help": None, "-h": None, **({"__alias_groups__": list(aliases)} if aliases else {})}

    def _bl(d, *flags):
        for f in flags:
            d[f] = d

    def _vl(d, *flags, target=None):
        nxt = d if target is None else target
        for f in flags:
            d[f] = V(nxt)

    def _dl(d, *flags, folderonly=False):
        for f in flags:
            d[f] = D(f, d, folderonly=folderonly)

    # --- Stateful/Looping Nodes ---
    
    # list nodes / folders / profiles
    list_nodes = _loop([("--wide", "-l")])
    _vl(list_nodes, "--format", "--filter")
    _bl(list_nodes, "--json", "--wide", "-l")

    list_folders, list_profiles = _loop(), _loop()
    for _ld in (list_folders, list_profiles):
        _vl(_ld, "--filter")
        _bl(_ld, "--json")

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
    _run_aliases = [("--test", "-t"), ("--generate", "-g"), ("--yes", "-y")]
    run_after_node = _loop(_run_aliases)
    run_analyze_after = {"__takes_value__": "optional", **_loop(_run_aliases), "*": run_after_node}
    for _d in (run_after_node, run_analyze_after):
        _vl(_d, "--test", "-t", "--confirm-over", target=run_after_node)
        for _bf in ("--preflight-ai", "--json", "--no-redact", "--resolve", "--yes", "-y", "--confirm"):
            _d[_bf] = run_after_node
    run_after_node["--analyze"] = run_analyze_after
    run_after_node["*"] = run_after_node  # Consume commands
    for _g in ("--generate", "-g", "--generate-ai"):
        run_after_node[_g] = {"__takes_value__": False, "__extra__": lambda w, _o=_g: get_cwd(w, _o), "*": run_after_node, "--help": None, "-h": None}

    run_dict = {**_loop(_run_aliases), "--analyze": run_analyze_after, "__extra__": lambda w: get_cwd(w, "run") + list(nodes), "*": run_after_node}
    _vl(run_dict, "--test", "-t", "--confirm-over")
    _bl(run_dict, "--preflight-ai", "--json", "--no-redact", "--resolve", "--yes", "-y", "--confirm")
    for _g in ("--generate", "-g", "--generate-ai"):
        run_dict[_g] = run_after_node[_g]

    # State Machine Definitions
    def _populate_serve_flags(d):
        _bl(d, "--sse", "--stdio", "--http", "--streamable-http", "--trust", "--no-trust", "--allow-inventory-delete", "--no-allow-inventory-delete", "--allow-destructive", "--no-allow-destructive", "--allow-folder-targets", "--no-allow-folder-targets", "--allow-wildcards", "--no-allow-wildcards", "--block-jumphosts", "--no-block-jumphosts", "--allow-jumphost-targets", "--audit-fail-closed", "--no-audit-fail-closed", "--allow-os-retag", "--no-allow-os-retag", "--sftp-staging-per-user", "--no-sftp-staging-per-user", "--hide-write-tools", "--no-hide-write-tools")
        _vl(d, "--port", "-p", "--host", "-h", "--backup-keep", "--max-target-nodes", "--proposal-ttl", "--max-pending-proposals", "--elicit-timeout")
        _dl(d, "--backup-dir", "--proposal-dir", "--sftp-staging-dir", folderonly=True)
        _dl(d, "--proposal-key-file")
        d.update({
            "--inventory-mode": C(["readonly", "approval", "readwrite"], d),
            "--approval-mode": C(["cli-signed", "hybrid"], d),
            "--device-mode": C(["readonly", "configure", "full"], d),
            "--audit-log": _audit(d),
            "--elicit-write-folders": V(d, extra=_folders),
            "--allowed-folders": V(d, extra=_folders),
            "--deny-folders": V(d, extra=_folders),
        })
        return d

    serve_dict = _populate_serve_flags(
        _loop([("--port", "-p"), ("--host", "-h"), ("--http", "--streamable-http")])
    )

    _os_choices = (
        "6wind",
        "arista",
        "cisco",
        "eos",
        "ios",
        "iosxe",
        "iosxr",
        "junos",
        "linux",
        "nos_6wind",
        "nos_arista",
        "nos_cisco",
        "nos_junos",
        "nxos",
    )
    _serve_aliases = [("--port", "-p"), ("--host", "-h"), ("--http", "--streamable-http")]
    explain_after_cmd = _loop(_serve_aliases)
    explain_after_target = _loop(_serve_aliases)
    explain_dict = _loop(_serve_aliases)
    for _ed in (explain_dict, explain_after_target, explain_after_cmd):
        _populate_serve_flags(_ed)
        _bl(_ed, "--json")
        _ed["--os"] = V(_ed, extra=lambda w=None: list(_os_choices))
    explain_after_target["*"] = explain_after_cmd
    explain_dict["__extra__"] = _nodes_folders
    explain_dict["*"] = explain_after_target

    proposals_list_dict = _loop()
    proposals_list_dict["--status"] = C(["pending", "pending_unlock", "applying", "approved", "rejected", "expired", "failed"], proposals_list_dict)
    _bl(proposals_list_dict, "--json", "--allow-os-retag", "--no-allow-os-retag")
    _dl(proposals_list_dict, "--proposal-dir", folderonly=True)
    _dl(proposals_list_dict, "--proposal-key-file")

    proposals_target_dict = _loop([("--yes", "-y")])
    proposals_target_dict["*"] = proposals_target_dict
    _bl(proposals_target_dict, "--json", "--yes", "-y", "--audit-fail-closed", "--no-audit-fail-closed", "--allow-os-retag", "--no-allow-os-retag")
    _vl(proposals_target_dict, "--reason", "--backup-keep")
    _dl(proposals_target_dict, "--proposal-dir", "--backup-dir", folderonly=True)
    _dl(proposals_target_dict, "--proposal-key-file")
    proposals_target_dict["--audit-log"] = _audit(proposals_target_dict)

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
        "add": {"*": {"*": {"*": None}}}, # name url [os]
        "remove": {"*": None},
        "enable": {"*": None},
        "disable": {"*": None},
        "serve": serve_dict,
        "print-config": serve_dict,
        "explain": explain_dict,
        "proposals": proposals_dict,
        "--help": None, "-h": None
    }

    ai_dict = {**_loop([("--trust", "-y"), ("--list", "--list-sessions"), ("--delete", "--delete-session")]), "--mcp": mcp_dict}
    _vl(ai_dict, "--engineer-model", "--engineer-api-key", "--architect-model", "--architect-api-key", "--session", "--delete", "--delete-session")
    _dl(ai_dict, "--engineer-auth", "--architect-auth")
    _bl(ai_dict, "--debug", "--trust", "--list", "--list-sessions", "--all", "--resume", "-y")
    ai_dict["*"] = ai_dict

    config_dict = _loop()
    for ch, ks in ((["true", "false"], ("--allow-uppercase", "--fzf", "--sync-remote", "--disable-fallback-on-insecure-hostkey", "--auto-cache-unlock", "--hud-default", "--shell-hud")), (["bash", "zsh"], ("--completion", "--fzf-wrapper")), (["local", "remote"], ("--service-mode",))):
        for opt in ks:
            config_dict[opt] = C(ch, config_dict)
    _vl(config_dict, "--keepalive", "--engineer-model", "--engineer-api-key", "--architect-model", "--architect-api-key", "--theme", "--remote", "--trusted-commands", "--shell-command", "--shell-prompt", "--shell-os", "--max-auth-prompts", "--max-total-auth-attempts", "--max-hop-host-attempts", "--max-global-user-attempts", "--unlock-ttl", "--sync-instance", "--sync-retention", "--hud-hotkeys")
    _dl(config_dict, "--configfolder", folderonly=True)
    _dl(config_dict, "--engineer-auth", "--architect-auth", "--ca-cert")

    shell_dict = _loop([("--command", "-c"), ("--debug", "-d"), ("--hud", "--no-hud")])
    _vl(shell_dict, "--command", "-c")
    _dl(shell_dict, "--capture")
    _bl(shell_dict, "--debug", "-d", "--hud", "--no-hud", "--incognito")

    _users = lambda w=None: _get_users(configdir)

    _user_done, _add_user_opts = _loop(), _loop()
    _add_user_opts.update({"--admin": _add_user_opts, "--path": D("--path", _add_user_opts, folderonly=True)})
    user_dict = {
        **_loop([("--del", "--rm"), ("--list", "--ls")]),
        "--add": V(_add_user_opts), "--set-role": V(C(["user", "admin"], _user_done), extra=_users),
        "--list": _user_done, "--ls": _user_done,
        **{k: V(_user_done, extra=_users) for k in ("--del", "--rm", "--show", "--regen-password")},
    }
    user_dict.update({"--admin": user_dict, "--path": D("--path", user_dict, folderonly=True)})

    _sso_providers = lambda w=None: _get_sso_providers(configdir)

    srv_show, srv_init, srv_mig, srv_rrec = _loop(), _loop(), _loop(), _loop()
    _bl(srv_show, "--json")
    _bl(srv_init, "--enroll-keyring")
    _bl(srv_mig, "--include-shared-ai", "--include-shared-plugins", "--enroll-keyring", "--yes", "--resume", "--rollback")
    _bl(srv_rrec, "--resume", "--rollback")
    def _bsso(d, nxt):
        d.update({"--provider": V(nxt, extra=_sso_providers), "--sub": V(nxt), "--iss": V(nxt)})

    bind_sso_after = _loop()
    _bsso(bind_sso_after, bind_sso_after)
    srv_bind = {**_loop(), "__extra__": _users, "*": bind_sso_after}
    _bsso(srv_bind, srv_bind)
    srv_ren = {**_loop(), "__extra__": _users, "*": {**_loop(), "*": _loop()}}

    server_dict = {**_loop(), "show": srv_show, "init-vault": srv_init, "migrate": srv_mig, "restore-recover": srv_rrec, "bind-sso": srv_bind, "rename-legacy-user": srv_ren}
    _bl(server_dict, "--json", "--clear-ai")
    for opt in ("--require-auth", "--allow-remote-admin-backup", "--tls-require-client-cert"):
        server_dict[opt] = C(["true", "false"], server_dict, allow_any=True)
    _dl(server_dict, "--tls-cert", "--tls-key", "--tls-client-ca-cert", "--engineer-auth", "--architect-auth")
    _vl(server_dict, "--server-instance", "--grpc-max-workers", "--sftp-max-file-bytes", "--engineer-model", "--engineer-api-key", "--architect-model", "--architect-api-key", "--trusted-commands", "--mcp-remove")
    server_dict["--mcp-add"] = V(V(server_dict))

    sso_done = _loop()
    sso_dict = {**_loop([("--del", "--rm"), ("--list", "--ls")]), "--list": sso_done, "--ls": sso_done, **{k: V(sso_done, extra=_sso_providers) for k in ("--add", "--del", "--rm", "--show")}}

    def _unused_nf(w):
        used = set(w[1:-1])
        return [x for x in list(nodes) + list(folders) if x not in used]

    mv_state = {**_loop(), "__extra__": _nodes, "*": {**_loop(), "__extra__": _unused_nf, "*": _loop()}}
    cp_done = _loop()
    cp_mid = {**_loop(), "__extra__": _unused_nf, "*": cp_done}
    cp_state = {**_loop(), "__extra__": _nodes, "*": cp_mid}
    _bl(cp_done, "--strip-secrets")
    _bl(cp_mid, "--strip-secrets")
    _bl(cp_state, "--strip-secrets")
    ls_state = {**_loop([("--wide", "-l")]), "profiles": list_profiles, "nodes": list_nodes, "folders": list_folders}
    _vl(ls_state, "--format", "--filter")
    _bl(ls_state, "--json", "--wide", "-l")

    _done = {"__takes_value__": False, "--help": None, "-h": None}
    bulk_dict = {**_loop([("--file", "-f")]), "--file": D("--file", _done), "-f": D("-f", _done)}

    api_opt = {"__takes_value__": "optional", "*": _done, "--help": None, "-h": None}
    api_dict = {"--start": api_opt, "-s": api_opt, "--debug": api_opt, "-d": api_opt, "--restart": _done, "-r": _done, "--stop": _done, "-x": _done, "--help": None, "-h": None}

    ctx_val = {"__takes_value__": False, "--help": None, "-h": None}
    ctx_val["*"] = ctx_val
    ctx_name = {"__takes_value__": False, "*": _done, "--help": None, "-h": None}
    ctx_pos = {**_loop(), **{k: _done for k in ("--rm", "--del", "--set", "--show", "-r", "-s")}}
    context_dict = {**_loop(), "--ls": _done, "*": ctx_pos, **{k: V(V(ctx_val)) for k in ("--add", "-a", "--edit", "--mod", "-e")}, **{k: ctx_name for k in ("--rm", "--del", "-r", "--set", "--show", "-s")}}

    plugin_done = _loop()
    plugin_after_act = {**_loop(), "--remote": plugin_done, "--shared": plugin_done}
    plugin_after_sync = {**_loop(), "--remote": plugin_done}

    def _plug_ops(en_k, dis_k, all_k, nxt, *, sync_ok=False):
        def gp(k):
            return lambda w: _get_plugins(k, configdir)
        ops = {"--add": V(D("--add", nxt)), "--update": V(D("--update", nxt), extra=gp(all_k)), "--del": V(nxt, extra=gp(all_k)), "--enable": V(nxt, extra=gp(en_k)), "--disable": V(nxt, extra=gp(dis_k)), "--list": nxt}
        if sync_ok:
            ops["--sync"] = plugin_done
        return ops

    plugin_dict = {
        **_loop(), "--sync": plugin_after_sync,
        "--remote": {**_loop(), **_plug_ops("remote_enable", "remote_disable", "remote_all", plugin_done, sync_ok=True)},
        "--shared": {**_loop(), **_plug_ops("shared_enable", "shared_disable", "shared_all", plugin_done)},
        **_plug_ops("--enable", "--disable", "--del", plugin_after_act),
    }

    def _sec(*flags):
        d = _loop()
        _bl(d, *flags)
        return d

    sec_unl, sec_k8s = _sec("--no-cache", "--recovery", "--server"), _sec("--server")
    sec_unl["--ttl"] = V(sec_unl)
    sec_k8s["--kek-dir"] = D("--kek-dir", sec_k8s, folderonly=True)
    security_dict = {
        **_loop(),
        "status": _sec("--json", "--server"), "verify": _sec("--json", "--server"),
        "unlock": sec_unl, "lock": _sec("--server"), "enroll-keyring": _sec("--server"),
        "enroll-k8s": sec_k8s, "passwd": _sec("--server"), "rotate-recovery": _sec("--server"),
        "migrate": _sec("--resume", "--rollback", "--reject-pending-proposals", "--json", "--server"),
        "repair-ids": _sec("--strip-secrets", "--yes", "--json"), "retire-legacy": _sec("--yes"),
        "restore-recover": _sec("--resume", "--rollback", "--abandon", "--yes", "--json"),
    }
    security_dict["--server"] = security_dict

    def _login_node(after=None):
        d = _loop([("--status", "-s")])
        _bl(d, "--status", "-s", "--with-token", "--list-tokens", "--permanent", "--save", "--print", "--allow-file-store", "--switch-remote", "--dry-run")
        _vl(d, "--create-token", "--revoke-token", "--expires-days", "--remote")
        _dl(d, "--ca-cert")
        if after is not None:
            d["*"] = after
        return d

    login_dict = _login_node(_login_node())

    status_dict = _loop()
    _bl(status_dict, "--check", "--json")

    sync_dict = _loop([("--status", "status")])
    _bl(sync_dict, "--login", "--logout", "--status", "status", "--list", "--once", "--restore", "--prune", "--remote-to-local", "--local-to-remote", "--start", "--stop", "--clear-pending", "--force-rekey", "--nodes", "--config", "--ai", "--mcp", "--allow-high-kdf-cost", "--dry-run", "--adopt-vault", "--replace", "--merge", "--yes")
    sync_dict["--full"] = sync_dict["--include-host-tools"] = sync_dict
    sync_dict["--scope"] = C(["local", "remote-user", "server-admin"], sync_dict)
    sync_dict["--profile-collision"] = C(["fail", "keep-local", "take-remote"], sync_dict)
    _vl(sync_dict, "--id", "--sync-instance", "--server-instance", "--from-user", "--from-host", "--keep")

    profile_pos = {"__takes_value__": False, "__extra__": _profiles, "*": _done}
    profile_after = {"__takes_value__": False, "--help": None, "-h": None, **{k: _done for k in ("--add", "--rm", "--del", "--edit", "--mod", "--show", "-a", "-r", "-e", "-s")}}
    profile_dict = {"__extra__": _profiles, "*": profile_after, "--help": None, "-h": None, "--add": {"__takes_value__": False, "*": _done}, "-a": {"__takes_value__": False, "*": _done}, **{k: profile_pos for k in ("--rm", "--del", "-r", "--edit", "--mod", "-e", "--show", "-s")}}

    node_after = _loop([("--debug", "-d"), ("--sftp", "-t"), ("--hud", "--no-hud")])
    node_conn = {**_loop([("--debug", "-d"), ("--sftp", "-t"), ("--hud", "--no-hud")]), "__extra__": _nodes_folders, "*": node_after}
    _bl(node_after, "--debug", "-d", "--sftp", "-t", "--hud", "--no-hud", "--incognito")
    _bl(node_conn, "--debug", "-d", "--sftp", "-t", "--hud", "--no-hud", "--incognito")
    node_dict = {
        **_loop([("--debug", "-d"), ("--sftp", "-t"), ("--version", "-v"), ("--hud", "--no-hud")]),
        "__extra__": _nodes_folders, "*": node_after, "--version": None, "-v": None,
        **{k: {"__takes_value__": False, "__extra__": _folders, "*": _done} for k in ("--add", "-a")},
        **{k: {"__takes_value__": False, "__extra__": _nodes_folders, "*": _done} for k in ("--del", "--rm", "-r")},
        **{k: {"__takes_value__": False, "__extra__": _nodes, "*": _done} for k in ("--mod", "--edit", "-e", "--show", "-s")},
        **{k: node_conn for k in ("--debug", "-d", "--sftp", "-t", "--hud", "--no-hud", "--incognito")},
    }

    # --- Connect (default command) ---
    connect_flags_all  = ["--debug", "-d", "--sftp", "-t", "--hud", "--no-hud", "--incognito"]

    # Post-node: only offer remaining long flags
    connect_after_node = _loop([("--debug", "-d"), ("--sftp", "-t"), ("--hud", "--no-hud")])
    for f in connect_flags_all:
        connect_after_node[f] = connect_after_node

    # Pre-node: offer nodes + remaining long flags, consume node → post-node state
    connect_dict = _loop([("--debug", "-d"), ("--sftp", "-t"), ("--hud", "--no-hud")])
    connect_dict["__extra__"] = lambda w: (
        list(nodes) + list(folders) + (list(plugins.keys()) if plugins else [])
    )
    connect_dict["*"] = connect_after_node
    for f in connect_flags_all:
        connect_dict[f] = connect_dict

    root_p = {"__takes_value__": False, "__extra__": _profiles, "*": _done}

    def _ra(ex):
        return {"__takes_value__": False, "profile": root_p, "__extra__": ex, "*": _done}

    root_add, root_del, root_mod = _ra(_folders), _ra(_nodes_folders), _ra(_nodes)

    # --- Main Tree ---
    root_dict = {
        **_loop([("--debug", "-d"), ("--sftp", "-t"), ("--version", "-v"), ("--hud", "--no-hud")]),
        # Root: offer nodes + long flags; after a node go to post-node state
        "__extra__": lambda w: list(nodes) + list(folders) + (list(plugins.keys()) if plugins else []),
        "*": connect_after_node,

        "--debug":     connect_dict,
        "-d":          connect_dict,
        "--sftp":      connect_dict,
        "-t":          connect_dict,
        "--hud":       connect_dict,
        "--no-hud":    connect_dict,
        "--incognito": connect_dict,

        "--version": None, "-v": None,
        "--add": root_add, "-a": root_add,
        "--del": root_del, "--rm": root_del, "-r": root_del,
        "--edit": root_mod, "--mod": root_mod, "-e": root_mod,
        "--show": root_mod, "-s": root_mod,

        "node": node_dict, "profile": profile_dict,
        "move": mv_state,
        "mv":   mv_state,
        "copy": cp_state,
        "cp":   cp_state,
        
        "list": ls_state,
        "ls":   ls_state,
        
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
        "status": status_dict,
        "config": config_dict,
        "shell": shell_dict,
        "sync": sync_dict,
    }

    def _sftp_chain(bool_flags, val_flags, pos_extras):
        states = [_loop() for _ in range(len(pos_extras) + 1)]
        for idx, st in enumerate(states):
            if bool_flags:
                _bl(st, *bool_flags)
            if val_flags:
                _vl(st, *val_flags)
            if idx < len(pos_extras):
                if pos_extras[idx] is not None:
                    st["__extra__"] = pos_extras[idx]
                st["*"] = states[idx + 1]
            else:
                st["*"] = st
        return states[0]

    sftp_dict = {
        "--help": None,
        "-h": None,
        "ls": _sftp_chain(("--hidden", "--json"), (), (_nodes, None)),
        "stat": _sftp_chain(("--no-follow", "--json"), (), (_nodes, None)),
        "get": _sftp_chain(("--overwrite", "--quiet", "--json"), (), (_nodes, None, lambda w: get_cwd(w, "get"))),
        "put": _sftp_chain(("--overwrite", "--create-copy", "--quiet", "--json"), ("--mode",), (_nodes, lambda w: get_cwd(w, "put"), None)),
        "find": _sftp_chain(("--hidden", "--json"), ("--max-depth", "--max-results", "--timeout"), (_nodes, None, None)),
        "mkdir": _sftp_chain(("--parents", "--json"), ("--mode",), (_nodes, None)),
        "rm": _sftp_chain(("--recursive", "--json"), (), (_nodes, None)),
        "mv": _sftp_chain(("--overwrite", "--json"), (), (_nodes, None, None)),
    }
    root_dict["sftp"] = sftp_dict

    hist_list = _loop()
    hist_list["--node"] = V(hist_list, extra=_nodes)
    hist_list["--os"] = V(hist_list, extra=lambda w=None: list(_os_choices))
    hist_list["--mode"] = C(["exec", "config"], hist_list)
    hist_list["--limit"] = V(hist_list)
    _bl(hist_list, "--json")

    hist_search = _loop()
    hist_search["--node"] = V(hist_search, extra=_nodes)
    hist_search["--os"] = V(hist_search, extra=lambda w=None: list(_os_choices))
    hist_search["--mode"] = C(["exec", "config"], hist_search)
    hist_search["--limit"] = V(hist_search)
    _bl(hist_search, "--json")
    hist_search["*"] = hist_search

    hist_delete = _loop()
    hist_delete["--id"] = V(hist_delete)
    hist_delete["--hash"] = V(hist_delete)
    hist_delete["--cmd"] = V(hist_delete)
    hist_delete["--node"] = V(hist_delete, extra=_nodes)
    hist_delete["--mode"] = C(["exec", "config"], hist_delete)
    _bl(hist_delete, "--json")

    hist_clear = _loop([("--yes", "-y")])
    hist_clear["--node"] = V(hist_clear, extra=_nodes)
    hist_clear["--os"] = V(hist_clear, extra=lambda w=None: list(_os_choices))
    _bl(hist_clear, "--all", "--yes", "-y", "--json")

    history_dict = {
        "--help": None,
        "-h": None,
        "list": hist_list,
        "search": hist_search,
        "delete": hist_delete,
        "clear": hist_clear,
    }
    root_dict["history"] = history_dict

    snip_list = _loop([("--query", "-q")])
    snip_list["--os"] = V(snip_list, extra=lambda w=None: list(_os_choices))
    snip_list["--proto"] = V(snip_list)
    snip_list["--folder"] = V(snip_list, extra=_folders)
    _vl(snip_list, "--query", "-q")
    _bl(snip_list, "--json")

    snip_add = _loop()
    _vl(snip_add, "--title", "--cmd", "--id", "--desc", "--proto")
    snip_add["--os"] = V(snip_add, extra=lambda w=None: list(_os_choices))
    snip_add["--folder"] = V(snip_add, extra=_folders)
    _bl(snip_add, "--pin", "--json")

    snip_delete = _loop()
    _bl(snip_delete, "--json")
    snip_delete["*"] = snip_delete

    snippet_dict = {
        "--help": None,
        "-h": None,
        "list": snip_list,
        "add": snip_add,
        "delete": snip_delete,
    }
    root_dict["snippet"] = snippet_dict

    root_dict["--config-dir"] = D("--config-dir", root_dict, folderonly=True)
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
    if not isinstance(words, (list, tuple)) or not words or tree is None:
        return []

    current = tree
    for word in words[:-1]:
        if (
            not isinstance(current, dict)
            or not isinstance(word, str)
            or word in _TREE_META_KEYS
            or (word.startswith("__") and word in current)
        ):
            return []
        if word in current and not word.startswith("__") and word != "*":
            current = current[word]
        elif word.startswith("--") and "=" in word:
            opt_name, opt_val = word.split("=", 1)
            if opt_name in current and not opt_name.startswith("__") and opt_name != "*":
                val_node = current[opt_name]
                if not _is_value_taking_node(current, val_node):
                    return []
                if isinstance(val_node, dict):
                    if opt_val in val_node and not opt_val.startswith("__") and opt_val != "*":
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
            k for k in current
            if isinstance(k, str)
            and not k.startswith(("__", "*"))
            and not (current is tree and k in ("mv", "cp", "ls"))
            and not (len(k) == 2 and k[0] == "-" and k[1] != "-")
        ]
        if current.get("__exclude_used__"):
            used = {w for w in words[:-1] if isinstance(w, str)} | {
                w.split("=", 1)[0]
                for w in words[:-1]
                if isinstance(w, str) and w.startswith("--") and "=" in w
            }
            for group in current.get("__alias_groups__", ()) or ():
                if isinstance(group, (list, tuple, set, frozenset)):
                    gset = {g for g in group if isinstance(g, str)}
                    if used & gset:
                        used.update(gset)
            results = [r for r in results if r not in used]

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
