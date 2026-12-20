import datetime

_UTC = datetime.timezone.utc  # noqa: UP017


def get_help(type, parsers=None):
    if type == "export":
        return r"Export /path/to/file.yml \[@subfolder1]\[@folder1] \[@subfolderN]\[@folderN]"
    if type == "import":
        return "Import /path/to/file.yml"
    if type == "config-dir":
        return "Use an isolated configuration directory (containing config.yaml and keybag.json)"
    if type == "strip-secrets":
        return "Strip source node-bound secrets instead of copying encrypted secrets to the cloned node"
    if type == "security":
        return (
            "Manage enc:v2 vault encryption, crash-journaled v1->v2 migration (--config-dir and --server supported), "
            "restore recovery ('restore-recover --resume | --rollback | --abandon --yes'), "
            "slot enrollment (keyring, k8s), recovery keys, lockless read-only 'status', and read-only 'verify'. "
            "Use '--server' (with local access) to manage <server_root>/server.keybag.json independently of personal keybag.json. "
            "If a corrupt .restore.journal.json blocks operations, verify vault health with 'connpy security verify', "
            "then run 'connpy security restore-recover --abandon --yes'. "
            "Note: once migrated to enc:v2, legacy v1 CLI/gRPC clients cannot decrypt enc:v2 secrets and must be upgraded."
        )
    if type == "server":
        return (
            "Manage dedicated server configuration (<server_root>/server.yaml, server.keybag.json, shared_plugins/). "
            "Subcommands: 'show', 'init-vault [--enroll-keyring]', 'migrate [--include-shared-ai] [--include-shared-plugins] [--resume | --rollback] [--yes]', "
            "'restore-recover [--resume | --rollback]', 'bind-sso <user> --provider <p> --sub <sub> [--iss <iss>]', and "
            "'rename-legacy-user <old_name> <new_name>' (strictly quarantined legacy reserved usernames only; active healthy accounts are rejected). "
            "Daemon flags: '--server-instance', '--require-auth', '--allow-remote-admin-backup', '--grpc-max-workers', '--sftp-max-file-bytes', '--tls-{cert,key,client-ca-cert,require-client-cert}', "
            "and shared AI flags ('--engineer-*', '--architect-*', '--trusted-commands', '--mcp-{add,remove}', '--clear-ai'). "
            "SSO TOFU Security: automatic TOFU binding requires boolean email_verified is True and exact issuer match; "
            "IdPs omitting email_verified or emitting string 'true' (e.g., Azure AD / Cognito) are rejected fail-closed and require "
            "'connpy server bind-sso <username> --provider <p> --sub <sub> [--iss <iss>]'. Multi-tenant IdPs using allow_legacy_tofu_binding should restrict allowed_domains. "
            "Server DR Notes: server-admin bundles omit __pycache__/ and *.pyc/*.pyo within a 4 MiB tar cap. If a Pod/daemon holds RWO .server.serve.lock "
            "across a restore CrashLoop, scale replicas to 0 (e.g. Kubernetes replicas: 0) before running 'connpy server restore-recover --resume | --rollback'. "
            "Local server-side only."
        )
    if type == "user":
        return (
            "Manage server user accounts and explicit RBAC roles in users/registry.yaml (local server-side only). "
            "Supports '--add <user> [--admin] [--path <dir>]', '--set-role <user> <user|admin>', '--del <user>', '--list', '--show <user>', and '--regen-password <user>'."
        )
    if type == "plugin":
        return (
            "Manage local, remote ('--remote'), or shared multi-user server plugins ('--shared', stored in <server_root>/shared_plugins/)."
        )
    if type == "sync":
        return (
            "Multi-instance Zero-Knowledge Google Drive synchronization (--scope local | remote-user | server-admin), paginated listing, and 5-file CAS restore. "
            "Host-local settings: 'connpy config --sync-instance <name>' & '--sync-retention <1-500>' (default 20; generic hostnames stay unpinned). "
            "Retention & Prune: upload-before-prune within exact v2 scope/instance buckets and 'connpy sync --prune [--dry-run]' (legacy v1 backups are preserved/never pruned). "
            "Restore & Transfer: '--full' restores all enc:v2 sections plus local host tools after preview (omit via '--restore --config --nodes --ai --mcp'); "
            "'--include-host-tools' restores wireshark_path/command_center_path/shell locally; '--ai'/'--mcp' enc:v2 only "
            "(remote-user defaults AI/MCP off unless explicit or '--full', and strips host tools & stdio mcp_servers); '--from-user'/'--from-host', '--remote-to-local'/'--local-to-remote' "
            "('--replace', '--merge', '--profile-collision {fail,keep-local,take-remote}', '--adopt-vault'). "
            "Argon2id KDF Ceilings: incoming backups default to 512 MiB / t=10 / p=8; '--allow-high-kdf-cost' raises the override ceiling to 2 GiB / t=30 / p=16 (hard OOM cap). "
            "gRPC Size Remedy: inventories/bundles exceeding the 3 MiB..4 MiB gRPC ceiling should be split across folders or backed up via Drive remote-user scope."
        )
    if type == "sftp":
        return (
            "Scriptable non-interactive SFTP operations (ls, stat, get, put, find, mkdir, rm, mv) "
            "executing identically across local SSH pools and remote TLS gRPC channels with 64 KiB streaming, "
            "atomic downloads/uploads, '--json' UTF-8 stdout purity, and deterministic exit codes "
            "(0=ok, 2=invalid arg, 3=not found, 4=denied, 5=exists, 6=precondition, 7=resource limit, "
            "8=timeout, 9=transport error, 130=cancelled). Interactive OpenSSH PTY SFTP remains preserved via 'connpy -t / --sftp <node>'."
        )
    if type == "history":
        return (
            "Inspect, search, delete, or clear recorded command completion history "
            "('list', 'search <query>', 'delete', 'clear') across local SQLite or remote gRPC. "
            "Supports '--json' UTF-8 stdout purity. Note: pre-existing nodes named 'history' remain accessible via 'connpy node history'."
        )
    if type == "snippet":
        return (
            "Manage reusable command snippets ('list', 'add', 'delete') surfaced in the fixed bottom HUD bar and Ctrl+/ completion popup. "
            "Supports '--json' UTF-8 stdout purity. Note: pre-existing nodes named 'snippet' remain accessible via 'connpy node snippet'."
        )
    if type == "node":
        return "node\\[@subfolder]\\[@folder]\nConnect to specific node or show all matching nodes\n\\[@subfolder]\\[@folder]\nShow all available connections globally or in specified path"
    if type == "usage":
        commands = []
        for subcommand, subparser in parsers.choices.items():
            if subparser.description != None:
                commands.append(subcommand)
        commands = ",".join(commands)
        usage_help = f"connpy [-h] [--add | --del | --mod | --show | --debug] [node|folder] [--sftp]\n       connpy {{{commands}}} ..."
        return usage_help
    return get_instructions(type)

def get_instructions(type="add"):
    if type == "add":
        return """
Welcome to Connpy node Addition Wizard!

Here are some important instructions and tips for configuring your new node:

1. **Profiles**:
   - You can use the configured settings in a profile using `@profilename`.

2. **Available Protocols and Apps**:
   - ssh
   - mosh (requires remote mosh-server and UDP ports 60000-61000 open; supports SSH backend fallback for jumphosts, capture, and --sftp)
   - telnet
   - kubectl (`kubectl exec`)
   - docker (`docker exec`)
   - ssm (`aws ssm start-session`)

3. **Optional Values**:
   - You can leave any value empty except for the hostname/IP.

4. **Passwords**:
   - You can pass one or more passwords using comma-separated `@profiles`.

5. **Logging**:
   - You can use the following variables in the logging file name:
     - `${id}`
     - `${unique}`
     - `${host}`
     - `${port}`
     - `${user}`
     - `${protocol}`

6. **Well-Known Tags**:
   - `os`: Identified by AI to generate commands based on the operating system.
   - `screen_length_command`: Used by automation to avoid pagination on different devices (e.g., `terminal length 0` for Cisco devices).
   - `prompt`: Replaces default app prompt to identify the end of output or where the user can start inputting commands.
   - `kube_command`: Replaces the default command (`/bin/bash`) for `kubectl exec`.
   - `docker_command`: Replaces the default command for `docker exec`.
   - `region`: AWS Region used for `aws ssm start-session`.
   - `profile`: AWS Profile used for `aws ssm start-session`.
   - `ssh_options`: Additional SSH options injected when an SSM node is used as a jumphost (e.g., `-i ~/.ssh/key.pem`).
   - `nc_command`: Replaces the default `nc` command used when bridging connections through Docker or Kubernetes (e.g., `ip netns exec global-vrf nc`).
   - `mosh_udp_port`: Server-side UDP port or range (`PORT` or `PORT1:PORT2`) passed as `-p` to `mosh`.
   - `mosh_server`: Path to the `mosh-server` binary on the remote host (`--server`).
   - `mosh_ssh_options`: Additional SSH options injected into `mosh --ssh="ssh ..."` and reused when connecting via `--sftp`, as a jumphost, for remote capture, or running batch commands (`run`/`test`).
"""
    if type == "bashcompletion":
        return r'''
# Bash completion for connpy
# Run: eval "$(connpy config --completion bash)"
# Or add it to your .bashrc

_connpy_autocomplete()
{
  local cur last_word home_dir strings word_count line
  cur="${COMP_WORDS[$COMP_CWORD]}"
  home_dir=~
  if [ "$home_dir" != "/" ]; then
    home_dir="${home_dir%/}"
  fi
  if [[ "$cur" == "~" || "$cur" == "~/"* ]]; then
    last_word="${home_dir}${cur#\~}"
  else
    last_word="$cur"
  fi

  word_count=$((COMP_CWORD + 1))
  strings=$(python3 -m connpy.completion bash "$word_count" "${COMP_WORDS[@]:0:$word_count}")
  COMPREPLY=()
  if [ -z "$strings" ]; then
    return 0
  fi

  local IFS=$'\t\n'
  while IFS= read -r line; do
    COMPREPLY+=("$line")
  done < <(compgen -W "$strings" -- "$last_word")

  if [ "$last_word" != "$cur" ] && [ "${#COMPREPLY[@]}" -gt 0 ]; then
    local i
    for i in "${!COMPREPLY[@]}"; do
      if [[ "${COMPREPLY[$i]}" == "$home_dir/"* || "${COMPREPLY[$i]}" == "$home_dir" || "${COMPREPLY[$i]}" == "$home_dir " ]]; then
        COMPREPLY[$i]="~${COMPREPLY[$i]#"$home_dir"}"
      fi
    done
  fi
}
complete -o nospace -o nosort -F _connpy_autocomplete conn
complete -o nospace -o nosort -F _connpy_autocomplete connpy
'''
    if type == "zshcompletion":
        return r'''
# Zsh completion for connpy
# Run: eval "$(connpy config --completion zsh)"
# Or add it to your .zshrc
# Make sure compinit is loaded

autoload -U compinit && compinit
_connpy_autocomplete()
{
    local cur_idx cur last_word home_dir raw_output string
    local -a comp_words strings
    cur_idx=${CURRENT:-${#words}}
    (( cur_idx < 1 )) && return 0
    comp_words=( "${(@)words[1,cur_idx]}" )
    cur="${comp_words[-1]}"
    home_dir=~
    if [[ "$home_dir" != "/" ]]; then
        home_dir="${home_dir%/}"
    fi
    if [[ "$cur" == "~" || "$cur" == "~/"* ]]; then
        last_word="${home_dir}${cur#\~}"
    else
        last_word="$cur"
    fi

    raw_output=$(python3 -m connpy.completion zsh "${#comp_words}" "${(@)comp_words}")
    if [[ -z "$raw_output" ]]; then
        return 0
    fi

    strings=( "${(@ps:\t:)raw_output}" )
    for string in "${strings[@]}"; do
        if [[ "$last_word" != "$cur" ]]; then
            if [[ "$string" == "$home_dir/"* || "$string" == "$home_dir" ]]; then
                string="~${string#"$home_dir"}"
            fi
        fi
        if [[ "$string" == */ ]]; then
            compadd -Q -S '' -- "$string"
        else
            compadd -Q -S ' ' -- "$string"
        fi
    done
}
compdef _connpy_autocomplete conn
compdef _connpy_autocomplete connpy
'''
    if type == "fzf_wrapper_bash":
        return '''\n#Here starts bash 0ms fzf wrapper for connpy
unalias connpy conn c 2>/dev/null || true
function connpy {
    if [ $# -eq 0 ]; then
        local selected
        local configdir=$(cat ~/.config/conn/.folder 2>/dev/null || echo ~/.config/conn)
        if [ -s "$configdir/.fzf_nodes_cache.txt" ]; then
            selected=$(cat "$configdir/.fzf_nodes_cache.txt" | fzf-tmux -i -d 25%)
        else
            command connpy
            return
        fi
        if [ -n "$selected" ]; then
            command connpy "$selected"
        fi
    else
        command connpy "$@"
    fi
}
function conn {
    connpy "$@"
}
function c {
    connpy "$@"
}
#Here ends bash 0ms fzf wrapper for connpy
'''
    if type == "fzf_wrapper_zsh":
        return '''\n#Here starts zsh 0ms fzf wrapper for connpy
unalias connpy conn c 2>/dev/null || true
function connpy {
    if [ $# -eq 0 ]; then
        local selected
        local configdir=$(cat ~/.config/conn/.folder 2>/dev/null || echo ~/.config/conn)
        if [ -s "$configdir/.fzf_nodes_cache.txt" ]; then
            selected=$(cat "$configdir/.fzf_nodes_cache.txt" | fzf-tmux -i -d 25%)
        else
            command connpy
            return
        fi
        if [ -n "$selected" ]; then
            command connpy "$selected"
        fi
    else
        command connpy "$@"
    fi
}
function conn {
    connpy "$@"
}
function c {
    connpy "$@"
}
#Here ends zsh 0ms fzf wrapper for connpy
'''
    if type == "run":
        return "node[@subfolder][@folder] commmand to run\nRun the specific command on the node and print output\n/path/to/file.yaml\nUse a yaml file to run an automation script"
    if type == "generate":
        return r'''---
tasks:
- name: "Config"

  action: 'run' #Action can be test, run, or configure. Mandatory

  nodes: #List of nodes to work on. Mandatory
  - 'router1@office' #You can add specific nodes
  - '@aws'  #entire folders or subfolders
  - 'router.*@office' #or use regex to filter inside a folder

  commands: #List of commands to send, use {name} to pass variables
  - 'term len 0'
  - 'conf t'
  - 'interface {if}'
  - 'ip address 10.100.100.{id} 255.255.255.255'
  - '{commit}'
  - 'end'

  variables: #Variables to use on commands and expected. Optional
    __global__: #Global variables to use on all nodes, fallback if missing in the node.
      commit: ''
      if: 'loopback100'
    router1@office:
      id: 1
    router2@office:
      id: 2
      commit: 'commit'
    router3@office:
      id: 3
    vrouter1@aws:
      id: 4
    vrouterN@aws:
      id: 5
  
  output: /home/user/logs #Type of output, if null you only get Connection and test result. Choices are: null,stdout,/path/to/folder. Folder path works on 'run', 'configure', and 'test' actions.
  
  options:
    prompt: r'>$|#$|\$$|>.$|#.$|\$.$' #Optional prompt to check on your devices, default should work on most devices.
    parallel: 10 #Optional number of nodes to run commands on parallel. Default 10.
    timeout: 20 #Optional time to wait in seconds for prompt, expected or EOF. Default 20. 

- name: "TestConfig"
  action: 'test'
  nodes:
  - 'router1@office'
  - '@aws'
  commands:
  - 'ping 10.100.100.{id}'
  expected: '!' #Expected text to find when running test action. Mandatory for 'test'
  variables:
    router1@office:
      id: 1
    router2@office:
      id: 2
      commit: 'commit'
    router3@office:
      id: 3
    vrouter1@aws:
      id: 4
    vrouterN@aws:
      id: 5
  output: null
...'''
    return ""
