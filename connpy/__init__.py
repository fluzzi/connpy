#!/usr/bin/env python3
'''
<p align="center">
  <img src="https://nginx.gederico.dynu.net/images/CONNPY-resized.png" alt="App Logo">
</p>


# Connpy (v6.5.0b10)
[![](https://img.shields.io/pypi/v/connpy.svg?style=flat-square)](https://pypi.org/pypi/connpy/)
[![](https://img.shields.io/pypi/pyversions/connpy.svg?style=flat-square)](https://pypi.org/pypi/connpy/)
[![](https://img.shields.io/pypi/dm/connpy.svg?style=flat-square&cacheSeconds=86400)](https://pypi.org/pypi/connpy/)
[![](https://img.shields.io/badge/platform-linux%20%7C%20macos%20%7C%20docker-blue?style=flat-square)](https://github.com/fluzzi/connpy)
[![](https://img.shields.io/badge/backend-gRPC-blue?style=flat-square)](https://github.com/fluzzi/connpy)
[![](https://img.shields.io/badge/AI%20Core-LiteLLM-green?style=flat-square)](https://github.com/fluzzi/connpy)
[![](https://img.shields.io/badge/MCP-compatible-orange?style=flat-square)](https://modelcontextprotocol.io)
[![](https://img.shields.io/pypi/l/connpy.svg?style=flat-square)](https://github.com/fluzzi/connpy/blob/main/LICENSE)

**Connpy** is a powerful Connection Manager and Network Automation Platform for Linux, Mac, and Docker. It provides a unified interface for **SSH, SFTP, Mosh, Telnet, kubectl, Docker pods, and AWS SSM**.

The v6 release introduces a comprehensive **AI Copilot** and **AI Playbook Engine**, transforming your terminal into an interactive network assistant that understands your device outputs, configures parameters safely, and runs simulations.


---

## 1. 🤖 AI System

### 1a. Terminal Copilot (Ctrl+Space)
Invoke the context-aware AI Copilot directly inside any active terminal session by pressing **`Ctrl + Space`**. 
* **Context Modes**: Cycles through `LINES` (sends raw scroll buffer), `SINGLE` (captures exactly one command + output block), and `RANGE` (logical group of recent commands) using **`Ctrl+Up/Down`**.
* **Slash Commands (`/`)**: Control the AI persona, safety settings, and mission mode:
  * `/mission [objective]`: Start an autonomous multi-step investigation mission with human approval.
  * `/cancel`: Abort active mission.
  * `/architect` / `/engineer`: Swaps the agent between high-level strategist and technical executor.
  * `/trust` / `/untrust`: Configures auto-run behavior for suggested non-destructive commands.
  * `/os [system]`: Manually overrides target OS parsing rules (e.g. `/os cisco_ios`).
  * `/prompt [regex]`: Overrides command prompt detection bounds.
  * `/clear`: Clear context history.

### 1b. AI Chat (conn ai)
Start a standalone persistent session with the AI Copilot. Manage sessions using `--list`, `--resume`, `--session <id>` (to restore a specific history), `--delete <id>`, or send a quick single-shot question directly from the terminal prompt:
```bash
conn ai "how do i check bgp summary on cisco?"
```

### 1c. MCP Integration (Client & Server)
Connect to external data sources and tools dynamically, or expose `connpy` as a native MCP server for external agents (Claude Desktop, Cursor, IDEs):
```bash
# MCP Client: Manage connected MCP servers
conn ai --mcp                        # Interactive configuration wizard
conn ai --mcp list                   # List configured MCP servers
conn ai --mcp add <name> <url> [os]  # Add a remote SSE MCP server

# MCP Server: Serve connpy inventory, diagnostic tools, and playbooks
conn ai --mcp serve                                                      # Default safe mode (stdio, readonly inventory & devices)
conn ai --mcp serve --sse --host 127.0.0.1 --port 8080                   # Remote SSE mode
conn ai --mcp serve --http --host 127.0.0.1 --port 8080                  # Remote Streamable HTTP mode (/mcp)
conn ai --mcp serve --device-mode configure --inventory-mode approval    # Explicit 2-axis policy (approval workflow for CRUD)
conn ai --mcp serve --audit-log stderr --audit-fail-closed               # K8s JSONL audit logging to stderr
```
* **2-Axis Startup-Frozen Policy Engine & Command Classifier**: Separates **device execution** (`--device-mode readonly|configure|full`, `--allow-destructive`, `--max-target-nodes`, `--allow-folder-targets`, `--allow-wildcards`, `--block-jumphosts` / `--allow-jumphost-targets`) from **inventory mutations** (`--inventory-mode readonly|approval|readwrite`, `--allow-inventory-delete`, `--backup-dir`, `--backup-keep`, `--allow-os-retag`), configurable via CLI flags or `CONNPY_MCP_*` environment variables. Includes an OS-aware deterministic command classifier (`6wind`, `cisco`, `junos`, `arista`, `linux`), safe pipe allowlisting, and `explain_policy` dry-run introspection (legacy `--trust` / `CONNPY_MCP_TRUST` is deprecated).
* **Structured Output Cache, Redaction & Tools**: Bounded head+tail inline truncation backed by an ephemeral POSIX-hardened `OutputCache` (`mcp.output.*` config) and automatic secret redaction across responses. Includes `search_nodes`, `validate_playbook`, `query_output`, `diff_outputs`, `clone_node`, `reload_inventory`, and `explain_policy`.
* **Kubernetes-Safe Auto-Reload & Audit Logging**: Lock-free fingerprinting and Copy-on-Write inventory reload supporting atomic ConfigMap `..data` symlink swaps, per-host execution locking, and secret-redacted JSONL audit logging (`--audit-log stderr|<path>`).
* **Offline Proposal Store & CLI Approval Workflow**: In `--inventory-mode approval`, MCP CRUD calls stage HMAC-SHA256-signed proposals (`--proposal-dir`, `--proposal-key-file`, `--proposal-ttl`, `--max-pending-proposals`) instead of modifying `config.yaml`. Agents can only inspect proposals (`list_proposals`, `get_proposal`); operators review and commit them out-of-band with WYSIWYS masked diffs and mandatory backups (`-y`/`--yes` is blocked when `CONNPY_MCP_SERVER_ACTIVE=1`):
  ```bash
  conn ai --mcp proposals list [--status pending] [--json]
  conn ai --mcp proposals show <proposal_id> [--json]
  conn ai --mcp proposals approve <proposal_id> [--reason "..."] [-y] [--json]
  conn ai --mcp proposals reject <proposal_id> [--reason "..."] [--json]
  ```

### 1d. Local Interactive Shell (conn shell)
Launch a local interactive shell with AI Copilot support enabled directly on your host machine:
```bash
conn shell                     # Start local shell (default: $SHELL or /bin/bash)
conn shell -c /bin/zsh         # Override shell executable
conn shell --capture session.log # Log session output to file
```
* **Nested Sessions & Passthrough**: Supports running nested `conn` / `connpy` connections inside `conn shell`. Automatically detects foreground `conn` processes and forwards `Ctrl+Space` down to the active device connection instead of triggering the local Copilot.
* **Shell Configuration**: Configure default shell command, prompt regex, or OS type via `conn config`:
```bash
conn config --shell-command /bin/zsh
conn config --shell-prompt "\$\s*$"
conn config --shell-os ubuntu
```


---

## 2. ⚙️ Automation & Playbooks

### 2a. Quick Run (conn run)
Run commands in parallel directly on target nodes or folder structures:
```bash
conn run router1 "show interface"
```

### 2b. YAML Playbook Engine
Execute complex structured automation playbooks defined in YAML configuration files. Supports multi-task execution, variables (using global, per-node, or regex matching definitions), timeouts, and variable parallel execution bounds.

```yaml
# example_playbook.yaml
- name: Verify Network Operations
  hosts: "@office"
  parallel: true
  tasks:
    - name: Get interface brief
      run: "show ip interface brief"
    - name: Check OSPF state
      run: "show ip ospf neighbor"
      test: "FULL"
```
Execute using the playbooks runner:
```bash
conn run example_playbook.yaml
```

### 2c. AI-Assisted Automation
Leverage AI to generate playbook templates (`--generate-ai`), simulate command changes before execution (`--preflight-ai`), or analyze consolidated execution logs post-run (`--analyze`). Use `--test "expected text1" "expected text2"` to specify assert-style output validations.
* *To generate an empty template:* `conn run --generate`

### 2d. Machine-Readable JSON Output & Secret Redaction
Run commands, playbooks, or inventory queries with `--json` to emit clean structured JSON envelopes to `stdout` (redirecting console logs to `stderr`) with automatic secret redaction enabled by default (opt-out locally via `--no-redact`):
```bash
conn run router1 "show ip int brief" --json
conn run example_playbook.yaml --json --no-redact
conn list nodes --json
conn list folders --json
conn list profiles --json
```


---

## 3. 📂 Inventory Management

### 3a. Nodes
Manage connections using standard commands: add (`conn --add node1`), edit (`conn --mod node1`), delete (`conn --del node1`), show configuration (`conn --show node1`), or connect (`conn node1`).

### 3b. Profiles
Define credentials and templates globally and reference them inside node fields using the `@profile_name` placeholder. Manage profiles interactively or via commands:
```bash
conn profile -a profile_name
# Or equivalently:
conn -a profile profile_name
```
During the interactive `conn --add` prompt, you can input `@profile_name` in the **username** or **password** fields to reference it.

### 3c. Folders, Move, Copy, List
Organize nodes into logical folder hierarchies (`@office`, `@datacenter@office`). Move items (`conn move [src] [dst]`), copy (`conn copy [src] [dst]`), or list items with custom filters and formatting:
```bash
conn list nodes --filter ".*-prod" --format "{name} ({host}) runs {protocol}"
```

### 3d. Bulk, Export, Import
Bulk import connections from formatted text files (`conn bulk -f nodes.txt`), or export/import connection folders using YAML configurations (`conn export @folder > backup.yaml` / `conn import backup.yaml`).

### 3e. Tags System
Customize connection settings dynamically using tags. Configure per-node settings like custom OS types (`os`), prompt regex rules (`prompt`), and page length triggers (`screen_length_command`).
```yaml
# Custom tags dictionary (YANG / VSR context)
tags: { "os": "cisco_ios", "prompt": ".*#", "screen_length_command": "terminal length 0" }
```

### 3f. Credential Fallback Chain, `compose:` & Auth Budgets
Configure automatic backup credentials (`fallback`) on nodes or `@profile` templates so both interactive (`conn <node>`) and unattended (`conn run` / MCP) sessions switch seamlessly when primary TACACS+/AAA authentication fails (opt-out via `tags.allow_fallback: false`).
* **Fallback Formats**: Accepts `@profile`, explicit JSON list/dict entries (`[{"user": "backup", "password": "..."}]`), or `compose:` expressions. Nodes referencing multiple profiles inherit `fallback` with priority from `user`/`password` `@profile` references.
* **Password Composition (`compose:`)**: Concatenate secrets and literals explicitly using `compose:@prof1+@prof2+"suffix"` (use `@@` to escape leading literal `@`).
* **Anti-Lockout Guardrails (`conn config`)**: Enforce strict attempt bounds via `--max-auth-prompts`, `--max-total-auth-attempts`, `--max-hop-host-attempts`, `--max-global-user-attempts`, and `--disable-fallback-on-insecure-hostkey`.


---

## 4. 🔌 Protocols & Connection Features

### 4a. SSH / SFTP / Mosh / Telnet / kubectl / Docker / AWS SSM
Connect to various architectures using native protocols:
* **SSH / Telnet**: Standard CLI protocols.
* **Mosh**: Mobile Shell with roaming and local echo support.
* **SFTP**: Transfer files securely (`conn --sftp node`).
* **Docker**: Connect directly to local container names (host set to container name/ID).
* **Kubernetes (kubectl)**: Connect to pods (namespace customizable via options).
* **AWS SSM**: Connect to EC2 instances using Instance IDs as hosts.

### 4b. Jumphosts
Support for single or chained intermediate gateway nodes (SSH, Mosh, SSM, kubectl, or docker jumphosts) to tunnel traffic safely into target environments.

### 4c. Debug Mode, Keepalive, Logging
Track connection steps (`conn --debug node`), set idle keepalive intervals (`conn config --keepalive <seconds>`), or define dynamic output log files using variables like `${unique}`, `${host}`, `${port}`, `${user}`, `${protocol}`, or `${date 'format'}`.

### 4d. Adaptive Multi-Hop Timeouts
Differentiate `--connect-timeout` and `--auth-timeout` stages (`conn run` / `conn config`), automatically computing topological per-hop latency budgets for chained `SSM` and `Jumphost` tunnels with bounded progress extensions on slow handshakes.


---

## 5. 🖥️ Remote Capture (conn capture - Core Plugin)
Perform remote packet capture (`tcpdump`) on hosts over secure SSH or Mosh reverse tunnels and stream packets live into your local Wireshark GUI:
```bash
conn capture router1 eth0 -w -f "port 80"
```
* **Requirements**: Local installation of Wireshark or `tshark` is required for live piping (`-w`).
* **Advanced flags**: Specify network namespaces (`--ns <name>`), custom filters (`-f <filter>`), or configure the Wireshark local path (`--set-wireshark-path`).


---

## 6. 🛡️ Context Filtering
Prevent accidental command execution in production by setting active regex contexts. This hides non-matching inventory items and restricts execution scope:
```bash
conn context production -a --regex ".*-prod"
conn context production --set
```
* **Manage Contexts**: List defined filters (`conn context --ls`), show context details (`conn context production -s`), or delete contexts (`conn context production -r`).


---

## 7. 🔌 Plugin System
Extend `connpy` features and hook into core execution events (pre/post hooks) by writing Python scripts. Add, update, delete, or list plugins locally, or execute them on remote instances:
```bash
conn plugin --add my_plugin script.py
conn plugin --update my_plugin script.py
conn plugin --remote --sync
```


---

## 8. ⚙️ gRPC Client-Server Architecture

### 8a. Server (start/stop/restart/debug)
Execute tasks on a centralized remote host. Start gRPC server (`conn api -s 50051`), stop (`conn api -x`), restart (`conn api -r`), or debug in the foreground (`conn api -d`).

### 8b. Client Config
Shift the local CLI to communicate with a remote server instance:
```bash
conn config --service-mode remote
conn config --remote localhost:50051
```

### 8c. User Management & API Tokens
Manage server-side user credentials and Personal Access Tokens (PAT) for automated setups:
```bash
conn user --add username
conn user --list
conn user --regen-password username

# Personal Access Tokens (PAT) for non-interactive API access
conn user --create-token "CI/CD Token" --expires-in 30
conn user --list-tokens
conn user --revoke-token <token_id>
```
Use `--path` to specify custom configuration folders in server Mode B. Pass API tokens via `CONNPY_TOKEN` environment variable.

### 8d. SSO / OIDC
Configure identity providers (e.g. Authelia, Keycloak) for SSO gRPC authentication using the interactive wizard:
```bash
conn sso --add provider_name
```

### 8e. Login / Logout
Authenticate client sessions (`conn login [username]`), check connection status (`conn login --status`), or close sessions (`conn logout`).


---

## 9. ⚡ Installation & Configuration

### 9a. pip install
```bash
pip install connpy
```

### 9b. Shell Completion + FZF
Install autocompletions and fuzzy-search wrappers into your shell profile:
```bash
eval "$(conn config --completion bash)"
eval "$(conn config --fzf-wrapper bash)"
```

### 9c. conn config options
View configuration details (`conn config`) or customize variables like case sensitivity (`--allow-uppercase`), FZF list picker (`--fzf true`), configurations directory (`--configfolder`), or persistent AI API keys and models (`--engineer-model`).

### 9d. Theming
Customize CLI panel styles and colors by pointing to built-in presets or external YAML styles:
```bash
conn config --theme /path/to/theme.yaml
```


---

## 10. 🔒 Privacy, Security & Synchronization (conn sync)
Encrypts inventory and profiles locally via RSA/OAEP. Backup and sync configurations to Google Drive manually (`conn sync --once`, `--list`, `--restore`) or schedule auto-sync. Segregate restores (`--nodes` / `--config`) or sync remote nodes with `--sync-remote`.


---

## 11. 🐍 Python API
Embed connection and automation routines programmatically in Python:

```python
import connpy

# 1. Direct single node interaction
router = connpy.node("router1", "1.1.1.1", user="admin")
router.run(["show ip int brief"])
print(router.output)

# 2. Parallel nodes execution with variables
config = connpy.configfile()
nodes_info = config.getitem("@office", ["router1", "router2"])
routers = connpy.nodes(nodes_info, config=config)
variables = {
    "router1@office": {"id": "1"},
    "__global__": {"mask": "255.255.255.0"}
}
routers.run(["interface lo{id}", "ip address 10.0.0.{id} {mask}"], variables)

# 3. AI Copilot prompts
myai = connpy.ai(connpy.configfile())
response = myai.ask("Show BGP status.")
print(response)
```
*Supports additional programmatic features like `node.test()`, `node.interact()`, `configfile.encrypt()`, `connapp` embeds, and `ClassHook` / `MethodHook` plugin hooks.*


---

## 12. 🐳 Docker Deployment
Run `connpy` containerized and silent:
```bash
docker compose run --rm connpy-app [command]
```
Add `alias conn='docker compose run --rm connpy-app'` to your shell for a transparent container experience.


---

## 13. 📜 License
[PolyForm Noncommercial 1.0.0](LICENSE)
'''
from .core import node,nodes
from .configfile import configfile
from .connapp import connapp
from .api import *
from .plugins import Plugins
from ._version import __version__
from . import printer

def __getattr__(name: str):
    if name == "ai":
        from .ai import ai
        globals()["ai"] = ai
        return ai
    raise AttributeError(f"module '{__name__}' has no attribute '{name}'")

__all__ = ["node", "nodes", "configfile", "connapp", "Plugins", "printer"]
__author__ = "Federico Luzzi"
__pdoc__ = {
    'core': False,
    'completion': False,
    'api': False,
    'plugins': False,
    'core_plugins': False,
    'hooks': False,
    'connapp.start': False,
    'ai.deferred_class_hooks': False,
    'configfile.deferred_class_hooks': False,
    'node.deferred_class_hooks': False,
    'nodes.deferred_class_hooks': False,
    'connapp': False,
    'connapp.encrypt': True,
    'printer': False,
    'tests': False
}

