#!/usr/bin/env python3
r'''
<p align="center">
  <img src="https://nginx.gederico.dynu.net/images/CONNPY-resized.png" alt="App Logo">
</p>


# Connpy (v6.6.2b11)
[![](https://img.shields.io/pypi/v/connpy.svg?style=flat-square)](https://pypi.org/pypi/connpy/)
[![](https://img.shields.io/pypi/pyversions/connpy.svg?style=flat-square)](https://pypi.org/pypi/connpy/)
[![](https://img.shields.io/pypi/dm/connpy.svg?style=flat-square&cacheSeconds=86400)](https://pypi.org/pypi/connpy/)
[![](https://img.shields.io/badge/platform-linux%20%7C%20macos%20%7C%20docker-blue?style=flat-square)](https://github.com/fluzzi/connpy)
[![](https://img.shields.io/badge/backend-gRPC-blue?style=flat-square)](https://github.com/fluzzi/connpy)
[![](https://img.shields.io/badge/AI%20Core-LiteLLM-green?style=flat-square)](https://github.com/fluzzi/connpy)
[![](https://img.shields.io/badge/MCP-compatible-orange?style=flat-square)](https://modelcontextprotocol.io)
[![](https://img.shields.io/pypi/l/connpy.svg?style=flat-square)](https://github.com/fluzzi/connpy/blob/main/LICENSE)

**Connpy** is a multi-protocol connection manager and network automation platform for Linux, macOS, and Docker. It provides a unified interface for **SSH, SFTP, Mosh, Telnet, kubectl, Docker pods, and AWS SSM**, paired with a **Zero-Knowledge `enc:v2` Vault**, a **Hardened Direct-TLS Multi-User gRPC Server (port `8048`)**, **Multi-Scope Google Drive Sync**, an **AI Copilot & Playbook Engine**, and a **Native 2-Axis Policy-Governed MCP Server**.

### Quick Diagnostics (`conn status`)
Run `conn status` at any time for a fast, lockless, strictly read-only diagnostic summary across vault encryption (`enc:v2` keybag & session unlock cache), remote auth/TLS, Google Drive sync (`.sync.pending` & recovery journals), and MCP policy posture:
```bash
conn status
conn status --check        # Actively verify remote auth and TLS; exits non-zero on FAIL
conn status --json         # Emit single-line UTF-8 JSON diagnostic report
```


---

## 1. 🤖 AI System & MCP Integration

### 1a. Terminal Copilot (Ctrl+Space)
Invoke the context-aware AI Copilot directly inside any active terminal session by pressing **`Ctrl + Space`**.
* **Context Modes**: Cycles through `LINES` (sends raw scroll buffer), `SINGLE` (captures one command + output block), and `RANGE` (logical group of recent commands) using **`Ctrl+Up/Down`**.
* **Slash Commands (`/`)**: Control AI persona, safety settings, and autonomous mission mode:
  * `/mission [objective]`: Start an autonomous multi-step investigation mission with human approval.
  * `/cancel`: Abort active mission.
  * `/architect` / `/engineer`: Swap between high-level strategist and technical executor.
  * `/trust` / `/untrust`: Configure auto-run behavior for suggested non-destructive commands.
  * `/os [system]`: Manually override target OS parsing rules (e.g., `/os cisco_ios`).
  * `/prompt [regex]`: Override command prompt detection bounds.
  * `/clear`: Clear context history.

### 1b. AI Chat (`conn ai`)
Start a standalone persistent session with the AI Copilot. Manage sessions using `--list`, `--resume`, `--session <id>`, `--delete <id>`, or send a single-shot query directly from the terminal:
```bash
conn ai "how do i check bgp summary on cisco?"
conn ai --list --all
conn ai --resume
```

### 1c. MCP Integration (Client & Server)
Connect to external MCP servers dynamically or expose `connpy` as a native MCP server for AI agents (Claude Desktop, Cursor, IDEs):
```bash
# MCP Client: Manage connected MCP servers
conn ai --mcp
conn ai --mcp list
conn ai --mcp add netbox https://netbox.example.com/mcp
conn ai --mcp enable netbox
conn ai --mcp disable netbox
conn ai --mcp remove netbox

# MCP Server: Serve connpy inventory, diagnostic tools, and playbooks
conn ai --mcp serve                                                      # Default safe mode (stdio, readonly inventory & devices)
conn ai --mcp serve --sse --host 127.0.0.1 --port 8000                   # SSE transport (/sse)
conn ai --mcp serve --http --host 127.0.0.1 --port 8000                  # Streamable HTTP transport (/mcp)
conn ai --mcp serve --streamable-http --host 127.0.0.1 --port 8000       # Explicit Streamable HTTP flag
conn ai --mcp serve --device-mode configure --inventory-mode approval    # Explicit 2-axis policy
conn ai --mcp serve --audit-log stderr --audit-fail-closed               # K8s JSONL audit logging to stderr

# Dry-Run Client Config & Policy Introspection
conn ai --mcp print-config --device-mode configure --inventory-mode approval
conn ai --mcp print-config --http --host 127.0.0.1 --port 8080
conn ai --mcp explain router1 "show ip bgp summary" --device-mode readonly --json
conn ai --mcp explain @prod "reload" --allow-folder-targets --os cisco
```
* **Client JIT Authentication Headers**: External `mcp_servers` definitions support provenance-aware JIT runtime authentication (`headers`, `bearer_token`/`token`, `api_key`) decrypted in RAM from `enc:v2` envelopes or expanded from `$ENV_VAR` references. Embedded URL userinfo credentials (`https://user:pass@...`) are rejected fail-closed under `enc:v2`.
* **2-Axis Startup-Frozen `PolicyEngine` & Command Classifier**:
  * **Axis B (Device Execution)**: `--device-mode readonly|configure|full`, `--allow-destructive`, `--max-target-nodes`, `--allow-folder-targets`, `--allow-wildcards` (also governs `tag:` selectors in MCP tools), `--block-jumphosts` / `--allow-jumphost-targets`, `--elicit-write-folders`, and `--elicit-timeout` (`1..86400`, default `3600`, `0` waits indefinitely). Includes an OS-aware deterministic command classifier (`6wind`, `cisco`/`iosxe`/`iosxr`/`nxos`, `junos`, `arista`/`eos`, `linux`) with NOS configuration-block and config-mode `show` awareness, safe pipe allowlisting, and `explain_policy` dry-run introspection (legacy `--trust` / `CONNPY_MCP_TRUST` is deprecated).
  * **Axis A (Inventory Mutations)**: `--inventory-mode readonly|approval|readwrite`, `--approval-mode cli-signed|hybrid`, `--allow-inventory-delete`, `--allow-os-retag`, `--backup-dir`, `--backup-keep`, `--proposal-dir`, `--proposal-key-file`, `--proposal-ttl`, and `--max-pending-proposals`.
* **Minimalist Markdown Elicitation with Dynamic Backtick Fencing**: Both Axis A (`--approval-mode hybrid` inventory proposals) and Axis B (`--elicit-write-folders` device execution) render human-in-the-loop prompts in sanitized minimalist Markdown using dynamic code-fence lengths (`max(3, max_backtick_run + 1)`) so device commands or diffs containing triple backticks cannot break out of fences.
* **Bounded Output Cache, Secret Redaction & Tools (`mcp.output.*`)**: `mcp.output.max_inline_chars`, `mcp.output.cache_ttl_seconds`, `mcp.output.max_file_bytes`, `mcp.output.max_total_cache_bytes`, `mcp.output.redact_secrets`, and `mcp.output.cache_dir` back `query_output` and `diff_outputs`. Exposes `search_nodes`, `validate_playbook`, `run_commands`, `test_commands`, `query_output`, `diff_outputs`, `clone_node`, `reload_inventory`, `explain_policy`, `list_proposals`, and `get_proposal`.
* **Kubernetes-Safe Auto-Reload & Audit Logging**: Lock-free fingerprinting and Copy-on-Write inventory reload supporting atomic ConfigMap `..data` symlink swaps, per-host execution locking, and secret-redacted JSONL audit logging (`--audit-log stderr|<path>`).
* **Offline Proposal Store & CLI Approval Workflow**: In `--inventory-mode approval`, MCP CRUD calls stage HMAC-SHA256-signed proposals instead of editing `config.yaml`. Agents can only inspect proposals; operators review and apply them out-of-band with WYSIWYS masked diffs and mandatory backups (`-y`/`--yes` is blocked when `CONNPY_MCP_SERVER_ACTIVE=1`):
  ```bash
  conn ai --mcp proposals list --status pending --json
  conn ai --mcp proposals show <proposal_id> --json
  conn ai --mcp proposals approve <proposal_id> --reason "Reviewed change" -y --json
  conn ai --mcp proposals reject <proposal_id> --reason "Rejected change" --json
  ```

### 1d. Local Interactive Shell (`conn shell`)
Launch a local interactive shell (with sub-50ms startup fast-path) and AI Copilot support directly on your host machine:
```bash
conn shell
conn shell -c /bin/zsh
conn shell --capture session.log
```
* **Nested Sessions & Passthrough**: Supports nested `conn` / `connpy` sessions inside `conn shell`, forwarding `Ctrl+Space` to the active foreground device connection.
* **Shell Configuration**: Configure default shell command, prompt regex, or OS hint via `conn config`:
  ```bash
  conn config --shell-command /bin/zsh
  conn config --shell-prompt "\$\s*$"
  conn config --shell-os ubuntu
  ```


---

## 2. ⚙️ Automation & Playbooks

### 2a. Quick Run, Dry-Run Resolution & Batch Confirmation (`conn run`)
Run commands across exact nodes, regex filters, `@folder` scopes, or `tag:` selectors, preview matched targets before execution with `--resolve`, and enforce TOCTOU-pinned batch confirmation with `--confirm-over N` (`-y`/`--yes` skips the interactive prompt):
```bash
conn run router1 "show interface"
conn run @office "show version" --resolve
conn run "tag:os=6wind" "show state" --resolve --json
conn run @prod "write memory" --confirm-over 5
conn run example_playbook.yaml --confirm-over 10 --yes
```

### 2b. YAML Playbook Engine
Execute structured multi-task playbooks defined under a root `tasks:` dictionary. Each task requires `name`, `action` (`run`, `test`, or `configure`), `nodes` (string or list of strings), `commands`, and `output` (`stdout`, `null`, or `/abs/path`), plus `expected` when `action` is `test`, and optional `variables` (`__global__` and per-node overrides) and `options` (`prompt`, `parallel`, `timeout`):
```yaml
# example_playbook.yaml
tasks:
  - name: "Verify Interfaces"
    action: "run"
    nodes:
      - "@office"
      - "router1@core"
    commands:
      - "show ip interface brief"
    output: "stdout"
    options:
      parallel: 10
      timeout: 20

  - name: "Check OSPF Adjacency"
    action: "test"
    nodes: "@office"
    commands:
      - "show ip ospf neighbor"
    expected: "FULL"
    output: null
```
Execute the playbook or dry-run resolve its targets:
```bash
conn run example_playbook.yaml --resolve
conn run example_playbook.yaml
```

### 2c. AI-Assisted Automation
Generate empty templates (`conn run --generate`), create playbooks interactively with AI (`conn run --generate-ai`), simulate command execution preventively (`--preflight-ai`), analyze execution logs (`--analyze`), or assert expected output inline (`-t` / `--test`):
```bash
conn run --generate
conn run router1 "show ip ospf neighbor" --test "FULL"
conn run example_playbook.yaml --preflight-ai
conn run example_playbook.yaml --analyze
```

### 2d. Machine-Readable JSON Output & Secret Redaction
Run commands, playbooks, or inventory queries with `--json` to emit structured JSON envelopes to `stdout` (redirecting status logs to `stderr`) with automatic secret redaction enabled by default (opt out locally via `--no-redact`):
```bash
conn run router1 "show ip int brief" --json
conn run example_playbook.yaml --json --no-redact
conn ls nodes -l --json
conn list nodes --json
conn list folders --json
conn list profiles --json
```


---

## 3. 📂 Inventory Management

### 3a. Nodes
Manage connections using standard commands:
```bash
conn --add node1
conn --mod node1
conn --del node1
conn --show node1
conn node1
```

### 3b. Profiles
Define reusable credentials and templates globally and reference them inside node fields using `@profile_name`:
```bash
conn profile -a profile_name
conn -a profile profile_name
```
During interactive `conn --add`, input `@profile_name` in username or password fields to inherit profile settings.

### 3c. Folders, Move, Copy, List (`conn ls` / `conn list`)
Organize nodes into hierarchical folders (`@office`, `@datacenter@office`). List inventory with `-l` / `--wide` metadata tables (`Node | Host:Port | Proto | User | OS | Jumphost`, zero vault unlock), `tag:<key>[=<val>]` filtering (including OS alias matching such as `tag:os=cisco` or `tag:os=6wind`), `--strip-secrets` on `conn copy`, or the closed 11-field safe `--format` allowlist (`{name}`, `{location}`, `{id}`, `{folder}`, `{subfolder}`, `{host}`, `{port}`, `{protocol}`, `{user}`, `{os}`, `{jumphost}` and uppercase equivalents):
```bash
conn ls nodes -l
conn ls nodes -l --filter "tag:os=cisco" --json
conn ls nodes --filter ".*-prod" --format "{name} ({host}:{port}) [{protocol}/{os}] via {jumphost}"
conn move router1@lab router1@prod
conn copy router1@lab router2@lab --strip-secrets
```

### 3d. Bulk, Export, Import
Bulk-import nodes from a two-line file (`conn bulk -f nodes.txt`) or export and import connection folders via YAML (note that `conn export` takes the output file path as its first argument):
```bash
conn bulk -f nodes.txt
conn export backup.yaml @folder
conn import backup.yaml
```

### 3e. Tags System
Customize per-node behavior using `tags` (OS type, prompt regex, pagination disablement, and timeout tuning):
```yaml
# Custom tags dictionary (YANG / VSR / IOS context)
tags: { "os": "cisco_ios", "prompt": ".*#", "screen_length_command": "terminal length 0" }
```

### 3f. Credential Fallback Chain, `compose:` & Auth Budgets
Configure backup credentials (`fallback`) on nodes or `@profile` templates so interactive and unattended sessions switch seamlessly when primary AAA authentication fails (opt out via `tags.allow_fallback: false`).
* **Fallback Formats**: Accepts `@profile`, explicit list/dict entries (`[{"user": "backup", "password": "..."}]`), or `compose:` expressions.
* **Password Composition (`compose:`)**: Concatenate profile secrets and literals explicitly using `compose:@prof1+@prof2+"suffix"` (use `@@` to escape leading literal `@`).
* **Anti-Lockout Guardrails (`conn config`)**: Enforce strict attempt bounds via `--max-auth-prompts`, `--max-total-auth-attempts`, `--max-hop-host-attempts`, `--max-global-user-attempts`, and `--disable-fallback-on-insecure-hostkey`.


---

## 4. 🔌 Protocols & Connection Features

### 4a. SSH / SFTP / Mosh / Telnet / kubectl / Docker / AWS SSM
* **SSH / Telnet**: Native interactive and automated CLI protocols.
* **Mosh**: Mobile Shell with roaming support, UDP range tuning (`mosh_udp_port`), SSH flags via `tags.mosh_ssh_options`, and automatic SSH backend fallback for jumphosts, packet capture, and SFTP.
* **SFTP**: Transfer files over SSH or Mosh SSH fallback (`conn --sftp node`).
* **Docker**: Connect directly to local container names or IDs.
* **Kubernetes (`kubectl`)**: Exec into pods with configurable command and namespace options.
* **AWS SSM**: Start SSM sessions directly by EC2/managed instance ID or ARN.

### 4b. Jumphosts
Tunnel traffic through single or chained intermediate gateway nodes across SSH, Mosh, SSM, `kubectl`, and Docker jumphosts.

### 4c. Debug Mode, Keepalive, Logging
Track connection handshakes (`conn --debug node`), set idle keepalive intervals (`conn config --keepalive 60`; `Ctrl+E` is sent only on authenticated remote interactive sessions sitting at the prompt), and template session log filenames with `${id}`, `${unique}`, `${host}`, `${port}`, `${user}`, `${protocol}`, or `${date 'format'}`.

### 4d. Adaptive Multi-Hop Timeouts
Configure per-stage `connect_timeout` and `auth_timeout` budgets via node `tags` (`tags: { "connect_timeout": 20, "auth_timeout": 30 }`), MCP `run_commands` / `test_commands` parameters, or the Python API (`node.run(..., connect_timeout=20, auth_timeout=30)`). Connpy computes topological per-hop budgets automatically across chained `SSM` and `Jumphost` tunnels with bounded progress extensions on slow handshakes.


---

## 5. 🖥️ Remote Capture (`conn capture` - Core Plugin)
Perform remote packet capture (`tcpdump`) on SSH or Mosh hosts and pipe packets live into local Wireshark or `tshark`:
```bash
conn capture router1 eth0 -w -f "port 80"
conn capture router1 eth0 --ns mgmt-vrf -f "icmp"
conn capture --set-wireshark-path /usr/bin/wireshark
```


---

## 6. 🛡️ Context Filtering (`conn context`)
Restrict active inventory visibility and execution scope by defining regex contexts (positional regexes follow `-a <name>` or `-e <name>`):
```bash
conn context -a production ".*-prod" "@prod"
conn context production --set
conn context --ls
conn context production -s
conn context -e production ".*-prod" "core-.*"
conn context production -r
conn context all --set
```


---

## 7. 🔌 Plugin System (`conn plugin`)
Extend `connpy` and hook into execution events using Python plugins. Manage local plugins, `--remote` server plugins, or `--shared` server-wide plugins (`<server_root>/shared_plugins/`):
```bash
conn plugin --add my_plugin script.py
conn plugin --update my_plugin script.py
conn plugin --remote --sync
conn plugin --shared --list
```


---

## 8. ⚙️ Hardened gRPC Client-Server Architecture

### `conn api` vs `conn server`
| Aspect | `conn api` (gRPC Daemon Lifecycle) | `conn server` (Server Config, Vault & Hardening) |
| --- | --- | --- |
| **Primary Role** | Start, stop, restart, or debug the multi-user gRPC server process | Manage `<server_root>/server.yaml`, `server.keybag.json`, `shared_plugins/`, TLS/mTLS, SSO bindings, and server DR |
| **Execution Scope** | Local daemon controller (`/run/connpy.pid` or `/tmp/connpy.pid`) | Strictly local server-side administrative CLI (`service_mode: local`) |
| **Default Port / Transport** | TCP **`8048`** (`grpcs://` TLS >=1.2 / TLS 1.3 preferred; Auto-PKI or custom PEMs) | No listening socket; atomically mutates `server.yaml` and `server.keybag.json` consumed by `conn api` |
| **Core Flags & Subcommands** | `-s` / `--start`, `-x` / `--stop`, `-r` / `--restart`, `-d` / `--debug` | `show`, `init-vault`, `migrate`, `restore-recover`, `bind-sso`, `rename-legacy-user`, `--require-auth`, `--tls-cert`, `--tls-key`, `--tls-client-ca-cert`, `--tls-require-client-cert`, `--allow-remote-admin-backup`, `--server-instance`, shared AI/MCP flags |

### 8a. Server Daemon Lifecycle (`conn api`)
```bash
conn api -s 8048
conn api -x
conn api -r
conn api -d 8048
```

### 8b. Server Hardening, Vault, TLS/mTLS & Rate Limiting (`conn server`)
* **Direct TLS & mTLS (`8048`)**: Remote gRPC servers run TLS (`>=1.2`, TLS 1.3 preferred) on default TCP port `8048` (`grpcs://`) with Auto-PKI (`<server_root>/pki/ca.crt`) or custom certificates (`conn server --tls-cert ... --tls-key ... --tls-client-ca-cert ... --tls-require-client-cert true`), mTLS (`mtls://`), and loopback-only `grpc://` (non-loopback plaintext requires explicit temporary `--allow-insecure-legacy`).
* **Server Infrastructure & Migration**:
  ```bash
  conn server init-vault --enroll-keyring
  conn server migrate --include-shared-ai --include-shared-plugins --enroll-keyring
  conn server show --json
  conn server restore-recover --resume
  conn server rename-legacy-user <old_name> <new_name>
  ```
* **Pre-Bcrypt Login Rate Limiting**: `/connpy.AuthService/login` enforces pre-bcrypt multi-scope sliding-window limits and stepped exponential backoff (`login_rate_limit` in `server.yaml` and `CONNPY_LOGIN_RATE_LIMIT_*` env overrides), `/64` and `/48` IPv6 prefix attribution, trusted `(peer, user)` reserve anti-DoS, and `RESOURCE_EXHAUSTED` + `retry-after` responses.

### 8c. User Accounts, RBAC & SSO (`conn user` & `conn sso`)
* **Users & RBAC (`conn user`)**: Local server-side CLI managing `users/registry.yaml` with explicit `user` and `admin` roles:
  ```bash
  conn user --add alice --admin
  conn user --add bob --path /srv/connpy/users/bob
  conn user --set-role bob admin
  conn user --list
  conn user --show bob
  conn user --regen-password bob
  conn user --del bob
  ```
* **Fail-Closed SSO / OIDC (`conn sso` & `conn server bind-sso`)**: Automatic SSO TOFU account binding requires boolean `email_verified` set to `True` and exact issuer (`iss`) match. IdPs omitting `email_verified` or returning string values require explicit local binding:
  ```bash
  conn sso --add keycloak
  conn sso --list
  conn sso --show keycloak
  conn sso --del keycloak
  conn server bind-sso alice --provider keycloak --sub <oidc_sub> --iss https://idp.example.com/realms/net
  ```

### 8d. Atomic One-Shot Onboarding, Keyring `TokenStore` & PAT Lifecycle (`conn login` / `conn logout`)
* **Atomic One-Shot Remote Onboarding**: Validate CA PEM, TLS handshake, reachability, authenticate, store the token in the OS Keyring `TokenStore`, and switch to remote mode atomically:
  ```bash
  conn login alice --remote grpcs://connpy.example.com:8048 --ca-cert /etc/connpy/ca.crt --switch-remote --dry-run
  conn login alice --remote grpcs://connpy.example.com:8048 --ca-cert /etc/connpy/ca.crt --switch-remote
  ```
  Manual client configuration equivalents:
  ```bash
  conn config --ca-cert /etc/connpy/ca.crt
  conn config --remote grpcs://connpy.example.com:8048
  conn config --service-mode remote
  ```
* **Personal Access Tokens (PAT) & Headless Auth (`conn login`)**: Issue, inspect, revoke, and authenticate with PATs via `conn login` or pass tokens statelessly through `CONNPY_TOKEN` (`--allow-file-store` opts into `0o600` `.token` file storage on headless systems without an OS keyring):
  ```bash
  conn login --create-token "CI/CD Runner" --expires-days 30
  conn login --create-token "Local Workstation" --permanent --save
  conn login --create-token "Automation" --expires-days 90 --save --print
  conn login --list-tokens
  conn login --revoke-token <token_id>
  printf '%s\n' "$MY_PAT" | conn login --with-token
  printf '%s\n' "$MY_PAT" | conn login --with-token --allow-file-store
  conn login --status
  conn logout
  ```


---

## 9. ⚡ Installation, Shell Completion, `0ms fzf` & Configuration

### 9a. `pip install`
```bash
pip install connpy
pip install "connpy[security]"   # Recommended: installs argon2-cffi (enc:v2) + keyring (TokenStore)
```

### 9b. Shell Completion & `0ms fzf` Wrappers (`connpy`, `conn`, `c`)
Install context-aware tab completion and the `0ms fzf` wrapper (which unaliases legacy shell aliases and defines portable `connpy`, `conn`, and `c` functions):
```bash
eval "$(conn config --completion bash)"
eval "$(conn config --fzf-wrapper bash)"
# Or for zsh:
eval "$(conn config --completion zsh)"
eval "$(conn config --fzf-wrapper zsh)"
```

### 9c. `conn config` Options & Global Isolation
Inspect configuration (`conn config`) or tune local settings:
```bash
conn config --allow-uppercase false
conn config --fzf true
conn config --configfolder ~/.config/conn
conn config --unlock-ttl 24h
conn config --auto-cache-unlock true
conn config --sync-instance workstation-1
conn config --sync-retention 20
conn config --sync-remote true
conn config --engineer-model openai/gpt-4o
conn config --theme dark
conn --config-dir /tmp/isolated-conn status
```


---

## 10. 🔒 Zero-Knowledge `enc:v2` Security Vault & Multi-Scope Drive Sync

### 10a. Zero-Knowledge `enc:v2` Security Vault (`conn security`)
`connpy` encrypts sensitive credentials at rest using **`enc:v2` envelope encryption** (`Argon2id` KDF + `AES-256-GCM` AEAD with `keybag.json` / `server.keybag.json`, per-node `unique_id` + field-type AAD binding, `.config.cache.json` SHA-256 fast-path, kernel `libkeyutils` timed session unlock caching, OS keyring and Kubernetes `--kek-dir` slots, and a 200-bit offline recovery key). All 12 `conn security` subcommands (`status`, `verify`, `repair-ids` with `--strip-secrets`/`--yes`, `migrate` with `--resume`/`--rollback`/`--reject-pending-proposals`, `unlock` with `--ttl`/`--no-cache`/`--recovery`, `lock`, `enroll-keyring`, `enroll-k8s`, `passwd`, `rotate-recovery`, `retire-legacy`, and `restore-recover` with `--resume`/`--rollback`/`--abandon`/`--yes`) support local personal vaults, while `--server` targets `<server_root>/server.keybag.json` for `status`, `verify`, `unlock`, `lock`, `enroll-keyring`, `enroll-k8s`, `passwd`, and `rotate-recovery`.
```bash
conn security status --json
conn security verify --json
conn security repair-ids
conn security migrate
conn security unlock --ttl 24h
conn security lock
conn security enroll-keyring
conn security enroll-k8s --kek-dir /run/secrets/connpy
conn security passwd
conn security rotate-recovery
conn security retire-legacy --yes
conn security restore-recover --resume
conn security --server status --json
```

### 10b. Multi-Instance Zero-Knowledge Google Drive Sync & Transfer (`conn sync`)
Backup and restore encrypted 5-file Content-Addressed Storage (CAS) `enc:v2` snapshots across isolated `--scope` buckets (`local`, `remote-user`, `server-admin`), with named instances (`--sync-instance`, `--server-instance`), upload-before-prune retention (`--sync-retention`, `--prune`, `--keep`), Remote Auto-Sync (`--sync-remote true` with `.sync.pending`), cross-mode transfers (`--remote-to-local`, `--local-to-remote` with `--replace` or `--merge --profile-collision fail|keep-local|take-remote` and `--adopt-vault`), and selective or full restores (`--id`, `--nodes`, `--config`, `--ai`, `--mcp`, `--full`, `--include-host-tools`, `--force-rekey`, `--allow-high-kdf-cost`):
```bash
conn sync --login
conn sync --status
conn sync --once
conn sync --once --scope remote-user --sync-instance laptop-1
conn sync --list --scope local
conn sync --prune --keep 20 --dry-run
conn sync --restore --full
conn sync --restore --config --nodes --ai --mcp --include-host-tools
conn sync --restore --scope remote-user --from-user alice --from-host connpy.example.com --adopt-vault
conn sync --remote-to-local --merge --profile-collision keep-local
conn sync --local-to-remote --replace --adopt-vault
conn sync --clear-pending
```


---

## 11. 🐍 Python API
Embed connection and automation routines programmatically in Python:

```python
import connpy

# 1. Direct single node interaction (including adaptive timeout overrides)
router = connpy.node("router1", "1.1.1.1", user="admin")
router.run(["show ip int brief"], connect_timeout=15, auth_timeout=25)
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
