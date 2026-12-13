# Migrating from Connpy v6.3.x to v6.6.0

This runbook walks operators through upgrading **Connpy** clients, personal vaults, multi-user gRPC servers, Drive backups, YAML playbooks, and shell integrations from **v6.3.x** to **v6.6.0**.

---

## Before You Begin & Non-Intrusive Diagnostics

1. **Install `v6.6.0` with security extras** (`argon2-cffi` for `enc:v2` and `keyring` for `TokenStore`):
   ```bash
   pip install -U "connpy[security]"
   ```
2. **Take an offline filesystem backup** of your local configuration directory (`~/.config/conn`) and, if running a centralized server, the server root directory (`server.yaml` / `users/` / `plugins/`).
3. **Inspect current state on demand with `conn status`**:
   ```bash
   conn status
   conn status --check
   conn status --json
   ```
   > **Note:** Connpy emits **no** automatic migration or upgrade banner on `stderr` during regular CLI invocations; all diagnostic checks are strictly on demand via `conn status` so scripts and JSON/text pipelines stay clean.

---

## Step 1: Upgrade Personal Vault (`v1` `.osk` -> `enc:v2`)

Once migrated to `enc:v2`, legacy `v6.3.x` (`v1`) clients cannot decrypt `enc:v2` secrets. Upgrade clients first or migrate vaults during a planned window.

1. Assign and repair node `unique_id` values (if migrating legacy entries):
   ```bash
   conn security repair-ids
   ```
2. Run crash-journaled vault migration (`v1` `.osk` -> `enc:v2` `keybag.json`), then verify vault integrity and status:
   ```bash
   conn security migrate
   conn security verify
   conn security status
   ```
   *If migration is interrupted mid-flight, recover safely with `conn security migrate --resume` or revert with `conn security migrate --rollback`.*
3. Store the **200-bit offline recovery key** printed during migration in a secure offline location.
4. Configure session unlock ergonomics (`libkeyutils` kernel cache, OS keyring slot, or Kubernetes mounted KEK):
   ```bash
   conn config --unlock-ttl 24h
   conn config --auto-cache-unlock true
   conn security unlock --ttl 24h
   conn security enroll-keyring
   # Or in Kubernetes / headless containers with a mounted KEK:
   conn security enroll-k8s --kek-dir /run/secrets/connpy
   ```
5. Once all active devices and Drive backups are verified on `enc:v2`, delete the legacy `.osk` key file:
   ```bash
   conn security retire-legacy --yes
   ```

---

## Step 2: Upgrade Hardened Multi-User gRPC Server (`conn server` + `conn api` on Port `8048`)

In `v6.6.0`, **`conn server`** and **`conn api`** serve distinct roles:
* **`conn server`**: Strictly local administrative CLI managing `<server_root>/server.yaml`, `server.keybag.json`, `shared_plugins/`, TLS/mTLS settings, SSO bindings, and server disaster recovery.
* **`conn api`**: Local daemon lifecycle controller (`-s` / `-x` / `-r` / `-d`) running the gRPC service on default TCP port **`8048`** with TLS `>=1.2` (Auto-PKI or custom PEMs).

1. Stop any legacy daemon:
   ```bash
   conn api -x
   ```
2. Migrate server daemon settings, shared AI config, and shared plugins into `<server_root>/server.yaml` and `server.keybag.json`:
   ```bash
   conn server migrate --include-shared-ai --include-shared-plugins --enroll-keyring
   conn server show
   ```
3. Assign explicit RBAC roles (`admin` or `user`) and bind any SSO accounts whose IdP omits boolean `email_verified: true`:
   ```bash
   conn user --set-role alice admin
   conn server bind-sso alice --provider keycloak --sub <oidc_sub> --iss https://idp.example.com/realms/net
   ```
   *(If any legacy reserved usernames were quarantined during migration, rename them via `conn server rename-legacy-user <old_name> <new_name>`.)*
4. *(Optional)* Configure custom server TLS/mTLS certificates or tune `login_rate_limit` in `server.yaml`:
   ```bash
   conn server --tls-cert /etc/connpy/server.crt --tls-key /etc/connpy/server.key --tls-client-ca-cert /etc/connpy/clients-ca.crt --tls-require-client-cert true
   ```
5. Start the hardened gRPC daemon on default port `8048`:
   ```bash
   conn api -s 8048
   ```

---

## Step 3: Client TLS, `TokenStore` & One-Shot Onboarding (`conn login`)

1. Copy the server CA certificate (`<server_root>/pki/ca.crt` for Auto-PKI, or your enterprise CA PEM) to client machines and onboard atomically:
   ```bash
   conn login alice --remote grpcs://connpy.example.com:8048 --ca-cert /etc/connpy/ca.crt --switch-remote --dry-run
   conn login alice --remote grpcs://connpy.example.com:8048 --ca-cert /etc/connpy/ca.crt --switch-remote
   conn status --check
   ```
   *During a staged maintenance window against an unmigrated plaintext non-loopback server, pass `--allow-insecure-legacy` explicitly until TLS is enabled.*
2. **Personal Access Tokens (PAT) & Headless Authentication (`conn login`)**:
   All PAT issuance, listing, revocation, and stdin ingestion live on `conn login` (or `CONNPY_TOKEN`):
   ```bash
   conn login --create-token "CI/CD Runner" --expires-days 90 --save --print
   conn login --create-token "Permanent Bot" --permanent --save
   conn login --list-tokens
   conn login --revoke-token <token_id>
   printf '%s\n' "$MY_PAT" | conn login --with-token --allow-file-store
   ```
   On the server host, `conn user` remains dedicated solely to user account and RBAC role management (`--add`, `--set-role`, `--list`, `--show`, `--regen-password`, `--del`).

---

## Step 4: Zero-Knowledge Google Drive Sync & Host-Tool Path Isolation

1. Create a fresh `enc:v2` Drive snapshot and configure host-local instance naming, retention, and Remote Auto-Sync:
   ```bash
   conn sync --once
   conn config --sync-instance workstation-1
   conn config --sync-retention 20
   conn config --sync-remote true
   ```
   Backups are isolated across three distinct scopes: `--scope local`, `--scope remote-user`, and `--scope server-admin`.
2. **Host-Tool & Command Center Path Separation**:
   Host-specific external tool paths (`command_center_path`, `wireshark_path`, and `shell`) are stripped by default during cross-machine Drive restores so machine-specific paths do not leak between workstations or servers.
   * To opt in on an identical host, use `--include-host-tools` or interactive `--full`:
     ```bash
     conn sync --restore --config --nodes --ai --mcp --include-host-tools
     conn sync --restore --full
     ```
   * If a restore is interrupted by power loss or crash, recover deterministically using `conn security restore-recover --resume` (or `--rollback`) for local vaults, or `conn server restore-recover --resume` (or `--rollback`) for server backups.

---

## Step 5: Playbook Schema, `conn context`, Shell Wrapper & MCP Policy Check

1. **Verify Inventory Metadata & YAML Playbooks (`tasks:` root mapping)**:
   Inspect nodes without unlocking `enc:v2` secrets using the extended metadata table (`conn ls nodes -l` or `--wide`), then ensure every YAML playbook defines a top-level `tasks:` list where each task includes `name`, `action` (`run`, `test`, or `configure`), `nodes` (string or list of strings), `commands`, `output` (`stdout`, `null`, or `/abs/path`), and `expected` (mandatory when `action: test`):
   ```yaml
   # verified_playbook.yaml
   tasks:
     - name: "Verify Loopback"
       action: "test"
       nodes: "@office"
       commands:
         - "show ip interface brief"
       expected: "up"
       output: "stdout"
   ```
   Validate targets without executing commands on devices, and enforce interactive batch confirmation above a node threshold with `--confirm-over`:
   ```bash
   conn ls nodes -l
   conn run verified_playbook.yaml --resolve
   conn run @office "show version" --confirm-over 10
   ```
2. **Update `conn context` Invocations**:
   Pass regex patterns positionally after `-a <name>` or `-e <name>`:
   ```bash
   conn context -a production ".*-prod" "@prod"
   conn context production --set
   ```
3. **Refresh `0ms fzf` Shell Wrappers**:
   Re-evaluate the wrapper generator in `.bashrc` / `.zshrc` to unalias legacy aliases and install `function connpy`, `function conn`, and `function c`:
   ```bash
   eval "$(conn config --fzf-wrapper bash)"
   # Or for zsh:
   eval "$(conn config --fzf-wrapper zsh)"
   ```
4. **Replace Deprecated MCP `--trust` with Explicit 2-Axis Flags**:
   Switch automation configs to `--device-mode` and `--inventory-mode`, and verify generated client JSON and effective command policy before starting the server:
   ```bash
   conn ai --mcp print-config --device-mode configure --inventory-mode approval
   conn ai --mcp explain router1 "show ip bgp summary" --device-mode readonly --json
   ```
