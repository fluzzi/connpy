# Changelog

All notable changes to **Connpy** are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [6.6.1] - 2026-12-16

### Fixed
- **Mosh/SSH Connection & Prompt Handling (`TKT-019`)**: Prevented false-positive `Connected` returns on premature `pexpect.EOF` in passwordless/key-based remote sessions (`use_auth_chain=False`) with redacted captured output; expanded `expects["mosh"]` to capture `/usr/bin/mosh` wrapper DNS/remote-IP/close errors; hardened `_generate_mosh_cmd()` to reject SSH-only flags (`-i`, `-o`, `-F`, `-J`, `-c`, `-l`, etc.) and Perl `Getopt::Long` overrides in `options` while directing users to `tags.mosh_ssh_options`; and fixed `mosh_prompt`/`ssh` anchored & unanchored prompt compilation with linear-time `O(N)` CSI/charset ANSI tolerance and `\uXXXX` escape decoding.
- **Interactive Keepalive Prompt & Session Guard (`TKT-018`)**: Restricted idle `Ctrl+E` keepalive across sync, async, and remote gRPC interactive sessions so it never starts on `protocol == "local"` sessions or injects bytes during manual login (`missingtext`), password/passphrase/MFA/form prompts, running commands, or alternate-screen TUIs, using thread-safe non-mutating `mylog` snapshots and `O(N)` AST prompt regex validation.

## [6.6.0] - 2026-12-13

### Security
- **Zero-Knowledge `enc:v2` Envelope Encryption (`conn security`)**: Replaced legacy local RSA/OAEP storage with `Argon2id` + `AES-256-GCM` keybag envelopes (`keybag.json` and `server.keybag.json`), per-node `unique_id` and field-type AAD binding, SHA-256 `.config.cache.json` fast-path metadata, kernel `libkeyutils` timed session unlock caching (`--unlock-ttl`, `--auto-cache-unlock`), OS Keyring and Kubernetes `--kek-dir` slots, a 200-bit offline recovery key, and crash-journaled migration/retirement (`conn security migrate`, `conn security retire-legacy`).
- **Direct gRPC TLS/mTLS & Hardened `TokenStore`**: Switched remote gRPC transport default to TLS `>=1.2` (TLS 1.3 preferred) on TCP port `8048` (`grpcs://`, Auto-PKI, custom PEMs, mTLS `mtls://`, `--ca-cert`, loopback-gated `grpc://`), added unified OS Keyring `TokenStore` (`token://<host>:<port>`) with fail-closed circuit breaking and opt-in `0o600` `.token` storage (`--allow-file-store`), and hardened config/cache permissions (`0o600` / `0o700`).
- **Dedicated `server.yaml` & Explicit RBAC (`conn server`, `conn user`, `conn sso`)**: Isolated server daemon configuration and secrets into `<server_root>/server.yaml` and `server.keybag.json` (`conn server migrate`), added explicit `user` and `admin` roles in `users/registry.yaml` (`conn user --set-role`, `--admin`), and hardened SSO TOFU binding to fail closed unless boolean `email_verified` is `True` and `iss` matches (with explicit `conn server bind-sso`).
- **Pre-Bcrypt Multi-Scope Login Rate Limiting**: Protected `/connpy.AuthService/login` with pre-bcrypt sliding-window quotas and stepped exponential backoff (`login_rate_limit` in `server.yaml` and `CONNPY_LOGIN_RATE_LIMIT_*` environment overrides), IPv6 `/64` and `/48` prefix attribution, trusted `(peer, user)` reserve anti-DoS, and `RESOURCE_EXHAUSTED` + `retry-after` metadata.
- **MCP 2-Axis Startup-Frozen Policy, Markdown Elicitation & Secret Isolation**:
  - Separated Axis B device execution (`--device-mode`, `--allow-destructive`, `--max-target-nodes`, `--allow-folder-targets`, `--allow-wildcards`, `--block-jumphosts`, `--elicit-write-folders`, `--elicit-timeout`) from Axis A inventory mutations (`--inventory-mode`, `--approval-mode`, `--allow-inventory-delete`, `--allow-os-retag`, `--backup-dir`, `--backup-keep`, `--proposal-*`).
  - Added OS-aware deterministic command classification (including NOS configuration blocks and config-mode `show` handling), HMAC-SHA256 offline proposals (`conn ai --mcp proposals`), minimalist Markdown Form Mode elicitation prompts with dynamic backtick fencing (`max(3, max_backtick_run + 1)`), secret-redacted `OutputCache` (`mcp.output.*`) with `query_output` / `diff_outputs`, JSONL audit logging (`--audit-log`, `--audit-fail-closed`), and JIT `enc:v2` / `$ENV_VAR` MCP client header decryption (rejecting embedded URL userinfo credentials fail-closed).
- **YAML & Connection Option Sanitization**: Enforced `yaml.safe_load` / `_NoAliasSafeLoader`, strict connection parameter validation, and safe `--format` placeholder allowlisting.

### Added
- **Diagnostics & One-Shot Onboarding**: Added lockless read-only `conn status` (`--check`, `--json`) and atomic one-shot client onboarding via `conn login --remote ... --ca-cert ... --switch-remote` (`--dry-run`).
- **CLI QoL (`conn ls`, `conn run`, `conn ai --mcp`)**: Added `conn ls nodes -l` / `--wide` extended metadata tables, `tag:<key>[=<val>]` filtering (including OS alias matching), 11-field safe `--format` output formatting, `conn run --resolve` dry-run target resolution, TOCTOU-pinned `--confirm-over` with `-y` / `--yes`, `conn ai --mcp print-config`, and intermixed `conn ai --mcp explain`.
- **Multi-Scope Zero-Knowledge Google Drive Sync (`conn sync`)**: Added 5-file CAS `enc:v2` backups across `--scope local`, `--scope remote-user`, and `--scope server-admin`, named instances (`--sync-instance`, `--server-instance`), upload-before-prune retention (`--sync-retention`, `--prune`, `--keep`), Remote Auto-Sync (`--sync-remote`, `.sync.pending`), `--remote-to-local` / `--local-to-remote` transfers (`--replace`, `--merge`, `--profile-collision`, `--adopt-vault`), and selective/full restores (`--full`, `--include-host-tools`, `--ai`, `--mcp`, `--nodes`, `--config`, `--force-rekey`, `--allow-high-kdf-cost`).
- **PAT Lifecycle Under `conn login`**: Added `--create-token`, `--list-tokens`, `--revoke-token`, `--expires-days`, `--permanent`, `--with-token`, `--save`, `--print`, and `--allow-file-store` on `conn login`, alongside `CONNPY_TOKEN` support.
- **Protocol, Shell, Completion & Startup Improvements**: Added unattended AAA credential fallback chains with `compose:` expressions and anti-lockout budgets, adaptive topological multi-hop timeouts for SSM and jumphosts, Mosh native support with SSH fallback for jumphosts/capture/`--sftp`, remote-mode `conn shell` Copilot passthrough, full multi-flag completion state machine, sub-50ms `shell_fastpath` and `.config.cache.json` `CSafeLoader` startup acceleration, and portable `function connpy` / `function conn` / `function c` `0ms fzf` shell wrappers.

### Changed
- Updated root CLI parser description (`connpy --help`) to reflect multi-protocol connectivity, hardened gRPC, `enc:v2` vault, AI Copilot, and MCP server capabilities.
- Standardized `conn api` (`-s`/`--start`, `-r`/`--restart`, `-x`/`--stop`) help strings to `connpy api` and default port `8048`.
- Synchronized `README.md` and `connpy.__doc__` (using a raw triple-quoted docstring `r'''...'''`), fixing PAT CLI flags (`conn login`), `conn context -a` positional syntax, `conn export` argument ordering, `tags` timeout attributes, `conn api` vs `conn server` comparison, and root `tasks:` YAML playbook examples.

### Fixed
- Eliminated alias-upgrade recursion bugs in `conn config --fzf-wrapper bash` and `zsh` by running `unalias connpy conn c` and defining functions with the portable `function <name> { ... }` form.
- Preserved fail-closed `TokenStoreSecurityError` propagation in Google Drive `get_credentials` and `check_login_status`.
- Replaced deprecated certificate validity attributes with `not_valid_before_utc` / `not_valid_after_utc` and eliminated Python 3.12+ docstring escape `SyntaxWarning`s and Python 3.10 UTC incompatibilities.

### Breaking Changes (Since v6.3.0)
- **TLS Default on Non-Loopback gRPC**: Non-loopback gRPC connections now require TLS (`grpcs://` on port `8048`) by default; plaintext `grpc://` requires explicit temporary `--allow-insecure-legacy` during migration.
- **No `v1` Interop After `enc:v2` Upgrade**: Legacy `.osk` keys are excluded from Drive snapshots, and `v6.3.x` (`v1`) clients cannot decrypt `enc:v2` secrets after vault migration.
- **Dedicated `server.yaml` & `admin` RBAC**: Server settings (`require_auth`, `sso`, `tls`, `login_rate_limit`, `allow_remote_admin_backup`, shared `ai`) moved from `config.yaml` to `<server_root>/server.yaml` (`conn server migrate`), and admin RPCs require explicit `admin` RBAC role (`conn user --set-role`).
- **Fail-Closed SSO TOFU**: Automatic SSO account binding now requires boolean `email_verified` set to `True` and exact issuer match; use `conn server bind-sso` for IdPs omitting `email_verified`.
- **OS Keyring `TokenStore` Default**: Tokens are stored in the OS Keyring by default; headless systems without a keyring must pass `--allow-file-store` for `0o600` `.token` storage or use `CONNPY_TOKEN`.
- **Host-Tool Path Isolation on Drive Restore**: `wireshark_path`, `command_center_path`, and `shell` settings are omitted from cross-host Drive restores unless `--include-host-tools` or confirmed `--full` is supplied.

## [6.3.0]
- Baseline `v6.x` release featuring multi-protocol connections (SSH, SFTP, Telnet, kubectl, Docker, AWS SSM), AI Copilot (`Ctrl+Space`, `conn ai`, `conn shell`), YAML playbooks, context filtering, plugins, and initial gRPC client-server support.
