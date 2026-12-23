import argparse
import datetime
import json
import os
import sys

from rich.panel import Panel
from rich.prompt import Prompt
from rich.rule import Rule

from .. import printer
from ..auth_token_store import _is_mock_obj
from ..auth_utils import mask_node_secrets, sanitize_log_message
from ..exceptions import InvalidConfigurationError, KeybagLockedError

_UTC = datetime.timezone.utc  # noqa: UP017

console = printer.console
mdprint = console.print


class _ServeArgumentParser(argparse.ArgumentParser):
    """Strict non-abbreviating argument parser for `connpy ai --mcp serve`."""

    def __init__(
        self,
        *,
        prog: str = "connpy ai --mcp serve",
        epilog: str | None = None,
    ) -> None:
        super().__init__(
            prog=prog,
            add_help=False,
            allow_abbrev=False,
            epilog=epilog,
        )
        self.add_argument("--help", action="store_true", dest="help_flag")
        self.add_argument("--sse", action="store_true", dest="sse")
        self.add_argument("--stdio", action="store_true", dest="stdio")
        self.add_argument(
            "--http",
            "--streamable-http",
            action="store_true",
            dest="streamable_http",
        )
        self.add_argument("-p", "--port", type=int, default=8000, dest="port")
        self.add_argument("-h", "--host", default="127.0.0.1", dest="host")
        self.add_argument("--trust", action=argparse.BooleanOptionalAction, default=None)
        self.add_argument(
            "--inventory-mode",
            choices=["readonly", "approval", "readwrite"],
            default=None,
            dest="inventory_mode",
        )
        self.add_argument(
            "--approval-mode",
            choices=["cli-signed", "hybrid"],
            default=None,
            dest="approval_mode",
            help=(
                "Approval transport when inventory_mode='approval': 'cli-signed' (default) "
                "enforces out-of-band offline CLI approval; 'hybrid' enables MCP client "
                "Form Mode elicitation trusting the connected MCP client session UI with "
                "automatic fail-closed fallback to 'cli-signed' (Accept approves even with "
                "empty schema defaults {} or {'reason': ''}; Decline, including closing "
                "dialogs on some clients, permanently rejects; Cancel or fallback leaves pending)."
            ),
        )
        self.add_argument(
            "--allow-inventory-delete",
            action=argparse.BooleanOptionalAction,
            default=None,
            dest="allow_inventory_delete",
        )
        self.add_argument("--backup-dir", default=None, dest="backup_dir")
        self.add_argument("--backup-keep", type=int, default=None, dest="backup_keep")
        self.add_argument(
            "--device-mode",
            choices=["readonly", "configure", "full"],
            default=None,
            dest="device_mode",
        )
        self.add_argument(
            "--allow-destructive",
            action=argparse.BooleanOptionalAction,
            default=None,
            dest="allow_destructive",
        )
        self.add_argument(
            "--max-target-nodes", type=int, default=None, dest="max_target_nodes"
        )
        self.add_argument(
            "--allow-folder-targets",
            action=argparse.BooleanOptionalAction,
            default=None,
            dest="allow_folder_targets",
        )
        self.add_argument(
            "--allow-wildcards",
            action=argparse.BooleanOptionalAction,
            default=None,
            dest="allow_wildcards",
        )
        self.add_argument(
            "--block-jumphosts",
            action=argparse.BooleanOptionalAction,
            default=None,
            dest="block_jumphosts",
        )
        self.add_argument(
            "--allow-jumphost-targets",
            action="store_true",
            default=None,
            dest="allow_jumphost_targets",
        )
        self.add_argument("--audit-log", default=None, dest="audit_log_path")
        self.add_argument(
            "--audit-fail-closed",
            action=argparse.BooleanOptionalAction,
            default=None,
            dest="audit_fail_closed",
        )
        self.add_argument("--proposal-dir", default=None, dest="proposal_dir")
        self.add_argument("--proposal-key-file", default=None, dest="proposal_key_file")
        self.add_argument(
            "--proposal-ttl", type=int, default=None, dest="proposal_ttl_seconds"
        )
        self.add_argument(
            "--max-pending-proposals",
            type=int,
            default=None,
            dest="max_pending_proposals",
        )
        self.add_argument(
            "--allow-os-retag",
            action=argparse.BooleanOptionalAction,
            default=None,
            dest="allow_os_retag",
        )
        self.add_argument(
            "--elicit-write-folders",
            default=None,
            dest="elicit_write_folders",
            help=(
                "Comma-separated inventory folder patterns requiring interactive MCP "
                "Form Mode elicitation approval for non-readonly device commands "
                "(precedence: deny_write_folders > elicit_write_folders > allowed_write_folders > readonly)."
            ),
        )
        self.add_argument(
            "--elicit-timeout",
            type=int,
            default=None,
            dest="elicit_timeout_seconds",
            help=(
                "Axis B device-execution MCP Form Mode elicitation wait timeout in seconds "
                "(1..86400, default: 3600; 0 waits indefinitely until client response or "
                "disconnect — note that up to MAX_GLOBAL_CONCURRENT_ELICITATIONS stalled "
                "sessions can exhaust global capacity; Axis A proposals remain governed "
                "exclusively by --proposal-ttl)."
            ),
        )
        self.add_argument(
            "--sftp-staging-dir",
            default=None,
            dest="sftp_staging_dir",
            help=(
                "Opt-in local POSIX staging sandbox root directory for MCP sftp_download "
                "and sftp_upload transfers (disabled by default even under --trust)."
            ),
        )
        self.add_argument(
            "--sftp-staging-per-user",
            action=argparse.BooleanOptionalAction,
            default=None,
            dest="sftp_staging_per_user",
            help=(
                "Isolate MCP SFTP staging transfers under <sftp_staging_dir>/<user>/ "
                "using the authenticated runtime user identity."
            ),
        )
        self.add_argument(
            "--allowed-folders",
            default=None,
            dest="allowed_folders",
            help=(
                "Comma-separated structural folder patterns ('@folder' or '@subfolder@folder') "
                "restricting visible and executable MCP inventory targets."
            ),
        )
        self.add_argument(
            "--deny-folders",
            default=None,
            dest="deny_folders",
            help=(
                "Comma-separated structural folder patterns ('@folder' or '@subfolder@folder') "
                "denied from MCP inventory visibility and execution (deny_folders > allowed_folders)."
            ),
        )
        self.add_argument(
            "--hide-write-tools",
            action=argparse.BooleanOptionalAction,
            default=None,
            dest="hide_write_tools",
            help=(
                "Hide write, staging, playbook, and manual reload MCP tools "
                "(requires device_mode='readonly', inventory_mode='readonly', and trust=False)."
            ),
        )

    def error(self, message: str) -> None:
        raise ValueError(message)

    def exit(self, status: int = 0, message: str | None = None) -> None:
        if message:
            raise ValueError(message)
        raise SystemExit(status)


_SERVE_VALUE_FLAGS = frozenset({
    "-p",
    "--port",
    "-h",
    "--host",
    "--inventory-mode",
    "--approval-mode",
    "--backup-dir",
    "--backup-keep",
    "--device-mode",
    "--max-target-nodes",
    "--audit-log",
    "--proposal-dir",
    "--proposal-key-file",
    "--proposal-ttl",
    "--max-pending-proposals",
    "--elicit-write-folders",
    "--elicit-timeout",
    "--sftp-staging-dir",
    "--allowed-folders",
    "--deny-folders",
})


class _ExplainArgumentParser(_ServeArgumentParser):
    """Strict intermixed argument parser for `connpy ai --mcp explain`."""

    def __init__(self) -> None:
        super().__init__(
            prog="connpy ai --mcp explain",
            epilog=(
                "Usage: connpy ai --mcp explain <target> \"<cmd>\" "
                "[serve flags] [--os <OS>] [--json]"
            ),
        )
        self.add_argument(
            "--json",
            action="store_true",
            default=False,
            dest="json_output",
            help="Emit pure UTF-8 JSON policy decision output",
        )
        self.add_argument(
            "--os",
            default=None,
            dest="os_override",
            help="Optional OS override for command classification",
        )
        self.add_argument(
            "positional",
            nargs="*",
            help="<target> \"<cmd>\"",
        )


def _validate_and_extract_serve_options(
    ns: argparse.Namespace,
    *,
    bare_transport: str | None = None,
    bare_trust: bool = False,
    base_trust: bool = False,
) -> tuple[str, str, int, bool, dict[str, object]]:
    """Validate parsed serve namespace flags and return normalized transport & policy overrides."""
    selected_transports: set[str] = set()
    if bare_transport is not None:
        selected_transports.add(bare_transport)
    if ns.sse:
        selected_transports.add("sse")
    if ns.stdio:
        selected_transports.add("stdio")
    if ns.streamable_http:
        selected_transports.add("streamable-http")

    if len(selected_transports) > 1:
        raise ValueError(
            "Conflicting transport flags cannot be combined: "
            + ", ".join(sorted(selected_transports))
        )

    transport = next(iter(selected_transports)) if selected_transports else "stdio"
    if (
        not isinstance(ns.host, str)
        or not ns.host.strip()
        or any(ch.isspace() or ord(ch) < 32 for ch in ns.host)
    ):
        raise ValueError(f"Invalid host value: {ns.host!r}")
    if not (1 <= ns.port <= 65535):
        raise ValueError(f"Invalid port {ns.port}: must be in 1..65535")

    if ns.allow_jumphost_targets and ns.block_jumphosts is not None:
        raise ValueError(
            "Conflicting flags: --allow-jumphost-targets cannot be combined with --block-jumphosts/--no-block-jumphosts"
        )

    eff_block_jumphosts = (
        False if ns.allow_jumphost_targets else ns.block_jumphosts
    )
    if bare_trust and ns.trust is False:
        raise ValueError("Conflicting flags: trust and --no-trust cannot be combined")

    if ns.trust is not None:
        eff_trust = ns.trust
    elif bare_trust:
        eff_trust = True
    else:
        eff_trust = bool(base_trust)

    policy_overrides: dict[str, object] = {}
    if ns.trust is False:
        policy_overrides["trust_requested"] = False
    elif eff_trust:
        policy_overrides["trust_requested"] = True

    for key in (
        "inventory_mode",
        "approval_mode",
        "allow_inventory_delete",
        "backup_dir",
        "backup_keep",
        "device_mode",
        "allow_destructive",
        "max_target_nodes",
        "allow_folder_targets",
        "allow_wildcards",
        "audit_log_path",
        "audit_fail_closed",
        "proposal_dir",
        "proposal_key_file",
        "proposal_ttl_seconds",
        "max_pending_proposals",
        "allow_os_retag",
        "elicit_write_folders",
        "elicit_timeout_seconds",
        "sftp_staging_per_user",
        "allowed_folders",
        "deny_folders",
        "hide_write_tools",
    ):
        val = getattr(ns, key)
        if val is not None:
            policy_overrides[key] = val
    if ns.sftp_staging_dir is not None:
        from ..mcp_core.sftp_staging import normalize_sftp_staging_dir_config

        policy_overrides["sftp_staging_dir"] = normalize_sftp_staging_dir_config(
            ns.sftp_staging_dir
        )
    if eff_block_jumphosts is not None:
        policy_overrides["block_jumphosts"] = eff_block_jumphosts

    return transport, ns.host, ns.port, eff_trust, policy_overrides


def _parse_serve_cli_args(
    raw_tokens: list[str],
    *,
    base_trust: bool = False,
    prog: str = "connpy ai --mcp serve",
    epilog: str | None = None,
):
    bare_transport: str | None = None
    bare_trust = False
    filtered: list[str] = []
    idx = 0
    while idx < len(raw_tokens):
        tok = raw_tokens[idx]
        if tok in _SERVE_VALUE_FLAGS:
            filtered.append(tok)
            if idx + 1 < len(raw_tokens):
                filtered.append(raw_tokens[idx + 1])
                idx += 2
            else:
                idx += 1
            continue
        if tok in ("sse", "stdio", "http", "streamable-http"):
            norm_tok = "streamable-http" if tok in ("http", "streamable-http") else tok
            if bare_transport is not None and bare_transport != norm_tok:
                raise ValueError(
                    f"Conflicting transport flags: {bare_transport} and {norm_tok}"
                )
            bare_transport = norm_tok
        elif tok == "trust":
            bare_trust = True
        else:
            filtered.append(tok)
        idx += 1

    parser = _ServeArgumentParser(prog=prog, epilog=epilog)
    ns = parser.parse_args(filtered)
    if ns.help_flag:
        parser.print_help(file=printer.get_original_stderr())
        sys.exit(0)

    return _validate_and_extract_serve_options(
        ns,
        bare_transport=bare_transport,
        bare_trust=bare_trust,
        base_trust=base_trust,
    )


def _parse_explain_cli_args(
    raw_tokens: list[str],
    *,
    base_trust: bool = False,
) -> tuple[argparse.Namespace, str, str, bool, dict[str, object]]:
    """Parse intermixed flags and `<target> \"<cmd>\"` positionals for `ai --mcp explain`."""
    parser = _ExplainArgumentParser()
    ns = parser.parse_intermixed_args(raw_tokens)
    if ns.help_flag:
        parser.print_help(file=printer.get_original_stderr())
        sys.exit(0)

    if len(ns.positional) != 2 or not str(ns.positional[0]).strip() or not str(ns.positional[1]).strip():
        raise ValueError(
            "Usage: connpy ai --mcp explain <target> \"<cmd>\" [serve flags] [--os <OS>] [--json]"
        )

    _, _, _, eff_trust, policy_overrides = _validate_and_extract_serve_options(
        ns,
        bare_transport=None,
        bare_trust=False,
        base_trust=base_trust,
    )
    return ns, str(ns.positional[0]), str(ns.positional[1]), eff_trust, policy_overrides


_CANONICAL_BOOL_POLICY_FLAGS: tuple[tuple[str, str, str], ...] = (
    ("trust_requested", "--trust", "--no-trust"),
    ("allow_inventory_delete", "--allow-inventory-delete", "--no-allow-inventory-delete"),
    ("allow_destructive", "--allow-destructive", "--no-allow-destructive"),
    ("allow_folder_targets", "--allow-folder-targets", "--no-allow-folder-targets"),
    ("allow_wildcards", "--allow-wildcards", "--no-allow-wildcards"),
    ("block_jumphosts", "--block-jumphosts", "--no-block-jumphosts"),
    ("audit_fail_closed", "--audit-fail-closed", "--no-audit-fail-closed"),
    ("allow_os_retag", "--allow-os-retag", "--no-allow-os-retag"),
    ("sftp_staging_per_user", "--sftp-staging-per-user", "--no-sftp-staging-per-user"),
    ("hide_write_tools", "--hide-write-tools", "--no-hide-write-tools"),
)

_CANONICAL_VALUE_POLICY_FLAGS: tuple[tuple[str, str], ...] = (
    ("inventory_mode", "--inventory-mode"),
    ("approval_mode", "--approval-mode"),
    ("backup_dir", "--backup-dir"),
    ("backup_keep", "--backup-keep"),
    ("device_mode", "--device-mode"),
    ("max_target_nodes", "--max-target-nodes"),
    ("audit_log_path", "--audit-log"),
    ("proposal_dir", "--proposal-dir"),
    ("proposal_key_file", "--proposal-key-file"),
    ("proposal_ttl_seconds", "--proposal-ttl"),
    ("max_pending_proposals", "--max-pending-proposals"),
    ("elicit_write_folders", "--elicit-write-folders"),
    ("elicit_timeout_seconds", "--elicit-timeout"),
    ("sftp_staging_dir", "--sftp-staging-dir"),
    ("allowed_folders", "--allowed-folders"),
    ("deny_folders", "--deny-folders"),
)


def _build_canonical_serve_args(
    args: object,
    *,
    transport: str,
    host: str,
    port: int,
    policy_overrides: dict[str, object],
) -> tuple[list[str], str | None]:
    """Construct canonical CLI serve args and optional HTTP/SSE endpoint URL."""
    serve_args: list[str] = []
    raw_cfg_dir = getattr(args, "config_dir", None)
    if isinstance(raw_cfg_dir, (list, tuple)):
        raw_cfg_dir = raw_cfg_dir[0] if raw_cfg_dir else None
    if isinstance(raw_cfg_dir, str) and raw_cfg_dir.strip() and not _is_mock_obj(raw_cfg_dir):
        serve_args.extend(["--config-dir", os.path.abspath(os.path.expanduser(raw_cfg_dir.strip()))])

    serve_args.extend(["ai", "--mcp", "serve"])
    url: str | None = None
    if transport == "stdio":
        serve_args.append("--stdio")
    else:
        flag = "--sse" if transport == "sse" else "--streamable-http"
        suffix = "/sse" if transport == "sse" else "/mcp"
        url_host = f"[{host}]" if (":" in host and not (host.startswith("[") and host.endswith("]"))) else host
        serve_args.extend([flag, "--host", host, "--port", str(port)])
        url = f"http://{url_host}:{port}{suffix}"

    for key, pos_flag, neg_flag in _CANONICAL_BOOL_POLICY_FLAGS:
        if key in policy_overrides:
            serve_args.append(pos_flag if policy_overrides[key] else neg_flag)

    for key, flag in _CANONICAL_VALUE_POLICY_FLAGS:
        if key in policy_overrides and policy_overrides[key] is not None:
            serve_args.extend([flag, str(policy_overrides[key])])

    return serve_args, url


class _ProposalsArgumentParser(argparse.ArgumentParser):
    """Strict non-abbreviating parser for `connpy ai --mcp proposals`."""

    def __init__(self) -> None:
        super().__init__(
            prog="connpy ai --mcp proposals",
            add_help=False,
            allow_abbrev=False,
        )
        self.add_argument("-h", "--help", action="store_true", dest="help_flag")
        self.add_argument(
            "subcommand",
            nargs="?",
            choices=["list", "show", "approve", "reject"],
            default=None,
        )
        self.add_argument("proposal_id", nargs="?", default=None)
        self.add_argument(
            "--status",
            choices=[
                "pending",
                "pending_unlock",
                "applying",
                "approved",
                "rejected",
                "expired",
                "failed",
            ],
            default=None,
            dest="status",
        )
        self.add_argument("--json", action="store_true", dest="json_output")
        self.add_argument(
            "-y",
            "--yes",
            action="store_true",
            dest="yes",
            help=(
                "Approve without interactive prompt (blocked when CONNPY_MCP_SERVER_ACTIVE=1; "
                "env check protects child processes inheriting env only, not 'env -u', "
                "unrelated same-UID shells, or pty responders)"
            ),
        )
        self.add_argument("--reason", default="", dest="reason")
        self.add_argument("--proposal-dir", default=None, dest="proposal_dir")
        self.add_argument("--proposal-key-file", default=None, dest="proposal_key_file")
        self.add_argument("--backup-dir", default=None, dest="backup_dir")
        self.add_argument("--backup-keep", type=int, default=None, dest="backup_keep")
        self.add_argument("--audit-log", default=None, dest="audit_log_path")
        self.add_argument(
            "--audit-fail-closed",
            action=argparse.BooleanOptionalAction,
            default=None,
            dest="audit_fail_closed",
        )
        self.add_argument(
            "--allow-os-retag",
            action=argparse.BooleanOptionalAction,
            default=None,
            dest="allow_os_retag",
        )

    def error(self, message: str) -> None:
        raise ValueError(message)

    def exit(self, status: int = 0, message: str | None = None) -> None:
        if message:
            raise ValueError(message)
        raise SystemExit(status)


def _render_proposal_wysiwyg(
    con,
    rec,
    *,
    live_hash: str,
    policy_engine,
    diff_limit: int,
    sanitize_fn,
) -> None:
    """Render full WYSIWYS proposal header, warnings, hashes, and unified diff."""
    eff_status = rec.effective_status or rec.status
    extra_meta = rec.extra_meta if isinstance(rec.extra_meta, dict) else {}
    policy_changed = (
        bool(rec.semantic_policy_hash)
        and policy_engine.config.semantic_proposal_policy_hash() != rec.semantic_policy_hash
    )
    hash_match_label = (
        "MATCH"
        if live_hash == rec.before_inventory_hash
        else ("UNAVAILABLE" if live_hash == "unavailable" else "MISMATCH (STALE)")
    )

    def _p(text: str) -> None:
        con.print(text, markup=False, highlight=False, soft_wrap=True)

    _p(f"Proposal ID:           {sanitize_fn(rec.proposal_id, single_line=True)}")
    _p(f"Status:                {sanitize_fn(eff_status, single_line=True)}")
    _p(f"Action:                {sanitize_fn(rec.action, single_line=True)}")
    _p(f"Target:                {sanitize_fn(rec.target, single_line=True)}")
    _p(f"Created At:            {sanitize_fn(rec.created_at, single_line=True)}")
    _p(f"Expires At:            {sanitize_fn(rec.expires_at, single_line=True)}")
    _p(
        f"Before Inventory Hash: {sanitize_fn(rec.before_inventory_hash, single_line=True)}"
    )
    _p(
        f"Live Inventory Hash:   {sanitize_fn(live_hash, single_line=True)} [{hash_match_label}]"
    )
    if rec.before_osk_hash:
        _p(f"Before .osk Hash:      {sanitize_fn(rec.before_osk_hash, single_line=True)}")
    if getattr(rec, "before_keyset_public_id", None):
        _p(
            f"Keyset ID:             {sanitize_fn(rec.before_keyset_public_id, single_line=True)}"
        )
    if rec.applied_inventory_hash:
        _p(
            f"Applied Inv Hash:      {sanitize_fn(rec.applied_inventory_hash, single_line=True)}"
        )
    if rec.backup_path:
        _p(f"Backup Path:           {sanitize_fn(rec.backup_path, single_line=True)}")
    if rec.decided_at or rec.decided_by:
        _p(
            f"Decided:               {sanitize_fn(rec.decided_at or '', single_line=True)} "
            f"by {sanitize_fn(rec.decided_by or '', single_line=True)}"
        )
    if rec.decision_reason:
        _p(f"Decision Reason:       {sanitize_fn(rec.decision_reason, single_line=True)}")
    _p(f"Diff SHA-256:          {sanitize_fn(rec.diff_sha256, single_line=True)}")
    _p(f"Proposal Digest:       {sanitize_fn(rec.proposal_digest, single_line=True)}")
    _p(f"Semantic Policy Hash:  {sanitize_fn(rec.semantic_policy_hash, single_line=True)}")

    if getattr(rec, "obsolete_v1", False):
        _p(
            "WARNING [OBSOLETE V1 PROPOSAL]: Proposal was created under legacy v1 (.osk); "
            "cannot execute against enc:v2 vault and must be re-proposed."
        )
    if eff_status == "pending_unlock":
        _p(
            "WARNING [PENDING UNLOCK]: Proposal requires unlocking the local enc:v2 vault "
            "before final promotion and approval."
        )
    if eff_status == "applying":
        _p(
            "WARNING [APPLYING RECOVERY]: Proposal is in 'applying' state; verify live vs "
            "applied inventory hashes and .backups before re-proposing."
        )
    if policy_changed:
        _p(
            "WARNING [POLICY CHANGED]: Server/CLI semantic policy changed since proposal "
            f"creation ({sanitize_fn(rec.semantic_policy_hash, single_line=True)} != "
            f"{sanitize_fn(policy_engine.config.semantic_proposal_policy_hash(), single_line=True)})."
        )
    if extra_meta.get("credential_redirection_warning"):
        _p(
            "WARNING [CREDENTIAL REDIRECTION]: Endpoint or identity modified on node with "
            "stored credentials or @profile secret binding."
        )
    if extra_meta.get("os_family_change_warning"):
        _p(
            "WARNING [OS FAMILY CHANGE]: Cross-plane tags.os family change detected."
        )
    sec_changed = extra_meta.get("secret_fields_changed")
    if isinstance(sec_changed, list) and sec_changed:
        _p(
            "WARNING [CREDENTIALS MODIFIED]: Secret fields modified/cleared: "
            + sanitize_fn(", ".join(str(x) for x in sec_changed), single_line=True)
        )
    for warn in rec.warnings:
        _p(f"WARNING: {sanitize_fn(warn, single_line=True)}")

    if len(rec.diff) > diff_limit:
        raise ValueError(
            f"Proposal diff ({len(rec.diff)} chars) exceeds maximum display limit ({diff_limit} chars)"
        )
    _p("--- UNIFIED DIFF (WYSIWYS) ---")
    _p(sanitize_fn(rec.diff, single_line=False))

class AIHandler:
    def __init__(self, app):
        self.app = app

    def dispatch(self, args):
        if args.list_sessions:
            limit = 20 if not getattr(args, "all", False) else None
            sessions, total = self.app.services.ai.list_sessions(limit=limit)
            if not sessions:
                printer.info("No saved AI sessions found.")
                return
            
            columns = ["ID", "Title", "Created At", "Model"]
            rows = [[s["id"], s["title"], s["created_at"], s["model"]] for s in sessions]
            
            title = "AI Persisted Sessions"
            if limit and total > limit:
                title += f" (Showing last {limit} of {total})"
                
            printer.table(title, columns, rows)
            if limit and total > limit:
                printer.info(f"Use '--list --all' to see all {total} sessions.")
            return
            
        if args.delete_session:
            try:
                self.app.services.ai.delete_session(args.delete_session[0])
                printer.success(f"Session {args.delete_session[0]} deleted.")
            except Exception as e:  # noqa: BLE001
                printer.error(str(e))
            return

        if args.mcp is not None:
            return self.configure_mcp(args)
            
        # Determine session_id to resume
        session_id = None
        if args.resume:
            sessions, _ = self.app.services.ai.list_sessions()
            session_id = sessions[0]["id"] if sessions else None
            if not session_id:
                printer.warning("No previous session found to resume.")
        elif args.session:
            session_id = args.session[0]

        # Configure additional arguments for the AI service
        # Priority: CLI Args > Local Config
        settings = self.app.services.config_svc.get_settings().get("ai", {})
        arguments = {}
        
        for key in ["engineer_model", "engineer_api_key", "architect_model", "architect_api_key"]:
            cli_val = getattr(args, key, None)
            if cli_val:
                arguments[key] = cli_val[0]
            elif settings.get(key):
                arguments[key] = settings.get(key)

        for key in ["engineer_auth", "architect_auth"]:
            cli_val = getattr(args, key, None)
            if cli_val:
                arguments[key] = self._parse_auth_value(cli_val[0])
            elif settings.get(key):
                arguments[key] = settings.get(key)
        
        # Check keys only if running in local mode (not remote)
        if getattr(self.app.services, "mode", "local") == "local":
            if not arguments.get("engineer_api_key") and not arguments.get("engineer_auth"):
                printer.error("Engineer API key/auth not configured. The chat cannot start.")
                printer.info("Use 'connpy config --engineer-api-key <key>' or 'connpy config --engineer-auth <auth>' to set it.")
                sys.exit(1)
            if not arguments.get("architect_api_key") and not arguments.get("architect_auth"):
                printer.warning("Architect API key/auth not configured. Architect will be unavailable.")
                printer.info("Use 'connpy config --architect-api-key <key>' or 'connpy config --architect-auth <auth>' to enable it.")

        # The rest of the interaction is handled by the CLI with the underlying agent
        self.app.myai = self.app.services.ai
        self.ai_overrides = arguments
        
        if args.ask:
            self.single_question(args, session_id)
        else:
            self.interactive_chat(args, session_id)
            
    def single_question(self, args, session_id):
        query = " ".join(args.ask)
        with console.status("[ai_status]Agent is thinking and analyzing...[/ai_status]") as status:
            result = self.app.myai.ask(query, status=status, debug=args.debug, session_id=session_id, trust=args.trust, **self.ai_overrides)
        
        responder = result.get("responder", "engineer")
        border = "architect" if responder == "architect" else "engineer"
        title = "[architect][bold]Network Architect[/bold][/architect]" if responder == "architect" else "[engineer][bold]Network Engineer[/bold][/engineer]"
        
        if not result.get("streamed"):
            from rich.markdown import Markdown
            mdprint(Panel(Markdown(result["response"]), title=title, border_style=border, expand=False))
        
        if "usage" in result:
            u = result["usage"]
            console.print(f"[debug]Tokens: {u['total']} (Input: {u['input']}, Output: {u['output']})[/debug]")

    def interactive_chat(self, args, session_id):
        history = None
        if session_id:
            session_data = self.app.myai.load_session_data(session_id)
            if session_data:
                history = session_data.get("history", [])
                mdprint(Rule(title=f"[header] Resuming Session: {session_data.get('title')} [/header]", style="border"))
                if history:
                    mdprint(f"[debug]Analyzing {len(history)} previous messages...[/debug]\n")
            else:
                printer.info(f"Session '{session_id}' not found. Starting clean.")
        
        if not history:
            from rich.markdown import Markdown
            mdprint(Rule(style="engineer"))
            mdprint(Markdown("**Networking Expert Agent**: Hi! I'm your assistant. I can help you diagnose issues, run commands, and manage your nodes.\nType 'exit' to quit.\n"))
            mdprint(Rule(style="engineer"))
        
        while True:
            try:
                user_query = Prompt.ask("[user_prompt]User[/user_prompt]")
                if not user_query.strip(): continue
                if user_query.lower() in ['exit', 'quit', 'bye', 'cancel']: break
                
                with console.status("[ai_status]Agent is thinking...[/ai_status]") as status:
                    result = self.app.myai.ask(user_query, chat_history=history, status=status, debug=args.debug, trust=args.trust, session_id=session_id, **self.ai_overrides)
                
                new_history = result.get("chat_history")
                if new_history is not None:
                    history = new_history
                    
                responder = result.get("responder", "engineer")
                border = "architect" if responder == "architect" else "engineer"
                title = "[architect][bold]Network Architect[/bold][/architect]" if responder == "architect" else "[engineer][bold]Network Engineer[/bold][/engineer]"
                
                if not result.get("streamed"):
                    response_text = result.get("response", "")
                    if response_text:
                        mdprint(Panel(Markdown(response_text), title=title, border_style=border, expand=False))
                
                if "usage" in result:
                    u = result["usage"]
                    console.print(f"[debug]Tokens: {u['total']} (Input: {u['input']}, Output: {u['output']})[/debug]")
            except (KeyboardInterrupt, EOFError):
                console.print("\n[dim]Session closed.[/dim]")
                break

    def configure_mcp(self, args):
        """Handle MCP server configuration via CLI tokens or interactive wizard."""
        mcp_args = args.mcp
        
        # 1. Non-interactive CLI Mode (if arguments are provided)
        if mcp_args:
            action = mcp_args[0].lower()
            
            if action == "list":
                mcp_servers = self.app.services.ai.list_mcp_servers()
                if not mcp_servers:
                    printer.info("No MCP servers configured.")
                else:
                    columns = ["Name", "URL", "Enabled", "Auto-load OS"]
                    rows = []
                    for name, cfg in mcp_servers.items():
                        rows.append([
                            name, 
                            cfg.get("url", ""), 
                            "[success]Yes[/success]" if cfg.get("enabled", True) else "[error]No[/error]",
                            cfg.get("auto_load_on_os", "Any")
                        ])
                    printer.table("Configured MCP Servers", columns, rows)
                return

            elif action == "add":
                if len(mcp_args) < 3:
                    printer.error("Usage: connpy ai --mcp add <name> <url> [os_filter]")
                    return
                name, url = mcp_args[1], mcp_args[2]
                os_filter = mcp_args[3] if len(mcp_args) > 3 else None
                try:
                    self.app.services.ai.configure_mcp(name, url=url, auto_load_on_os=os_filter)
                    printer.success(f"MCP server '{name}' added/updated.")
                except Exception as e:  # noqa: BLE001
                    printer.error(str(e))
                return

            elif action == "remove":
                if len(mcp_args) < 2:
                    printer.error("Usage: connpy ai --mcp remove <name>")
                    return
                name = mcp_args[1]
                try:
                    self.app.services.ai.configure_mcp(name, remove=True)
                    printer.success(f"MCP server '{name}' removed.")
                except Exception as e:  # noqa: BLE001
                    printer.error(str(e))
                return

            elif action in ["enable", "disable"]:
                if len(mcp_args) < 2:
                    printer.error(f"Usage: connpy ai --mcp {action} <name>")
                    return
                name = mcp_args[1]
                enabled = (action == "enable")
                try:
                    self.app.services.ai.configure_mcp(name, enabled=enabled)
                    printer.success(f"MCP server '{name}' {'enabled' if enabled else 'disabled'}.")
                except Exception as e:  # noqa: BLE001
                    printer.error(str(e))
                return

            elif action == "serve":
                from ..mcp_core.proposals import ProposalError

                try:
                    transport, host, port, trust, policy_overrides = _parse_serve_cli_args(
                        list(mcp_args[1:]),
                        base_trust=bool(getattr(args, "trust", False)),
                    )
                    from ..mcp_server import ConnpyMCPServer

                    kwargs = {"policy": policy_overrides} if policy_overrides else {}
                    server = ConnpyMCPServer(
                        config=self.app.config,
                        services=self.app.services,
                        trust=trust,
                        **kwargs,
                    )
                except (ValueError, InvalidConfigurationError, ProposalError, OSError) as exc:
                    printer.error(sanitize_log_message(str(exc)))
                    sys.exit(2)
                return server.run(transport=transport, host=host, port=port)

            elif action == "print-config":
                return self._handle_mcp_print_config(args, list(mcp_args[1:]))

            elif action == "explain":
                return self._handle_mcp_explain(args, list(mcp_args[1:]))

            elif action == "proposals":
                return self._handle_proposals_cli(list(mcp_args[1:]))

            else:
                with printer.redirect_stdout_to_stderr():
                    printer.error(f"Unknown MCP action: {sanitize_log_message(action)}")
                    printer.info(
                        "Available actions: list, add, remove, enable, disable, serve, print-config, explain, proposals"
                    )
                sys.exit(2)

        # 2. Interactive Wizard Mode (if no arguments provided)
        # Import forms dynamically to avoid circular dependencies if any
        if not hasattr(self.app, "cli_forms"):
            from .forms import Forms
            self.app.cli_forms = Forms(self.app)
            
        mcp_servers = self.app.services.ai.list_mcp_servers()
        
        result = self.app.cli_forms.mcp_wizard(mcp_servers)
        if not result:
            return

        action = result["action"]
        try:
            if action == "list":
                # Recursive call to the non-interactive list logic
                args.mcp = ["list"]
                return self.configure_mcp(args)
            
            elif action == "add":
                self.app.services.ai.configure_mcp(
                    result["name"], 
                    url=result["url"], 
                    enabled=result["enabled"],
                    auto_load_on_os=result["os"]
                )
                printer.success(f"MCP server '{result['name']}' saved.")
            
            elif action == "update": # Used for toggle
                self.app.services.ai.configure_mcp(
                    result["name"], 
                    enabled=result["enabled"]
                )
                printer.success(f"MCP server '{result['name']}' updated.")
                
            elif action == "remove":
                self.app.services.ai.configure_mcp(result["name"], remove=True)
                printer.success(f"MCP server '{result['name']}' removed.")
                
        except Exception as e:  # noqa: BLE001
            printer.error(str(e))

    def _handle_proposals_cli(self, raw_tokens: list[str]):
        """Execute offline `connpy ai --mcp proposals <list|show|approve|reject>` CLI workflow."""
        from ..mcp_core.audit import AuditLogger
        from ..mcp_core.policy import PolicyEngine
        from ..mcp_core.proposals import (
            MAX_PROPOSAL_DIFF_CHARS,
            ProposalError,
            ProposalExecutor,
            ProposalExpiredError,
            ProposalReplayError,
            ProposalStatus,
            ProposalStore,
            ProposalValidationError,
            _sanitize_cli_display,
        )
        from ..mcp_core.reloader import _read_trusted_file_bytes

        json_hint = "--json" in raw_tokens
        try:
            parser = _ProposalsArgumentParser()
            ns = parser.parse_args(raw_tokens)
            if ns.help_flag:
                parser.print_help(file=printer.get_original_stderr())
                sys.exit(0)
            if not ns.subcommand:
                raise ValueError(
                    "Missing proposals subcommand (expected: list, show, approve, reject)"
                )
            if ns.subcommand in ("show", "approve", "reject") and not ns.proposal_id:
                raise ValueError(f"Missing proposal_id for 'proposals {ns.subcommand}'")
            if ns.subcommand == "list" and ns.proposal_id:
                raise ValueError(
                    f"Unexpected positional argument '{ns.proposal_id}' for 'proposals list'"
                )
            if ns.status is not None and ns.subcommand != "list":
                raise ValueError("'--status' is only valid with 'proposals list'")

            json_hint = bool(ns.json_output)

            if (
                ns.subcommand == "approve"
                and ns.yes
                and os.environ.get("CONNPY_MCP_SERVER_ACTIVE") == "1"
            ):
                raise ProposalValidationError(
                    "Refusing '--yes' auto-approval while CONNPY_MCP_SERVER_ACTIVE=1 is set; "
                    "run offline CLI approvals outside the MCP server process."
                )

            policy_overrides: dict[str, object] = {}
            for key in (
                "proposal_dir",
                "proposal_key_file",
                "backup_dir",
                "backup_keep",
                "audit_log_path",
                "audit_fail_closed",
                "allow_os_retag",
            ):
                val = getattr(ns, key, None)
                if val is not None:
                    policy_overrides[key] = val

            policy_engine = PolicyEngine.from_sources(
                config=self.app.config,
                policy=policy_overrides or None,
            )
            pol_cfg = policy_engine.config
            read_only = ns.subcommand in ("list", "show")
            cfg_obj = getattr(self.app, "config", None)
            v2_active = False
            if (
                cfg_obj is not None
                and not _is_mock_obj(cfg_obj)
                and callable(getattr(cfg_obj, "_is_v2_security_active", None))
            ):
                if getattr(cfg_obj, "secret_store", None) is not None:
                    v2_active = bool(cfg_obj._is_v2_security_active())
                else:
                    eff_dir = getattr(cfg_obj, "defaultdir", "") or ""
                    if not eff_dir and getattr(cfg_obj, "file", None):
                        eff_dir = os.path.dirname(os.path.abspath(cfg_obj.file))
                    eff_kb = getattr(cfg_obj, "keybag_path", None) or (
                        os.path.join(eff_dir, "keybag.json") if eff_dir else ""
                    )
                    v2_active = bool(eff_kb and os.path.lexists(eff_kb))
            cfg_dir_str = getattr(getattr(self.app, "config", None), "defaultdir", None)
            store = ProposalStore(
                proposal_dir=str(pol_cfg.proposal_dir),
                proposal_key_file=pol_cfg.proposal_key_file,
                ttl_seconds=pol_cfg.proposal_ttl_seconds,
                max_pending_proposals=pol_cfg.max_pending_proposals,
                create_key=False,
                read_only=read_only,
                config_dir=(
                    cfg_dir_str
                    if isinstance(cfg_dir_str, str) and not _is_mock_obj(cfg_dir_str)
                    else None
                ),
            )
            con = printer._get_console()

            def _live_config_hash() -> tuple[str | None, str]:
                cfg_path = getattr(self.app.config, "file", None)
                if isinstance(cfg_path, str) and cfg_path and os.path.lexists(cfg_path):
                    try:
                        fp_live, _ = _read_trusted_file_bytes(cfg_path)
                        return os.path.abspath(cfg_path), f"file:sha256:{fp_live.sha256_hex}"
                    except OSError as exc:
                        return os.path.abspath(cfg_path), f"error:{sanitize_log_message(str(exc))}"
                return (os.path.abspath(cfg_path) if isinstance(cfg_path, str) and cfg_path else None), "unavailable"

            if ns.subcommand == "list":
                res = store.list_proposals(status=ns.status, v2_active=v2_active)
                for _pitem in res.get("proposals", []):
                    if isinstance(_pitem, dict):
                        _pitem.pop("proposal_hmac", None)
                status_counts: dict[str, int] = {}
                for item in res["proposals"]:
                    st = str(item.get("status", "unknown"))
                    status_counts[st] = status_counts.get(st, 0) + 1
                if ns.json_output:
                    printer.write_json_stdout(
                        {
                            "status": "success",
                            "success": True,
                            "proposal_dir": str(pol_cfg.proposal_dir),
                            "max_pending_proposals": pol_cfg.max_pending_proposals,
                            "status_counts": status_counts,
                            **res,
                        }
                    )
                    return

                con.print(
                    f"Proposals dir: {_sanitize_cli_display(pol_cfg.proposal_dir, single_line=True)} | "
                    f"pending: {res['pending_count']}/{pol_cfg.max_pending_proposals} | "
                    f"initialized: {res['store_initialized']}",
                    markup=False,
                    highlight=False,
                    soft_wrap=True,
                )
                if status_counts:
                    summary_parts = [f"{k}={v}" for k, v in sorted(status_counts.items())]
                    con.print(
                        "Summary: " + ", ".join(summary_parts),
                        markup=False,
                        highlight=False,
                        soft_wrap=True,
                    )
                if not res["proposals"]:
                    con.print("No proposals found.", markup=False, highlight=False, soft_wrap=True)
                else:
                    for item in res["proposals"]:
                        warn_count = len(item.get("warnings") or [])
                        line = (
                            f"- {_sanitize_cli_display(item['proposal_id'], single_line=True)} | "
                            f"{_sanitize_cli_display(item['status'], single_line=True)} | "
                            f"{_sanitize_cli_display(item['action'], single_line=True)} | "
                            f"target={_sanitize_cli_display(item['target'], single_line=True)} | "
                            f"expires={_sanitize_cli_display(item['expires_at'], single_line=True)}"
                        )
                        if warn_count:
                            line += f" | warnings={warn_count}"
                        con.print(line, markup=False, highlight=False, soft_wrap=True)
                for bad in res.get("integrity_failures", []):
                    detail = res.get("integrity_failure_details", {}).get(bad, "")
                    con.print(
                        f"INTEGRITY FAILURE [{_sanitize_cli_display(bad, single_line=True)}]: "
                        f"{_sanitize_cli_display(detail, single_line=True)}",
                        markup=False,
                        highlight=False,
                        soft_wrap=True,
                    )
                return

            if ns.subcommand == "show":
                rec = store.get_proposal(ns.proposal_id, v2_active=v2_active)
                if len(rec.diff) > MAX_PROPOSAL_DIFF_CHARS:
                    raise ProposalValidationError(
                        f"Proposal diff ({len(rec.diff)} chars) exceeds maximum allowed size ({MAX_PROPOSAL_DIFF_CHARS} chars)"
                    )
                _, live_hash = _live_config_hash()
                policy_changed = (
                    bool(rec.semantic_policy_hash)
                    and policy_engine.config.semantic_proposal_policy_hash()
                    != rec.semantic_policy_hash
                )
                if ns.json_output:
                    eff_status = rec.effective_status or rec.status
                    view = rec.to_dict()
                    view.pop("nonce", None)
                    view.pop("proposal_hmac", None)
                    view["status"] = eff_status
                    view["raw_status"] = rec.status
                    view["effective_status"] = eff_status
                    view["mutation"] = mask_node_secrets(view.get("mutation", {}))
                    view["extra_meta"] = mask_node_secrets(view.get("extra_meta", {}))
                    printer.write_json_stdout(
                        {
                            "status": "success",
                            "success": True,
                            "proposal": view,
                            "live_inventory_hash": live_hash,
                            "policy_changed_since_proposal": policy_changed,
                        }
                    )
                    return

                _render_proposal_wysiwyg(
                    con,
                    rec,
                    live_hash=live_hash,
                    policy_engine=policy_engine,
                    diff_limit=MAX_PROPOSAL_DIFF_CHARS,
                    sanitize_fn=_sanitize_cli_display,
                )
                return

            if ns.subcommand == "approve":
                if getattr(self.app.services, "mode", "local") == "remote":
                    raise ProposalValidationError(
                        "Offline proposal approval requires local inventory mode"
                    )
                cfg_path, live_hash = _live_config_hash()
                if not cfg_path:
                    raise ProposalValidationError(
                        "Inventory config.yaml path is required for proposal approval"
                    )
                rec = store.get_proposal(ns.proposal_id, v2_active=v2_active)
                if len(rec.diff) > MAX_PROPOSAL_DIFF_CHARS:
                    raise ProposalValidationError(
                        f"Proposal diff ({len(rec.diff)} chars) exceeds maximum allowed size ({MAX_PROPOSAL_DIFF_CHARS} chars)"
                    )
                eff_status = rec.effective_status or rec.status
                if eff_status == ProposalStatus.EXPIRED.value:
                    raise ProposalExpiredError(
                        f"Proposal '{rec.proposal_id}' expired at {rec.expires_at}"
                    )
                if eff_status not in (
                    ProposalStatus.PENDING.value,
                    ProposalStatus.PENDING_UNLOCK.value,
                ):
                    raise ProposalReplayError(
                        f"Proposal '{rec.proposal_id}' is already in status '{eff_status}' and cannot be re-executed"
                    )

                if not ns.yes:
                    if not sys.stdin.isatty():
                        raise ProposalValidationError(
                            "Non-interactive terminal detected; pass -y/--yes to approve non-interactively."
                        )
                    _render_proposal_wysiwyg(
                        con,
                        rec,
                        live_hash=live_hash,
                        policy_engine=policy_engine,
                        diff_limit=MAX_PROPOSAL_DIFF_CHARS,
                        sanitize_fn=_sanitize_cli_display,
                    )
                    safe_pid = _sanitize_cli_display(rec.proposal_id, single_line=True)
                    safe_act = _sanitize_cli_display(rec.action, single_line=True)
                    safe_tgt = _sanitize_cli_display(rec.target, single_line=True)
                    answer = Prompt.ask(
                        f"Apply proposal {safe_pid} ({safe_act} on '{safe_tgt}')? [y/N]",
                        default="n",
                    )
                    if str(answer or "").strip().lower() not in ("y", "yes"):
                        if ns.json_output:
                            printer.write_json_stdout(
                                {
                                    "status": "aborted",
                                    "success": False,
                                    "committed": False,
                                    "proposal_id": rec.proposal_id,
                                    "proposal_status": eff_status,
                                }
                            )
                        else:
                            con.print(
                                "Approval aborted by operator; proposal remains pending.",
                                markup=False,
                                highlight=False,
                                soft_wrap=True,
                            )
                        return

                if eff_status == ProposalStatus.PENDING_UNLOCK.value:
                    cfg_store = getattr(self.app.config, "secret_store", None)
                    if cfg_store is None:
                        raise KeybagLockedError(
                            "Vault SecretStore unavailable; unlock enc:v2 vault before approving pending_unlock proposal."
                        )
                    if cfg_store.ensure_unlocked(interactive=True) is not True:
                        raise KeybagLockedError(
                            "Vault unlock did not succeed; proposal remains pending_unlock."
                        )
                    rec = store.promote_pending_unlock_locked(rec.proposal_id)
                    eff_status = rec.effective_status or rec.status

                audit_logger = AuditLogger(
                    audit_log_path=pol_cfg.audit_log_path,
                    fail_closed=pol_cfg.audit_fail_closed,
                )
                executor = ProposalExecutor(
                    store,
                    config_path=cfg_path,
                    key_path=getattr(self.app.config, "key", None),
                    shared_config=getattr(self.app.config, "_shared_config", None),
                    anchor_path=getattr(self.app.config, "anchor_path", None),
                    backup_dir=pol_cfg.backup_dir,
                    backup_keep=pol_cfg.backup_keep,
                    policy_engine=policy_engine,
                    audit_logger=audit_logger,
                    remote_mode=False,
                    secret_store=getattr(self.app.config, "secret_store", None),
                )
                result = executor.approve_proposal(rec.proposal_id, reason=ns.reason)
                if ns.json_output:
                    printer.write_json_stdout(result)
                elif result.get("success"):
                    printer.success(
                        f"Proposal {rec.proposal_id} approved and committed "
                        f"(inventory_hash={result.get('applied_inventory_hash')})."
                    )
                else:
                    printer.error(
                        sanitize_log_message(
                            str(result.get("error") or "Proposal approval error")
                        )
                    )
                if not result.get("success"):
                    sys.exit(2)
                return

            # reject
            audit_logger = AuditLogger(
                audit_log_path=pol_cfg.audit_log_path,
                fail_closed=pol_cfg.audit_fail_closed,
            )
            cfg_path = (
                getattr(self.app.config, "file", None)
                or os.path.join(os.getcwd(), "config.yaml")
            )
            executor = ProposalExecutor(
                store,
                config_path=str(cfg_path),
                backup_dir=pol_cfg.backup_dir,
                backup_keep=pol_cfg.backup_keep,
                policy_engine=policy_engine,
                audit_logger=audit_logger,
                remote_mode=False,
            )
            result = executor.reject_proposal(ns.proposal_id, reason=ns.reason)
            if ns.json_output:
                printer.write_json_stdout(result)
            elif result.get("success"):
                printer.success(f"Proposal {result['proposal_id']} rejected.")
            else:
                printer.error(
                    sanitize_log_message(str(result.get("error") or "Proposal rejection error"))
                )
            if not result.get("success"):
                sys.exit(2)
            return

        except (
            ProposalError,
            ValueError,
            InvalidConfigurationError,
            FileNotFoundError,
            OSError,
        ) as exc:
            err_msg = sanitize_log_message(str(exc))
            if json_hint:
                printer.write_json_stdout(
                    {
                        "status": "error",
                        "success": False,
                        "error": err_msg,
                        "error_type": type(exc).__name__,
                    }
                )
            else:
                printer.error(err_msg)
            sys.exit(2)

    def _handle_mcp_print_config(self, args, raw_tokens: list[str]) -> None:
        """Validate serve/policy flags and emit a clean MCP client `mcpServers` JSON snippet."""
        if getattr(args, "ask", None):
            printer.error("Unexpected positional arguments before '--mcp'.")
            sys.exit(2)

        from ..mcp_core.policy import PolicyEngine
        from ..mcp_core.proposals import ProposalError

        epilog = (
            "Environment notice: active CONNPY_MCP_* variables are NOT embedded into "
            "generated mcpServers JSON; pass explicit CLI flags or configure mcp.policy in config.yaml."
        )
        with printer.redirect_stdout_to_stderr():
            try:
                transport, host, port, eff_trust, policy_overrides = _parse_serve_cli_args(
                    raw_tokens,
                    base_trust=bool(getattr(args, "trust", False)),
                    prog="connpy ai --mcp print-config",
                    epilog=epilog,
                )
                PolicyEngine.from_sources(
                    config=self.app.config,
                    trust=eff_trust,
                    policy=policy_overrides or None,
                )
            except (ValueError, InvalidConfigurationError, ProposalError, OSError) as exc:
                printer.error(sanitize_log_message(str(exc)))
                sys.exit(2)

            active_mcp_env = sorted(
                k for k in os.environ
                if k.startswith("CONNPY_MCP_") and k != "CONNPY_MCP_SERVER_ACTIVE"
            )
            if active_mcp_env:
                safe_names = ", ".join(sanitize_log_message(k) for k in active_mcp_env)
                printer.warning(
                    f"Ambient CONNPY_MCP_* environment variables detected ({safe_names}); "
                    "values are never exported into print-config JSON. Pass explicit flags or persist mcp.policy in config.yaml."
                )

            serve_args, url = _build_canonical_serve_args(
                args,
                transport=transport,
                host=host,
                port=port,
                policy_overrides=policy_overrides,
            )

        entry: dict[str, object] = {
            "command": "connpy",
            "args": serve_args,
        }
        if transport in ("sse", "streamable-http") and url is not None:
            entry["transport"] = transport
            entry["url"] = url

        payload = {"mcpServers": {"connpy": entry}}
        out = printer.get_original_stdout()
        out.write(json.dumps(payload, indent=2) + "\n")
        out.flush()

    def _handle_mcp_explain(self, args, raw_tokens: list[str]) -> None:
        """Dry-run Axis B MCP policy evaluation without threads, disk writes, or device sessions."""
        if getattr(args, "ask", None):
            printer.error("Unexpected positional arguments before '--mcp'.")
            sys.exit(2)

        from ..mcp_core.policy import _normalize_os_raw_with_validity
        from ..mcp_core.proposals import ProposalError, _sanitize_cli_display
        from ..mcp_core.redactor import collect_node_known_secrets, redact_output
        from ..mcp_server import ConnpyMCPServer

        with printer.redirect_stdout_to_stderr():
            try:
                ns, target_raw, cmd_raw, eff_trust, policy_overrides = _parse_explain_cli_args(
                    raw_tokens,
                    base_trust=bool(getattr(args, "trust", False)),
                )
                server = ConnpyMCPServer(
                    config=self.app.config,
                    services=self.app.services,
                    trust=eff_trust,
                    policy=policy_overrides or None,
                    dry_run=True,
                )
            except (ValueError, InvalidConfigurationError, ProposalError, OSError) as exc:
                printer.error(sanitize_log_message(str(exc)))
                sys.exit(2)

            pol = server.policy_engine.config
            policy_summary = {
                "device_mode": pol.device_mode,
                "inventory_mode": pol.inventory_mode,
                "allow_destructive": bool(pol.allow_destructive),
                "allow_folder_targets": bool(pol.allow_folder_targets),
                "allow_wildcards": bool(pol.allow_wildcards),
                "block_jumphosts": bool(pol.block_jumphosts),
                "max_target_nodes": int(pol.max_target_nodes),
                "elicit_write_folders": list(pol.elicit_write_folders),
                "trust_requested": bool(pol.trust_requested),
                "sftp_staging_enabled": bool(pol.sftp_staging_dir is not None),
                "sftp_staging_per_user": bool(pol.sftp_staging_per_user),
                "allowed_folders": list(pol.allowed_folders),
                "deny_folders": list(pol.deny_folders),
                "hide_write_tools": bool(pol.hide_write_tools),
            }
            redact_on = bool(server.output_config.redact_secrets)

            def _emit_explain_error(err_msg: str, cmds: list[str]) -> None:
                if ns.json_output:
                    printer.write_json_stdout(
                        {
                            "status": "error",
                            "success": False,
                            "mode": "explain",
                            "dry_run": True,
                            "target": target_raw,
                            "os_override": ns.os_override,
                            "commands": cmds,
                            "allowed": False,
                            "decision": "error",
                            "requires_elicitation": False,
                            "resolved_nodes": [],
                            "tiers": [],
                            "reason": err_msg,
                            "evaluations": [],
                            "policy": policy_summary,
                            "error": err_msg,
                        }
                    )
                else:
                    printer.error(_sanitize_cli_display(err_msg, single_line=True))
                sys.exit(1)

            try:
                parsed_cmds = server._parse_json_list_or_lines(cmd_raw, allow_empty_str=False)
            except ValueError as exc:
                _emit_explain_error(sanitize_log_message(str(exc)), [])

            if not parsed_cmds:
                _emit_explain_error("Parameter 'commands' must contain at least one command", [])

            redacted_cmds = [
                redact_output(str(c), known_secrets=(), enabled=redact_on)[0]
                for c in parsed_cmds
            ]

            if ns.os_override is not None:
                _, os_valid = _normalize_os_raw_with_validity(ns.os_override)
                if not os_valid:
                    _emit_explain_error(
                        f"Invalid --os override: {ns.os_override!r}",
                        redacted_cmds,
                    )

            raw_res = server.explain_policy(
                nodes_filter=target_raw,
                commands=parsed_cmds,
                os_name=ns.os_override or "",
            )

            resolved_nodes = list(raw_res.get("resolved_nodes") or [])
            evaluations = list(raw_res.get("evaluations") or [])
            if redact_on and resolved_nodes and self.app.config is not None:
                known_secs: set[str] = set()
                for nid in resolved_nodes:
                    known_secs.update(
                        collect_node_known_secrets(nid, self.app.config, decrypt_secrets=False)
                    )
                redacted_cmds = [
                    redact_output(str(c), known_secrets=known_secs, enabled=redact_on)[0]
                    for c in parsed_cmds
                ]

            if evaluations:
                raw_tiers = [str(ev.get("tier") or "") for ev in evaluations if ev.get("tier")]
            else:
                eff_os = ns.os_override or "unknown"
                raw_tiers = [
                    server._classify_explain_command_tier(c, os_name=eff_os)
                    for c in parsed_cmds
                ]
            unique_tiers = list(dict.fromkeys(raw_tiers))

            decision = str(raw_res.get("decision") or "error")
            if raw_res.get("error"):
                primary_reason = str(raw_res["error"])
            elif evaluations:
                non_allow = next(
                    (ev.get("reason") for ev in evaluations if ev.get("decision") != "allowed" and ev.get("reason")),
                    None,
                )
                primary_reason = str(non_allow or evaluations[0].get("reason") or "Policy allows execution")
            else:
                primary_reason = (
                    "Policy allows execution"
                    if raw_res.get("allowed")
                    else "Policy denies execution"
                )

            payload = {
                "status": str(raw_res.get("status") or "error"),
                "success": raw_res.get("status") == "success",
                "mode": "explain",
                "dry_run": True,
                "target": target_raw,
                "os_override": ns.os_override,
                "commands": redacted_cmds,
                "allowed": bool(raw_res.get("allowed", False)),
                "decision": decision,
                "requires_elicitation": bool(raw_res.get("requires_elicitation", False)),
                "resolved_nodes": resolved_nodes,
                "tiers": unique_tiers,
                "reason": primary_reason,
                "evaluations": evaluations,
                "policy": policy_summary,
                "error": raw_res.get("error"),
            }

        if ns.json_output:
            printer.write_json_stdout(payload)
            if payload["status"] == "error":
                sys.exit(1)
            return

        if payload["status"] == "error":
            printer.error(_sanitize_cli_display(primary_reason, single_line=True))
            sys.exit(1)

        border_style = (
            "green"
            if decision == "allowed"
            else ("yellow" if decision == "elicit_required" else "red")
        )
        nodes_preview = ", ".join(resolved_nodes[:10]) if resolved_nodes else "-"
        if len(resolved_nodes) > 10:
            nodes_preview += f" (+{len(resolved_nodes) - 10} more)"
        summary_lines = [
            f"[bold]Decision:[/bold] {_sanitize_cli_display(decision, single_line=True)}",
            f"[bold]Target:[/bold] {_sanitize_cli_display(target_raw, single_line=True)}",
            f"[bold]Resolved Nodes ({len(resolved_nodes)}):[/bold] {_sanitize_cli_display(nodes_preview, single_line=True)}",
            f"[bold]Commands:[/bold] {_sanitize_cli_display(', '.join(redacted_cmds), single_line=True)}",
            f"[bold]Tiers:[/bold] {_sanitize_cli_display(', '.join(unique_tiers) or '-', single_line=True)}",
            (
                "[bold]Policy:[/bold] "
                f"device_mode={_sanitize_cli_display(pol.device_mode, single_line=True)}, "
                f"allow_destructive={bool(pol.allow_destructive)}, "
                f"allow_folder_targets={bool(pol.allow_folder_targets)}, "
                f"allow_wildcards={bool(pol.allow_wildcards)}, "
                f"sftp_staging_enabled={bool(pol.sftp_staging_dir is not None)}, "
                f"sftp_staging_per_user={bool(pol.sftp_staging_per_user)}"
            ),
            f"[bold]Reason:[/bold] {_sanitize_cli_display(primary_reason, single_line=True)}",
        ]
        mdprint(
            Panel(
                "\n".join(summary_lines),
                title="MCP Policy Explain (Dry-Run)",
                border_style=border_style,
                expand=False,
            )
        )
        if evaluations:
            table_rows = [
                [
                    _sanitize_cli_display(ev.get("node") or "", single_line=True),
                    _sanitize_cli_display(ev.get("normalized_os") or "", single_line=True),
                    _sanitize_cli_display(ev.get("command") or "", single_line=True),
                    _sanitize_cli_display(ev.get("tier") or "", single_line=True),
                    _sanitize_cli_display(ev.get("decision") or "", single_line=True),
                    _sanitize_cli_display(ev.get("reason") or "", single_line=True),
                ]
                for ev in evaluations
            ]
            printer.table(
                "Command Policy Evaluations",
                ["Node", "OS", "Command", "Tier", "Decision", "Reason"],
                table_rows,
            )

    def _parse_auth_value(self, value):
        if not value or value.lower() in ["none", "clear"]:
            return None
        import json
        import os

        import yaml
        if os.path.exists(value):
            try:
                with open(value, "r") as f:
                    content = f.read()
                try:
                    return json.loads(content)
                except ValueError:
                    return yaml.safe_load(content)
            except Exception as e:  # noqa: BLE001
                printer.error(f"Failed to read/parse auth file '{value}': {e}")
                sys.exit(1)
        
        try:
            return json.loads(value)
        except ValueError:
            try:
                parsed = yaml.safe_load(value)
                if isinstance(parsed, dict):
                    return parsed
                raise ValueError()
            except Exception:  # noqa: BLE001
                printer.error("Auth parameter must be a valid JSON/YAML string, or a path to a JSON/YAML file.")
                sys.exit(1)
