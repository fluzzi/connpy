"""CLI handler for enc:v2 vault migration, recovery, status, verification, and slot management."""

from __future__ import annotations

import datetime
import getpass
import hashlib
import json
import os
import sys
from collections.abc import Callable
from contextlib import suppress
from copy import deepcopy
from typing import Any

import yaml
from rich.markup import escape

from .. import printer
from ..auth_token_store import TokenStore, _is_mock_obj
from ..auth_utils import (
    _PROFILE_REF_BODY_RE,
    _tokenize_compose_body,
    is_compose_expression,
    is_rsa_blob,
    sanitize_log_message,
    validate_fallback_entries,
)
from ..secret_store import (
    KEYRING_SERVICE_NAME,
    MIGRATE_JOURNAL_FILENAME,
    MIN_PASSPHRASE_STRIPPED_LEN,
    PENDING_SYNC_FLUSH_TIMEOUT_SECONDS,
    RESTORE_JOURNAL_FILENAME,
    SERVER_MIGRATE_JOURNAL_FILENAME,
    VAULT_KEYSET_FILENAME,
    SecretStore,
    VaultFileLock,
    _assert_no_active_journals_locked,
    _sync_vault_keyset_locked,
    atomic_write_0600_bytes,
    decode_legacy_rsa_bytes_literal,
    generate_node_unique_id,
    is_argon2_available,
    is_enc_v2_blob,
    parse_unlock_ttl,
    purge_session_caches,
    read_keybag_public_header,
    read_regular_0600_text,
    seal_value_with_raw_dek,
    validate_profile_name,
    validate_sso_provider_name,
    verify_live_vault_structural_coherence,
    verify_token_with_raw_dek,
)
from ..server_config import (
    _AI_SECRET_FIELD_BY_ROLE,
    _MCP_CREDENTIAL_FIELDS,
    ServerConfig,
    read_regular_0600_server_yaml_bytes,
    validate_server_doc,
)
from ..services.exceptions import (
    InvalidConfigurationError,
    KeybagIntegrityError,
    KeybagLockedError,
    LegacyCiphertextRejectedError,
    SecretStoreDependencyError,
)

_UTC = datetime.timezone.utc  # noqa: UP017

_V1_DOWNGRADE_WARNING = (
    "WARNING: Vault upgraded to enc:v2. Legacy v1 clients cannot read or decrypt enc:v2 "
    "secrets and must be upgraded before connecting or syncing."
)


def _fsync_dir(dir_path: str) -> None:
    open_flags = os.O_RDONLY | getattr(os, "O_DIRECTORY", 0)
    try:
        dir_fd = os.open(dir_path, open_flags)
    except OSError:
        return
    try:
        os.fsync(dir_fd)
    except OSError:
        pass
    finally:
        with suppress(OSError):
            os.close(dir_fd)


def _is_profile_ref_token(val: Any) -> bool:
    return (
        isinstance(val, str)
        and not is_compose_expression(val)
        and val.startswith("@")
        and not val.startswith("@@")
        and bool(_PROFILE_REF_BODY_RE.fullmatch(val[1:]))
    )


def _walk_connection_entries(connections: dict[str, Any]):
    """Yield (coord_tuple, entry_dict) for every connection entry in nested folders."""
    if not isinstance(connections, dict):
        return
    for k1, v1 in connections.items():
        if k1 == "type" or not isinstance(v1, dict):
            continue
        t1 = v1.get("type")
        if t1 == "folder":
            for k2, v2 in v1.items():
                if k2 == "type" or not isinstance(v2, dict):
                    continue
                if v2.get("type") == "subfolder":
                    for k3, v3 in v2.items():
                        if k3 == "type" or not isinstance(v3, dict):
                            continue
                        if v3.get("type") not in ("folder", "subfolder"):
                            yield (k1, k2, k3), v3
                else:
                    yield (k1, "", k2), v2
        elif t1 != "subfolder":
            yield ("", "", k1), v1


def _strip_node_bound_secrets(entry: dict[str, Any]) -> None:
    """Clear node-owned ciphertext secrets on a duplicate-ID coordinate when --strip-secrets is set."""
    pw = entry.get("password")
    if isinstance(pw, list):
        entry["password"] = [p for p in pw if _is_profile_ref_token(p)]
    elif isinstance(pw, str) and not _is_profile_ref_token(pw):
        entry["password"] = ""

    fb = entry.get("fallback")
    if fb not in (None, "", []):
        if isinstance(fb, str) and (
            _is_profile_ref_token(fb.strip())
            or (
                fb.strip().startswith("@")
                and not fb.strip().startswith("@@")
                and "," in fb.strip()
            )
        ):
            pass
        else:
            entry["fallback"] = ""

    tags = entry.get("tags")
    if isinstance(tags, dict):
        for fk in ("fallback", "_fallback"):
            if fk in tags and tags[fk] not in (None, "", []):
                val = tags[fk]
                if isinstance(val, str) and _is_profile_ref_token(val.strip()):
                    continue
                tags.pop(fk, None)


class SecurityHandler:
    """CLI handler for `connpy security` vault management commands."""

    def __init__(self, app: Any) -> None:
        self.app = app

    def dispatch(self, args: Any) -> Any:
        cfg = self.app.config
        is_server = getattr(args, "server", False) is True
        deferred_err = getattr(self.app, "_deferred_remote_init_error", None)
        if is_server and (
            (getattr(self.app, "services", None) and getattr(self.app.services, "mode", "local") == "remote")
            or deferred_err is not None
        ):
            printer.error("Server security commands (--server) are only available in local/server-side mode.")
            sys.exit(1)
        if (
            getattr(self.app, "services", None)
            and getattr(self.app.services, "mode", "local") == "remote"
            and not getattr(cfg, "file", None)
        ):
            printer.error("Security commands operate on a local vault configuration.")
            sys.exit(1)

        if is_server:
            return self._dispatch_server(args)

        action = getattr(args, "security_action", None)
        try:
            if action == "migrate":
                return self.migrate(
                    resume=bool(getattr(args, "resume", False)),
                    rollback=bool(getattr(args, "rollback", False)),
                    reject_pending_proposals=bool(getattr(args, "reject_pending_proposals", False)),
                    json_output=bool(getattr(args, "json_output", False)),
                )
            if action == "restore-recover":
                return self.restore_recover(
                    resume=bool(getattr(args, "resume", False)),
                    rollback=bool(getattr(args, "rollback", False)),
                    abandon=bool(getattr(args, "abandon", False)),
                    yes=bool(getattr(args, "yes", False)),
                    json_output=bool(getattr(args, "json_output", False)),
                )
            if action == "repair-ids":
                return self.repair_ids(
                    strip_secrets=bool(getattr(args, "strip_secrets", False)),
                    yes=bool(getattr(args, "yes", False)),
                    json_output=bool(getattr(args, "json_output", False)),
                )
            if action == "status":
                return self.status(json_output=bool(getattr(args, "json_output", False)))
            if action == "verify":
                return self.verify(
                    interactive=sys.stdin.isatty(),
                    json_output=bool(getattr(args, "json_output", False)),
                )
            if action == "unlock":
                return self.unlock(
                    ttl=getattr(args, "ttl", None),
                    no_cache=bool(getattr(args, "no_cache", False)),
                    use_recovery=bool(getattr(args, "recovery", False)),
                )
            if action == "lock":
                return self.lock()
            if action == "enroll-keyring":
                return self.enroll_keyring()
            if action == "enroll-k8s":
                return self.enroll_k8s(kek_dir=getattr(args, "kek_dir", None))
            if action == "passwd":
                return self.passwd()
            if action == "rotate-recovery":
                return self.rotate_recovery()
            if action == "retire-legacy":
                return self.retire_legacy(yes=bool(getattr(args, "yes", False)))
            printer.error(f"Unknown security subcommand: {action}")
            sys.exit(1)
        except Exception as exc:  # noqa: BLE001
            printer.error(sanitize_log_message(str(exc)))
            sys.exit(1)

    def _dispatch_server(self, args: Any) -> Any:
        """Route `connpy security --server ...` to ServerConfig / vault_domain='server'."""
        action = getattr(args, "security_action", None)
        try:
            if action == "status":
                return self.server_status(json_output=bool(getattr(args, "json_output", False)))
            if action == "verify":
                return self.server_verify(
                    interactive=sys.stdin.isatty(),
                    json_output=bool(getattr(args, "json_output", False)),
                )
            if action == "unlock":
                return self.server_unlock(
                    ttl=getattr(args, "ttl", None),
                    no_cache=bool(getattr(args, "no_cache", False)),
                    use_recovery=bool(getattr(args, "recovery", False)),
                )
            if action == "lock":
                return self.server_lock()
            if action == "enroll-keyring":
                return self.server_enroll_keyring()
            if action == "enroll-k8s":
                return self.server_enroll_k8s(kek_dir=getattr(args, "kek_dir", None))
            if action == "passwd":
                return self.server_passwd()
            if action == "rotate-recovery":
                return self.server_rotate_recovery()
            if action == "migrate":
                printer.error("Use 'connpy server migrate' for server.yaml migration.")
                sys.exit(1)
            printer.error(f"Subcommand '{action}' is not supported with --server.")
            sys.exit(1)
        except Exception as exc:  # noqa: BLE001
            printer.error(sanitize_log_message(str(exc)))
            sys.exit(1)

    def server_status(self, *, json_output: bool = False) -> dict[str, Any]:
        cfg = self.app.config
        server_root = os.path.abspath(str(cfg.defaultdir))
        store = SecretStore(server_root, vault_domain="server")
        mig_j = os.path.join(server_root, SERVER_MIGRATE_JOURNAL_FILENAME)
        has_mig = os.path.lexists(mig_j)
        try:
            st = store.get_status(repair_keyset=False)
        except Exception as exc:  # noqa: BLE001
            st = {
                "v2_active": os.path.lexists(store.keybag_path),
                "keybag_exists": os.path.lexists(store.keybag_path),
                "vault_domain": "server",
                "migration_journal_present": has_mig,
                "unlocked": False,
                "vault_keyset_repaired": False,
                "keybag_error": sanitize_log_message(str(exc)),
            }
        st = dict(st)
        st["vault_domain"] = "server"
        st["read_only_mode"] = "lockless"
        if json_output:
            printer.write_json_stdout(st)
        else:
            printer.info(escape(json.dumps(st, indent=2)))
        return st

    def server_verify(
        self,
        *,
        interactive: bool = False,
        json_output: bool = False,
    ) -> dict[str, Any]:
        cfg = self.app.config
        server_root = os.path.abspath(str(cfg.defaultdir))
        store = SecretStore(server_root, vault_domain="server")
        mig_j = os.path.join(server_root, SERVER_MIGRATE_JOURNAL_FILENAME)
        has_mig = os.path.lexists(mig_j)
        if not os.path.lexists(store.keybag_path):
            raise InvalidConfigurationError("Server vault is not using enc:v2 (server.keybag.json not found)")
        st = store.get_status(repair_keyset=False)
        try:
            unlocked = store.ensure_unlocked(interactive=interactive, merge_sidecar=False)
        except KeybagLockedError:
            if has_mig:
                res_locked = {
                    "status": "verified_structural_locked",
                    "vault_domain": "server",
                    "keyset_public_id": st.get("keyset_public_id"),
                    "active_kid": st.get("active_kid"),
                    "unlocked": False,
                    "migration_journal_present": True,
                }
                if json_output:
                    printer.write_json_stdout(res_locked)
                else:
                    printer.info("Structural verification passed while server vault is locked.")
                return res_locked
            raise
        if not unlocked:
            raise KeybagLockedError("Unable to unlock server vault for AEAD verification")

        srv_path = os.path.join(server_root, "server.yaml")
        parsed = yaml.safe_load(read_regular_0600_server_yaml_bytes(srv_path).decode("utf-8"))
        norm = validate_server_doc(parsed or {"schema_version": 1}, server_root=server_root)
        verified_tokens = 0
        for pname, pcfg in norm.get("sso", {}).get("providers", {}).items():
            if isinstance(pcfg, dict):
                sv = pcfg.get("secret")
                if isinstance(sv, str) and sv and not sv.startswith("$"):
                    store.verify_envelope(sv, owner_scope=f"sso:{pname}", field_type="sso.secret")
                    verified_tokens += 1
        ai_cfg = norm.get("ai")
        if isinstance(ai_cfg, dict):
            for role_name, ft in _AI_SECRET_FIELD_BY_ROLE.items():
                v = ai_cfg.get(f"{role_name}_api_key")
                if isinstance(v, str) and v and not v.startswith("$"):
                    store.verify_envelope(v, owner_scope="global:ai", field_type=ft)
                    verified_tokens += 1
                auth_d = ai_cfg.get(f"{role_name}_auth")
                if isinstance(auth_d, dict) and isinstance(auth_d.get("api_key"), str):
                    ak = auth_d["api_key"]
                    if ak and not ak.startswith("$"):
                        store.verify_envelope(ak, owner_scope="global:ai", field_type=ft)
                        verified_tokens += 1
            mcp_srvs = ai_cfg.get("mcp_servers")
            if isinstance(mcp_srvs, dict):
                for srv_cfg in mcp_srvs.values():
                    if not isinstance(srv_cfg, dict):
                        continue
                    for fk in _MCP_CREDENTIAL_FIELDS:
                        mv = srv_cfg.get(fk)
                        if isinstance(mv, str) and mv and not mv.startswith("$"):
                            store.verify_envelope(mv, owner_scope="global:ai", field_type="ai.engineer.api_key")
                            verified_tokens += 1
                    if isinstance(srv_cfg.get("headers"), dict):
                        for hv in srv_cfg["headers"].values():
                            if isinstance(hv, str) and hv and not hv.startswith("$"):
                                store.verify_envelope(hv, owner_scope="global:ai", field_type="ai.engineer.api_key")
                                verified_tokens += 1
        res = {
            "status": "verified",
            "vault_domain": "server",
            "keyset_public_id": st.get("keyset_public_id"),
            "active_kid": st.get("active_kid"),
            "verified_envelopes": verified_tokens,
            "migration_journal_present": has_mig,
        }
        if json_output:
            printer.write_json_stdout(res)
        else:
            printer.success(f"Server vault verified cleanly ({verified_tokens} envelopes authenticated).")
        return res

    def server_unlock(
        self,
        *,
        ttl: Any = None,
        no_cache: bool = False,
        use_recovery: bool = False,
        passphrase_provider: Callable[[str], str] | None = None,
    ) -> dict[str, Any]:
        cfg = self.app.config
        server_root = os.path.abspath(str(cfg.defaultdir))
        srv_cfg = ServerConfig(server_root, raise_on_error=True)
        eff_ttl = parse_unlock_ttl(ttl) if ttl is not None else None
        prompt_fn = passphrase_provider or getpass.getpass
        if use_recovery:
            rec = prompt_fn("Server recovery key: ")
            srv_cfg.secret_store.unlock_with_recovery(rec, ttl_seconds=eff_ttl, cache_session=not no_cache)
        else:
            pw = prompt_fn("Server vault passphrase: ")
            srv_cfg.secret_store.unlock_with_passphrase(pw, ttl_seconds=eff_ttl, cache_session=not no_cache)
        printer.success("Server vault unlocked cleanly.")
        return {"status": "unlocked", "vault_domain": "server", "cached": not no_cache}

    def server_lock(self) -> dict[str, Any]:
        cfg = self.app.config
        server_root = os.path.abspath(str(cfg.defaultdir))
        store = SecretStore(server_root, vault_domain="server")
        store.lock(local_only=False, purge_all_dir=True)
        printer.success("Server vault locked and server session caches purged.")
        return {"status": "locked", "vault_domain": "server"}

    def server_enroll_keyring(
        self,
        *,
        interactive: bool | None = None,
        passphrase_provider: Callable[[str], str] | None = None,
    ) -> dict[str, Any]:
        cfg = self.app.config
        server_root = os.path.abspath(str(cfg.defaultdir))
        srv_cfg = ServerConfig(server_root, raise_on_error=True)
        srv_cfg.bootstrap_if_virgin()
        eff_interactive = sys.stdin.isatty() if interactive is None else interactive
        res = srv_cfg.secret_store.enroll_keyring(
            config_obj=srv_cfg,
            interactive=eff_interactive,
            passphrase_provider=passphrase_provider,
        )
        printer.success(f"Server keyring slot enrolled (revision {res['revision']}).")
        return res

    def server_enroll_k8s(
        self,
        *,
        kek_dir: str | None = None,
        interactive: bool | None = None,
        passphrase_provider: Callable[[str], str] | None = None,
    ) -> dict[str, Any]:
        cfg = self.app.config
        server_root = os.path.abspath(str(cfg.defaultdir))
        srv_cfg = ServerConfig(server_root, raise_on_error=True)
        srv_cfg.bootstrap_if_virgin()
        eff_interactive = sys.stdin.isatty() if interactive is None else interactive
        res = srv_cfg.secret_store.enroll_k8s(
            kek_dir=kek_dir,
            config_obj=srv_cfg,
            interactive=eff_interactive,
            passphrase_provider=passphrase_provider,
        )
        printer.success(f"Server K8s KEK slot enrolled (revision {res['revision']}).")
        return res

    def server_passwd(
        self,
        *,
        new_passphrase: str | None = None,
        interactive: bool | None = None,
        passphrase_provider: Callable[[str], str] | None = None,
        new_passphrase_provider: Callable[[], str] | None = None,
        kdf_params: dict[str, int] | None = None,
    ) -> dict[str, Any]:
        cfg = self.app.config
        server_root = os.path.abspath(str(cfg.defaultdir))
        srv_cfg = ServerConfig(server_root, raise_on_error=True)
        srv_cfg.bootstrap_if_virgin()
        eff_interactive = sys.stdin.isatty() if interactive is None else interactive
        res = srv_cfg.secret_store.change_passphrase(
            new_passphrase=new_passphrase,
            config_obj=srv_cfg,
            interactive=eff_interactive,
            passphrase_provider=passphrase_provider,
            new_passphrase_provider=new_passphrase_provider,
            kdf_params=kdf_params,
        )
        printer.success(f"Server vault passphrase rotated (revision {res['revision']}).")
        return res

    def server_rotate_recovery(
        self,
        *,
        interactive: bool | None = None,
        passphrase_provider: Callable[[str], str] | None = None,
        confirm_provider: Callable[[str], str] | None = None,
        kdf_params: dict[str, int] | None = None,
    ) -> dict[str, Any]:
        cfg = self.app.config
        server_root = os.path.abspath(str(cfg.defaultdir))
        srv_cfg = ServerConfig(server_root, raise_on_error=True)
        srv_cfg.bootstrap_if_virgin()
        eff_interactive = sys.stdin.isatty() if interactive is None else interactive
        res = srv_cfg.secret_store.rotate_recovery(
            config_obj=srv_cfg,
            interactive=eff_interactive,
            passphrase_provider=passphrase_provider,
            confirm_provider=confirm_provider,
            kdf_params=kdf_params,
        )
        if confirm_provider is None:
            printer.warning(f"SAVE NEW SERVER RECOVERY KEY OFFLINE: {res['recovery_key']}")
        printer.success(f"Server recovery slot rotated (revision {res['revision']}).")
        return res

    @staticmethod
    def _candidate_proposal_dirs(cfg: Any) -> list[str]:
        import tempfile

        dirs: list[str] = []
        raw_cfg = getattr(cfg, "config", None)
        if isinstance(raw_cfg, dict):
            for sec in ("mcp", "policy"):
                sub = raw_cfg.get(sec)
                if isinstance(sub, dict) and isinstance(sub.get("proposal_dir"), str) and sub["proposal_dir"].strip():
                    dirs.append(os.path.abspath(sub["proposal_dir"].strip()))
        default_tmp = os.path.join(
            os.path.realpath(tempfile.gettempdir()),
            f"connpy_mcp_proposals_{os.getuid()}",
        )
        dirs.append(default_tmp)
        eff_dir = getattr(cfg, "defaultdir", "") or ""
        if eff_dir:
            dirs.append(os.path.join(eff_dir, "mcp_proposals"))
            dirs.append(os.path.join(eff_dir, "proposals"))
        unique_dirs: list[str] = []
        seen: set[str] = set()
        for d in dirs:
            norm = os.path.abspath(d)
            if norm not in seen:
                seen.add(norm)
                unique_dirs.append(norm)
        return unique_dirs

    def _check_or_reject_pending_proposals(
        self,
        cfg: Any,
        *,
        reject_pending: bool,
    ) -> int:
        from ..mcp_core.proposals import ProposalStatus, ProposalStore

        rejected_count = 0
        for pdir in self._candidate_proposal_dirs(cfg):
            hmac_key_path = os.path.join(pdir, ".proposal_hmac.key")
            if not (os.path.isdir(pdir) and os.path.exists(hmac_key_path)):
                continue
            ro_store = ProposalStore(pdir, create_key=False, read_only=True)
            all_res = ro_store.list_proposals()
            pending_items = [
                p
                for p in all_res.get("proposals", [])
                if p.get("status")
                in (ProposalStatus.PENDING.value, ProposalStatus.PENDING_UNLOCK.value)
            ]
            if not pending_items:
                continue
            if not reject_pending:
                raise InvalidConfigurationError(
                    f"{len(pending_items)} pending MCP v1 proposal(s) exist in {pdir}; "
                    "approve/reject them first or pass --reject-pending-proposals."
                )
            rw_store = ProposalStore(pdir, create_key=False, read_only=False)
            for item in pending_items:
                pid = item.get("proposal_id")
                if pid:
                    rw_store.reject_proposal(
                        pid,
                        decided_by="connpy security migrate",
                        reason="Rejected prior to enc:v2 vault migration",
                    )
                    rejected_count += 1
        return rejected_count

    @staticmethod
    def _seal_scalar_or_compose(
        raw_val: str,
        *,
        rsa_decryptor: Any,
        keyset_public_id: str,
        kid: str,
        dek: bytes,
        owner_scope: str,
        default_field_type: str,
    ) -> str:
        if raw_val == "" or _is_profile_ref_token(raw_val):
            return raw_val
        if is_enc_v2_blob(raw_val):
            raise InvalidConfigurationError(f"Unexpected enc:v2 token during v1->v2 migration in {owner_scope}")

        if is_compose_expression(raw_val):
            body = raw_val[len("compose:"):]
            tokens = _tokenize_compose_body(body)
            rebuilt: list[str] = []
            for tok_type, tok_val in tokens:
                if tok_type == "rsa_blob":
                    raw_bytes = decode_legacy_rsa_bytes_literal(tok_val)
                    pt = rsa_decryptor.decrypt(raw_bytes).decode("utf-8")
                    rebuilt.append(
                        seal_value_with_raw_dek(
                            keyset_public_id=keyset_public_id,
                            kid=kid,
                            dek=dek,
                            plaintext=pt,
                            owner_scope=owner_scope,
                            field_type="compose",
                        )
                    )
                elif tok_type in ("escaped_lit", "profile_ref"):
                    rebuilt.append("@" + tok_val)
                elif tok_type == "quoted_lit":
                    sealed_part = seal_value_with_raw_dek(
                        keyset_public_id=keyset_public_id,
                        kid=kid,
                        dek=dek,
                        plaintext=tok_val,
                        owner_scope=owner_scope,
                        field_type="compose",
                    )
                    rebuilt.append(sealed_part)
                else:
                    rebuilt.append(tok_val)
            return "compose:" + " + ".join(rebuilt)

        if is_rsa_blob(raw_val):
            raw_bytes = decode_legacy_rsa_bytes_literal(raw_val)
            pt = rsa_decryptor.decrypt(raw_bytes).decode("utf-8")
        else:
            pt = raw_val
        return seal_value_with_raw_dek(
            keyset_public_id=keyset_public_id,
            kid=kid,
            dek=dek,
            plaintext=pt,
            owner_scope=owner_scope,
            field_type=default_field_type,
        )

    @staticmethod
    def _seal_fallback_field(
        raw_fb: Any,
        *,
        rsa_decryptor: Any,
        keyset_public_id: str,
        kid: str,
        dek: bytes,
        owner_scope: str,
    ) -> Any:
        if raw_fb in (None, "", []):
            return raw_fb
        if isinstance(raw_fb, str):
            stripped = raw_fb.strip()
            if not stripped:
                return raw_fb
            if _is_profile_ref_token(stripped):
                return raw_fb
            if (
                stripped.startswith("@")
                and not stripped.startswith("@@")
                and "," in stripped
                and all(_is_profile_ref_token(p.strip()) for p in stripped.split(","))
            ):
                return raw_fb
            if is_compose_expression(stripped) or not stripped.startswith(("[", "{")):
                return SecurityHandler._seal_scalar_or_compose(
                    stripped,
                    rsa_decryptor=rsa_decryptor,
                    keyset_public_id=keyset_public_id,
                    kid=kid,
                    dek=dek,
                    owner_scope=owner_scope,
                    default_field_type="node.fallback",
                )

        entries = validate_fallback_entries(raw_fb)
        out_entries: list[Any] = []
        for item in entries:
            if isinstance(item, str):
                out_entries.append(
                    SecurityHandler._seal_scalar_or_compose(
                        item,
                        rsa_decryptor=rsa_decryptor,
                        keyset_public_id=keyset_public_id,
                        kid=kid,
                        dek=dek,
                        owner_scope=owner_scope,
                        default_field_type="node.fallback",
                    )
                )
            elif isinstance(item, dict):
                copy_item = deepcopy(item)
                pw = copy_item.get("password")
                if isinstance(pw, list):
                    copy_item["password"] = [
                        SecurityHandler._seal_scalar_or_compose(
                            p_it,
                            rsa_decryptor=rsa_decryptor,
                            keyset_public_id=keyset_public_id,
                            kid=kid,
                            dek=dek,
                            owner_scope=owner_scope,
                            default_field_type="node.fallback",
                        )
                        for p_it in pw
                    ]
                elif isinstance(pw, str) and pw != "":
                    copy_item["password"] = SecurityHandler._seal_scalar_or_compose(
                        pw,
                        rsa_decryptor=rsa_decryptor,
                        keyset_public_id=keyset_public_id,
                        kid=kid,
                        dek=dek,
                        owner_scope=owner_scope,
                        default_field_type="node.fallback",
                    )
                out_entries.append(copy_item)
        return out_entries

    @staticmethod
    def _verify_all_data_tokens_with_dek(
        data: dict[str, Any],
        *,
        keyset_public_id: str,
        deks: dict[str, bytes],
    ) -> int:
        verified = 0

        def _check_scalar(val: Any, owner_scope: str, default_ft: str) -> int:
            if not isinstance(val, str) or val == "":
                return 0
            if _is_profile_ref_token(val):
                return 0
            if is_rsa_blob(val):
                raise LegacyCiphertextRejectedError(
                    f"Legacy RSA blob present in {owner_scope} after v2 seal"
                )
            if is_compose_expression(val):
                cnt = 0
                for tok_type, tok_val in _tokenize_compose_body(val[len("compose:"):]):
                    if tok_type == "rsa_blob":
                        raise LegacyCiphertextRejectedError(
                            f"Legacy RSA blob in compose for {owner_scope}"
                        )
                    if tok_type in ("bare_lit", "quoted_lit") and is_enc_v2_blob(tok_val):
                        verify_token_with_raw_dek(
                            keyset_public_id=keyset_public_id,
                            deks=deks,
                            token=tok_val,
                            owner_scope=owner_scope,
                            field_type="compose",
                        )
                        cnt += 1
                return cnt
            if is_enc_v2_blob(val):
                verify_token_with_raw_dek(
                    keyset_public_id=keyset_public_id,
                    deks=deks,
                    token=val,
                    owner_scope=owner_scope,
                    field_type=default_ft,
                )
                return 1
            return 0

        for _coord, entry in _walk_connection_entries(data.get("connections", {})):
            uid = entry.get("unique_id")
            if not isinstance(uid, str) or not uid:
                raise KeybagIntegrityError("Migrated node is missing unique_id")
            scope = f"node:{uid}"
            pw = entry.get("password")
            if isinstance(pw, list):
                for item in pw:
                    verified += _check_scalar(item, scope, "node.password")
            else:
                verified += _check_scalar(pw, scope, "node.password")
            for fb_src in (
                entry.get("fallback"),
                entry.get("tags", {}).get("fallback") if isinstance(entry.get("tags"), dict) else None,
            ):
                if fb_src in (None, "", []):
                    continue
                for fb_item in validate_fallback_entries(fb_src):
                    if isinstance(fb_item, str):
                        verified += _check_scalar(fb_item, scope, "node.fallback")
                    elif isinstance(fb_item, dict):
                        fb_pw = fb_item.get("password")
                        if isinstance(fb_pw, list):
                            for p in fb_pw:
                                verified += _check_scalar(p, scope, "node.fallback")
                        else:
                            verified += _check_scalar(fb_pw, scope, "node.fallback")

        for pname, prof in data.get("profiles", {}).items():
            if not isinstance(prof, dict):
                continue
            scope = f"profile:{pname}"
            pw = prof.get("password")
            if isinstance(pw, list):
                for item in pw:
                    verified += _check_scalar(item, scope, "node.password")
            else:
                verified += _check_scalar(pw, scope, "node.password")
            if prof.get("fallback") not in (None, "", []):
                for fb_item in validate_fallback_entries(prof["fallback"]):
                    if isinstance(fb_item, str):
                        verified += _check_scalar(fb_item, scope, "node.fallback")
                    elif isinstance(fb_item, dict):
                        fb_pw = fb_item.get("password")
                        if isinstance(fb_pw, list):
                            for p in fb_pw:
                                verified += _check_scalar(p, scope, "node.fallback")
                        else:
                            verified += _check_scalar(fb_pw, scope, "node.fallback")

        ai_cfg = data.get("config", {}).get("ai")
        if isinstance(ai_cfg, dict):
            for key, ft in (("engineer_api_key", "ai.engineer.api_key"), ("architect_api_key", "ai.architect.api_key")):
                v = ai_cfg.get(key)
                if is_enc_v2_blob(v):
                    verify_token_with_raw_dek(
                        keyset_public_id=keyset_public_id,
                        deks=deks,
                        token=v,
                        owner_scope="global:ai",
                        field_type=ft,
                    )
                    verified += 1
            for auth_k, ft in (("engineer_auth", "ai.engineer.api_key"), ("architect_auth", "ai.architect.api_key")):
                auth_dict = ai_cfg.get(auth_k)
                if isinstance(auth_dict, dict) and is_enc_v2_blob(auth_dict.get("api_key")):
                    verify_token_with_raw_dek(
                        keyset_public_id=keyset_public_id,
                        deks=deks,
                        token=auth_dict["api_key"],
                        owner_scope="global:ai",
                        field_type=ft,
                    )
                    verified += 1

        sso_cfg = data.get("config", {}).get("sso")
        if isinstance(sso_cfg, dict) and isinstance(sso_cfg.get("providers"), dict):
            for prov_name, prov_data in sso_cfg["providers"].items():
                if isinstance(prov_data, dict) and is_enc_v2_blob(prov_data.get("secret")):
                    verify_token_with_raw_dek(
                        keyset_public_id=keyset_public_id,
                        deks=deks,
                        token=prov_data["secret"],
                        owner_scope=f"sso:{prov_name}",
                        field_type="sso.secret",
                    )
                    verified += 1

        return verified

    def _migrate_resume(self, cfg: Any, journal_path: str) -> dict[str, Any]:
        journal = json.loads(read_regular_0600_text(journal_path, strict_mode=True))
        state = journal.get("state")
        if state not in ("staging", "committing"):
            raise KeybagIntegrityError(f"Unsupported migration journal state: {state!r}")

        config_dir = cfg.defaultdir
        pub_id = str(journal["keyset_public_id"])
        target_kb_sha = str(journal["target_keybag_sha256"])
        target_cfg_sha = str(journal["target_config_sha256"])
        staged_kb = str(journal["staged_keybag_path"])
        staged_cfg = str(journal["staged_config_path"])
        keyring_acc = journal.get("keyring_account")

        with cfg._mutation_lock, VaultFileLock(config_dir, non_blocking=True):
            _assert_no_active_journals_locked(config_dir, allow_migrate_journal=True)
            if state == "staging":
                if keyring_acc:
                    kr = TokenStore._get_secure_keyring_backend()
                    raw_kr = None
                    if kr is not None:
                        with suppress(Exception):
                            raw_kr = TokenStore._call_keyring_with_timeout(
                                kr.get_password, KEYRING_SERVICE_NAME, keyring_acc
                            )
                    if not raw_kr:
                        raise InvalidConfigurationError(
                            "Migration interrupted in staging state before keyring commit; run 'connpy security migrate --rollback'."
                        )
                journal["state"] = "committing"
                atomic_write_0600_bytes(journal_path, json.dumps(journal, indent=2).encode("utf-8"))

            # Idempotent committing phase (offline while vault is locked!)
            if os.path.lexists(staged_kb):
                kb_bytes = read_regular_0600_text(staged_kb, strict_mode=True, max_bytes=2 * 1048576).encode("utf-8")
                if hashlib.sha256(kb_bytes).hexdigest() != target_kb_sha:
                    raise KeybagIntegrityError("Staged keybag SHA-256 mismatch during --resume")
                os.replace(staged_kb, cfg.keybag_path)
            elif os.path.lexists(cfg.keybag_path):
                kb_bytes = read_regular_0600_text(cfg.keybag_path, strict_mode=True, max_bytes=2 * 1048576).encode("utf-8")
                if hashlib.sha256(kb_bytes).hexdigest() != target_kb_sha:
                    raise KeybagIntegrityError("Committed keybag SHA-256 mismatch during --resume")
            else:
                raise KeybagIntegrityError("Neither staged nor live keybag.json found during --resume")

            _sync_vault_keyset_locked(config_dir, pub_id, allow_migrate_journal=True)

            if os.path.lexists(staged_cfg):
                cfg_bytes = read_regular_0600_text(staged_cfg, strict_mode=True, max_bytes=16 * 1048576).encode("utf-8")
                if hashlib.sha256(cfg_bytes).hexdigest() != target_cfg_sha:
                    raise KeybagIntegrityError("Staged config.yaml SHA-256 mismatch during --resume")
                os.replace(staged_cfg, cfg.file)
            elif os.path.lexists(cfg.file):
                cfg_bytes = read_regular_0600_text(cfg.file, strict_mode=True, max_bytes=16 * 1048576).encode("utf-8")
                if hashlib.sha256(cfg_bytes).hexdigest() != target_cfg_sha:
                    raise KeybagIntegrityError("Committed config.yaml SHA-256 mismatch during --resume")
            else:
                raise KeybagIntegrityError("Neither staged nor live config.yaml found during --resume")

            _fsync_dir(config_dir)

            with suppress(OSError):
                if os.path.lexists(cfg.cachefile):
                    os.unlink(cfg.cachefile)

            # Reload live config in memory safely before removing journal last
            live_data = yaml.safe_load(
                read_regular_0600_text(cfg.file, strict_mode=True, max_bytes=16 * 1048576)
            )
            cfg.config.clear()
            cfg.config.update(deepcopy(live_data["config"]))
            cfg.connections.clear()
            cfg.connections.update(deepcopy(live_data["connections"]))
            cfg.profiles.clear()
            cfg.profiles.update(deepcopy(live_data["profiles"]))
            cfg._loaded_config_sha256 = target_cfg_sha
            cfg._recovery_readonly = False
            cfg._invalidate_connections_index_unlocked()

            with suppress(OSError):
                if os.path.lexists(staged_kb):
                    os.unlink(staged_kb)
            with suppress(OSError):
                if os.path.lexists(staged_cfg):
                    os.unlink(staged_cfg)
            os.unlink(journal_path)
            _fsync_dir(config_dir)

        printer.success("Migration resumed and finalized cleanly.")
        printer.warning(_V1_DOWNGRADE_WARNING)
        self._flush_pending_sync_after_security_op()
        return {"status": "migrated", "resumed": True, "keyset_public_id": pub_id}

    def _migrate_rollback(self, cfg: Any, journal_path: str) -> dict[str, Any]:
        journal = json.loads(read_regular_0600_text(journal_path, strict_mode=True))
        config_dir = cfg.defaultdir
        src_cfg_sha = str(journal["source_config_sha256"])
        src_osk_sha = str(journal["source_osk_sha256"])
        bak_cfg = str(journal["bak_config_path"])
        bak_osk = str(journal["bak_osk_path"])
        staged_kb = str(journal["staged_keybag_path"])
        staged_cfg = str(journal["staged_config_path"])
        keyring_acc = journal.get("keyring_account")

        with cfg._mutation_lock, VaultFileLock(config_dir, non_blocking=True):
            _assert_no_active_journals_locked(config_dir, allow_migrate_journal=True)
            if os.path.lexists(bak_cfg):
                bak_cfg_bytes = read_regular_0600_text(bak_cfg, strict_mode=True, max_bytes=16 * 1048576).encode("utf-8")
                if hashlib.sha256(bak_cfg_bytes).hexdigest() != src_cfg_sha:
                    raise KeybagIntegrityError("Backup config.yaml.v1.bak SHA-256 mismatch during --rollback")
                atomic_write_0600_bytes(cfg.file, bak_cfg_bytes)
            if os.path.lexists(bak_osk):
                bak_osk_bytes = read_regular_0600_text(bak_osk, strict_mode=True, max_bytes=1048576).encode("utf-8")
                if hashlib.sha256(bak_osk_bytes).hexdigest() != src_osk_sha:
                    raise KeybagIntegrityError("Backup .osk.bak SHA-256 mismatch during --rollback")
                atomic_write_0600_bytes(cfg.key, bak_osk_bytes)

            for p in (
                cfg.keybag_path,
                os.path.join(config_dir, VAULT_KEYSET_FILENAME),
                staged_kb,
                staged_cfg,
                cfg.cachefile,
            ):
                if p and os.path.lexists(p):
                    with suppress(OSError):
                        os.unlink(p)

            if keyring_acc:
                kr = TokenStore._get_secure_keyring_backend()
                if kr is not None:
                    with suppress(Exception):
                        TokenStore._call_keyring_with_timeout(
                            kr.delete_password,
                            KEYRING_SERVICE_NAME,
                            keyring_acc,
                            write_scope_uri=keyring_acc,
                        )

            purge_session_caches(config_dir, None)
            if cfg.secret_store is not None:
                cfg.secret_store.lock(local_only=False, purge_all_dir=True)

            if os.path.lexists(cfg.file):
                restored = yaml.safe_load(
                    read_regular_0600_text(cfg.file, strict_mode=True, max_bytes=16 * 1048576)
                )
                cfg.config.clear()
                cfg.config.update(deepcopy(restored["config"]))
                cfg.connections.clear()
                cfg.connections.update(deepcopy(restored["connections"]))
                cfg.profiles.clear()
                cfg.profiles.update(deepcopy(restored["profiles"]))
                cfg._loaded_config_sha256 = src_cfg_sha
            cfg._recovery_readonly = False
            cfg._invalidate_connections_index_unlocked()

            with suppress(OSError):
                if os.path.lexists(bak_cfg):
                    os.unlink(bak_cfg)
            with suppress(OSError):
                if os.path.lexists(bak_osk):
                    os.unlink(bak_osk)

            os.unlink(journal_path)
            _fsync_dir(config_dir)

        printer.success("Vault migration rolled back cleanly to v1 state.")
        return {"status": "rolled_back"}

    def migrate(
        self,
        *,
        resume: bool = False,
        rollback: bool = False,
        reject_pending_proposals: bool = False,
        passphrase_provider: Callable[[str], str] | None = None,
        confirm_passphrase_provider: Callable[[str], str] | None = None,
        confirm_recovery_provider: Callable[[str], str] | None = None,
        kdf_params: dict[str, int] | None = None,
        _on_phase_c_stage: Callable[[str], None] | None = None,
        json_output: bool = False,
    ) -> dict[str, Any]:
        """Execute crash-journaled three-phase v1 -> enc:v2 vault migration."""
        cfg = self.app.config
        config_dir = cfg.defaultdir
        journal_path = os.path.join(config_dir, MIGRATE_JOURNAL_FILENAME)

        if resume and rollback:
            raise InvalidConfigurationError("Cannot specify both --resume and --rollback")
        if resume:
            if not os.path.lexists(journal_path):
                raise InvalidConfigurationError("No interrupted migration journal found to resume")
            return self._migrate_resume(cfg, journal_path)
        if rollback:
            if not os.path.lexists(journal_path):
                raise InvalidConfigurationError("No interrupted migration journal found to roll back")
            return self._migrate_rollback(cfg, journal_path)

        if os.path.lexists(journal_path):
            raise InvalidConfigurationError(
                f"Interrupted migration journal exists ({journal_path}); run --resume or --rollback first."
            )
        if not is_argon2_available():
            raise SecretStoreDependencyError(
                "Argon2id support is required for enc:v2 migration; install connpy[security] (argon2-cffi) or libargon2."
            )

        # Phase A: brief lock to snapshot v1 files, validate profile names & proposals, verify 100% RSA decrypt
        with cfg._mutation_lock, VaultFileLock(config_dir, non_blocking=True):
            _assert_no_active_journals_locked(config_dir, allow_migrate_journal=True)
            if os.path.lexists(cfg.keybag_path) or cfg.config.get("min_security_version", 1) >= 2:
                raise InvalidConfigurationError("Vault is already upgraded to enc:v2")

            src_cfg_bytes = read_regular_0600_text(cfg.file, strict_mode=True, max_bytes=16 * 1048576).encode("utf-8")
            src_osk_bytes = read_regular_0600_text(cfg.key, strict_mode=True, max_bytes=1048576).encode("utf-8")
            src_cfg_sha = hashlib.sha256(src_cfg_bytes).hexdigest()
            src_osk_sha = hashlib.sha256(src_osk_bytes).hexdigest()

            raw_data = yaml.safe_load(src_cfg_bytes.decode("utf-8"))
            cfg._validate_config_strict(raw_data, allow_dup_diag=False)

            # Validate every legacy profile name before sealing
            bad_profiles: list[str] = []
            for pname in raw_data.get("profiles", {}):
                try:
                    validate_profile_name(pname)
                except InvalidConfigurationError:
                    bad_profiles.append(str(pname))
            if bad_profiles:
                raise InvalidConfigurationError(
                    f"Invalid legacy profile name(s) {bad_profiles}; rename or delete them with 'connpy profile' before migrating."
                )

            self._check_or_reject_pending_proposals(cfg, reject_pending=reject_pending_proposals)

            from Crypto.Cipher import PKCS1_OAEP
            from Crypto.PublicKey import RSA

            rsa_key = RSA.import_key(src_osk_bytes)
            rsa_decryptor = PKCS1_OAEP.new(rsa_key)

            # Verify 100% legacy RSA decryption succeeds before releasing lock
            def _verify_v1_rsa(val: Any, ctx: str) -> None:
                if isinstance(val, str):
                    if is_rsa_blob(val):
                        try:
                            rsa_decryptor.decrypt(decode_legacy_rsa_bytes_literal(val)).decode("utf-8")
                        except Exception as exc:  # noqa: BLE001
                            raise InvalidConfigurationError(
                                f"Failed to decrypt legacy RSA secret at {ctx}: {exc}"
                            ) from None
                    elif is_compose_expression(val):
                        for tok_type, tok_val in _tokenize_compose_body(val[len("compose:"):]):
                            if tok_type == "rsa_blob":
                                try:
                                    rsa_decryptor.decrypt(decode_legacy_rsa_bytes_literal(tok_val)).decode("utf-8")
                                except Exception as exc:  # noqa: BLE001
                                    raise InvalidConfigurationError(
                                        f"Failed to decrypt legacy RSA secret in compose at {ctx}: {exc}"
                                    ) from None
                elif isinstance(val, list):
                    for it in val:
                        _verify_v1_rsa(it, ctx)
                elif isinstance(val, dict):
                    for v_it in val.values():
                        _verify_v1_rsa(v_it, ctx)

            _verify_v1_rsa(raw_data["connections"], "connections")
            _verify_v1_rsa(raw_data["profiles"], "profiles")
            _verify_v1_rsa(raw_data["config"].get("ai"), "config.ai")
            _verify_v1_rsa(raw_data["config"].get("sso"), "config.sso")
            snapshot_data = deepcopy(raw_data)

        # Phase B (strictly lock-free): interactive prompts, Argon2id KDF, and full enc:v2 sealing
        pw_fn = passphrase_provider or getpass.getpass
        passphrase = pw_fn("New vault passphrase (min 12 non-whitespace chars): ")
        if not isinstance(passphrase, str) or len(passphrase.strip()) < MIN_PASSPHRASE_STRIPPED_LEN:
            raise InvalidConfigurationError(
                f"Passphrase must contain at least {MIN_PASSPHRASE_STRIPPED_LEN} non-whitespace characters"
            )
        conf_fn = confirm_passphrase_provider or pw_fn
        confirm_pw = conf_fn("Confirm new vault passphrase: ")
        if confirm_pw != passphrase:
            raise InvalidConfigurationError("Passphrase confirmation did not match")

        kr_backend = TokenStore._get_secure_keyring_backend()
        bundle = cfg.secret_store.build_initial_migration_bundle(
            dir_hash16=cfg.secret_store.dir_hash16,
            passphrase=passphrase,
            kdf_params=kdf_params,
            include_keyring_slot=(kr_backend is not None),
        )
        keybag_dict = bundle["keybag_dict"]
        dek = bundle["dek"]
        kid = bundle["active_kid"]
        pub_id = bundle["keyset_public_id"]
        recovery_key = bundle["recovery_key"]
        keyring_account = bundle["keyring_account"]
        keyring_secret = bundle["keyring_secret"]

        if confirm_recovery_provider is not None:
            entered = confirm_recovery_provider(recovery_key)
            if entered != recovery_key and entered.replace("-", "").lower() != recovery_key.replace("-", "").lower()[-8:]:
                raise InvalidConfigurationError("Recovery key confirmation did not match")
        elif passphrase_provider is None and confirm_passphrase_provider is None:
            printer.warning(f"SAVE YOUR RECOVERY KEY OFFLINE: {recovery_key}")

        target_data = deepcopy(snapshot_data)
        target_data["config"]["min_security_version"] = 2

        seen_uids: set[str] = set()
        for coord, entry in _walk_connection_entries(target_data["connections"]):
            uid = entry.get("unique_id")
            if not isinstance(uid, str) or not uid:
                uid = generate_node_unique_id()
                entry["unique_id"] = uid
            if uid in seen_uids:
                raise InvalidConfigurationError(f"Duplicate node unique_id {uid!r} at {coord}; run 'repair-ids' first")
            seen_uids.add(uid)
            scope = f"node:{uid}"
            pw = entry.get("password", "")
            if isinstance(pw, list):
                entry["password"] = [
                    self._seal_scalar_or_compose(
                        item,
                        rsa_decryptor=rsa_decryptor,
                        keyset_public_id=pub_id,
                        kid=kid,
                        dek=dek,
                        owner_scope=scope,
                        default_field_type="node.password",
                    )
                    for item in pw
                ]
            elif isinstance(pw, str) and pw != "":
                entry["password"] = self._seal_scalar_or_compose(
                    pw,
                    rsa_decryptor=rsa_decryptor,
                    keyset_public_id=pub_id,
                    kid=kid,
                    dek=dek,
                    owner_scope=scope,
                    default_field_type="node.password",
                )
            if "fallback" in entry and entry["fallback"] not in (None, "", []):
                entry["fallback"] = self._seal_fallback_field(
                    entry["fallback"],
                    rsa_decryptor=rsa_decryptor,
                    keyset_public_id=pub_id,
                    kid=kid,
                    dek=dek,
                    owner_scope=scope,
                )
            if isinstance(entry.get("tags"), dict) and entry["tags"].get("fallback") not in (None, "", []):
                entry["tags"]["fallback"] = self._seal_fallback_field(
                    entry["tags"]["fallback"],
                    rsa_decryptor=rsa_decryptor,
                    keyset_public_id=pub_id,
                    kid=kid,
                    dek=dek,
                    owner_scope=scope,
                )

        for pname, prof in target_data["profiles"].items():
            if not isinstance(prof, dict):
                continue
            scope = f"profile:{pname}"
            pw = prof.get("password", "")
            if isinstance(pw, list):
                prof["password"] = [
                    self._seal_scalar_or_compose(
                        item,
                        rsa_decryptor=rsa_decryptor,
                        keyset_public_id=pub_id,
                        kid=kid,
                        dek=dek,
                        owner_scope=scope,
                        default_field_type="node.password",
                    )
                    for item in pw
                ]
            elif isinstance(pw, str) and pw != "":
                prof["password"] = self._seal_scalar_or_compose(
                    pw,
                    rsa_decryptor=rsa_decryptor,
                    keyset_public_id=pub_id,
                    kid=kid,
                    dek=dek,
                    owner_scope=scope,
                    default_field_type="node.password",
                )
            if "fallback" in prof and prof["fallback"] not in (None, "", []):
                prof["fallback"] = self._seal_fallback_field(
                    prof["fallback"],
                    rsa_decryptor=rsa_decryptor,
                    keyset_public_id=pub_id,
                    kid=kid,
                    dek=dek,
                    owner_scope=scope,
                )

        ai_cfg = target_data["config"].get("ai")
        if isinstance(ai_cfg, dict):
            for key, ft in (("engineer_api_key", "ai.engineer.api_key"), ("architect_api_key", "ai.architect.api_key")):
                val = ai_cfg.get(key)
                if isinstance(val, str) and val != "" and not val.startswith(("$", "@")):
                    if is_rsa_blob(val):
                        val = rsa_decryptor.decrypt(decode_legacy_rsa_bytes_literal(val)).decode("utf-8")
                    ai_cfg[key] = seal_value_with_raw_dek(
                        keyset_public_id=pub_id,
                        kid=kid,
                        dek=dek,
                        plaintext=val,
                        owner_scope="global:ai",
                        field_type=ft,
                    )
            for auth_k, ft in (("engineer_auth", "ai.engineer.api_key"), ("architect_auth", "ai.architect.api_key")):
                ad = ai_cfg.get(auth_k)
                if isinstance(ad, dict) and isinstance(ad.get("api_key"), str) and ad["api_key"] != "" and not ad["api_key"].startswith(("$", "@")):
                    ak = ad["api_key"]
                    if is_rsa_blob(ak):
                        ak = rsa_decryptor.decrypt(decode_legacy_rsa_bytes_literal(ak)).decode("utf-8")
                    ad["api_key"] = seal_value_with_raw_dek(
                        keyset_public_id=pub_id,
                        kid=kid,
                        dek=dek,
                        plaintext=ak,
                        owner_scope="global:ai",
                        field_type=ft,
                    )

        sso_cfg = target_data["config"].get("sso")
        if isinstance(sso_cfg, dict) and isinstance(sso_cfg.get("providers"), dict):
            for prov_name, prov_data in sso_cfg["providers"].items():
                if not isinstance(prov_data, dict):
                    continue
                validate_sso_provider_name(prov_name)
                sec_val = prov_data.get("secret")
                if isinstance(sec_val, str) and sec_val != "" and not sec_val.startswith("$"):
                    if is_rsa_blob(sec_val):
                        sec_val = rsa_decryptor.decrypt(decode_legacy_rsa_bytes_literal(sec_val)).decode("utf-8")
                    prov_data["secret"] = seal_value_with_raw_dek(
                        keyset_public_id=pub_id,
                        kid=kid,
                        dek=dek,
                        plaintext=sec_val,
                        owner_scope=f"sso:{prov_name}",
                        field_type="sso.secret",
                    )

        # AEAD verify every sealed token in target_data BEFORE acquiring Phase C commit locks
        self._verify_all_data_tokens_with_dek(
            target_data,
            keyset_public_id=pub_id,
            deks={kid: dek},
        )

        from ..configfile import NoAliasDumper

        staged_kb_bytes = json.dumps(keybag_dict, indent=2, sort_keys=False).encode("utf-8")
        staged_cfg_bytes = yaml.dump(
            target_data,
            Dumper=NoAliasDumper,
            default_flow_style=False,
            sort_keys=False,
        ).encode("utf-8")
        target_kb_sha = hashlib.sha256(staged_kb_bytes).hexdigest()
        target_cfg_sha = hashlib.sha256(staged_cfg_bytes).hexdigest()

        bak_cfg_path = os.path.join(config_dir, "config.yaml.v1.bak")
        bak_osk_path = os.path.join(config_dir, ".osk.bak")
        staged_kb_path = os.path.join(config_dir, ".keybag.json.staged")
        staged_cfg_path = os.path.join(config_dir, ".config.yaml.staged")

        def _hook(stage: str) -> None:
            if _on_phase_c_stage is not None:
                _on_phase_c_stage(stage)

        # Phase C: CAS verification -> crash journal -> keyring -> atomic commit
        with cfg._mutation_lock, VaultFileLock(config_dir, non_blocking=True):
            _assert_no_active_journals_locked(config_dir, allow_migrate_journal=True)
            cur_cfg_bytes = read_regular_0600_text(cfg.file, strict_mode=True, max_bytes=16 * 1048576).encode("utf-8")
            cur_osk_bytes = read_regular_0600_text(cfg.key, strict_mode=True, max_bytes=1048576).encode("utf-8")
            if hashlib.sha256(cur_cfg_bytes).hexdigest() != src_cfg_sha:
                raise InvalidConfigurationError("Concurrent modification detected on config.yaml during migration")
            if hashlib.sha256(cur_osk_bytes).hexdigest() != src_osk_sha:
                raise InvalidConfigurationError("Concurrent modification detected on .osk during migration")

            self._check_or_reject_pending_proposals(cfg, reject_pending=reject_pending_proposals)

            # Overwrite any stale pre-journal backup/staged remnants cleanly
            atomic_write_0600_bytes(bak_cfg_path, src_cfg_bytes)
            atomic_write_0600_bytes(bak_osk_path, src_osk_bytes)
            atomic_write_0600_bytes(staged_kb_path, staged_kb_bytes)
            atomic_write_0600_bytes(staged_cfg_path, staged_cfg_bytes)

            journal_doc = {
                "version": 1,
                "state": "staging",
                "created_at": datetime.datetime.now(_UTC).isoformat(),
                "source_config_sha256": src_cfg_sha,
                "source_osk_sha256": src_osk_sha,
                "keyset_public_id": pub_id,
                "keyring_account": keyring_account,
                "target_keybag_sha256": target_kb_sha,
                "target_config_sha256": target_cfg_sha,
                "bak_config_path": bak_cfg_path,
                "bak_osk_path": bak_osk_path,
                "staged_keybag_path": staged_kb_path,
                "staged_config_path": staged_cfg_path,
            }
            atomic_write_0600_bytes(journal_path, json.dumps(journal_doc, indent=2).encode("utf-8"))
            _hook("journal_staging")

            if keyring_account and keyring_secret and kr_backend is not None:
                TokenStore._call_keyring_with_timeout(
                    kr_backend.set_password,
                    KEYRING_SERVICE_NAME,
                    keyring_account,
                    keyring_secret,
                    write_scope_uri=keyring_account,
                )
            _hook("keyring_written")

            journal_doc["state"] = "committing"
            atomic_write_0600_bytes(journal_path, json.dumps(journal_doc, indent=2).encode("utf-8"))
            _hook("journal_committing")

            os.replace(staged_kb_path, cfg.keybag_path)
            _hook("keybag_replaced")

            _sync_vault_keyset_locked(config_dir, pub_id, allow_migrate_journal=True)
            _hook("vault_keyset_synced")

            os.replace(staged_cfg_path, cfg.file)
            _fsync_dir(config_dir)
            _hook("config_replaced")

            with suppress(OSError):
                if os.path.lexists(cfg.cachefile):
                    os.unlink(cfg.cachefile)

            cfg.config.clear()
            cfg.config.update(deepcopy(target_data["config"]))
            cfg.connections.clear()
            cfg.connections.update(deepcopy(target_data["connections"]))
            cfg.profiles.clear()
            cfg.profiles.update(deepcopy(target_data["profiles"]))
            cfg._loaded_config_sha256 = target_cfg_sha
            cfg._recovery_readonly = False
            cfg._invalidate_connections_index_unlocked()

            os.unlink(journal_path)
            _fsync_dir(config_dir)

        printer.success("Vault successfully migrated to enc:v2!")
        printer.warning(_V1_DOWNGRADE_WARNING)
        self._flush_pending_sync_after_security_op()
        out = {
            "status": "migrated",
            "keyset_public_id": pub_id,
            "active_kid": kid,
            "recovery_key": recovery_key,
            "keyring_enrolled": bool(keyring_account),
            "node_count": len(seen_uids),
        }
        if json_output:
            printer.write_json_stdout(out)
        return out

    def _flush_pending_sync_after_security_op(self) -> None:
        services = getattr(self.app, "services", None)
        sync_svc = getattr(services, "sync", None) if services is not None else None
        if sync_svc is None or _is_mock_obj(sync_svc):
            return
        fn = getattr(sync_svc, "flush_pending_sync_best_effort", None)
        if callable(fn):
            with suppress(Exception):
                fn(
                    timeout_seconds=PENDING_SYNC_FLUSH_TIMEOUT_SECONDS,
                    non_interactive=True,
                )

    def restore_recover(
        self,
        *,
        resume: bool = False,
        rollback: bool = False,
        abandon: bool = False,
        yes: bool = False,
        json_output: bool = False,
    ) -> dict[str, Any]:
        """Recover from an interrupted Drive restore (.restore.journal.json)."""
        selected = int(bool(resume)) + int(bool(rollback)) + int(bool(abandon))
        if selected != 1:
            raise InvalidConfigurationError(
                "Specify exactly one of --resume, --rollback, or --abandon."
            )
        cfg = self.app.config
        from ..services.sync_service import (
            abandon_restore_transaction,
            resume_restore_transaction,
            rollback_restore_transaction,
        )

        if resume:
            res = resume_restore_transaction(cfg)
            self._flush_pending_sync_after_security_op()
            msg = "Drive restore resumed and finalized cleanly."
        elif rollback:
            res = rollback_restore_transaction(cfg)
            msg = "Drive restore rolled back cleanly to pre-image state."
        else:
            res = abandon_restore_transaction(cfg, yes=yes)
            msg = "Corrupt restore journal abandoned cleanly after structural coherence check."

        if json_output:
            printer.write_json_stdout(res)
        else:
            printer.success(msg)
        return res

    def repair_ids(
        self,
        *,
        strip_secrets: bool = False,
        yes: bool = False,
        json_output: bool = False,
    ) -> dict[str, Any]:
        """Assign missing node unique_ids and resolve duplicate unique_ids safely."""
        cfg = self.app.config
        with cfg._mutation_lock, VaultFileLock(cfg.defaultdir):
            _assert_no_active_journals_locked(cfg.defaultdir)
            raw_text = read_regular_0600_text(cfg.file, strict_mode=True, max_bytes=16 * 1048576)
            data = yaml.safe_load(raw_text)
            cfg._validate_config_strict(data, allow_dup_diag=True)

            v2_active = bool(os.path.lexists(cfg.keybag_path) or data["config"].get("min_security_version", 1) >= 2)
            unlocked = False
            if v2_active and cfg.secret_store is not None:
                with suppress(KeybagLockedError):
                    unlocked = cfg.secret_store.ensure_unlocked(interactive=False)

            seen_uids: dict[str, tuple[str, str, str]] = {}
            reassigned: list[dict[str, Any]] = []
            assigned_missing = 0

            for coord, entry in _walk_connection_entries(data["connections"]):
                uid = entry.get("unique_id")
                if not isinstance(uid, str) or not uid:
                    new_uid = generate_node_unique_id()
                    while new_uid in seen_uids:
                        new_uid = generate_node_unique_id()
                    entry["unique_id"] = new_uid
                    seen_uids[new_uid] = coord
                    assigned_missing += 1
                    continue

                if uid not in seen_uids:
                    seen_uids[uid] = coord
                    continue

                # Duplicate UID found!
                new_uid = generate_node_unique_id()
                while new_uid in seen_uids:
                    new_uid = generate_node_unique_id()

                def _fb_needs_node_rekey(val: Any) -> bool:
                    if val in (None, "", []):
                        return False
                    if isinstance(val, str):
                        s = val.strip()
                        if is_enc_v2_blob(s) or is_compose_expression(s):
                            return True
                        if _is_profile_ref_token(s):
                            return False
                        if s.startswith("@") and not s.startswith("@@") and "," in s:
                            parts = [p.strip() for p in s.split(",") if p.strip()]
                            if parts and all(_is_profile_ref_token(p) for p in parts):
                                return False
                        return True
                    return True

                has_node_cipher = False
                pw = entry.get("password")
                if (
                    isinstance(pw, str)
                    and (is_enc_v2_blob(pw) or is_compose_expression(pw))
                ) or (
                    isinstance(pw, list)
                    and any(
                        isinstance(x, str)
                        and (is_enc_v2_blob(x) or is_compose_expression(x))
                        for x in pw
                    )
                ):
                    has_node_cipher = True
                if _fb_needs_node_rekey(entry.get("fallback")):
                    has_node_cipher = True
                elif isinstance(entry.get("tags"), dict):
                    tags_d = entry["tags"]
                    if _fb_needs_node_rekey(tags_d.get("fallback")) or _fb_needs_node_rekey(
                        tags_d.get("_fallback")
                    ):
                        has_node_cipher = True

                if has_node_cipher:
                    if unlocked and cfg.secret_store is not None:
                        from ..services.node_service import NodeService

                        rekeyed = NodeService._rekey_cloned_entry_for_new_uid(
                            cfg,
                            entry,
                            src_uid=uid,
                            new_uid=new_uid,
                        )
                        entry.clear()
                        entry.update(rekeyed)
                    elif strip_secrets:
                        if not yes:
                            raise InvalidConfigurationError(
                                f"Duplicate unique_id at {coord} holds locked secrets; pass --yes with --strip-secrets to confirm."
                            )
                        _strip_node_bound_secrets(entry)
                    else:
                        raise KeybagLockedError(
                            f"Duplicate unique_id at {coord} has node-bound secrets; unlock vault first or pass --strip-secrets --yes."
                        )

                entry["unique_id"] = new_uid
                seen_uids[new_uid] = coord
                reassigned.append({"coord": coord, "old_uid": uid, "new_uid": new_uid})

            cfg._allow_recovery_write = True
            cfg._recovery_write_scope = "repair-ids"
            try:
                cfg.config.clear()
                cfg.config.update(deepcopy(data["config"]))
                cfg.connections.clear()
                cfg.connections.update(deepcopy(data["connections"]))
                cfg.profiles.clear()
                cfg.profiles.update(deepcopy(data["profiles"]))
                cfg._saveconfig_unlocked(cfg.file, _raise_on_error=True)
                cfg._diagnostic_duplicate_uids = []
                cfg._recovery_readonly = False
                cfg._rebuild_uid_index_unlocked(allow_dup_diag=False)
            finally:
                cfg._allow_recovery_write = False
                cfg._recovery_write_scope = None

        out = {
            "status": "ok",
            "assigned_missing": assigned_missing,
            "reassigned_duplicates": len(reassigned),
        }
        if json_output:
            printer.write_json_stdout(out)
        else:
            printer.success(f"ID repair complete (missing assigned={assigned_missing}, duplicates fixed={len(reassigned)})")
        return out

    def status(self, *, json_output: bool = False) -> dict[str, Any]:
        """Lockless read-only inspection of enc:v2 vault state (never invokes _loadconfig or journal gate)."""
        cfg = self.app.config
        if cfg.secret_store is None:
            raise KeybagIntegrityError("SecretStore unavailable")
        migrate_j = os.path.join(cfg.defaultdir, MIGRATE_JOURNAL_FILENAME)
        restore_j = os.path.join(cfg.defaultdir, RESTORE_JOURNAL_FILENAME)
        has_any_journal = os.path.lexists(migrate_j) or os.path.lexists(restore_j)
        try:
            st = cfg.secret_store.get_status(
                repair_keyset=(not has_any_journal and not bool(getattr(cfg, "_recovery_mode", False)))
            )
        except Exception as exc:  # noqa: BLE001
            st = {
                "v2_active": os.path.lexists(cfg.keybag_path),
                "keybag_exists": os.path.lexists(cfg.keybag_path),
                "migration_journal_present": os.path.lexists(migrate_j),
                "restore_journal_present": os.path.lexists(restore_j),
                "unlocked": False,
                "vault_keyset_repaired": False,
                "keybag_error": sanitize_log_message(str(exc)),
            }
        st = dict(st)
        st["read_only_mode"] = "repaired_under_vault_lock" if st.get("vault_keyset_repaired") else "lockless"
        st["lockless_warning"] = (
            "Read-only lockless snapshot; may observe transient files during a concurrent restore or migration."
        )
        if json_output:
            printer.write_json_stdout(st)
        else:
            printer.info(escape(json.dumps(st, indent=2)))
            if not has_any_journal:
                printer.info(
                    "Note: security status reads locklessly (transient snapshot if restore/migrate is active)."
                )
        return st

    def verify(
        self,
        *,
        interactive: bool = False,
        json_output: bool = False,
    ) -> dict[str, Any]:
        """Verify keybag, .vault.keyset, and enc:v2 envelopes (read-only when recovery_mode=True or journal present)."""
        cfg = self.app.config
        migrate_j = os.path.join(cfg.defaultdir, MIGRATE_JOURNAL_FILENAME)
        restore_j = os.path.join(cfg.defaultdir, RESTORE_JOURNAL_FILENAME)
        has_migrate_j = os.path.lexists(migrate_j)
        has_restore_j = os.path.lexists(restore_j)
        has_any_journal = has_migrate_j or has_restore_j
        read_only_verify = has_any_journal or bool(getattr(cfg, "_recovery_mode", False))

        if not os.path.lexists(cfg.keybag_path):
            raise InvalidConfigurationError("Vault is not using enc:v2 (keybag.json not found)")
        if not has_any_journal and getattr(cfg, "_diagnostic_duplicate_uids", []):
            raise InvalidConfigurationError(
                f"Duplicate node unique_ids detected: {cfg._diagnostic_duplicate_uids}; run 'connpy security repair-ids'."
            )

        store = cfg.secret_store
        assert store is not None
        st = store.get_status(repair_keyset=not read_only_verify)
        try:
            unlocked = store.ensure_unlocked(interactive=interactive, merge_sidecar=False)
        except KeybagLockedError:
            if has_any_journal:
                coherence = verify_live_vault_structural_coherence(cfg.defaultdir)
                res_locked = {
                    "status": "verified_structural_locked",
                    "keyset_public_id": st.get("keyset_public_id"),
                    "active_kid": st.get("active_kid"),
                    "unlocked": False,
                    "vault_keyset_repaired": False,
                    "restore_journal_present": has_restore_j,
                    "migration_journal_present": has_migrate_j,
                    "coherence": coherence,
                }
                if json_output:
                    printer.write_json_stdout(res_locked)
                else:
                    printer.info(
                        "Structural verification passed while vault is locked (journal present; no writes performed)."
                    )
                return res_locked
            raise
        if not unlocked:
            raise KeybagLockedError("Unable to unlock vault for full AEAD verification")

        data = yaml.safe_load(read_regular_0600_text(cfg.file, strict_mode=True, max_bytes=16 * 1048576))
        cfg._validate_config_strict(data, allow_dup_diag=False)

        verified_tokens = 0

        def _verify_scalar(val: Any, owner_scope: str, default_ft: str) -> None:
            nonlocal verified_tokens
            if val in (None, "") or _is_profile_ref_token(val):
                return
            if not isinstance(val, str):
                raise InvalidConfigurationError(f"Expected string secret in {owner_scope}")
            if is_rsa_blob(val):
                raise LegacyCiphertextRejectedError(f"Legacy RSA blob in {owner_scope} ({default_ft})")
            if is_compose_expression(val):
                for tok_type, tok_val in _tokenize_compose_body(val[len("compose:"):]):
                    if tok_type == "rsa_blob":
                        raise LegacyCiphertextRejectedError(f"Legacy RSA blob in compose ({owner_scope})")
                    if tok_type in ("bare_lit", "quoted_lit") and is_enc_v2_blob(tok_val):
                        store.verify_envelope(tok_val, owner_scope=owner_scope, field_type="compose")
                        verified_tokens += 1
                return
            store.verify_envelope(val, owner_scope=owner_scope, field_type=default_ft)
            verified_tokens += 1

        for coord, entry in _walk_connection_entries(data["connections"]):
            uid = entry.get("unique_id")
            if not isinstance(uid, str) or not uid:
                raise InvalidConfigurationError(f"Node {coord} is missing required unique_id")
            scope = f"node:{uid}"
            pw = entry.get("password")
            if isinstance(pw, list):
                for it in pw:
                    _verify_scalar(it, scope, "node.password")
            else:
                _verify_scalar(pw, scope, "node.password")
            for fk in (entry.get("fallback"), entry.get("tags", {}).get("fallback") if isinstance(entry.get("tags"), dict) else None):
                if fk in (None, "", []):
                    continue
                for fb_item in validate_fallback_entries(fk):
                    if isinstance(fb_item, str):
                        _verify_scalar(fb_item, scope, "node.fallback")
                    elif isinstance(fb_item, dict):
                        fpw = fb_item.get("password")
                        if isinstance(fpw, list):
                            for pit in fpw:
                                _verify_scalar(pit, scope, "node.fallback")
                        else:
                            _verify_scalar(fpw, scope, "node.fallback")

        for pname, prof in data["profiles"].items():
            validate_profile_name(pname)
            scope = f"profile:{pname}"
            pw = prof.get("password")
            if isinstance(pw, list):
                for it in pw:
                    _verify_scalar(it, scope, "node.password")
            else:
                _verify_scalar(pw, scope, "node.password")
            if prof.get("fallback") not in (None, "", []):
                for fb_item in validate_fallback_entries(prof["fallback"]):
                    if isinstance(fb_item, str):
                        _verify_scalar(fb_item, scope, "node.fallback")
                    elif isinstance(fb_item, dict):
                        fpw = fb_item.get("password")
                        if isinstance(fpw, list):
                            for pit in fpw:
                                _verify_scalar(pit, scope, "node.fallback")
                        else:
                            _verify_scalar(fpw, scope, "node.fallback")

        ai_cfg = data["config"].get("ai")
        if isinstance(ai_cfg, dict):
            for key, ft in (("engineer_api_key", "ai.engineer.api_key"), ("architect_api_key", "ai.architect.api_key")):
                v = ai_cfg.get(key)
                if isinstance(v, str) and v != "" and not v.startswith(("$", "@")):
                    store.verify_envelope(v, owner_scope="global:ai", field_type=ft)
                    verified_tokens += 1
            for ak, ft in (("engineer_auth", "ai.engineer.api_key"), ("architect_auth", "ai.architect.api_key")):
                ad = ai_cfg.get(ak)
                if isinstance(ad, dict) and isinstance(ad.get("api_key"), str) and ad["api_key"] != "" and not ad["api_key"].startswith(("$", "@")):
                    store.verify_envelope(ad["api_key"], owner_scope="global:ai", field_type=ft)
                    verified_tokens += 1

        sso_cfg = data["config"].get("sso")
        if isinstance(sso_cfg, dict) and isinstance(sso_cfg.get("providers"), dict):
            for prov_name, prov_data in sso_cfg["providers"].items():
                if isinstance(prov_data, dict):
                    sv = prov_data.get("secret")
                    if isinstance(sv, str) and sv != "" and not sv.startswith("$"):
                        store.verify_envelope(sv, owner_scope=f"sso:{prov_name}", field_type="sso.secret")
                        verified_tokens += 1

        res = {
            "status": "verified",
            "keyset_public_id": st.get("keyset_public_id"),
            "active_kid": st.get("active_kid"),
            "verified_envelopes": verified_tokens,
            "vault_keyset_repaired": st.get("vault_keyset_repaired", False),
            "restore_journal_present": has_restore_j,
            "migration_journal_present": has_migrate_j,
        }
        if json_output:
            printer.write_json_stdout(res)
        else:
            printer.success(f"Vault verified cleanly ({verified_tokens} envelopes authenticated).")
        return res

    def unlock(
        self,
        *,
        ttl: Any = None,
        no_cache: bool = False,
        use_recovery: bool = False,
        passphrase_provider: Callable[[str], str] | None = None,
    ) -> dict[str, Any]:
        cfg = self.app.config
        if cfg.secret_store is None:
            raise KeybagIntegrityError("SecretStore unavailable")
        eff_ttl = parse_unlock_ttl(ttl) if ttl is not None else None
        prompt_fn = passphrase_provider or getpass.getpass
        if use_recovery:
            rec = prompt_fn("Recovery key: ")
            cfg.secret_store.unlock_with_recovery(rec, ttl_seconds=eff_ttl, cache_session=not no_cache)
        else:
            pw = prompt_fn("Vault passphrase: ")
            cfg.secret_store.unlock_with_passphrase(pw, ttl_seconds=eff_ttl, cache_session=not no_cache)
        printer.success("Vault unlocked cleanly.")
        self._flush_pending_sync_after_security_op()
        return {"status": "unlocked", "cached": not no_cache}

    def lock(self) -> dict[str, Any]:
        """Clear RAM key state and kernel session caches (recovery-safe even if keybag corrupt)."""
        cfg = self.app.config
        if cfg.secret_store is not None:
            cfg.secret_store.lock(local_only=False, purge_all_dir=True)
        else:
            purge_session_caches(cfg.defaultdir, None)
        printer.success("Vault locked and session caches purged.")
        return {"status": "locked"}

    def enroll_keyring(
        self,
        *,
        interactive: bool | None = None,
        passphrase_provider: Callable[[str], str] | None = None,
    ) -> dict[str, Any]:
        cfg = self.app.config
        eff_interactive = sys.stdin.isatty() if interactive is None else interactive
        res = cfg.secret_store.enroll_keyring(
            config_obj=cfg,
            interactive=eff_interactive,
            passphrase_provider=passphrase_provider,
        )
        printer.success(f"Keyring slot enrolled (revision {res['revision']}).")
        return res

    def enroll_k8s(
        self,
        *,
        kek_dir: str | None = None,
        interactive: bool | None = None,
        passphrase_provider: Callable[[str], str] | None = None,
    ) -> dict[str, Any]:
        cfg = self.app.config
        eff_interactive = sys.stdin.isatty() if interactive is None else interactive
        res = cfg.secret_store.enroll_k8s(
            kek_dir=kek_dir,
            config_obj=cfg,
            interactive=eff_interactive,
            passphrase_provider=passphrase_provider,
        )
        printer.success(f"K8s KEK slot enrolled (revision {res['revision']}).")
        return res

    def passwd(
        self,
        *,
        new_passphrase: str | None = None,
        interactive: bool | None = None,
        passphrase_provider: Callable[[str], str] | None = None,
        new_passphrase_provider: Callable[[], str] | None = None,
        kdf_params: dict[str, int] | None = None,
    ) -> dict[str, Any]:
        cfg = self.app.config
        eff_interactive = sys.stdin.isatty() if interactive is None else interactive
        res = cfg.secret_store.change_passphrase(
            new_passphrase=new_passphrase,
            config_obj=cfg,
            interactive=eff_interactive,
            passphrase_provider=passphrase_provider,
            new_passphrase_provider=new_passphrase_provider,
            kdf_params=kdf_params,
        )
        printer.success(f"Vault passphrase rotated (revision {res['revision']}).")
        return res

    def rotate_recovery(
        self,
        *,
        interactive: bool | None = None,
        passphrase_provider: Callable[[str], str] | None = None,
        confirm_provider: Callable[[str], str] | None = None,
        kdf_params: dict[str, int] | None = None,
    ) -> dict[str, Any]:
        cfg = self.app.config
        eff_interactive = sys.stdin.isatty() if interactive is None else interactive
        res = cfg.secret_store.rotate_recovery(
            config_obj=cfg,
            interactive=eff_interactive,
            passphrase_provider=passphrase_provider,
            confirm_provider=confirm_provider,
            kdf_params=kdf_params,
        )
        if confirm_provider is None:
            printer.warning(f"SAVE NEW RECOVERY KEY OFFLINE: {res['recovery_key']}")
        printer.success(f"Recovery slot rotated (revision {res['revision']}).")
        return res

    def retire_legacy(self, *, yes: bool = False) -> dict[str, Any]:
        """Safely remove legacy .osk and .osk.bak after proving full enc:v2 readiness."""
        if not yes:
            raise InvalidConfigurationError(
                "Refusing to delete legacy .osk without explicit '--yes' confirmation."
            )
        cfg = self.app.config
        journal_path = os.path.join(cfg.defaultdir, MIGRATE_JOURNAL_FILENAME)
        if os.path.lexists(journal_path):
            raise InvalidConfigurationError(
                "Cannot retire legacy .osk while .migrate.journal.json exists."
            )
        if not cfg._is_v2_security_active():
            raise InvalidConfigurationError(
                "Cannot retire legacy .osk: vault is not active on enc:v2."
            )
        if getattr(cfg, "_diagnostic_duplicate_uids", []):
            raise InvalidConfigurationError(
                "Cannot retire legacy .osk: duplicate node unique_ids exist."
            )

        with cfg._mutation_lock, VaultFileLock(cfg.defaultdir, non_blocking=True):
            _assert_no_active_journals_locked(cfg.defaultdir)
            raw_text = read_regular_0600_text(cfg.file, strict_mode=True, max_bytes=16 * 1048576)
            data = yaml.safe_load(raw_text)
            cfg._validate_config_strict(data, allow_dup_diag=False)

            # Refuse if any legacy RSA ciphertext remains anywhere
            def _scan_no_rsa(val: Any, ctx: str) -> None:
                if isinstance(val, str):
                    if is_rsa_blob(val):
                        raise LegacyCiphertextRejectedError(
                            f"Cannot retire legacy .osk: RSA ciphertext still present at {ctx}"
                        )
                    if is_compose_expression(val):
                        for tok_type, _tok_val in _tokenize_compose_body(val[len("compose:"):]):
                            if tok_type == "rsa_blob":
                                raise LegacyCiphertextRejectedError(
                                    f"Cannot retire legacy .osk: RSA ciphertext in compose at {ctx}"
                                )
                elif isinstance(val, list):
                    for item in val:
                        _scan_no_rsa(item, ctx)
                elif isinstance(val, dict):
                    for k_it, v_it in val.items():
                        _scan_no_rsa(v_it, f"{ctx}.{k_it}")

            _scan_no_rsa(data["connections"], "connections")
            _scan_no_rsa(data["profiles"], "profiles")
            _scan_no_rsa(data["config"].get("ai"), "config.ai")
            _scan_no_rsa(data["config"].get("sso"), "config.sso")

            read_keybag_public_header(cfg.keybag_path)
            removed = []
            for path in (cfg.key, os.path.join(cfg.defaultdir, ".osk.bak")):
                if path and os.path.lexists(path):
                    os.unlink(path)
                    removed.append(path)
            cfg._privatekey_obj = None
            cfg._publickey_obj = None
            _fsync_dir(cfg.defaultdir)

        printer.success("Legacy .osk retired cleanly.")
        return {"status": "retired", "removed": removed}
