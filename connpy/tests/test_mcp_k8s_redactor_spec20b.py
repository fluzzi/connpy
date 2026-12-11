"""SPEC-20B TDD & counterexample suite: 11-site ProposalRecord state_digest, v2->1 downgrade rejection, 3-state InventoryReloader, ScopedSessionRedactor JIT (0 decryptions on dry-run)."""

from __future__ import annotations

import ast
import datetime
import json
import os
import time
from copy import deepcopy
from types import SimpleNamespace
from unittest.mock import MagicMock, patch

import pytest
import yaml

from connpy.cli.ai_handler import AIHandler, _render_proposal_wysiwyg
from connpy.cli.security_handler import SecurityHandler
from connpy.configfile import _GuardedRLock, configfile
from connpy.mcp_core.policy import PolicyConfig, PolicyEngine
from connpy.mcp_core.proposals import (
    ProposalExecutor,
    ProposalIntegrityError,
    ProposalRecord,
    ProposalStatus,
    ProposalStore,
    _clone_config_in_memory,
    _compute_proposal_digest,
    _compute_state_digest,
    build_simulated_proposal_diff,
)
from connpy.mcp_core.redactor import (
    ScopedSessionRedactor,
    collect_node_known_secrets,
    redact_output,
)
from connpy.mcp_core.reloader import RELOAD_RETRY_COOLDOWN_SECONDS
from connpy.mcp_server import ConnpyMCPServer
from connpy.secret_store import (
    KEYBAG_FILENAME,
    RESTORE_JOURNAL_FILENAME,
    VAULT_KEYSET_FILENAME,
    SecretStore,
    SyncPendingLock,
    VaultFileLock,
    generate_node_unique_id,
)
from connpy.services.exceptions import (
    AADOwnerMismatchError,
    InvalidConfigurationError,
    KeybagLockedError,
    LegacyCiphertextRejectedError,
    SecretKeyMismatchError,
)
from connpy.services.sync_service import PORTABLE_KEYBAG_FILENAME, SyncService

_UTC = datetime.timezone.utc  # noqa: UP017
_FAST_KDF = {"time_cost": 1, "memory_cost": 8192, "parallelism": 1}
_PW = "CorrectHorseBatteryStaple2026!"


def _init_mcp_v2_vault(tmp_dir, *, unlock: bool = True, secret_pw: str = "dev-secret-99") -> tuple[configfile, str, str]:
    cfg_dir = tmp_dir
    cfg_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
    bundle = SecretStore.build_initial_migration_bundle(
        dir_hash16="0" * 16,
        passphrase=_PW,
        kdf_params=_FAST_KDF,
        include_keyring_slot=False,
    )
    (cfg_dir / KEYBAG_FILENAME).write_text(json.dumps(bundle["keybag_dict"], indent=2))
    os.chmod(cfg_dir / KEYBAG_FILENAME, 0o600)
    (cfg_dir / VAULT_KEYSET_FILENAME).write_text(bundle["keyset_public_id"] + "\n")
    os.chmod(cfg_dir / VAULT_KEYSET_FILENAME, 0o600)

    uid = generate_node_unique_id()
    cfg_path = cfg_dir / "config.yaml"
    base_doc = {
        "config": {"case": False, "idletime": 30, "fzf": False, "min_security_version": 2},
        "connections": {
            "edge1": {
                "host": "10.2.3.4",
                "type": "connection",
                "protocol": "ssh",
                "port": "",
                "user": "netops",
                "password": "",
                "options": "",
                "logs": "",
                "tags": {"os": "cisco_ios"},
                "jumphost": "",
                "fallback": "",
                "unique_id": uid,
            }
        },
        "profiles": {"default": {"host": "", "protocol": "ssh", "port": "", "user": "", "password": "", "options": "", "logs": "", "tags": "", "jumphost": "", "fallback": ""}},
    }
    cfg_path.write_text(yaml.safe_dump(base_doc, sort_keys=False))
    os.chmod(cfg_path, 0o600)

    cfg = configfile(conf=str(cfg_path))
    cfg.secret_store.unlock_with_passphrase(_PW, cache_session=False)
    ct = cfg.secret_store.encrypt(secret_pw, owner_scope=f"node:{uid}", field_type="node.password")
    cfg.connections["edge1"]["password"] = ct
    cfg._saveconfig(cfg.file)
    if not unlock:
        cfg.secret_store.lock(local_only=True)
    return cfg, uid, ct


def test_ast_zero_literal_eval_and_redactor_enc_v2_and_jit_dryrun(tmp_path):
    """AST asserts 0 ast.literal_eval in redactor/mcp_server; enc:v2 structurally redacted; 0 decryptions on dry-run."""
    root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    for rel in ("mcp_core/redactor.py", "mcp_server.py"):
        with open(os.path.join(root, rel), encoding="utf-8") as fp:
            src = fp.read()
        tree = ast.parse(src)
        hits = [
            n
            for n in ast.walk(tree)
            if isinstance(n, ast.Attribute)
            and n.attr == "literal_eval"
        ]
        assert hits == [], f"Forbidden ast.literal_eval in {rel}"

    with open(os.path.join(root, "mcp_server.py"), encoding="utf-8") as fp:
        mcp_tree = ast.parse(fp.read())

    _forbidden_lock_names = {"_mutation_lock", "VaultFileLock", "SyncPendingLock", "_lock"}

    def _expr_uses_forbidden_lock(expr: ast.AST) -> bool:
        return any(
            (isinstance(sub, ast.Name) and sub.id in _forbidden_lock_names)
            or (isinstance(sub, ast.Attribute) and sub.attr in _forbidden_lock_names)
            for sub in ast.walk(expr)
        )

    def _scan_async_stmt(node: ast.AST, async_name: str, out: list[str]) -> None:
        if isinstance(node, ast.FunctionDef):
            return
        if isinstance(node, ast.With):
            for item in node.items:
                if _expr_uses_forbidden_lock(item.context_expr):
                    out.append(f"{async_name}:{node.lineno}:{ast.unparse(item.context_expr)}")
        for child in ast.iter_child_nodes(node):
            _scan_async_stmt(child, async_name, out)

    async_lock_hits: list[str] = []
    for fn_node in ast.walk(mcp_tree):
        if isinstance(fn_node, ast.AsyncFunctionDef):
            for stmt in fn_node.body:
                _scan_async_stmt(stmt, fn_node.name, async_lock_hits)
    assert async_lock_hits == [], f"Direct blocking lock inside async def: {async_lock_hits}"

    # Structural enc:v2 token rule (both standalone token= and secret keyword context)
    fake_enc = "enc:v2:kid1234:aaaaaaaaaaaa:bbbbbbbbbbbb:cccccccccccccccc"
    red_txt, n = redact_output(f"token={fake_enc} leaked", known_secrets=(), enabled=True)
    assert n >= 1
    assert "[REDACTED_ENC_BLOB]" in red_txt
    assert "bbbbbbbbbbbb" not in red_txt
    red_kw, n2 = redact_output(f"secret {fake_enc}", known_secrets=(), enabled=True)
    assert n2 >= 1
    assert "[REDACTED_ENC_BLOB]" in red_kw
    assert "bbbbbbbbbbbb" not in red_kw

    # 0 decryptions on dry-run explain_policy & validate_playbook; JIT ScopedSessionRedactor clears on exit
    cfg, _uid, _ct = _init_mcp_v2_vault(tmp_path / "dryrun_vault", unlock=True)
    srv = ConnpyMCPServer(
        config=cfg,
        policy={"inventory_mode": "readonly", "device_mode": "full", "audit_log_path": "stderr"},
    )
    with patch.object(SecretStore, "decrypt", wraps=cfg.secret_store.decrypt) as dec_spy:
        ex_res = srv.explain_policy("edge1", ["show version"])
        assert ex_res["allowed"] is True
        vp_res = srv.validate_playbook(
            "tasks:\n  - name: t1\n    action: run\n    nodes: edge1\n    commands: ['show version']\n    output: stdout\n"
        )
        assert vp_res["valid"] is True
        assert dec_spy.call_count == 0

    with ScopedSessionRedactor(config_obj=cfg, targets=["edge1"], enabled=True, decrypt_secrets=True) as sr:
        assert "dev-secret-99" in sr.known_secrets
    assert sr.known_secrets == set()

    with SyncPendingLock(cfg.defaultdir, timeout=1.0), pytest.raises(RuntimeError), VaultFileLock(cfg.defaultdir):
        pass

    # Distinct sanitized templates for VAULT_LOCKED / AAD_OWNER_MISMATCH / SECRET_KEY_MISMATCH
    assert "[VAULT_LOCKED]" in srv._format_crud_error(KeybagLockedError("locked"))
    assert "[AAD_OWNER_MISMATCH]" in srv._format_crud_error(AADOwnerMismatchError("aad"))
    assert "[SECRET_KEY_MISMATCH]" in srv._format_crud_error(SecretKeyMismatchError("kid"))


def test_proposal_record_v2_state_digest_downgrade_and_pending_unlock(tmp_path):
    """All 11 ProposalRecord sites preserve state_digest; v2->1 downgrade rejected; unified VAULT_LOCKED & PENDING_UNLOCK."""
    cfg, _uid, _ct = _init_mcp_v2_vault(tmp_path / "prop_v2", unlock=True)
    prop_dir = tmp_path / "props"
    bak_dir = tmp_path / "baks"

    srv = ConnpyMCPServer(
        config=cfg,
        policy={
            "inventory_mode": "approval",
            "approval_mode": "hybrid",
            "proposal_dir": str(prop_dir),
            "backup_dir": str(bak_dir),
            "audit_log_path": "stderr",
        },
    )

    # _clone_config_in_memory initializes _restore_txn_owner, _reloading_owner_tid & secret_store
    clone = _clone_config_in_memory(cfg)
    assert hasattr(clone, "_restore_txn_owner") and clone._restore_txn_owner is None
    assert hasattr(clone, "_reloading_owner_tid") and clone._reloading_owner_tid is None
    assert clone.secret_store is not None

    # Create v2 proposal for add_node with assigned_crypto_uid & state_digest
    st_add = srv.add_node("r2", host="10.9.9.9", password="new-node-password-v2")
    assert st_add["status"] == "approval_required"
    assert st_add["proposal_version"] == 2
    assert "proposal_hmac" not in st_add
    pid = st_add["proposal_id"]

    rec = srv.proposal_store.get_proposal(pid)
    assert rec.version == 2
    assert rec.assigned_crypto_uid
    assert rec.state_digest and rec.mutation_digest
    assert rec.before_keyset_public_id == cfg.secret_store.keyset_public_id

    # Tamper state_digest -> ProposalIntegrityError on load
    pfile = prop_dir / f"{pid}.json"
    orig_json = pfile.read_text(encoding="utf-8")
    tampered = json.loads(orig_json)
    tampered["state_digest"] = "hmac-sha256:" + "0" * 64
    pfile.write_text(json.dumps(tampered), encoding="utf-8")
    os.chmod(pfile, 0o600)
    with pytest.raises(ProposalIntegrityError, match="state_digest"):
        srv.proposal_store.get_proposal(pid)

    # Tamper version 2 -> 1 downgrade -> LegacyCiphertextRejectedError!
    tampered2 = json.loads(orig_json)
    tampered2["version"] = 1
    pfile.write_text(json.dumps(tampered2), encoding="utf-8")
    os.chmod(pfile, 0o600)
    with pytest.raises(LegacyCiphertextRejectedError):
        ProposalRecord.from_dict(tampered2)

    # Restore valid v2 JSON and approve cleanly with ProposalExecutor
    pfile.write_text(orig_json, encoding="utf-8")
    os.chmod(pfile, 0o600)
    ex = ProposalExecutor(
        srv.proposal_store,
        config_path=cfg.file,
        backup_dir=str(bak_dir),
        secret_store=cfg.secret_store,
    )
    app_res = ex.approve_proposal(pid)
    assert app_res["status"] == "success"
    assert app_res["proposal_status"] == ProposalStatus.APPROVED.value
    approved_rec = srv.proposal_store.get_proposal(pid)
    assert approved_rec.state_digest
    # Verify version=1 legacy proposal rejected on v2 executor
    legacy_mut = {"unique_id": "v1node", "is_folder": False, "data": {"host": "1.1.1.1", "protocol": "ssh"}}
    hmac_key = (prop_dir / ".proposal_hmac.key").read_bytes()
    with open(cfg.file, "rb") as _cfp:
        live_hash_after_r2 = f"file:sha256:{__import__('hashlib').sha256(_cfp.read()).hexdigest()}"
    with srv.proposal_store._store_lock() as dir_fd:
        sim_v1 = build_simulated_proposal_diff(cfg, "add_node", "v1node", legacy_mut)
        v1_rec = ProposalRecord(
            version=1,
            proposal_id="prop_20260101T000000Z_12345678",
            nonce="f" * 32,
            created_at="2026-01-01T00:00:00Z",
            created_epoch=time.time(),
            ttl_seconds=3600,
            expires_epoch=time.time() + 3600,
            expires_at="2026-01-01T01:00:00Z",
            status=ProposalStatus.PENDING.value,
            action="add_node",
            target="v1node",
            before_inventory_hash=live_hash_after_r2,
            before_osk_hash=None,
            policy_hash="ph",
            semantic_policy_hash="sph",
            enforce_context=True,
            mutation_fingerprint="mf",
            mutation=legacy_mut,
            diff=sim_v1["diff"],
            diff_sha256="sha256:" + __import__("hashlib").sha256(sim_v1["diff"].encode()).hexdigest(),
            warnings=[],
            extra_meta={"secret_fields_changed": []},
            proposal_digest="",
        )
        v1_rec.proposal_digest = _compute_proposal_digest(hmac_key, v1_rec)
        v1_rec.state_digest = _compute_state_digest(hmac_key, v1_rec)
        srv.proposal_store._write_proposal_record_locked(dir_fd, v1_rec, exclusive=True)
    with pytest.raises(LegacyCiphertextRejectedError):
        ex.approve_proposal("prop_20260101T000000Z_12345678")

    # Unified VAULT_LOCKED when adding plaintext password with locked vault; PENDING_UNLOCK on clone_node(copy_secrets=True) locked
    cfg2, _uid2, _ct2 = _init_mcp_v2_vault(tmp_path / "prop_locked", unlock=False)
    srv_l = ConnpyMCPServer(
        config=cfg2,
        policy={
            "inventory_mode": "approval",
            "approval_mode": "hybrid",
            "proposal_dir": str(tmp_path / "props_locked"),
            "backup_dir": str(tmp_path / "baks_locked"),
            "audit_log_path": "stderr",
        },
    )
    res_plain_locked = srv_l.add_node("r_locked", host="10.8.8.8", password="plain")
    assert res_plain_locked["status"] == "error"
    assert res_plain_locked.get("error_code") == "VAULT_LOCKED"

    res_clone_pu = srv_l.clone_node("edge1", "edge1_copy", copy_secrets=True)
    assert res_clone_pu["proposal_status"] == ProposalStatus.PENDING_UNLOCK.value

    # Hybrid elicitation short-circuits on PENDING_UNLOCK without prompting Form Mode
    import asyncio

    elicit_called = False

    async def _elicit_spy(**_kw):
        nonlocal elicit_called
        elicit_called = True
        return SimpleNamespace(action="accept", data={})

    srv_l._send_form_elicitation = _elicit_spy
    ctx_mock = SimpleNamespace(elicit=MagicMock())
    staged_after = asyncio.run(
        srv_l._maybe_resolve_hybrid_elicitation(
            ctx=ctx_mock,
            tool_name="clone_node",
            target="edge1_copy",
            staged_response=res_clone_pu,
        )
    )
    assert staged_after["proposal_status"] == ProposalStatus.PENDING_UNLOCK.value
    assert elicit_called is False

    # promote_pending_unlock_locked() promotes cleanly & WYSIWYS shows Keyset ID + obsolete_v1 warning
    prom = srv_l.proposal_store.promote_pending_unlock_locked(res_clone_pu["proposal_id"])
    assert prom.status == ProposalStatus.PENDING.value
    con_mock = MagicMock()
    prom.obsolete_v1 = True
    _render_proposal_wysiwyg(
        con_mock,
        prom,
        live_hash="file:sha256:abc",
        policy_engine=PolicyEngine(PolicyConfig()),
        diff_limit=32768,
        sanitize_fn=lambda x, **_kw: str(x),
    )
    printed_lines = [str(c.args[0]) for c in con_mock.print.call_args_list]
    assert any("Keyset ID:" in line for line in printed_lines)
    assert any("OBSOLETE V1" in line for line in printed_lines)


def test_reloader_3state_cooldown_and_30_iter_restore_stress(tmp_path):
    """3-state InventoryReloader tracks journals, respects <= 2.0s cooldown, wakes on unlink, and survives 30 restore loops."""
    cfg_dir = tmp_path / "rel_stress"
    cfg, _uid, _ct = _init_mcp_v2_vault(cfg_dir, unlock=True)
    store = cfg.secret_store
    srv = ConnpyMCPServer(
        config=cfg,
        policy={"inventory_mode": "readonly", "audit_log_path": "stderr"},
    )
    assert RELOAD_RETRY_COOLDOWN_SECONDS == 2.0
    assert srv.reloader.vault_state in ("locked", "unlocked")

    # Simulate active .restore.journal.json -> reload marks stale=True & respects cooldown
    rj = cfg_dir / RESTORE_JOURNAL_FILENAME
    rj.write_text("{}", encoding="utf-8")
    os.chmod(rj, 0o600)
    r1 = srv.reload_inventory(force=False)
    assert r1["stale"] is True
    cnt_before = srv.reloader.reload_error_count
    snap_cd = srv.reloader.ensure_fresh(force=False)
    assert snap_cd.stale is True
    assert srv.reloader.reload_error_count == cnt_before  # cooldown prevented thrashing!
    rj.unlink()
    snap_ok = srv.reloader.ensure_fresh(force=False)
    assert snap_ok.stale is False

    # Reuse identical keybag portable for fast same-keyset iterations
    port_kb = store.export_portable_keybag()
    uid = generate_node_unique_id()
    ct_same = store.encrypt("stress-pw", owner_scope=f"node:{uid}", field_type="node.password")
    conns = deepcopy(cfg.connections)
    next(iter(conns.values()))["unique_id"] = uid
    next(iter(conns.values()))["password"] = ct_same
    zip_path = str(tmp_path / "stress.zip")
    with __import__("zipfile").ZipFile(zip_path, "w") as zf:
        zf.writestr("config.yaml", yaml.safe_dump({"config": cfg.config, "connections": conns, "profiles": cfg.profiles}, sort_keys=False))
        zf.writestr(PORTABLE_KEYBAG_FILENAME, json.dumps(port_kb))

    sync_svc = SyncService(cfg)
    for i in range(30):
        assert sync_svc.perform_restore(zip_path, passphrase=_PW, interactive=False) is True
        res = srv.reload_inventory(force=(i % 3 == 0))
        assert res["stale"] is False


def test_ai_handler_pending_unlock_guard_ordering(tmp_path):
    """(a) AIHandler PENDING_UNLOCK approve enforces non-TTY, WYSIWYS 'n' abort, missing secret_store, and ensure_unlocked is True BEFORE promote."""
    import sys

    cfg, _uid, _ct = _init_mcp_v2_vault(tmp_path / "ai_pu", unlock=False)
    prop_dir = tmp_path / "ai_props"
    bak_dir = tmp_path / "ai_baks"
    srv = ConnpyMCPServer(
        config=cfg,
        policy={
            "inventory_mode": "approval",
            "approval_mode": "hybrid",
            "proposal_dir": str(prop_dir),
            "backup_dir": str(bak_dir),
            "audit_log_path": "stderr",
        },
    )
    pu_res = srv.clone_node("edge1", "edge1_pu", copy_secrets=True)
    pid = pu_res["proposal_id"]
    assert pu_res["proposal_status"] == ProposalStatus.PENDING_UNLOCK.value

    cfg.config.setdefault("mcp", {}).setdefault("policy", {})["audit_log_path"] = "stderr"
    handler = AIHandler(SimpleNamespace(config=cfg, services=SimpleNamespace(mode="local")))
    base_args = [
        "proposals",
        "approve",
        pid,
        "--proposal-dir",
        str(prop_dir),
        "--backup-dir",
        str(bak_dir),
    ]

    # Non-TTY without --yes -> fails closed before unlock/promote
    with (
        patch.object(sys.stdin, "isatty", return_value=False),
        patch.object(cfg.secret_store, "ensure_unlocked", side_effect=AssertionError("must not unlock")),
        pytest.raises(SystemExit),
    ):
        handler.configure_mcp(SimpleNamespace(mcp=base_args, trust=False))
    assert srv.proposal_store.get_proposal(pid).status == ProposalStatus.PENDING_UNLOCK.value

    # Operator answers 'n' at WYSIWYS prompt -> aborts cleanly leaving pending_unlock on disk
    with (
        patch.object(sys.stdin, "isatty", return_value=True),
        patch("connpy.cli.ai_handler.Prompt.ask", return_value="n"),
        patch.object(cfg.secret_store, "ensure_unlocked", side_effect=AssertionError("must not unlock on 'n'")),
    ):
        handler.configure_mcp(SimpleNamespace(mcp=base_args, trust=False))
    assert srv.proposal_store.get_proposal(pid).status == ProposalStatus.PENDING_UNLOCK.value

    # secret_store is None with --yes -> raises KeybagLockedError leaving pending_unlock on disk
    orig_store = cfg.secret_store
    cfg.secret_store = None
    try:
        with pytest.raises(KeybagLockedError):
            handler.configure_mcp(SimpleNamespace(mcp=[*base_args, "--yes"], trust=False))
    finally:
        cfg.secret_store = orig_store
    assert srv.proposal_store.get_proposal(pid).status == ProposalStatus.PENDING_UNLOCK.value

    # ensure_unlocked returning False or raising -> raises KeybagLockedError leaving pending_unlock on disk
    with (
        patch.object(cfg.secret_store, "ensure_unlocked", return_value=False),
        pytest.raises(KeybagLockedError),
    ):
        handler.configure_mcp(SimpleNamespace(mcp=[*base_args, "--yes"], trust=False))
    assert srv.proposal_store.get_proposal(pid).status == ProposalStatus.PENDING_UNLOCK.value

    with (
        patch.object(cfg.secret_store, "ensure_unlocked", side_effect=KeybagLockedError("locked")),
        pytest.raises(KeybagLockedError),
    ):
        handler.configure_mcp(SimpleNamespace(mcp=[*base_args, "--yes"], trust=False))
    assert srv.proposal_store.get_proposal(pid).status == ProposalStatus.PENDING_UNLOCK.value


def test_clone_in_memory_during_restore_journal_and_obsolete_v1_and_pending_unlock_counts(tmp_path):
    """(d) _clone_config_in_memory works on published snapshot during .restore.journal.json; (e) obsolete_v1=True & PENDING_UNLOCK counts."""
    cfg_dir = tmp_path / "obsolete_vault"
    cfg, _uid, _ct = _init_mcp_v2_vault(cfg_dir, unlock=True)
    # Place proposal_dir inside cfg_dir so standalone ProposalStore also discovers keybag.json
    prop_dir = cfg_dir / ".proposals"
    bak_dir = cfg_dir / ".backups"
    srv = ConnpyMCPServer(
        config=cfg,
        policy={
            "inventory_mode": "approval",
            "approval_mode": "hybrid",
            "proposal_dir": str(prop_dir),
            "backup_dir": str(bak_dir),
            "audit_log_path": "stderr",
        },
    )

    # (d) CoW snapshot clone succeeds with _GuardedRLock even when .restore.journal.json exists on disk
    rj = cfg_dir / RESTORE_JOURNAL_FILENAME
    rj.write_text("{}", encoding="utf-8")
    os.chmod(rj, 0o600)
    try:
        clone = _clone_config_in_memory(cfg)
        assert isinstance(clone._mutation_lock, _GuardedRLock)
        assert clone.secret_store is not None
    finally:
        rj.unlink()

    # (e) Stage a PENDING_UNLOCK proposal and a legacy v1 proposal on disk
    cfg.secret_store.lock(local_only=True)
    pu = srv.clone_node("edge1", "edge1_pu2", copy_secrets=True)
    assert pu["proposal_status"] == ProposalStatus.PENDING_UNLOCK.value

    hmac_key = (prop_dir / ".proposal_hmac.key").read_bytes()
    with open(cfg.file, "rb") as _fp:
        inv_hash = f"file:sha256:{__import__('hashlib').sha256(_fp.read()).hexdigest()}"
    v1_mut = {"unique_id": "v1_old", "is_folder": False, "data": {"host": "1.2.3.4", "protocol": "ssh"}}
    sim_v1 = build_simulated_proposal_diff(cfg, "add_node", "v1_old", v1_mut)
    v1_rec = ProposalRecord(
        version=1,
        proposal_id="prop_20260101T000001Z_abcdef01",
        nonce="a" * 32,
        created_at="2026-01-01T00:00:01Z",
        created_epoch=time.time(),
        ttl_seconds=3600,
        expires_epoch=time.time() + 3600,
        expires_at="2026-01-01T01:00:01Z",
        status=ProposalStatus.PENDING.value,
        action="add_node",
        target="v1_old",
        before_inventory_hash=inv_hash,
        before_osk_hash=None,
        policy_hash="ph",
        semantic_policy_hash="sph",
        enforce_context=True,
        mutation_fingerprint="mf",
        mutation=v1_mut,
        diff=sim_v1["diff"],
        diff_sha256="sha256:" + __import__("hashlib").sha256(sim_v1["diff"].encode()).hexdigest(),
        warnings=[],
        extra_meta={"secret_fields_changed": []},
        proposal_digest="",
    )
    v1_rec.proposal_digest = _compute_proposal_digest(hmac_key, v1_rec)
    with srv.proposal_store._store_lock() as dir_fd:
        srv.proposal_store._write_proposal_record_locked(dir_fd, v1_rec, exclusive=True)

    # ProposalStore + ConnpyMCPServer both populate obsolete_v1=True & count PENDING_UNLOCK in pending_count
    assert srv.proposal_store.get_proposal(v1_rec.proposal_id).obsolete_v1 is True
    ro_store = ProposalStore(str(prop_dir), create_key=False, read_only=True)
    assert ro_store.get_proposal(v1_rec.proposal_id).obsolete_v1 is True
    ro_list = ro_store.list_proposals()
    assert ro_list["pending_count"] == 2  # 1 pending + 1 pending_unlock
    assert ro_store.count_pending_proposals() == 2
    by_id = {p["proposal_id"]: p for p in ro_list["proposals"]}
    assert by_id[v1_rec.proposal_id]["obsolete_v1"] is True

    mcp_view = srv.get_proposal(v1_rec.proposal_id)
    assert mcp_view["proposal"]["obsolete_v1"] is True

    # SecurityHandler._check_or_reject_pending_proposals blocks on PENDING_UNLOCK too
    sec_h = SecurityHandler(SimpleNamespace(config=cfg, services=SimpleNamespace(mode="local")))
    with patch.object(sec_h, "_candidate_proposal_dirs", return_value=[str(prop_dir)]):
        assert sec_h._check_or_reject_pending_proposals(cfg, reject_pending=True) == 2


def test_k8s_dotdata_symlink_mount_rotation_and_escape_rejection(tmp_path):
    """Test 1: Kubelet ..data symlink mount, atomic dual-KEK rotation, empty dangling handling, and escape rejection."""
    cfg_dir = tmp_path / "k8s_dotdata_vault"
    cfg, uid, _ct = _init_mcp_v2_vault(cfg_dir, unlock=True, secret_pw="kube-secret-01")

    kek_dir = tmp_path / "k8s_kek"
    kek_dir.mkdir(mode=0o755)
    d1 = kek_dir / "..2026_01_01_00_00"
    d1.mkdir(mode=0o755)
    old_kek = "11" * 32
    new_kek = "22" * 32
    (d1 / "kek.key").write_text(old_kek, encoding="utf-8")
    os.chmod(d1 / "kek.key", 0o440)

    data_link = str(kek_dir / "..data")
    tmp_link = str(kek_dir / "..data_tmp")
    os.symlink("..2026_01_01_00_00", data_link)
    os.symlink("..data/kek.key", str(kek_dir / "kek.key"))
    os.symlink("..data/kek.prev.key", str(kek_dir / "kek.prev.key"))

    res_en = cfg.secret_store.enroll_k8s(str(kek_dir), config_obj=cfg, interactive=False)
    assert res_en["revision"] == 2
    cfg.secret_store.lock(local_only=True)
    assert cfg.secret_store.ensure_unlocked(interactive=False) is True

    cfg.secret_store.lock(local_only=True)
    srv = ConnpyMCPServer(config=cfg, policy={"inventory_mode": "readonly", "audit_log_path": "stderr"})
    rel0 = srv.reloader.reload_inventory(force=True)
    assert rel0["success"] is True
    assert srv.reloader.vault_state == "unlocked"

    # Kubelet ..data atomic swap: new kek.key + old kek.prev.key -> reloader detects rotation & keeps unlocked via kek.prev.key
    d2 = kek_dir / "..2026_01_02_00_00"
    d2.mkdir(mode=0o755)
    (d2 / "kek.key").write_text(new_kek, encoding="utf-8")
    (d2 / "kek.prev.key").write_text(old_kek, encoding="utf-8")
    os.chmod(d2 / "kek.key", 0o440)
    os.chmod(d2 / "kek.prev.key", 0o440)
    os.symlink("..2026_01_02_00_00", tmp_link)
    os.replace(tmp_link, data_link)

    rel_rot = srv.reloader.reload_inventory(force=False)
    assert rel_rot["success"] is True
    assert rel_rot["reloaded"] is True
    assert srv.reloader.vault_state == "unlocked"
    snap_store = srv.reloader.current_snapshot.config.secret_store
    assert snap_store.decrypt(
        srv.reloader.current_snapshot.config.connections["edge1"]["password"],
        owner_scope=f"node:{uid}",
        field_type="node.password",
    ) == "kube-secret-01"

    # Dangling intra-dir symlinks (no kek.key & no kek.prev.key inside d3) -> fail-closed to locked state cleanly
    d3 = kek_dir / "..2026_01_03_00_00"
    d3.mkdir(mode=0o755)
    os.symlink("..2026_01_03_00_00", tmp_link)
    os.replace(tmp_link, data_link)
    rel_empty = srv.reloader.reload_inventory(force=False)
    assert rel_empty["success"] is True
    assert srv.reloader.vault_state == "locked"

    # Symlink escaping kek_dir must be rejected fail-closed by SecretStore, enroll_k8s, and InventoryReloader
    outside_key = tmp_path / "outside_evil.key"
    outside_key.write_text(old_kek, encoding="utf-8")
    os.chmod(outside_key, 0o600)
    os.unlink(str(kek_dir / "kek.key"))
    os.symlink(str(outside_key), str(kek_dir / "kek.key"))

    with pytest.raises(InvalidConfigurationError):
        cfg.secret_store.enroll_k8s(str(kek_dir), config_obj=cfg, interactive=False)
    cfg.secret_store.lock(local_only=True)
    with pytest.raises(InvalidConfigurationError):
        cfg.secret_store.ensure_unlocked(interactive=False)
    rel_esc = srv.reloader.reload_inventory(force=True)
    assert rel_esc["success"] is False
    assert rel_esc["stale"] is True


def test_hybrid_ram_only_executor_and_locked_clone_precommit_gate(tmp_path):
    """Test 2: RAM-only unlocked _make_proposal_executor / hybrid elicitation succeeds; locked PENDING clone fails before backup/ledger."""
    import asyncio
    import hashlib
    import threading
    from pathlib import Path

    from connpy.mcp_core.proposals import compute_mutation_fingerprint

    cfg_dir = tmp_path / "hyb_ram_vault"
    cfg, _uid, _ct = _init_mcp_v2_vault(cfg_dir, unlock=False, secret_pw="ram-secret-11")
    assert cfg.secret_store.unlock_with_passphrase(_PW, cache_session=False) is True

    prop_dir = tmp_path / "hyb_ram_props"
    bak_dir = tmp_path / "hyb_ram_baks"
    srv = ConnpyMCPServer(
        config=cfg,
        policy={
            "inventory_mode": "approval",
            "approval_mode": "hybrid",
            "proposal_dir": str(prop_dir),
            "backup_dir": str(bak_dir),
            "audit_log_path": "stderr",
        },
    )

    ex = srv._make_proposal_executor(srv.reloader.current_snapshot, decided_by="mcp-elicitation")
    assert ex.secret_store is srv.reloader.current_snapshot.config.secret_store

    # End-to-end hybrid elicitation on RAM-only-unlocked enc:v2 vault commits cleanly
    staged = srv.clone_node("edge1", "edge1_ram_clone", copy_secrets=True)
    assert staged["proposal_status"] == ProposalStatus.PENDING.value
    fake_ctx = SimpleNamespace(session=object())
    with (
        patch.object(srv, "_client_supports_elicitation", return_value=True),
        patch.object(
            srv,
            "_acquire_elicit_slots",
            return_value=(threading.Semaphore(1), threading.Semaphore(1)),
        ),
        patch.object(
            srv,
            "_send_form_elicitation",
            return_value=SimpleNamespace(action="accept", data={"reason": "ram-ok"}),
        ),
    ):
        elicit_out = asyncio.run(
            srv._maybe_resolve_hybrid_elicitation(
                ctx=fake_ctx,
                staged_response=staged,
                tool_name="clone_node",
                target="edge1_ram_clone",
                payload=None,
                is_folder=False,
                source_node="edge1",
                raw_args={"source_node": "edge1", "new_unique_id": "edge1_ram_clone", "copy_secrets": True},
                known_secrets=(),
            )
        )
    assert elicit_out["status"] == "success"
    assert elicit_out["committed"] is True
    assert srv.proposal_store.get_proposal(staged["proposal_id"]).status == ProposalStatus.APPROVED.value

    # Locked enc:v2 vault with a PENDING clone_node(copy_secrets=True) on a source with direct enc:v2: password
    # must fail with KeybagLockedError BEFORE backup, APPLYING write, or ledger consume!
    baks_before = set(os.listdir(bak_dir))
    ledger_before = json.loads((prop_dir / ".consumed_nonces.json").read_text(encoding="utf-8"))

    cfg_locked = configfile(conf=cfg.file, key=cfg.key)
    cfg_locked.secret_store.lock(local_only=True)
    assert cfg_locked.secret_store.is_unlocked() is False

    mut_locked = {
        "source_node": "edge1",
        "new_unique_id": "edge1_locked_pending",
        "overrides": {},
        "copy_secrets": True,
    }
    sim_locked = build_simulated_proposal_diff(cfg_locked, "clone_node", "edge1_locked_pending", mut_locked)
    inv_hash = "file:sha256:" + hashlib.sha256(Path(cfg.file).read_bytes()).hexdigest()
    hmac_key = (prop_dir / ".proposal_hmac.key").read_bytes()
    rec_pending_clone = srv.proposal_store.create_proposal(
        version=2,
        action="clone_node",
        target="edge1_locked_pending",
        before_inventory_hash=inv_hash,
        policy_hash=srv.policy_engine.policy_hash,
        semantic_policy_hash=srv.policy_engine.config.semantic_proposal_policy_hash(),
        mutation_fingerprint=compute_mutation_fingerprint(hmac_key, {"action": "clone_node", "target": "edge1_locked_pending", "mutation": mut_locked}),
        mutation=mut_locked,
        diff=sim_locked["diff"],
        extra_meta={"secret_fields_changed": list(sim_locked["secret_fields_changed"])},
        before_keyset_public_id=cfg_locked.secret_store.keyset_public_id,
        before_active_kid=cfg_locked.secret_store.active_kid,
        initial_status=ProposalStatus.PENDING.value,
    )
    ex_locked = ProposalExecutor(
        srv.proposal_store,
        config_path=cfg_locked.file,
        backup_dir=str(bak_dir),
        policy_engine=srv.policy_engine,
        audit_logger=srv.audit_logger,
        secret_store=cfg_locked.secret_store,
    )
    with pytest.raises(KeybagLockedError):
        ex_locked.approve_proposal(rec_pending_clone.proposal_id)

    assert srv.proposal_store.get_proposal(rec_pending_clone.proposal_id).status == ProposalStatus.PENDING.value
    assert set(os.listdir(bak_dir)) == baks_before
    ledger_after = json.loads((prop_dir / ".consumed_nonces.json").read_text(encoding="utf-8"))
    assert ledger_after == ledger_before


def test_cow_session_transfer_preserves_ttl_and_ram_unlock_on_reload(tmp_path):
    """Test 3: CoW mutation & reload preserve RAM-only unlock and finite TTL expiry instead of becoming immortal."""
    cfg_dir = tmp_path / "cow_ttl_vault"
    cfg, _uid, _ct = _init_mcp_v2_vault(cfg_dir, unlock=False, secret_pw="ttl-secret-1")
    assert cfg.secret_store.unlock_with_passphrase(_PW, ttl_seconds=60, cache_session=False) is True
    orig_deadline = cfg.secret_store._unlock_deadline_monotonic
    assert orig_deadline is not None

    srv = ConnpyMCPServer(
        config=cfg,
        policy={
            "inventory_mode": "readwrite",
            "backup_dir": str(tmp_path / "cow_ttl_baks"),
            "audit_log_path": "stderr",
        },
    )
    add_res = srv.add_node("rw_ttl_node", host="10.9.9.9", password="pw-ttl")
    assert add_res["status"] == "success"
    snap_store = srv.reloader.current_snapshot.config.secret_store
    assert snap_store._unlock_deadline_monotonic == orig_deadline
    assert snap_store.is_unlocked() is True

    # Reload config.yaml when keybag (keyset_public_id, active_kid, revision) is unchanged -> preserves RAM-only unlock + finite TTL
    with open(cfg.file, encoding="utf-8") as fp:
        disk_doc = yaml.safe_load(fp.read())
    disk_doc["config"]["idletime"] = 45
    with open(cfg.file, "w", encoding="utf-8") as fp:
        yaml.safe_dump(disk_doc, fp, sort_keys=False)
    rel = srv.reloader.reload_inventory(force=False)
    assert rel["success"] is True
    assert rel["reloaded"] is True
    assert srv.reloader.vault_state == "unlocked"
    reloaded_store = srv.reloader.current_snapshot.config.secret_store
    assert reloaded_store._unlock_deadline_monotonic == orig_deadline
    assert reloaded_store.is_unlocked() is True

    # Finite TTL expires properly on clock advance (never immortal)
    with patch("connpy.secret_store.time.monotonic", return_value=float(orig_deadline) + 5.0):
        assert reloaded_store.is_unlocked() is False
        assert snap_store.is_unlocked() is False

    # Re-unlock with finite TTL then bump keybag revision -> reloader detects revision change & locks
    assert reloaded_store.unlock_with_passphrase(_PW, ttl_seconds=60, cache_session=False) is True
    kb_path = cfg_dir / KEYBAG_FILENAME
    kb_doc = json.loads(kb_path.read_text(encoding="utf-8"))
    kb_doc["revision"] = int(kb_doc["revision"]) + 1
    kb_path.write_text(json.dumps(kb_doc, indent=2), encoding="utf-8")
    os.chmod(kb_path, 0o600)
    rel_rev = srv.reloader.reload_inventory(force=True)
    assert rel_rev["success"] is True
    assert srv.reloader.vault_state == "locked"
    assert reloaded_store.is_unlocked() is False


def test_scoped_secret_str_profile_and_compose_redaction_and_mutation_collector(tmp_path):
    """Counterexample (1): @profile enc:v2, fallback, compose: & custom_secrets decrypt with exact AAD and redact cleanly."""
    cfg_dir = tmp_path / "scoped_redact_vault"
    cfg, uid, direct_ct = _init_mcp_v2_vault(cfg_dir, unlock=True, secret_pw="edge-direct-pw")
    store = cfg.secret_store

    prof_pw_secret = "ProfPassSecret_91!"
    prof_fb_secret = "ProfFallSecret_92!"
    comp_lit_secret = "CompLitSecret_93!"
    comp_fb_secret = "CompFbSecret_94!"
    node_fb_secret = "NodeFbSecret_95!"
    prof_comp_secret = "ProfCompSecret_97!"
    custom_secret = "CustomLeafSecret_96!"

    enc_prof_pw = store.encrypt(prof_pw_secret, owner_scope="profile:netprof", field_type="node.password")
    enc_prof_fb = store.encrypt(prof_fb_secret, owner_scope="profile:netprof", field_type="node.fallback")
    enc_prof_comp = store.encrypt(prof_comp_secret, owner_scope="profile:comp_prof", field_type="compose")
    enc_comp_lit = store.encrypt(comp_lit_secret, owner_scope=f"node:{uid}", field_type="compose")
    enc_comp_fb = store.encrypt(comp_fb_secret, owner_scope=f"node:{uid}", field_type="compose")
    enc_node_fb = store.encrypt(node_fb_secret, owner_scope=f"node:{uid}", field_type="node.fallback")
    enc_custom = store.encrypt(custom_secret, owner_scope=f"node:{uid}", field_type="node.password")

    cfg.profiles["netprof"] = {
        "host": "",
        "protocol": "ssh",
        "port": "",
        "user": "profuser",
        "password": enc_prof_pw,
        "options": "",
        "logs": "",
        "tags": "",
        "jumphost": "",
        "fallback": [{"user": "fb", "password": enc_prof_fb}],
    }
    cfg.profiles["comp_prof"] = {
        "host": "",
        "protocol": "ssh",
        "port": "",
        "user": "compuser",
        "password": f"compose:{enc_prof_comp}+'-sfx'",
        "options": "",
        "logs": "",
        "tags": "",
        "jumphost": "",
        "fallback": "",
    }
    cfg.connections["edge1"]["password"] = f"compose:{enc_comp_lit}+@netprof"
    cfg.connections["edge1"]["user"] = "@netprof"
    cfg.connections["edge1"]["fallback"] = [
        {"user": "u1", "password": "@netprof"},
        {"user": "u2", "password": f"compose:{enc_comp_fb}+@comp_prof"},
        {"user": "u3", "password": enc_node_fb},
    ]
    cfg._saveconfig(cfg.file)

    # Dry-run must perform 0 decryptions while retaining raw enc:v2 blobs
    with patch.object(store, "decrypt", wraps=store.decrypt) as spy_dec:
        dry_secrets = collect_node_known_secrets("edge1", cfg, decrypt_secrets=False)
        assert spy_dec.call_count == 0
    assert enc_prof_pw in dry_secrets
    assert prof_pw_secret not in dry_secrets

    # Full JIT collection decrypts every AAD-bound compose/@profile/fallback variant
    collected = collect_node_known_secrets("edge1", cfg, decrypt_secrets=True)
    expected_plaintexts = {
        prof_pw_secret,
        prof_fb_secret,
        comp_lit_secret,
        f"{comp_lit_secret}{prof_pw_secret}",
        comp_fb_secret,
        prof_comp_secret,
        f"{prof_comp_secret}-sfx",
        f"{comp_fb_secret}{prof_comp_secret}-sfx",
        node_fb_secret,
    }
    for sec in expected_plaintexts:
        assert sec in collected, f"Missing decrypted secret from node collector: {sec}"

    # ScopedSessionRedactor scrubs every composed & profile secret from output text
    sample_out = (
        f"pw={comp_lit_secret}{prof_pw_secret} leaf={prof_pw_secret} "
        f"fb={prof_fb_secret} comp_fb={comp_fb_secret}{prof_comp_secret}-sfx "
        f"node_fb={node_fb_secret} blob={direct_ct}"
    )
    with ScopedSessionRedactor(config_obj=cfg, targets=("edge1",), decrypt_secrets=True) as red:
        scrubbed, count = red.redact(sample_out)
    assert count >= 1
    for sec in expected_plaintexts | {direct_ct}:
        assert sec not in scrubbed

    # Server mutation secret collector also honors ScopedSecretStr & custom_secrets
    srv = ConnpyMCPServer(
        config=cfg,
        policy={
            "inventory_mode": "readwrite",
            "backup_dir": str(tmp_path / "scoped_baks"),
            "audit_log_path": "stderr",
        },
    )
    snap = srv.reloader.current_snapshot
    mut_secrets = srv._collect_proposal_known_secrets(
        snap,
        action="update_node",
        target="edge1",
        payload={
            "password": f"compose:{enc_comp_lit}+@netprof",
            "fallback": [{"user": "fb", "password": "@netprof"}],
            "user": "@netprof",
            "custom_secrets": {"api": enc_custom},
        },
        raw_args={},
    )
    for sec in (prof_pw_secret, prof_fb_secret, comp_lit_secret, f"{comp_lit_secret}{prof_pw_secret}", custom_secret):
        assert sec in mut_secrets, f"Missing decrypted secret from mutation collector: {sec}"
