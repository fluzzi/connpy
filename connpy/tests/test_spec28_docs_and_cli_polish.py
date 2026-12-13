"""SPEC-28 deterministic verification & counterexample suite for docs, changelog, migration, and CLI polish."""

from __future__ import annotations

import argparse
import ast
import datetime
import importlib.util
import json
import os
import re
import shlex
import shutil
import stat
import subprocess
import sys
import warnings
from pathlib import Path
from types import SimpleNamespace

import pytest
import yaml
from Crypto.PublicKey import RSA

import connpy
from connpy.ai import PlaybookBuilderAgent
from connpy.cli.ai_handler import (
    _ExplainArgumentParser,
    _ProposalsArgumentParser,
    _ServeArgumentParser,
)
from connpy.cli.help_text import get_instructions
from connpy.configfile import configfile
from connpy.connapp import connapp
from connpy.mcp_server import ConnpyMCPServer

_UTC = datetime.timezone.utc  # noqa: UP017
_REPO_ROOT = Path(__file__).resolve().parents[2]
_DOC_FILES = (
    "README.md",
    "connpy/__init__.py",
    "CHANGELOG.md",
    "MIGRATING-6.3-to-6.6.md",
)
_CLI_DOC_FILES = (
    "README.md",
    "CHANGELOG.md",
    "MIGRATING-6.3-to-6.6.md",
)

# Forbidden literals constructed dynamically via concatenation so repo scans never self-match.
_OLD_ROOT_DESC = "SSH and Telnet " + "connection manager"
_TYPO_APP = "con" + "ppy"
_TYPO_APPS = "con" + "npys"
_DT_ATTR = "datetime." + "UTC"
_DEAD_DOC_CMD = "conn" + " doc" + "tor"
_DEAD_PYDOC_CMD = "connpy" + " doc" + "tor"
_DEAD_FLAG_EXPIRES = "--expires" + "-in"
_DEAD_FLAG_PRINT = "--print" + "-token"
_DEAD_SEC_ROT = "rotate" + "-master"
_DEAD_SEC_CHG = "change" + "-passphrase"
_DEAD_SEC_REKEY = "re" + "key"
_DEAD_SCOPE_REM = "remote" + "-config"
_DEAD_SCOPE_LOC = "local" + "-vault"
_DEAD_SCOPE_SRV = "server" + "-vault"

_FORBIDDEN_DOC_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("typo_app", re.compile(r"(?i)\b" + _TYPO_APP + r"\b")),
    ("dead_cmd_doctor", re.compile(r"(?i)\bconn(?:py)?\s+" + "doc" + r"tor\b")),
    ("typo_apps", re.compile(r"(?i)\b" + _TYPO_APPS + r"\b")),
    (
        "user_token_same_line",
        re.compile(
            r"conn(?:py)?\s+user\b[^\n]*--(?:"
            + "create"
            + "-token|"
            + "list"
            + "-tokens|"
            + "revoke"
            + r"-token)\b"
        ),
    ),
    ("dead_expires", re.compile(r"--expires" + r"-in\b")),
    ("dead_print_tok", re.compile(r"--print" + r"-token\b")),
    ("context_regex_same_line", re.compile(r"conn(?:py)?\s+context\b[^\n]*--" + r"regex\b")),
    (
        "dead_security_sub",
        re.compile(
            r"conn(?:py)?\s+security\s+(?:"
            + _DEAD_SEC_ROT
            + "|"
            + _DEAD_SEC_CHG
            + "|"
            + _DEAD_SEC_REKEY
            + r")\b"
        ),
    ),
    ("dead_sec_rot_lit", re.compile(re.escape(_DEAD_SEC_ROT))),
    ("dead_sec_chg_lit", re.compile(re.escape(_DEAD_SEC_CHG))),
    (
        "dead_scope",
        re.compile(
            r"--scope\s+(?:"
            + _DEAD_SCOPE_REM
            + "|"
            + _DEAD_SCOPE_LOC
            + "|"
            + _DEAD_SCOPE_SRV
            + r")\b"
        ),
    ),
    (
        "run_cfg_timeout_same_line",
        re.compile(
            r"conn(?:py)?\s+(?:run|config)\b[^\n]*--(?:"
            + "connect"
            + "-timeout|"
            + "auth"
            + r"-timeout)\b"
        ),
    ),
)

_REQUIRED_CAPABILITY_TOKENS: tuple[str, ...] = (
    "--create-token",
    "--list-tokens",
    "--revoke-token",
    "--expires-days",
    "--permanent",
    "--with-token",
    "--save",
    "--print",
    "--allow-file-store",
    "--ca-cert",
    "--switch-remote",
    "--resolve",
    "--confirm-over",
    "-l",
    "--wide",
    "print-config",
    "explain",
    "conn status",
    "enc:v2",
    "conn api",
    "conn server",
    "8048",
    "--full",
    "--include-host-tools",
)


def _make_isolated_env(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> tuple[configfile, connapp]:
    """Create an isolated $HOME configfile + recovery-mode connapp inside tmp_path."""
    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.chdir(tmp_path)
    cfg_dir = tmp_path / ".config" / "conn"
    cfg_dir.mkdir(parents=True, exist_ok=True)
    os.chmod(tmp_path / ".config", 0o700)
    os.chmod(cfg_dir, 0o700)
    (cfg_dir / "plugins").mkdir(exist_ok=True)
    os.chmod(cfg_dir / "plugins", 0o700)

    cfg_file = cfg_dir / "config.yaml"
    cfg_data = {
        "config": {
            "case": False,
            "idletime": 30,
            "fzf": False,
            "mcp": {"output": {"cache_dir": str(tmp_path / "mcp_cache")}},
        },
        "connections": {},
        "profiles": {"default": {"host": "", "protocol": "ssh", "port": ""}},
    }
    cfg_file.write_text(yaml.safe_dump(cfg_data, sort_keys=False), encoding="utf-8")
    os.chmod(cfg_file, 0o600)
    (cfg_dir / ".folder").write_text(str(cfg_dir), encoding="utf-8")

    key_file = cfg_dir / ".osk"
    key_file.write_bytes(RSA.generate(2048).export_key("PEM"))
    os.chmod(key_file, 0o600)

    cfg = configfile(conf=str(cfg_file), key=str(key_file), recovery_mode=True, read_only=True)
    app = connapp(cfg, recovery_mode=True)
    return cfg, app


# =============================================================================
# 1. Root & `api` Parser Polish + Scoped Repo Audits
# =============================================================================


class TestCliParserPolishAndRepoAudits:
    """Verify root/api argparse polish and zero-typo / UTC compliance across the codebase."""

    def test_root_and_api_parser_descriptions_and_actions(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        _, app = _make_isolated_env(tmp_path, monkeypatch)
        defaultparser, _ = app.get_parser()

        desc = defaultparser.description or ""
        assert desc != _OLD_ROOT_DESC
        assert "Multi-protocol" in desc
        assert "gRPC" in desc
        assert "enc:v2" in desc
        assert "MCP" in desc

        apiparser = app.subparsers.choices["api"]
        api_helps = [a.help for a in apiparser._actions if a.help]
        assert "Start connpy api" in api_helps
        assert "Restart connpy api" in api_helps
        assert "Stop connpy api" in api_helps

        start_act = next(a for a in apiparser._actions if "--start" in a.option_strings)
        assert start_act.default == 8048
        assert start_act.type is int

        all_parsers = [defaultparser, *app.subparsers.choices.values()]
        for p in all_parsers:
            assert _TYPO_APP not in (p.description or "").lower()
            for act in p._actions:
                if isinstance(act.help, str):
                    assert _TYPO_APP not in act.help.lower()

    def test_repo_zero_typo_and_py310_utc_compliance(self) -> None:
        pkg_root = _REPO_ROOT / "connpy"
        for py_path in sorted(pkg_root.rglob("*.py")):
            if "__pycache__" in py_path.parts:
                continue
            text = py_path.read_text(encoding="utf-8")
            assert _TYPO_APP not in text.lower(), f"Typo found in {py_path}"
            if "tests" not in py_path.parts:
                assert _DT_ATTR not in text, f"Forbidden UTC attribute in {py_path}"

        self_text = Path(__file__).read_text(encoding="utf-8")
        assert _DT_ATTR not in self_text
        assert _DEAD_DOC_CMD not in self_text.lower()
        assert _DEAD_PYDOC_CMD not in self_text.lower()
        assert _DEAD_FLAG_EXPIRES not in self_text
        assert _DEAD_FLAG_PRINT not in self_text


# =============================================================================
# 2. `0ms fzf` Wrapper Syntax & Multi-Line Bash + Zsh Alias-Upgrade Counterexamples
# =============================================================================


def _setup_fzf_stub_env(tmp_path: Path) -> tuple[Path, Path, Path, dict[str, str]]:
    """Create isolated stub executables and cache dirs for shell wrapper testing."""
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir(parents=True, exist_ok=True)
    cfg_dir = tmp_path / ".config" / "conn"
    cfg_dir.mkdir(parents=True, exist_ok=True)

    connpy_log = tmp_path / "connpy_calls.jsonl"
    fzf_log = tmp_path / "fzf_calls.jsonl"

    connpy_stub = bin_dir / "connpy"
    connpy_stub.write_text(
        f"#!{sys.executable}\n"
        "import json, os, sys\n"
        "with open(os.environ['STUB_CONNPY_LOG'], 'a', encoding='utf-8') as fp:\n"
        "    fp.write(json.dumps(sys.argv[1:]) + '\\n')\n",
        encoding="utf-8",
    )
    os.chmod(connpy_stub, 0o755)

    fzf_stub = bin_dir / "fzf-tmux"
    fzf_stub.write_text(
        f"#!{sys.executable}\n"
        "import json, os, sys\n"
        "with open(os.environ['STUB_FZF_LOG'], 'a', encoding='utf-8') as fp:\n"
        "    fp.write(json.dumps(sys.argv[1:]) + '\\n')\n"
        "out = os.environ.get('STUB_FZF_OUT', '')\n"
        "if out:\n"
        "    sys.stdout.write(out)\n"
        "sys.exit(int(os.environ.get('STUB_FZF_RC', '0')))\n",
        encoding="utf-8",
    )
    os.chmod(fzf_stub, 0o755)

    env = {
        "HOME": str(tmp_path),
        "PATH": f"{bin_dir}{os.pathsep}{os.environ.get('PATH', '/usr/bin:/bin')}",
        "STUB_CONNPY_LOG": str(connpy_log),
        "STUB_FZF_LOG": str(fzf_log),
        "STUB_FZF_OUT": "",
        "STUB_FZF_RC": "0",
    }
    return cfg_dir / ".fzf_nodes_cache.txt", connpy_log, fzf_log, env


def _read_jsonl(path: Path) -> list[list[str]]:
    if not path.exists():
        return []
    lines = [ln for ln in path.read_text(encoding="utf-8").splitlines() if ln.strip()]
    return [json.loads(ln) for ln in lines]


def _build_multiline_alias_script(target_fn: str) -> str:
    """Build strictly newline-separated shell script exercising legacy alias upgrade."""
    return "\n".join(
        [
            "alias c=connpy",
            'alias conn="connpy --legacy"',
            'eval "$FZF_WRAPPER_SNIPPET"',
            f'{target_fn} "$@"',
            "",
        ]
    )


def _run_alias_upgrade_routes(
    shell_cmd: list[str],
    snippet: str,
    tmp_path: Path,
) -> None:
    """Verify all 4 wrapper execution routes under a real shell process."""
    cache_file, connpy_log, fzf_log, base_env = _setup_fzf_stub_env(tmp_path)
    base_env["FZF_WRAPPER_SNIPPET"] = snippet

    # Route 1a: Missing .fzf_nodes_cache.txt -> 0-arg `conn` falls back directly to `command connpy`
    if cache_file.exists():
        cache_file.unlink()
    connpy_log.unlink(missing_ok=True)
    fzf_log.unlink(missing_ok=True)
    res = subprocess.run(
        [*shell_cmd, _build_multiline_alias_script("conn"), shell_cmd[0]],
        env=base_env,
        text=True,
        capture_output=True,
        check=False,
    )
    assert res.returncode == 0, res.stderr
    assert _read_jsonl(fzf_log) == []
    assert _read_jsonl(connpy_log) == [[]]

    # Route 1b: Empty (0-byte) .fzf_nodes_cache.txt -> 0-arg `conn` still falls back with 0 fzf-tmux calls
    cache_file.write_text("", encoding="utf-8")
    connpy_log.unlink(missing_ok=True)
    fzf_log.unlink(missing_ok=True)
    res_empty = subprocess.run(
        [*shell_cmd, _build_multiline_alias_script("conn"), shell_cmd[0]],
        env=base_env,
        text=True,
        capture_output=True,
        check=False,
    )
    assert res_empty.returncode == 0, res_empty.stderr
    assert _read_jsonl(fzf_log) == []
    assert _read_jsonl(connpy_log) == [[]]

    # Route 2: Cancelled fzf-tmux (0-arg `c`, empty selection + rc=130) -> 0 `command connpy` calls
    cache_file.write_text("edge-rtr1@dc1@prod\n", encoding="utf-8")
    connpy_log.unlink(missing_ok=True)
    fzf_log.unlink(missing_ok=True)
    cancel_env = {**base_env, "STUB_FZF_OUT": "", "STUB_FZF_RC": "130"}
    res_cancel = subprocess.run(
        [*shell_cmd, _build_multiline_alias_script("c"), shell_cmd[0]],
        env=cancel_env,
        text=True,
        capture_output=True,
        check=False,
    )
    assert res_cancel.returncode == 0, res_cancel.stderr
    assert len(_read_jsonl(fzf_log)) == 1
    assert _read_jsonl(connpy_log) == []

    # Route 3: 0-arg selection across `connpy`, `conn`, and `c` -> exact single selected node, zero --legacy leak
    sel_env = {**base_env, "STUB_FZF_OUT": "edge-rtr1@dc1@prod\n", "STUB_FZF_RC": "0"}
    for fn in ("connpy", "conn", "c"):
        connpy_log.unlink(missing_ok=True)
        fzf_log.unlink(missing_ok=True)
        res_sel = subprocess.run(
            [*shell_cmd, _build_multiline_alias_script(fn), shell_cmd[0]],
            env=sel_env,
            text=True,
            capture_output=True,
            check=False,
        )
        assert res_sel.returncode == 0, res_sel.stderr
        assert len(_read_jsonl(fzf_log)) == 1
        assert _read_jsonl(connpy_log) == [["edge-rtr1@dc1@prod"]]

    # Route 4: Multi-arg quoted passthrough -> 0 fzf-tmux calls, exact argv preservation
    connpy_log.unlink(missing_ok=True)
    fzf_log.unlink(missing_ok=True)
    res_pass = subprocess.run(
        [
            *shell_cmd,
            _build_multiline_alias_script("conn"),
            shell_cmd[0],
            "run",
            "router1",
            "show ip interface brief",
        ],
        env=sel_env,
        text=True,
        capture_output=True,
        check=False,
    )
    assert res_pass.returncode == 0, res_pass.stderr
    assert _read_jsonl(fzf_log) == []
    assert _read_jsonl(connpy_log) == [["run", "router1", "show ip interface brief"]]


class TestFzfShellWrappers:
    """Verify 0ms fzf bash and zsh shell wrappers for syntax and alias-upgrade safety."""

    @pytest.mark.parametrize("kind", ["bash", "zsh"], ids=["bash", "zsh"])
    def test_wrapper_uses_portable_function_syntax_and_parses_cleanly(self, kind: str) -> None:
        snippet = get_instructions(f"fzf_wrapper_{kind}")
        assert "unalias connpy conn c" in snippet
        assert "function connpy {" in snippet
        assert "function conn {" in snippet
        assert "function c {" in snippet
        for forbidden in ("connpy()", "conn()", "c()", "alias c="):
            assert forbidden not in snippet

        bash_bin = shutil.which("bash")
        assert bash_bin is not None
        bash_chk = subprocess.run(
            [bash_bin, "-n"],
            input=snippet,
            text=True,
            capture_output=True,
            check=False,
        )
        assert bash_chk.returncode == 0
        assert bash_chk.stderr == ""

        zsh_bin = shutil.which("zsh")
        if zsh_bin is not None:
            zsh_chk = subprocess.run(
                [zsh_bin, "-n"],
                input=snippet,
                text=True,
                capture_output=True,
                check=False,
            )
            assert zsh_chk.returncode == 0
            assert zsh_chk.stderr == ""

    def test_bash_and_zsh_multiline_alias_upgrade_routes(self, tmp_path: Path) -> None:
        bash_bin = shutil.which("bash")
        assert bash_bin is not None
        bash_snippet = get_instructions("fzf_wrapper_bash")
        _run_alias_upgrade_routes(
            [bash_bin, "-O", "expand_aliases", "-c"],
            bash_snippet,
            tmp_path / "bash_run",
        )

        zsh_snippet = get_instructions("fzf_wrapper_zsh")
        zsh_bin = shutil.which("zsh")
        if zsh_bin is not None:
            _run_alias_upgrade_routes(
                [zsh_bin, "-c"],
                zsh_snippet,
                tmp_path / "zsh_run",
            )
        else:
            # Skip-free verification of zsh wrapper structure and multiline harness construction.
            for target_fn in ("connpy", "conn", "c"):
                script = _build_multiline_alias_script(target_fn)
                assert "\n" in script
                assert ";" not in script
                assert f'{target_fn} "$@"' in script
            assert "unalias connpy conn c 2>/dev/null || true" in zsh_snippet
            assert zsh_snippet.index("unalias connpy conn c") < zsh_snippet.index("function connpy {")
            assert zsh_snippet.index("function connpy {") < zsh_snippet.index("function conn {")
            assert zsh_snippet.index("function conn {") < zsh_snippet.index("function c {")


# =============================================================================
# 3. YAML Playbook Schema Validation + Legacy v6.3 Counterexample
# =============================================================================


def _extract_fenced_blocks(md_text: str, langs: tuple[str, ...]) -> list[str]:
    lang_alt = "|".join(re.escape(lg) for lg in langs)
    pattern = re.compile(rf"^[ \t]*```(?:{lang_alt})[ \t]*\n(.*?)^[ \t]*```[ \t]*$", re.MULTILINE | re.DOTALL)
    return [m.group(1) for m in pattern.finditer(md_text)]


class TestDocYamlPlaybooks:
    """Validate every YAML block across docs and verify legacy v6.3 schema rejection."""

    def test_doc_yaml_blocks_and_playbook_validators(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        cfg, app = _make_isolated_env(tmp_path, monkeypatch)
        agent = PlaybookBuilderAgent(SimpleNamespace(config={}))
        mcp_srv = ConnpyMCPServer(config=cfg, services=app.services, dry_run=True)

        pb_counts: dict[str, int] = {}
        for rel in ("README.md", "connpy/__init__.py", "MIGRATING-6.3-to-6.6.md"):
            if rel == "connpy/__init__.py":
                src = Path(_REPO_ROOT / rel).read_text(encoding="utf-8")
                text = ast.get_docstring(ast.parse(src), clean=False) or ""
            else:
                text = (_REPO_ROOT / rel).read_text(encoding="utf-8")

            yaml_blocks = _extract_fenced_blocks(text, ("yaml", "yml"))
            assert len(yaml_blocks) >= 1, f"Expected YAML blocks in {rel}"
            pb_count = 0
            for raw_yaml in yaml_blocks:
                parsed = yaml.safe_load(raw_yaml)
                assert parsed is not None
                assert not (
                    isinstance(parsed, list)
                    and any(isinstance(item, dict) and ("hosts" in item or "run" in item) for item in parsed)
                ), f"Legacy v6.3 list playbook found in {rel}"
                if isinstance(parsed, dict) and "tasks" in parsed:
                    pb_count += 1
                    res_agent = agent.validate_playbook(raw_yaml)
                    assert res_agent["valid"] is True, f"{rel}: {res_agent}"
                    ok_schema, _, schema_err = mcp_srv._validate_playbook_schema(raw_yaml)
                    assert ok_schema is True and schema_err is None, f"{rel}: {schema_err}"
            pb_counts[rel] = pb_count

        assert pb_counts["README.md"] >= 1
        assert pb_counts["connpy/__init__.py"] >= 1
        assert pb_counts["MIGRATING-6.3-to-6.6.md"] >= 1

        # Negative counterexample: broken pre-SPEC-28 README YAML snippet fails both validators
        legacy_broken_yaml = (
            "- name: Verify Network Operations\n"
            '  hosts: "@office"\n'
            "  parallel: true\n"
            "  tasks:\n"
            "    - name: Get interface brief\n"
            '      run: "show ip interface brief"\n'
        )
        assert agent.validate_playbook(legacy_broken_yaml)["valid"] is False
        bad_ok, _, bad_err = mcp_srv._validate_playbook_schema(legacy_broken_yaml)
        assert bad_ok is False and bad_err is not None


# =============================================================================
# 4. Dead-Flag Audit & Per-Subcommand Live `argparse` Option Parity
# =============================================================================


def _strip_shell_comments(block: str) -> str:
    """Remove unquoted bash # comments line by line while preserving quoted '#'."""
    out_lines: list[str] = []
    for line in block.splitlines():
        in_sq = False
        in_dq = False
        escaped = False
        cut_idx: int | None = None
        for idx, ch in enumerate(line):
            if escaped:
                escaped = False
                continue
            if ch == "\\" and not in_sq:
                escaped = True
                continue
            if ch == "'" and not in_dq:
                in_sq = not in_sq
            elif ch == '"' and not in_sq:
                in_dq = not in_dq
            elif ch == "#" and not in_sq and not in_dq and (idx == 0 or line[idx - 1].isspace()):
                cut_idx = idx
                break
        out_lines.append(line[:cut_idx] if cut_idx is not None else line)
    return "\n".join(out_lines)


def _split_shell_segments(text: str) -> list[str]:
    """Split shell text on unquoted pipelines, chains, semicolons, and newlines."""
    segments: list[str] = []
    buf: list[str] = []
    in_sq = False
    in_dq = False
    escaped = False
    i = 0
    n = len(text)
    while i < n:
        ch = text[i]
        if escaped:
            buf.append(ch)
            escaped = False
            i += 1
            continue
        if ch == "\\" and not in_sq:
            if i + 1 < n and text[i + 1] == "\n":
                i += 2
                continue
            buf.append(ch)
            escaped = True
            i += 1
            continue
        if ch == "'" and not in_dq:
            in_sq = not in_sq
            buf.append(ch)
        elif ch == '"' and not in_sq:
            in_dq = not in_dq
            buf.append(ch)
        elif not in_sq and not in_dq:
            if text[i : i + 2] in ("&&", "||"):
                seg = "".join(buf).strip()
                if seg:
                    segments.append(seg)
                buf.clear()
                i += 2
                continue
            if ch in ("|", ";", "\n"):
                seg = "".join(buf).strip()
                if seg:
                    segments.append(seg)
                buf.clear()
                i += 1
                continue
            buf.append(ch)
        else:
            buf.append(ch)
        i += 1
    tail = "".join(buf).strip()
    if tail:
        segments.append(tail)
    return segments


def _extract_subshells(text: str) -> list[str]:
    """Extract inner commands from $(...) subshells (e.g. eval \"$(conn ...)\")."""
    found: list[str] = []
    idx = 0
    while True:
        start = text.find("$(", idx)
        if start == -1:
            break
        depth = 1
        pos = start + 2
        in_sq = False
        in_dq = False
        escaped = False
        while pos < len(text) and depth > 0:
            ch = text[pos]
            if escaped:
                escaped = False
            elif ch == "\\" and not in_sq:
                escaped = True
            elif ch == "'" and not in_dq:
                in_sq = not in_sq
            elif ch == '"' and not in_sq:
                in_dq = not in_dq
            elif not in_sq and not in_dq:
                if text[pos : pos + 2] == "$(":
                    depth += 1
                    pos += 2
                    continue
                if ch == ")":
                    depth -= 1
                    if depth == 0:
                        found.append(text[start + 2 : pos])
                        break
            pos += 1
        idx = pos + 1
    return found


def _expand_flag_token(raw_tok: str) -> list[str]:
    """Normalize optional brackets, --flag=val, pipe alternatives, and brace shorthand."""
    tok = raw_tok.strip().removeprefix("[").removesuffix("]")
    if not tok.startswith("-"):
        return []
    if "..." in tok or "*" in tok:
        return []
    m_brace = re.fullmatch(r"(--[a-z0-9-]+-)\{([a-z0-9,-]+)\}", tok)
    if m_brace:
        prefix, body = m_brace.group(1), m_brace.group(2)
        return [f"{prefix}{part}" for part in body.split(",") if part]
    if "{" in tok or "}" in tok:
        return []
    if "/" in tok or "|" in tok:
        parts = re.split(r"[/|]", tok)
        if all(re.fullmatch(r"--?[A-Za-z0-9][A-Za-z0-9-]*", p) for p in parts):
            return parts
        return []
    base = tok.split("=", 1)[0]
    if re.fullmatch(r"--?[A-Za-z0-9][A-Za-z0-9-]*", base):
        return [base]
    return []


def _extract_cli_invocations_from_markdown(md_text: str) -> list[tuple[str, list[str]]]:
    """Extract (origin_label, argv_after_conn) from bash blocks and inline code spans."""
    invocations: list[tuple[str, list[str]]] = []

    def _collect_segments(shell_text: str, origin: str) -> None:
        cleaned = _strip_shell_comments(shell_text)
        for sub_inner in _extract_subshells(cleaned):
            _collect_segments(sub_inner, f"{origin}:subshell")
        for seg in _split_shell_segments(cleaned):
            try:
                parts = shlex.split(seg)
            except ValueError:
                continue
            if parts and parts[0] == "command":
                parts = parts[1:]
            if parts and parts[0] in ("conn", "connpy"):
                invocations.append((origin, parts[1:]))

    for idx, block in enumerate(_extract_fenced_blocks(md_text, ("bash", "sh"))):
        _collect_segments(block, f"bash#{idx}")

    # Inline backtick spans outside fenced code blocks
    no_fences = re.sub(r"^[ \t]*```.*?^[ \t]*```[ \t]*$", "", md_text, flags=re.MULTILINE | re.DOTALL)
    for m in re.finditer(r"(?<!`)`([^`\n]+)`(?!`)", no_fences):
        span = m.group(1).strip()
        if not span.startswith(("conn ", "connpy ")):
            continue
        try:
            parts = shlex.split(span)
        except ValueError:
            parts = span.split()
        if parts and parts[0] in ("conn", "connpy"):
            has_concrete_flag = any(_expand_flag_token(p) for p in parts[1:])
            if has_concrete_flag:
                invocations.append((f"inline:{span}", parts[1:]))

    return invocations


def _action_consumes_fixed_values(action: argparse.Action) -> int:
    """Return number of following positional value tokens consumed by an argparse Action."""
    if isinstance(
        action,
        (
            argparse._HelpAction,
            argparse._VersionAction,
            argparse._StoreTrueAction,
            argparse._StoreFalseAction,
            argparse._StoreConstAction,
            argparse._AppendConstAction,
            argparse._CountAction,
            argparse.BooleanOptionalAction,
        ),
    ):
        return 0
    nargs = action.nargs
    if nargs in (0, "?", "*", "+", argparse.REMAINDER):
        return 0
    if isinstance(nargs, int):
        return max(0, nargs)
    return 1


def _assert_options_on_parser(
    tokens: list[str],
    parsers: list[argparse.ArgumentParser],
    origin: str,
) -> None:
    """Assert every option token before '--' exists on at least one target parser in order."""
    merged_actions: dict[str, argparse.Action] = {}
    for p in parsers:
        merged_actions.update(p._option_string_actions)

    i = 0
    while i < len(tokens):
        tok = tokens[i]
        if tok == "--":
            break
        expanded = _expand_flag_token(tok)
        if not expanded:
            i += 1
            continue
        matched_action: argparse.Action | None = None
        for opt in expanded:
            assert opt in merged_actions, f"[{origin}] Option {opt!r} not registered on {[p.prog for p in parsers]}"
            matched_action = merged_actions[opt]
        if "=" not in tok and matched_action is not None:
            i += 1 + _action_consumes_fixed_values(matched_action)
        else:
            i += 1


def _verify_invocation_against_live_parsers(
    argv: list[str],
    origin: str,
    *,
    defaultparser: argparse.ArgumentParser,
    subparsers: dict[str, argparse.ArgumentParser],
    security_subs: dict[str, argparse.ArgumentParser],
    server_subs: dict[str, argparse.ArgumentParser],
    serve_parser: argparse.ArgumentParser,
    explain_parser: argparse.ArgumentParser,
    proposals_parser: argparse.ArgumentParser,
) -> None:
    """Resolve exact subcommand parser and verify every option token in argv."""
    # Strip global prefix flags verified against defaultparser
    idx = 0
    while idx < len(argv):
        tok = argv[idx]
        if tok == "--allow-insecure-legacy" or tok.startswith("--config-dir="):
            assert tok.split("=", 1)[0] in defaultparser._option_string_actions
            idx += 1
        elif tok == "--config-dir":
            assert "--config-dir" in defaultparser._option_string_actions
            idx += 2
        else:
            break

    rem = argv[idx:]
    if not rem:
        return

    # `conn -a profile <name>` syntax swapped by connapp.start
    if len(rem) >= 2 and rem[1] == "profile" and rem[0].startswith("-"):
        _assert_options_on_parser([rem[0], *rem[2:]], [subparsers["profile"], defaultparser], origin)
        return

    head = rem[0]
    if head not in subparsers:
        _assert_options_on_parser(rem, [defaultparser, subparsers["node"]], origin)
        return

    if head == "ai" and "--mcp" in rem[1:]:
        mcp_pos = rem.index("--mcp")
        _assert_options_on_parser(rem[1:mcp_pos], [subparsers["ai"]], origin)
        mcp_tail = rem[mcp_pos + 1 :]
        if not mcp_tail:
            return
        action = mcp_tail[0]
        if action in ("serve", "print-config"):
            cleaned_tail = [
                t for t in mcp_tail[1:] if t not in ("sse", "stdio", "http", "streamable-http", "trust")
            ]
            _assert_options_on_parser(cleaned_tail, [serve_parser], origin)
        elif action == "explain":
            _assert_options_on_parser(mcp_tail[1:], [explain_parser], origin)
        elif action == "proposals":
            _assert_options_on_parser(mcp_tail[1:], [proposals_parser], origin)
        else:
            _assert_options_on_parser(mcp_tail[1:], [subparsers["ai"]], origin)
        return

    if head == "security":
        sec_parser = subparsers["security"]
        sub_idx = next((i for i, t in enumerate(rem[1:], 1) if t in security_subs), None)
        if sub_idx is None:
            _assert_options_on_parser(rem[1:], [sec_parser], origin)
        else:
            _assert_options_on_parser(rem[1:sub_idx], [sec_parser], origin)
            _assert_options_on_parser(rem[sub_idx + 1 :], [security_subs[rem[sub_idx]], sec_parser], origin)
        return

    if head == "server":
        srv_parser = subparsers["server"]
        sub_idx = next((i for i, t in enumerate(rem[1:], 1) if t in server_subs), None)
        if sub_idx is None:
            _assert_options_on_parser(rem[1:], [srv_parser], origin)
        else:
            _assert_options_on_parser(rem[1:sub_idx], [srv_parser], origin)
            _assert_options_on_parser(rem[sub_idx + 1 :], [server_subs[rem[sub_idx]], srv_parser], origin)
        return

    _assert_options_on_parser(rem[1:], [subparsers[head]], origin)


class TestDocsDeadFlagsAndLiveCliParity:
    """Verify dead/hallucinated flags are absent and all doc commands match live argparse."""

    @pytest.mark.parametrize(
        "doc_rel",
        list(_DOC_FILES),
        ids=["readme", "init_py", "changelog", "migrating"],
    )
    def test_dead_and_hallucinated_flags_absent_and_required_tokens_present(self, doc_rel: str) -> None:
        raw_text = (_REPO_ROOT / doc_rel).read_text(encoding="utf-8")
        check_text = (
            (ast.get_docstring(ast.parse(raw_text), clean=False) or "")
            if doc_rel == "connpy/__init__.py"
            else raw_text
        )

        for label, pat in _FORBIDDEN_DOC_PATTERNS:
            match = pat.search(check_text)
            assert match is None, f"{doc_rel} matched forbidden pattern {label}: {match.group(0)!r}"

        for token in _REQUIRED_CAPABILITY_TOKENS:
            assert token in check_text, f"{doc_rel} missing required capability token {token!r}"

    def test_per_subcommand_live_argparse_parity_across_docs(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        _, app = _make_isolated_env(tmp_path, monkeypatch)
        defaultparser, _ = app.get_parser()
        subparsers = dict(app.subparsers.choices)
        sec_sub = next(a for a in subparsers["security"]._actions if isinstance(a, argparse._SubParsersAction))
        srv_sub = next(a for a in subparsers["server"]._actions if isinstance(a, argparse._SubParsersAction))

        serve_parser = _ServeArgumentParser()
        explain_parser = _ExplainArgumentParser()
        proposals_parser = _ProposalsArgumentParser()

        total_verified = 0
        for rel in _CLI_DOC_FILES:
            text = (_REPO_ROOT / rel).read_text(encoding="utf-8")
            invocations = _extract_cli_invocations_from_markdown(text)
            for origin, argv in invocations:
                _verify_invocation_against_live_parsers(
                    argv,
                    f"{rel}:{origin}",
                    defaultparser=defaultparser,
                    subparsers=subparsers,
                    security_subs=dict(sec_sub.choices),
                    server_subs=dict(srv_sub.choices),
                    serve_parser=serve_parser,
                    explain_parser=explain_parser,
                    proposals_parser=proposals_parser,
                )
                total_verified += 1

        assert total_verified >= 40, f"Expected >= 40 extracted CLI invocations, got {total_verified}"


# =============================================================================
# 5. Docstring Parity, Zero SyntaxWarning & Read-Only $HOME `pdoc` Compatibility
# =============================================================================


class TestDocstringParityAndPdocSafety:
    """Verify byte-exact README/__init__.py parity, clean compilation, and read-only pdoc render."""

    def test_init_docstring_parity_and_zero_syntax_warnings(self) -> None:
        init_path = _REPO_ROOT / "connpy" / "__init__.py"
        readme_path = _REPO_ROOT / "README.md"
        init_src = init_path.read_text(encoding="utf-8")
        readme_src = readme_path.read_text(encoding="utf-8")

        with warnings.catch_warnings(record=True) as caught:
            warnings.simplefilter("always", SyntaxWarning)
            compile(init_src, str(init_path), "exec")
        syntax_warnings = [w for w in caught if issubclass(w.category, SyntaxWarning)]
        assert syntax_warnings == []

        disk_doc = ast.get_docstring(ast.parse(init_src), clean=False)
        assert (disk_doc or "").strip() == readme_src.strip()
        assert (connpy.__doc__ or "").strip() == readme_src.strip()
        assert f"# Connpy (v{connpy.__version__})" in readme_src

        lower_doc = (connpy.__doc__ or "").lower()
        for kw in ("mosh", "jumphost", "capture"):
            assert kw in lower_doc

        assert connpy.__all__ == ["node", "nodes", "configfile", "connapp", "Plugins", "printer"]
        assert isinstance(connpy.__pdoc__, dict)
        assert connpy.__pdoc__.get("tests") is False
        assert connpy.__pdoc__.get("connapp.encrypt") is True

    def test_pdoc_render_on_readonly_home_without_side_effects(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        ro_home = tmp_path / "ro_home"
        ro_home.mkdir()
        os.chmod(ro_home, stat.S_IRUSR | stat.S_IXUSR)
        monkeypatch.setenv("HOME", str(ro_home))
        try:
            if importlib.util.find_spec("pdoc") is not None:
                import pdoc

                if hasattr(pdoc, "Module"):
                    html_out = pdoc.Module(connpy).html()
                    assert "enc:v2" in html_out
                    assert "conn server" in html_out
                elif callable(getattr(pdoc, "pdoc", None)):
                    html_out = pdoc.pdoc("connpy")
                    assert "enc:v2" in html_out
            assert list(ro_home.iterdir()) == []
        finally:
            os.chmod(ro_home, 0o700)
