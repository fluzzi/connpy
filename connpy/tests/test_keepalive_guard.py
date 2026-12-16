"""Unit and counterexample tests for interactive keepalive (Ctrl+E) prompt guard."""

from __future__ import annotations

import asyncio
import io
import os
import re
import threading
import time as real_time_mod
from contextlib import suppress
from types import SimpleNamespace
from unittest.mock import MagicMock, patch

import pytest
from pexpect.spawnbase import SpawnBase

import connpy.core as core_mod
from connpy.core import node


def _make_remote_node(
    *,
    protocol: str = "ssh",
    idletime: float = 30,
    tags: object = "",
    missingtext: bool = False,
    raw_log: bytes = b"router1# ",
    child_fd: int = 10,
    isalive: bool = True,
):
    n = node("r1", "10.0.0.1", protocol=protocol, tags=tags)
    n.idletime = idletime
    n.missingtext = missingtext
    child = MagicMock()
    child.child_fd = child_fd
    child.closed = False
    child.flag_eof = False
    child.terminated = False
    child.buffer = b""
    child.after = b""
    child.isalive.return_value = isalive
    n.child = child
    n.mylog = n._ThreadSafeBytesIO(raw_log)
    n.mylog.seek(0, io.SEEK_END)
    return n


class _DummyPexpectSpawn(SpawnBase):
    def __init__(self, fd: int):
        self.child_fd = fd
        self.closed = False
        self.flag_eof = False
        self.terminated = False

    def isalive(self):
        return True

    def close(self, force=True):
        self.closed = True

    def __del__(self):
        pass


class _FakeAsyncStream:
    def __init__(self):
        self.in_queue: asyncio.Queue[bytes] = asyncio.Queue()
        self.written: list[bytes] = []
        self.setup_calls = 0
        self.teardown_calls = 0

    def setup(self, resize_callback=None):
        self.setup_calls += 1
        self.resize_callback = resize_callback

    async def read(self) -> bytes:
        return await self.in_queue.get()

    async def write(self, data: bytes) -> None:
        self.written.append(data)

    def teardown(self):
        self.teardown_calls += 1


# ---------------------------------------------------------------------------
# 1. Local sessions, subprocess guard, and dead/closed child counterexamples
# ---------------------------------------------------------------------------


def test_local_protocol_never_spawns_keepalive_thread_or_sends_ctrl_e():
    n = _make_remote_node(
        protocol="local",
        idletime=30,
        raw_log=b"user@host:~$ ",
    )

    with patch("connpy.core.threading.Thread") as mock_thread:
        n._setup_interact_environment(async_mode=False)
    mock_thread.assert_not_called()

    assert n._should_send_keepalive() is False

    # Direct sync call returns immediately without sending Ctrl+E
    n._keepalive()
    n.child.sendcontrol.assert_not_called()

    # Async loop never schedules keepalive_task or sends Ctrl+E for protocol="local"
    r_fd, w_fd = os.pipe()
    try:
        n.child.child_fd = r_fd
        stream = _FakeAsyncStream()
        real_sleep = asyncio.sleep

        async def _fast_sleep(delay, result=None):
            return await real_sleep(0.01 if delay >= 0.5 else delay, result=result)

        async def _driver():
            n.idletime = 0.02
            with patch.object(
                n, "_should_send_keepalive", wraps=n._should_send_keepalive
            ) as spy_guard:
                loop_task = asyncio.create_task(
                    n._async_interact_loop(stream, lambda _r, _c: None)
                )
                os.write(w_fd, b"user@host:~$ ")
                await real_sleep(0.08)
                assert spy_guard.call_count == 0
                assert n.child.sendcontrol.call_count == 0
                await stream.in_queue.put(b"")
                await loop_task

        with patch("connpy.core.asyncio.sleep", _fast_sleep):
            asyncio.run(_driver())
    finally:
        with suppress(OSError):
            os.close(r_fd)
        with suppress(OSError):
            os.close(w_fd)

    n.child.sendcontrol.assert_not_called()


def test_active_child_connpy_blocks_keepalive():
    n = _make_remote_node(protocol="ssh", idletime=30, raw_log=b"router1# ")
    with patch.object(n, "_is_child_connpy_active", return_value=True) as spy_active:
        assert n._should_send_keepalive() is False
        spy_active.assert_called_once_with(10)


@pytest.mark.parametrize(
    ("case_name", "mutator"),
    [
        ("none_child", lambda n: setattr(n, "child", None)),
        ("not_isalive", lambda n: setattr(n.child.isalive, "return_value", False)),
        ("isalive_raises", lambda n: setattr(n.child.isalive, "side_effect", RuntimeError("dead"))),
        ("child_closed", lambda n: setattr(n.child, "closed", True)),
        ("flag_eof", lambda n: setattr(n.child, "flag_eof", True)),
        ("terminated", lambda n: setattr(n.child, "terminated", True)),
        ("negative_fd", lambda n: setattr(n.child, "child_fd", -1)),
        ("none_fd", lambda n: setattr(n.child, "child_fd", None)),
        ("bool_fd", lambda n: setattr(n.child, "child_fd", True)),
        ("closed_mylog", lambda n: n.mylog.close()),
        ("missing_mylog", lambda n: delattr(n, "mylog")),
        ("invalid_idletime_zero", lambda n: setattr(n, "idletime", 0)),
        ("invalid_idletime_bool", lambda n: setattr(n, "idletime", True)),
        ("invalid_idletime_inf", lambda n: setattr(n, "idletime", float("inf"))),
    ],
    ids=[
        "none_child",
        "not_isalive",
        "isalive_raises",
        "child_closed",
        "flag_eof",
        "terminated",
        "negative_fd",
        "none_fd",
        "bool_fd",
        "closed_mylog",
        "missing_mylog",
        "invalid_idletime_zero",
        "invalid_idletime_bool",
        "invalid_idletime_inf",
    ],
)
def test_dead_closed_child_and_invalid_state_counterexamples(case_name, mutator):
    n = _make_remote_node(protocol="ssh", idletime=30, raw_log=b"router1# ")
    mutator(n)
    assert n._should_send_keepalive() is False, f"Expected False for {case_name}"


def test_real_pexpect_spawn_closed_fd_detected_via_fstat():
    r_fd, w_fd = os.pipe()
    os.close(w_fd)
    n = _make_remote_node(protocol="ssh", idletime=30, raw_log=b"router1# ")
    n.child = _DummyPexpectSpawn(r_fd)
    try:
        assert n._is_keepalive_child_alive() == (True, r_fd)
        assert n._should_send_keepalive() is True
    finally:
        os.close(r_fd)

    # Now r_fd is closed at OS level while Python attributes still look alive
    assert n._is_keepalive_child_alive() == (False, -1)
    assert n._should_send_keepalive() is False


# ---------------------------------------------------------------------------
# 2. Pre-auth (missingtext=True) blocking & post-login transition liveness
# ---------------------------------------------------------------------------


def test_pre_auth_missingtext_blocks_and_transitions_on_authenticated_prompt():
    # Empty mylog with missingtext=True
    n = _make_remote_node(
        protocol="ssh",
        idletime=30,
        missingtext=True,
        raw_log=b"",
    )
    n._setup_interact_environment(async_mode=True)
    assert n._should_send_keepalive() is False
    assert n.missingtext is True

    # Multi-step manual login progression must remain blocked until prompt arrives
    for chunk in (
        b"Username: ",
        b"admin\r\nPassword: ",
        b"\r\nVerification code: ",
    ):
        n.mylog.write(chunk)
        assert n._should_send_keepalive() is False
        assert n.missingtext is True

    # Authenticated prompt arrives -> transitions missingtext=False and allows keepalive
    n.mylog.write(b"\r\nLast login: Mon Dec 16 12:00:00 2026\r\nrouter1# ")
    assert n._should_send_keepalive() is True
    assert n.missingtext is False

    # Post-auth re-blocking: running sudo prompts for password -> blocked; Ctrl+C -> allowed
    n.mylog.write(b"sudo su\r\n[sudo] password for admin: ")
    assert n._should_send_keepalive() is False
    n.mylog.write(b"^C\r\nrouter1# ")
    assert n._should_send_keepalive() is True


def test_pre_auth_debug_banner_ending_with_prompt_char_is_baselined_in_setup():
    # Pre-existing debug banner in mylog ending with '>' before user logs in
    n = _make_remote_node(
        protocol="ssh",
        idletime=30,
        missingtext=True,
        raw_log=b"[i] [DEBUG] Command:\r\n    ssh router1 -o ProxyCommand=hop>\r\n",
    )
    n.child.after = b"Password: "
    with patch("builtins.print"), patch("connpy.core.threading.Thread"):
        n._setup_interact_environment(async_mode=False)

    # _reset_keepalive_state recorded baseline length after mylog init/prefill
    assert n._should_send_keepalive() is False
    assert n.missingtext is True

    # New authenticated prompt output beyond baseline wakes up keepalive
    n.mylog.write(b"\r\nrouter1# ")
    assert n._should_send_keepalive() is True
    assert n.missingtext is False


# ---------------------------------------------------------------------------
# 3. Blocked prompt tails, blank-newline commands, and allowed prompt cases
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("raw_tail", "tags"),
    [
        (b"Password:", ""),
        (b"op@10.0.0.1's password: ", ""),
        (b"Enter passphrase for key '/home/op/.ssh/id_ed25519':", ""),
        (b"Enable secret:", ""),
        (b"Username:", ""),
        (b"router1 login:", ""),
        (b"Are you sure you want to continue connecting (yes/no/[fingerprint])?", ""),
        (b"Proceed? (y/N) >", ""),
        (b"Verification code:", ""),
        (b"Enter OTP:", ""),
        (b"MFA code:", ""),
        (b"2FA token:", ""),
        (b"[?] ", ""),
        (b"[?] Options: -i ~/.ssh/id_ed25519", ""),
        (b"[?] Custom prompt: router#$", {"prompt": r"router#\$"}),
        (b"--More--", ""),
        (b"<--- More --->", ""),
        (b"---(more 45%)---", ""),
        (b"lines 1-23/88 (END)", ""),
        (b"router1# sleep 60\r\n", ""),
        (b"router1# echo #comment\r\n", ""),
        (b"Compiling step #3\r\n", ""),
        (b"router1# ./job.sh\r\nProgress 50%\r", ""),
        (b"router1# ./job.sh\r\nProgress 100%\r\x1b[2K", ""),
    ],
    ids=[
        "password_colon",
        "ssh_password_prompt",
        "ssh_passphrase_prompt",
        "enable_secret",
        "username_colon",
        "login_colon",
        "ssh_hostkey_yes_no",
        "yn_prompt",
        "verification_code",
        "enter_otp",
        "mfa_code",
        "2fa_token",
        "inquirer_bare",
        "inquirer_options",
        "inquirer_custom_prompt_override",
        "cisco_more",
        "eos_more",
        "percent_more",
        "less_end",
        "running_sleep_blank_newline",
        "running_echo_hash_blank_newline",
        "compiling_step_blank_newline",
        "progress_cr_overwrite",
        "progress_erased_line",
    ],
)
def test_blocked_tails_and_running_commands_return_false(raw_tail, tags):
    n = _make_remote_node(protocol="ssh", idletime=30, tags=tags, raw_log=raw_tail)
    assert n._should_send_keepalive() is False


@pytest.mark.parametrize(
    ("raw_tail", "tags"),
    [
        (b"router1# ", ""),
        (b"Router(config-if)#", ""),
        (b"RP/0/RP0/CPU0:iosxr#", ""),
        (b"user@host:~$ ", ""),
        (b"root@password-vault-01:~#", ""),
        (b"admin@login-gw>", ""),
        (b"[admin@MikroTik] > ", ""),
        (b"user@host:~$ \x1b]133;B\x07", ""),
        (b"user@host:~$ \r\n\x1b[K\x1b[A\x1b[14C", ""),
        ("\uf054\x1b[00;38;5;255m ".encode(), {"prompt": r"\uf054$"}),
        ("\uf054\x1b[00;38;5;255m ".encode(), {"prompt": r"\uF054"}),
        (b"router1# ", {"prompt": r"router1# $"}),
        (b"router1# \x1b[0m", {"prompt": r"router1# $"}),
    ],
    ids=[
        "cisco_exec",
        "cisco_config_if",
        "iosxr_prompt",
        "linux_bash_dollar",
        "hostname_contains_password",
        "hostname_contains_login",
        "mikrotik_prompt",
        "osc_133_prompt",
        "mosh_cursor_up_redraw",
        "powerline_unicode_anchored",
        "powerline_unicode_uppercase_hex",
        "trailing_space_prompt",
        "trailing_space_before_sgr",
    ],
)
def test_allowed_prompts_return_true(raw_tail, tags):
    n = _make_remote_node(protocol="ssh", idletime=30, tags=tags, raw_log=raw_tail)
    assert n._should_send_keepalive() is True


# ---------------------------------------------------------------------------
# 4. Alternate-screen / TUI state machine & split-escape race counterexamples
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("enter_seq", "exit_seq"),
    [
        (b"\x1b[?1049h", b"\x1b[?1049l"),
        (b"\x1b[?47h", b"\x1b[?47l"),
        (b"\x1b[?1047h", b"\x1b[?1047l"),
        (b"\x1b[?1000;1049h", b"\x1b[?1049;2004l"),
        (b"\x1b[?1049h", b"\x1bc"),
    ],
    ids=[
        "decset_1049",
        "decset_47",
        "decset_1047",
        "compound_decset_1049",
        "ris_full_reset",
    ],
)
def test_alt_screen_persists_beyond_8kb_tail_and_recovers_on_exit(enter_seq, exit_seq):
    n = _make_remote_node(protocol="ssh", idletime=30, raw_log=b"router1# ")
    assert n._should_send_keepalive() is True

    # Enter alt-screen and emit >32 KB of text ending in '#' inside vim/less
    n.mylog.write(enter_seq + (b"comment line #\n" * 2400) + b"vim-status #")
    assert n._should_send_keepalive() is False

    # Exit alt-screen and redraw shell prompt -> resumes
    n.mylog.write(exit_seq + b"router1# ")
    assert n._should_send_keepalive() is True


@pytest.mark.parametrize(
    ("split_prefix", "split_suffix", "exit_prefix", "exit_suffix"),
    [
        (b"router#\x1b", b"[?1049hvim", b"\x1b", b"[?1049lrouter# "),
        (b"router#\x1b[?1049", b"hvim...", b"\x1b[?1049", b"lrouter# "),
    ],
    ids=["split_at_esc", "split_at_csi_1049"],
)
def test_split_escape_holdback_blocks_ctrl_e_until_complete(
    split_prefix,
    split_suffix,
    exit_prefix,
    exit_suffix,
):
    n = _make_remote_node(protocol="ssh", idletime=30, raw_log=b"")

    n.mylog.write(split_prefix)
    assert n._should_send_keepalive() is False

    n.mylog.write(split_suffix)
    assert n._should_send_keepalive() is False

    n.mylog.write(exit_prefix)
    assert n._should_send_keepalive() is False

    n.mylog.write(exit_suffix)
    assert n._should_send_keepalive() is True


def test_8kb_tail_utf8_boundary_does_not_corrupt_prompt():
    payload = b"a" * 8190 + "€".encode() + b"\r\nrouter1# "
    n = _make_remote_node(protocol="ssh", idletime=30, raw_log=payload)
    assert n._should_send_keepalive() is True


# ---------------------------------------------------------------------------
# 5. Unicode escapes, disjoint repeats, anti-ReDoS O(N), and thread safety
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("pattern", "matching_payload", "non_matching_payload"),
    [
        (r"([>#|$])+\s*$", b"router# ", b"router% "),
        (r"^\s*[a-z0-9-]+#$", b"  core-sw1#", b"core_sw1#"),
        (r"\w+\s*#$", b"router1 #", b"router1 %"),
        (r"\S+\s*\$", b"host $", b"host #"),
        (r"router[>#]+\s*$", b"router## ", b"router% "),
        (r"[^#\s]+\s*#$", b"router1 #", b"router1 %"),
        (r"router\([a-z0-9-]+\)#\s*$", b"router(config-if)# ", b"router(config)# %"),
        (r"(?:router|switch)[>#]\s*$", b"switch> ", b"firewall> "),
        (r"\uf054$", "\uf054".encode(), b"X"),
        (r"\\uf054", rb"\uf054", "\uf054".encode()),
        (r"\u0024", b"cost $10", b"cost 10"),
        (r"(?iL)router#$", b"ROUTER#", b"SWITCH#"),
        (r"(?L)router#$", b"router#", b"ROUTER#"),
    ],
    ids=[
        "disjoint_group_or_class_plus_ws",
        "disjoint_ws_alnum_dash",
        "disjoint_word_space",
        "disjoint_nonspace_space",
        "disjoint_literal_class_space",
        "disjoint_negated_class_space",
        "escaped_parens_prompt",
        "unquantified_alternation",
        "unicode_powerline",
        "escaped_backslash_uf054_stays_literal",
        "unicode_0024_stays_literal_dollar",
        "inline_flag_strips_L_keeps_i",
        "inline_flag_only_L_stripped",
    ],
)
def test_valid_disjoint_and_unicode_prompt_patterns_compile_and_match(
    pattern,
    matching_payload,
    non_matching_payload,
):
    n = _make_remote_node(
        protocol="ssh",
        idletime=30,
        tags={"prompt": pattern},
        raw_log=matching_payload,
    )
    compiled = n._get_keepalive_prompt_regex()
    assert compiled is not None
    assert n._should_send_keepalive() is True

    n_no = _make_remote_node(
        protocol="ssh",
        idletime=30,
        tags={"prompt": pattern},
        raw_log=non_matching_payload,
    )
    assert n_no._should_send_keepalive() is False


@pytest.mark.parametrize(
    "bad_pattern",
    [
        r"[unclosed",
        "a" * 513,
        r"(a+)+$",
        r"(a|a)+$",
        r"((a)|(a))+$",
        r"(a|aa)+$",
        r"(\s*)+$",
        r"(?:a{1,2})+$",
        r"(?:a?)+$",
        r"(?:a?a?)+$",
        r"(.+)\1+$",
        r".*.*#",
        r".*@.*:\S+\$",
        r"\s+\s+$",
        r"\w+\w+$",
        r"\S+#+$",
        r"[>#]+\s*[>#]+$",
        r"(?=.*.*#)#$",
        r"(?=(.+)\1)#$",
        r"(?!([a]+)+)#$",
        r"\w+(?=x)\w+$",
        r"(?=.*a).*b$",
        r"a{65}#",
        ("a+0+" * 8) + "a+",
        r"\ud800",
        12345,
    ],
    ids=[
        "unclosed_class",
        "oversized_over_512",
        "nested_plus",
        "alt_identical_plus",
        "nested_group_alt_plus",
        "alt_prefix_plus",
        "nested_ws_star_plus",
        "nested_bounded_repeat_plus",
        "zero_width_optional_plus",
        "two_optionals_plus",
        "backreference",
        "double_dot_star",
        "double_dot_star_with_literal",
        "adjacent_ws_plus",
        "adjacent_word_plus",
        "overlapping_nonspace_hash",
        "overlapping_across_nullable_ws",
        "lookahead_double_dot_star",
        "lookahead_backref",
        "negative_lookahead_nested_plus",
        "overlapping_across_lookahead",
        "lookahead_dotstar_plus_outer_dotstar",
        "bounded_repeat_over_64",
        "over_16_repeats",
        "invalid_surrogate_escape",
        "non_string_prompt",
    ],
)
def test_unsafe_or_invalid_prompt_patterns_fail_closed_fast(bad_pattern):
    payload = (b"a" * 65536) + b"!"
    n = _make_remote_node(
        protocol="ssh",
        idletime=30,
        tags={"prompt": bad_pattern},
        raw_log=payload,
    )
    t0 = real_time_mod.monotonic()
    assert n._get_keepalive_prompt_regex() is None
    assert n._should_send_keepalive() is False
    elapsed = real_time_mod.monotonic() - t0
    assert elapsed < 0.05


def test_ast_validator_handles_atomic_group_and_possessive_repeat():
    # Synthetic AST checks work on Python 3.10+ as well as 3.11+
    op_atomic = SimpleNamespace(name="ATOMIC_GROUP")
    op_poss = SimpleNamespace(name="POSSESSIVE_REPEAT")
    op_in = SimpleNamespace(name="IN")
    op_cat = SimpleNamespace(name="CATEGORY")
    op_lit = SimpleNamespace(name="LITERAL")
    cat_word = SimpleNamespace(name="CATEGORY_WORD")
    cat_space = SimpleNamespace(name="CATEGORY_SPACE")
    lit_hash = ord("#")

    # Disjoint (?>[a-z])++\s*# passes AST walk
    valid_ast = [
        (op_poss, (1, 999999, [(op_atomic, [(op_in, [(op_lit, ord("a"))])])])),
        (op_poss, (0, 999999, [(op_cat, cat_space)])),
        (op_lit, lit_hash),
    ]
    node._walk_keepalive_prompt_ast(valid_ast, False, False, [], 0, 999999, [0])

    # Overlapping [a]++\w+ fails AST walk
    overlapping_ast = [
        (op_poss, (1, 999999, [(op_atomic, [(op_lit, ord("a"))])])),
        (op_poss, (1, 999999, [(op_cat, cat_word)])),
    ]
    with pytest.raises(ValueError, match="Adjacent overlapping"):
        node._walk_keepalive_prompt_ast(overlapping_ast, False, False, [], 0, 999999, [0])

    # Nested (?>a+)+ fails AST walk
    nested_ast = [
        (op_poss, (1, 999999, [(op_atomic, [(op_poss, (1, 999999, [(op_lit, ord("a"))]))])])),
    ]
    with pytest.raises(ValueError, match="Nested repetition"):
        node._walk_keepalive_prompt_ast(nested_ast, False, False, [], 0, 999999, [0])

    re_consts = getattr(re, "_constants", None)
    if hasattr(re_consts, "ATOMIC_GROUP") and hasattr(re_consts, "POSSESSIVE_REPEAT"):
        assert node._compile_safe_keepalive_prompt_regex(r"(?>[a-z])++\s*#$") is not None
        assert node._compile_safe_keepalive_prompt_regex(r"(?>a+)+$") is None
        assert node._compile_safe_keepalive_prompt_regex(r"[a-z]++\w+$") is None


def test_prompt_cache_handles_dynamic_updates_and_eviction():
    n = _make_remote_node(protocol="ssh", idletime=30, tags={"prompt": r"p0#"}, raw_log=b"p0#")
    assert n._should_send_keepalive() is True
    for idx in range(1, 40):
        n.tags["prompt"] = f"p{idx}#"
        assert n._get_keepalive_prompt_regex() is not None
    assert len(n._keepalive_prompt_cache) <= 32
    n.mylog.write(b"\r\np39#")
    assert n._should_send_keepalive() is True


def _run_concurrency_case(use_threadsafe: bool) -> None:
    n = _make_remote_node(protocol="ssh", idletime=30, raw_log=b"router1# ")
    if not use_threadsafe:
        n.mylog = io.BytesIO(b"router1# ")
        n.mylog.seek(0, io.SEEK_END)
    lock, _ = n._ensure_keepalive_sync_primitives()
    errors: list[BaseException] = []
    stop_ev = threading.Event()

    def _writer():
        try:
            for i in range(250):
                chunk = (
                    b"\x1b[?1049hvim\x1b[?1049lrouter1# "
                    if i % 5 == 0
                    else b"\r\nline\r\nrouter1# "
                )
                n.mylog.write(chunk)
        except BaseException as exc:  # noqa: BLE001
            errors.append(exc)

    def _reader():
        try:
            idx = 0
            while not stop_ev.is_set() or idx < 50:
                idx += 1
                n._should_send_keepalive()
                if idx % 20 == 0:
                    n._reset_keepalive_state()
                _ = n.mylog.getvalue()
        except BaseException as exc:  # noqa: BLE001
            errors.append(exc)

    t_w = threading.Thread(target=_writer)
    t_r = threading.Thread(target=_reader)
    t_w.start()
    t_r.start()
    t_w.join(timeout=5)
    stop_ev.set()
    t_r.join(timeout=5)

    assert errors == []
    assert n._keepalive_lock is lock
    assert n.mylog.tell() == len(n.mylog.getvalue())


def test_thread_safe_bytesio_methods_and_concurrent_mylog_access():
    buf = node._ThreadSafeBytesIO(b"hello world")
    assert isinstance(buf, io.BytesIO)
    assert buf.read(5) == b"hello"
    assert buf.read1(1) == b" "
    assert buf.readline() == b"world"
    assert buf.seek(0) == 0
    assert buf.readlines() == [b"hello world"]
    assert buf.truncate(5) == 5
    assert buf.getvalue() == b"hello"
    buf.seek(0, io.SEEK_END)
    buf.writelines([b"!", b"?"])
    buf.flush()
    assert buf.tell() == 7
    assert buf.getvalue() == b"hello!?"
    buf.close()
    assert buf.closed is True

    _run_concurrency_case(True)
    _run_concurrency_case(False)


# ---------------------------------------------------------------------------
# 6. End-to-end sync (_keepalive) and async/gRPC (_async_interact_loop) parity
# ---------------------------------------------------------------------------


def test_sync_keepalive_liveness_dynamic_idletime_and_error_rollback():
    n = _make_remote_node(
        protocol="ssh",
        idletime=30,
        missingtext=True,
        raw_log=b"Password: ",
    )
    n._setup_interact_environment(async_mode=True)

    now = [1000.0]
    step = [0]
    saved_lastinput_on_error: list[float] = []

    def _fake_time():
        return now[0]

    def _fake_sleep(_secs):
        step[0] += 1
        s = step[0]
        if s == 1:
            # First loop body checked 0s elapsed; advance past 30s with Password: still active
            now[0] += 35.0
        elif s == 2:
            # Guard evaluated Password: and blocked Ctrl+E; missingtext remains True
            assert spy_guard.call_count >= 1
            assert n.child.sendcontrol.call_count == 0
            assert n.missingtext is True
            # Login succeeds -> authenticated prompt appears
            n.mylog.write(b"\r\nrouter1# ")
            now[0] += 1.0
        elif s == 3:
            # Ctrl+E fired once, missingtext cleared
            assert n.child.sendcontrol.call_count == 1
            assert n.missingtext is False
            # Dynamically pause idletime=0 and verify non-numeric/None lastinput self-heals
            n.idletime = 0
            n.lastinput = None
            now[0] += 100.0
        elif s == 4:
            assert n.child.sendcontrol.call_count == 1
            # Re-enable idletime=30 and enter alt-screen; None lastinput healed on next tick
            n.idletime = 30
            n.mylog.write(b"\x1b[?1049hvim")
            now[0] += 1.0
        elif s == 5:
            # Now lastinput healed at previous tick; advance >30s while inside alt-screen
            now[0] += 35.0
        elif s == 6:
            # Guard evaluated alt-screen and blocked Ctrl+E
            assert n.child.sendcontrol.call_count == 1
            # Exit alt-screen -> wakes up and fires 2nd Ctrl+E
            n.mylog.write(b"\x1b[?1049lrouter1# ")
            now[0] += 1.0
        elif s == 7:
            assert n.child.sendcontrol.call_count == 2
            # Simulate sendcontrol raising OSError and child dying: lastinput must NOT advance
            saved_lastinput_on_error.append(n.lastinput)

            def _fail_and_die(_ch):
                n.child.isalive.return_value = False
                raise OSError("pty closed")

            n.child.sendcontrol.side_effect = _fail_and_die
            now[0] += 40.0
        else:
            raise AssertionError("Loop should have exited after dead child on sendcontrol error")

    with (
        patch.object(n, "_should_send_keepalive", wraps=n._should_send_keepalive) as spy_guard,
        patch.object(core_mod, "time", side_effect=_fake_time),
        patch.object(core_mod, "sleep", side_effect=_fake_sleep),
    ):
        n._keepalive()

    assert step[0] == 7
    assert spy_guard.call_count >= 5
    assert n.child.sendcontrol.call_count == 3
    assert n.lastinput == saved_lastinput_on_error[0]


def test_async_interact_loop_parity_missingtext_alt_screen_and_dynamic_idletime():
    r_fd, w_fd = os.pipe()
    try:
        n = _make_remote_node(
            protocol="ssh",
            idletime=0.04,
            missingtext=True,
            raw_log=b"",
            child_fd=r_fd,
        )
        n.child.after = b"Password: "
        n.child.buffer = b""
        n._setup_interact_environment(async_mode=True)

        stream = _FakeAsyncStream()
        real_sleep = asyncio.sleep

        async def _fast_sleep(delay, result=None):
            return await real_sleep(0.015 if delay >= 0.5 else delay, result=result)

        async def _driver():
            with patch.object(
                n, "_should_send_keepalive", wraps=n._should_send_keepalive
            ) as spy_guard:
                loop_task = asyncio.create_task(
                    n._async_interact_loop(stream, lambda _r, _c: None)
                )
                # 1. Pre-auth ghost buffer ("Password: ") must block Ctrl+E
                for _ in range(30):
                    if spy_guard.call_count >= 2:
                        break
                    await real_sleep(0.015)
                assert spy_guard.call_count >= 2
                assert n.child.sendcontrol.call_count == 0
                assert n.missingtext is True

                # 2. Alt-screen output must keep blocking Ctrl+E
                calls_before_alt = spy_guard.call_count
                os.write(w_fd, b"\r\n\x1b[?1049hroot@vim# ")
                for _ in range(30):
                    if spy_guard.call_count >= calls_before_alt + 2:
                        break
                    await real_sleep(0.015)
                assert spy_guard.call_count >= calls_before_alt + 2
                assert n.child.sendcontrol.call_count == 0

                # 3. Dynamic idletime=0 pause must NOT trigger FIRST_COMPLETED premature exit
                n.idletime = 0
                await real_sleep(0.06)
                assert not loop_task.done()
                assert n.child.sendcontrol.call_count == 0

                # 4. Restore idletime and exit alt-screen to shell prompt -> wakes up & fires Ctrl+E
                n.idletime = 0.04
                os.write(w_fd, b"\x1b[?1049lrouter1# ")
                for _ in range(50):
                    if n.child.sendcontrol.call_count >= 1:
                        break
                    await real_sleep(0.015)

                assert n.child.sendcontrol.call_count >= 1
                n.child.sendcontrol.assert_called_with("e")
                assert n.missingtext is False

                await stream.in_queue.put(b"")
                await loop_task

        with patch("connpy.core.asyncio.sleep", _fast_sleep):
            asyncio.run(_driver())
    finally:
        with suppress(OSError):
            os.close(r_fd)
        with suppress(OSError):
            os.close(w_fd)
