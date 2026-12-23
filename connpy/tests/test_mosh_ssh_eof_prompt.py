"""Comprehensive TDD & counterexample suite for remote EOF handling, mosh options/errors, and prompt compilation."""

from __future__ import annotations

import os
import re
import shlex
import time
from pathlib import Path
from unittest.mock import MagicMock, patch

import pexpect
import pytest
import yaml

from connpy.configfile import configfile
from connpy.core import node


def _make_mock_child(*, expect_fn=None, child_fd: int = 99) -> MagicMock:
    child = MagicMock()
    child.child_fd = child_fd
    child.before = b""
    child.after = b""
    child.buffer = b""
    child.logfile = None
    child.logfile_send = None
    child.logfile_read = None
    child.readline.return_value = b""
    if expect_fn is not None:
        child.expect.side_effect = expect_fn
    return child


def _make_config(tmp_path: Path, connections: dict | None = None) -> configfile:
    conf_dir = tmp_path / "cfg"
    conf_dir.mkdir(parents=True, exist_ok=True)
    conf_file = conf_dir / "config.yaml"
    data = {
        "config": {"case": False, "idletime": 30, "fzf": False},
        "connections": connections or {},
        "profiles": {
            "default": {
                "host": "",
                "protocol": "ssh",
                "port": "",
                "user": "",
                "password": "",
                "options": "",
                "logs": "",
                "tags": "",
                "jumphost": "",
            }
        },
    }
    conf_file.write_text(yaml.dump(data, default_flow_style=False, sort_keys=False), encoding="utf-8")
    os.chmod(str(conf_file), 0o600)
    return configfile(conf=str(conf_file), key=str(conf_dir / ".osk"))


def _extract_compiled_prompt_pattern(protocol: str, tags: dict | None = None) -> re.Pattern[bytes]:
    """Run node._connect() and return the exact compiled prompt pattern (slot 9)."""
    n = node(
        "prompt_node",
        "10.0.0.1",
        user="admin",
        protocol=protocol,
        tags=tags if tags is not None else "",
    )
    captured: dict[str, object] = {}

    def _expect(pats, timeout=None):
        captured["pats"] = pats
        child.before = b""
        child.after = b"ok#"
        return 9

    child = _make_mock_child(expect_fn=_expect)
    with (
        patch("connpy.core.shutil.which", return_value="/usr/bin/mosh"),
        patch("connpy.core.pexpect.spawn", return_value=child),
        patch("pexpect.fdpexpect.fdspawn", return_value=MagicMock()),
    ):
        res = n._connect()

    assert res is True
    assert "pats" in captured
    pats = captured["pats"]
    assert isinstance(pats, list)
    pat = pats[9]
    assert isinstance(pat, re.Pattern)
    assert isinstance(pat.pattern, bytes)
    return pat


# ---------------------------------------------------------------------------
# 1. Remote pexpect.EOF Fail-Closed Handling & Liveness
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("protocol", "eof_idx"),
    [
        ("ssh", 11),
        ("mosh", 11),
        ("sftp", 11),
        ("telnet", 11),
        ("kubectl", 7),
        ("docker", 10),
        ("ssm", 10),
    ],
    ids=["ssh", "mosh", "sftp", "telnet", "kubectl", "docker", "ssm"],
)
def test_remote_eof_with_use_auth_chain_false_never_returns_true(
    protocol: str,
    eof_idx: int,
) -> None:
    host = "i-0123456789abcdef0" if protocol == "ssm" else "10.0.0.1"
    n = node("eof_node", host, user="admin", password="", protocol=protocol)

    def _expect(_pats, timeout=None):
        child.before = b""
        child.after = pexpect.EOF
        return eof_idx

    child = _make_mock_child(expect_fn=_expect)
    with (
        patch("connpy.core.shutil.which", return_value="/usr/bin/mosh"),
        patch("connpy.core.pexpect.spawn", return_value=child),
    ):
        res = n._connect(unattended=False, debug=True)

    assert res is not True
    assert isinstance(res, str)
    assert f"Connection failed code: {eof_idx}" in res
    assert "Connection closed unexpectedly (EOF before prompt)" in res
    assert not hasattr(n, "child")
    assert not hasattr(n, "raw_child")
    assert child.logfile_read is None
    child.terminate.assert_called_with(force=True)
    assert n.mylog.closed is True


def test_remote_eof_preserves_unrecognized_output_cleans_mosh_ansi_and_redacts_secrets(
    tmp_path: Path,
) -> None:
    jh_secret = "JumpTopSecret!99"
    cfg = _make_config(
        tmp_path,
        connections={
            "bastion": {
                "host": "10.0.0.99",
                "protocol": "ssh",
                "port": "",
                "user": "jumpu",
                "password": jh_secret,
                "options": "",
                "logs": "",
                "tags": "",
                "jumphost": "",
                "type": "connection",
            },
            "m_target": {
                "host": "10.0.0.1",
                "protocol": "mosh",
                "port": "",
                "user": "admin",
                "password": "",
                "options": "",
                "logs": "",
                "tags": "",
                "jumphost": "bastion",
                "type": "connection",
            },
        },
    )

    # 1. Mosh non-empty unrecognized fatal output with alternate-screen CSI and jumphost secret
    n_mosh = node("m_target", **cfg.getitem("m_target", extract=True), config=cfg)

    def _expect_mosh_dirty(_pats, timeout=None):
        child_m.before = (
            b"\x1b[?1049h\x1b[1;1HFatal remote subsystem error using "
            + jh_secret.encode("utf-8")
            + b"\r\n"
        )
        child_m.after = pexpect.EOF
        return 11

    child_m = _make_mock_child(expect_fn=_expect_mosh_dirty)
    with (
        patch("connpy.core.shutil.which", return_value="/usr/bin/mosh"),
        patch("connpy.core.pexpect.spawn", return_value=child_m),
    ):
        res_mosh = n_mosh._connect(unattended=False)

    assert res_mosh is not True
    assert "Connection failed code: 11" in res_mosh
    assert "\x1b[?1049h" not in res_mosh
    assert "Fatal remote subsystem error using ***" in res_mosh
    assert jh_secret not in res_mosh
    assert "Connection closed unexpectedly (EOF before prompt)" in res_mosh
    assert not hasattr(n_mosh, "child")
    child_m.terminate.assert_called_with(force=True)

    # 2. Mosh buffer with ONLY alternate-screen CSI produces clean body without stray blank lines
    n_mosh_ansi_only = node("m_ansi", "10.0.0.1", user="admin", password="", protocol="mosh")
    child_ansi = _make_mock_child(
        expect_fn=lambda _p, timeout=None: (
            setattr(child_ansi, "before", b"\x1b[?1049h\x1b[1;1H"),
            setattr(child_ansi, "after", pexpect.EOF),
            11,
        )[-1]
    )
    with (
        patch("connpy.core.shutil.which", return_value="/usr/bin/mosh"),
        patch("connpy.core.pexpect.spawn", return_value=child_ansi),
    ):
        res_ansi = n_mosh_ansi_only._connect(unattended=False)

    assert res_ansi == "Connection failed code: 11\nConnection closed unexpectedly (EOF before prompt)"

    # 3. Passwordless & userless SSH preserves CRLF-normalized captured output
    n_ssh = node("s1", "10.0.0.2", user="", password="", protocol="ssh")
    child_s = _make_mock_child(
        expect_fn=lambda _p, timeout=None: (
            setattr(child_s, "before", b"banner line 1\r\nweird fatal line\r\n"),
            setattr(child_s, "after", pexpect.EOF),
            11,
        )[-1]
    )
    with patch("connpy.core.pexpect.spawn", return_value=child_s):
        res_ssh = n_ssh._connect(unattended=False)

    assert (
        res_ssh
        == "Connection failed code: 11\nbanner line 1\nweird fatal line\n"
        "Connection closed unexpectedly (EOF before prompt)"
    )
    assert not hasattr(n_ssh, "child")


@pytest.mark.parametrize("protocol", ["mosh", "ssh"], ids=["mosh", "ssh"])
def test_interact_remote_eof_exits_without_connected_message(protocol: str) -> None:
    n = node("r_interact", "10.0.0.1", user="admin", password="", protocol=protocol)
    logs: list[tuple[str, str]] = []

    child = _make_mock_child(
        expect_fn=lambda _p, timeout=None: (
            setattr(child, "before", b"unexpected disconnect"),
            setattr(child, "after", pexpect.EOF),
            11,
        )[-1]
    )
    with (
        patch("connpy.core.shutil.which", return_value="/usr/bin/mosh"),
        patch("connpy.core.pexpect.spawn", return_value=child),
        pytest.raises(SystemExit) as exc_info,
    ):
        n.interact(logger=lambda lvl, msg: logs.append((lvl, msg)))

    assert exc_info.value.code == 1
    assert any(lvl == "error" and "Connection closed unexpectedly (EOF before prompt)" in msg for lvl, msg in logs)
    assert all("Connected to" not in msg for _, msg in logs)
    assert not hasattr(n, "child")
    child.terminate.assert_called_with(force=True)

    # Without logger callback, printer.error is invoked and Connected to is never emitted
    printer_calls: list[str] = []
    with (
        patch("connpy.core.shutil.which", return_value="/usr/bin/mosh"),
        patch("connpy.core.pexpect.spawn", return_value=child),
        patch("connpy.core.printer.error", side_effect=lambda msg: printer_calls.append(str(msg))),
        pytest.raises(SystemExit) as exc_no_log,
    ):
        n.interact(logger=None)
    assert exc_no_log.value.code == 1
    assert printer_calls and "Connection closed unexpectedly (EOF before prompt)" in printer_calls[0]
    assert all("Connected to" not in msg for msg in printer_calls)

    # Also verify run(..., unattended=False) and test(..., unattended=False) fail closed with status=1
    n_batch = node("r_batch", "10.0.0.1", user="admin", password="", protocol=protocol)
    with (
        patch("connpy.core.shutil.which", return_value="/usr/bin/mosh"),
        patch("connpy.core.pexpect.spawn", return_value=child),
    ):
        run_out = n_batch.run(["show version"], unattended=False)
        assert n_batch.status == 1
        assert "Connection closed unexpectedly (EOF before prompt)" in str(run_out)

        test_out = n_batch.test(["show version"], "Version", unattended=False)
        assert n_batch.status == 1
        assert n_batch.result is None
        assert "Connection closed unexpectedly (EOF before prompt)" in str(test_out)


def test_interactive_handoff_liveness_when_use_auth_chain_false() -> None:
    # 1. Passwordless SSH receives live Password: prompt -> missingtext=True and return True
    n_ssh = node("r_live_ssh", "10.0.0.1", user="admin", password="", protocol="ssh")
    child_ssh = _make_mock_child(
        expect_fn=lambda _p, timeout=None: (
            setattr(child_ssh, "before", b""),
            setattr(child_ssh, "after", b"Password:"),
            8,
        )[-1]
    )
    with (
        patch("connpy.core.pexpect.spawn", return_value=child_ssh),
        patch("pexpect.fdpexpect.fdspawn", return_value=MagicMock()),
    ):
        res_ssh = n_ssh._connect(unattended=False)

    assert res_ssh is True
    assert getattr(n_ssh, "missingtext", False) is True
    assert n_ssh.child is child_ssh
    child_ssh.terminate.assert_not_called()

    # 1b. Userless Telnet receives live Username: prompt -> missingtext=True and return True
    n_tel_nouser = node("r_live_tel_nu", "10.0.0.1", user="", password="", protocol="telnet")
    child_tel_nu = _make_mock_child(
        expect_fn=lambda _p, timeout=None: (
            setattr(child_tel_nu, "before", b""),
            setattr(child_tel_nu, "after", b"Username:"),
            0,
        )[-1]
    )
    with (
        patch("connpy.core.pexpect.spawn", return_value=child_tel_nu),
        patch("pexpect.fdpexpect.fdspawn", return_value=MagicMock()),
    ):
        res_tel_nu = n_tel_nouser._connect(unattended=False)

    assert res_tel_nu is True
    assert getattr(n_tel_nouser, "missingtext", False) is True

    # 2. Telnet with user="admin" sends username on Username:, then hands off on Password:
    n_tel = node("r_live_tel", "10.0.0.1", user="admin", password="", protocol="telnet")
    step = {"i": 0}

    def _tel_expect(_p, timeout=None):
        idx = step["i"]
        step["i"] += 1
        if idx == 0:
            child_tel.after = b"Username:"
            return 0
        child_tel.after = b"Password:"
        return 8

    child_tel = _make_mock_child(expect_fn=_tel_expect)
    with (
        patch("connpy.core.pexpect.spawn", return_value=child_tel),
        patch("pexpect.fdpexpect.fdspawn", return_value=MagicMock()),
    ):
        res_tel = n_tel._connect(unattended=False)

    assert res_tel is True
    assert getattr(n_tel, "missingtext", False) is True
    child_tel.sendline.assert_called_once_with("admin")

    # 3. Counterexample: Telnet sends username, then remote closes with EOF before Password:/prompt
    n_tel_eof = node("r_eof_tel", "10.0.0.1", user="admin", password="", protocol="telnet")
    step_eof = {"i": 0}

    def _tel_eof_expect(_p, timeout=None):
        idx = step_eof["i"]
        step_eof["i"] += 1
        if idx == 0:
            child_tel_eof.after = b"Username:"
            return 0
        child_tel_eof.before = b"Session dropped"
        child_tel_eof.after = pexpect.EOF
        return 11

    child_tel_eof = _make_mock_child(expect_fn=_tel_eof_expect)
    with patch("connpy.core.pexpect.spawn", return_value=child_tel_eof):
        res_tel_eof = n_tel_eof._connect(unattended=False)

    assert res_tel_eof is not True
    assert "Connection failed code: 11" in str(res_tel_eof)
    assert "Connection closed unexpectedly (EOF before prompt)" in str(res_tel_eof)
    assert not hasattr(n_tel_eof, "child")


def test_use_auth_chain_true_and_local_protocol_eof_regressions() -> None:
    # 1. unattended=True premature EOF -> [TRANSPORT_ERROR]
    n_premature = node("r1", "10.0.0.1", user="admin", password="", protocol="ssh")
    ch1 = _make_mock_child(
        expect_fn=lambda _p, timeout=None: (
            setattr(ch1, "before", b""),
            setattr(ch1, "after", pexpect.EOF),
            11,
        )[-1]
    )
    with patch("connpy.core.pexpect.spawn", return_value=ch1):
        res1 = n_premature._connect(unattended=True)
    assert "[TRANSPORT_ERROR]" in str(res1)

    # 2. Single candidate post-password EOF -> [AUTH_FAILED]
    n_single = node("r2", "10.0.0.1", user="admin", password="secret", protocol="ssh")
    step2 = {"i": 0}

    def _exp2(_p, timeout=None):
        i = step2["i"]
        step2["i"] += 1
        if i == 0:
            ch2.after = b"Password:"
            return 8
        ch2.before = b""
        ch2.after = pexpect.EOF
        return 11

    ch2 = _make_mock_child(expect_fn=_exp2)
    with patch("connpy.core.pexpect.spawn", return_value=ch2):
        res2 = n_single._connect(unattended=True)
    assert "[AUTH_FAILED]" in str(res2)

    # 3. Multi-candidate EOF respects MAX_EOF_FALLBACK_ADVANCES -> [EOF_BUDGET_EXHAUSTED]
    n_multi = node(
        "r3",
        "10.0.0.1",
        user="admin",
        password="p0",
        fallback=[{"user": "admin", "password": f"p{i}"} for i in range(1, 5)],
        protocol="ssh",
    )

    def _spawn_multi(*_a, **_kw):
        st_m = {"i": 0}
        ch_m = None

        def _exp(_p, timeout=None):
            i = st_m["i"]
            st_m["i"] += 1
            if i == 0:
                ch_m.after = b"Password:"
                return 8
            ch_m.before = b""
            ch_m.after = pexpect.EOF
            return 11

        ch_m = _make_mock_child(expect_fn=_exp)
        return ch_m

    with patch("connpy.core.pexpect.spawn", side_effect=_spawn_multi):
        res3 = n_multi._connect(unattended=True)
    assert "[EOF_BUDGET_EXHAUSTED]" in str(res3)

    # 4. protocol="local" returns True directly
    n_local = node("loc1", "/bin/sh", protocol="local")
    ch_loc = _make_mock_child()
    with (
        patch("connpy.core.pexpect.spawn", return_value=ch_loc),
        patch("pexpect.fdpexpect.fdspawn", return_value=MagicMock()),
    ):
        res_loc = n_local._connect()
    assert res_loc is True
    assert n_local.child is ch_loc
    assert hasattr(n_local, "raw_child")


# ---------------------------------------------------------------------------
# 2. expects["mosh"] Wrapper/DNS/IP/Close Error Matching & Partition Invariants
# ---------------------------------------------------------------------------


def test_mosh_expects_partition_and_motd_adversarial_no_false_positives() -> None:
    n = node("m_motd", "10.0.0.1", user="admin", protocol="mosh")
    banner = (
        b"Welcome\r\n"
        b"MOTD: System is closed / unavailable / supported / timeout\r\n"
        b"Ticket closed by admin\r\n"
        b"Feature not supported\r\n"
        b"Notice: canonical hostname or unknown IP address\r\n"
        b"router# "
    )
    captured: dict[str, object] = {}

    def _expect(pats, timeout=None):
        captured["pats"] = pats
        initial = {0}
        eof = {8, 9, 10, 11}
        error = {1, 2, 3, 4, 5, 6, 7, 12, 13, 14, 15, 16, 17, 18, 19, 20}
        assert len(pats) == 21
        assert initial.isdisjoint(eof)
        assert initial.isdisjoint(error)
        assert eof.isdisjoint(error)
        assert (initial | eof | error) == set(range(len(pats)))

        for err_idx in error:
            if err_idx == 12:  # pexpect.TIMEOUT
                continue
            pat = pats[err_idx]
            assert isinstance(pat, re.Pattern)
            assert pat.search(banner) is None, f"Unexpected MOTD match at error index {err_idx}"

        assert pats[9].search(banner) is not None
        child.before = banner
        child.after = b"router# "
        return 9

    child = _make_mock_child(expect_fn=_expect)
    with (
        patch("connpy.core.shutil.which", return_value="/usr/bin/mosh"),
        patch("connpy.core.pexpect.spawn", return_value=child),
        patch("pexpect.fdpexpect.fdspawn", return_value=MagicMock()),
    ):
        res = n._connect()

    assert res is True
    assert "pats" in captured


@pytest.mark.parametrize(
    ("raw_line", "expected_idx", "expect_udp_hint"),
    [
        (
            b"/usr/bin/mosh: could not get canonical name for ~/.ssh/id_ed25519_home: Name or service not known",
            14,
            False,
        ),
        (
            b"ssh: Could not resolve hostname bad.invalid: Name or service not known",
            14,
            False,
        ),
        (
            b"bad.invalid: Name or service not known",
            14,
            False,
        ),
        (
            b"/usr/bin/mosh: Did not find remote IP address (is SSH ProxyCommand disabled?).",
            18,
            False,
        ),
        (
            b"mosh: Nothing received from server on UDP port 60001",
            18,
            True,
        ),
        (
            b"Connection closed by UNKNOWN port 65535",
            7,
            False,
        ),
        (
            b"Connection to 10.0.0.1 closed by remote host.",
            7,
            False,
        ),
        (
            b"Unknown option: -Z",
            3,
            False,
        ),
    ],
    ids=[
        "mosh_canonical_name",
        "ssh_resolve_hostname",
        "standalone_name_or_service",
        "mosh_did_not_find_remote_ip",
        "mosh_udp_nothing_received",
        "ssh_closed_unknown_port",
        "ssh_connection_to_closed",
        "mosh_unknown_option",
    ],
)
def test_mosh_wrapper_dns_ip_close_errors_live_and_eof_norm_buf(
    raw_line: bytes,
    expected_idx: int,
    expect_udp_hint: bool,
) -> None:
    expected_text = raw_line.decode("utf-8")

    # 1. Live child.expect match
    n_live = node("m_live", "10.0.0.1", user="admin", protocol="mosh")

    def _expect_live(pats, timeout=None):
        m = pats[expected_idx].search(raw_line)
        assert m is not None, f"Pattern {expected_idx} did not match {raw_line!r}"
        child_live.before = raw_line[: m.start()]
        child_live.after = m.group(0)
        child_live.readline.return_value = raw_line[m.end():]
        return expected_idx

    child_live = _make_mock_child(expect_fn=_expect_live)
    with (
        patch("connpy.core.shutil.which", return_value="/usr/bin/mosh"),
        patch("connpy.core.pexpect.spawn", return_value=child_live),
    ):
        res_live = n_live._connect()

    assert res_live is not True
    assert f"Connection failed code: {expected_idx}" in res_live
    assert expected_text in res_live
    if expect_udp_hint:
        assert "UDP traffic is blocked" in res_live
    else:
        assert "UDP traffic is blocked" not in res_live
    assert not hasattr(n_live, "child")
    child_live.terminate.assert_called_with(force=True)

    # 2. pexpect.EOF norm_buf scan (both without trailing newline and with CRLF)
    def _check_eof_norm_buf(suffix: bytes) -> None:
        n_eof = node("m_eof", "10.0.0.1", user="admin", protocol="mosh")

        def _expect_eof(_pats, timeout=None):
            child_eof.before = raw_line + suffix
            child_eof.after = pexpect.EOF
            return 11

        child_eof = _make_mock_child(expect_fn=_expect_eof)
        with (
            patch("connpy.core.shutil.which", return_value="/usr/bin/mosh"),
            patch("connpy.core.pexpect.spawn", return_value=child_eof),
        ):
            res_eof = n_eof._connect()

        assert res_eof is not True
        assert f"Connection failed code: {expected_idx}" in res_eof
        assert expected_text in res_eof
        assert "UDP traffic is blocked" not in res_eof
        assert not hasattr(n_eof, "child")
        child_eof.terminate.assert_called_with(force=True)

    for suffix in (b"", b"\r\n"):
        _check_eof_norm_buf(suffix)


# ---------------------------------------------------------------------------
# 3. _generate_mosh_cmd() Getopt::Long Hardening & SSH Flag Rejection
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "bad_opts",
    [
        "--cl=/bin/id",
        "--cl /bin/id",
        "-client=/bin/id",
        "-client /bin/id",
        "+client=/bin/id",
        "+client /bin/id",
        "--CLIENT=/bin/id",
        "-c=/bin/id",
        "+c=/bin/id",
        "+c /bin/id",
        "-C /bin/id",
        "-C=/bin/id",
        "-ssh=/bin/id",
        "--ss=/bin/id",
        "+ssh=/bin/id",
        "-server=/bin/id",
        "--ser=/bin/id",
        "+server=/bin/id",
        "--se=/bin/id",
        "-s=/bin/id",
        "-s /bin/id",
        '"--client" /bin/id',
    ],
    ids=[
        "double_cl_eq",
        "double_cl_sp",
        "single_client_eq",
        "single_client_sp",
        "plus_client_eq",
        "plus_client_sp",
        "upper_CLIENT_eq",
        "single_c_eq",
        "plus_c_eq",
        "plus_c_sp",
        "upper_C_sp",
        "upper_C_eq",
        "single_ssh_eq",
        "double_ss_eq",
        "plus_ssh_eq",
        "single_server_eq",
        "double_ser_eq",
        "plus_server_eq",
        "double_se_eq",
        "single_s_eq",
        "single_s_sp",
        "quoted_client",
    ],
)
def test_mosh_rejects_getopt_long_overrides(bad_opts: str) -> None:
    n = node("m_override", "10.0.0.1", user="admin", protocol="mosh", options=bad_opts)
    with pytest.raises(
        ValueError,
        match=r"Options cannot override --ssh, --server or --client for mosh",
    ):
        n._get_cmd()

    # Side-effect order: validation fails before pexpect.spawn or mutating self.child
    with (
        patch("connpy.core.shutil.which", return_value="/usr/bin/mosh"),
        patch("connpy.core.pexpect.spawn") as mock_spawn,
    ):
        with pytest.raises(
            ValueError,
            match=r"Options cannot override --ssh, --server or --client for mosh",
        ):
            n._connect()
        mock_spawn.assert_not_called()
        assert not hasattr(n, "child")

    # Even with allow_unsafe_options=True, Getopt::Long --client/--server/--ssh overrides stay blocked
    n_unsafe = node(
        "m_unsafe",
        "10.0.0.1",
        user="admin",
        protocol="mosh",
        options=bad_opts,
        allow_unsafe_options=True,
    )
    with pytest.raises(
        ValueError,
        match=r"Options cannot override --ssh, --server or --client for mosh",
    ):
        n_unsafe._get_cmd()


@pytest.mark.parametrize(
    "ssh_opt",
    [
        "-i ~/.ssh/id_ed25519",
        "-i/tmp/key",
        "+i /tmp/key",
        "-o StrictHostKeyChecking=no",
        "-oStrictHostKeyChecking=no",
        "+o",
        "-F /tmp/ssh_cfg",
        "-F/tmp/ssh_cfg",
        "-J user@bastion",
        "-Juser@bastion",
        "-c aes256-ctr",
        "-c /bin/id",
        "-caes256-ctr",
        "-l admin",
        "-ladmin",
        "+l admin",
        "--predict=always -i /tmp/key",
        "-S /tmp/ctl",
        "-L 8080:127.0.0.1:80",
        "-R 2222:127.0.0.1:22",
        "-D 1080",
        "-m hmac-sha2-256",
        "-v",
        "-A",
        "-t",
    ],
    ids=[
        "dash_i_sp",
        "dash_i_attached",
        "plus_i_sp",
        "dash_o_sp",
        "dash_o_attached",
        "plus_o",
        "dash_F_sp",
        "dash_F_attached",
        "dash_J_sp",
        "dash_J_attached",
        "dash_c_cipher",
        "dash_c_bin",
        "dash_c_attached",
        "dash_l_sp",
        "dash_l_attached",
        "plus_l_sp",
        "predict_with_dash_i",
        "dash_S_sp",
        "dash_L_sp",
        "dash_R_sp",
        "dash_D_sp",
        "dash_m_sp",
        "dash_v",
        "dash_A",
        "dash_t",
    ],
)
def test_mosh_rejects_ssh_flags_and_directs_to_mosh_ssh_options(ssh_opt: str) -> None:
    n = node("m_sshflag", "10.0.0.1", user="admin", protocol="mosh", options=ssh_opt)
    with pytest.raises(ValueError, match=r"tags\.mosh_ssh_options"):
        n._get_cmd()


@pytest.mark.parametrize(
    "bad_opts",
    [
        "-- attacker.host",
        "attacker.host",
        "+local",
        "-local",
        "-init",
        "opt\nion",
        "opt\x00ion",
        "--predict",
        "--predict -4",
        "-p abc",
        "--port=abc",
        "--port=",
        "-p=abc",
        "--ssh-agent=1",
        "-",
    ],
    ids=[
        "double_dash_host",
        "positional_host",
        "plus_local",
        "dash_local",
        "dash_init",
        "newline",
        "nul_byte",
        "missing_predict_arg",
        "flag_as_predict_arg",
        "bad_p_port",
        "bad_long_port_eq",
        "empty_long_port_eq",
        "bad_short_p_eq",
        "bool_long_with_eq",
        "bare_dash",
    ],
)
def test_mosh_rejects_positional_double_dash_and_malformed_options(bad_opts: str) -> None:
    n = node("m_bad", "10.0.0.1", user="admin", protocol="mosh", options=bad_opts)
    with pytest.raises(
        ValueError,
        match=(
            r"(?:end-of-options|Unsupported|newlines or null bytes|Missing argument|"
            r"Invalid argument|Invalid UDP port|SSH option)"
        ),
    ):
        n._get_cmd()


def test_mosh_option_validation_precedence_preserved() -> None:
    n_lc = node("m_lc", "10.0.0.1", user="admin", protocol="mosh", options="-o LocalCommand='id'")
    with pytest.raises(ValueError, match=r"Options cannot contain LocalCommand or ProxyCommand"):
        n_lc._get_cmd()

    n_unbal = node("m_unbal", "10.0.0.1", user="admin", protocol="mosh", options='--predict="always')
    with pytest.raises(ValueError, match=r"Invalid options: unbalanced quotes"):
        n_unbal._get_cmd()


@pytest.mark.parametrize(
    "valid_opts",
    [
        "-p 60001:60005",
        "-p60001",
        "--port=60001:60005",
        "--port 60001",
        "-a",
        "-n",
        "-4",
        "-6",
        "--predict=always",
        "--predict adaptive",
        "--family=prefer-inet",
        "--family inet6",
        "--bind-server=ssh",
        "--bind-server 10.0.0.1",
        "--ssh-agent",
        "--no-ssh-agent",
        "--ssh-pty",
        "--no-ssh-pty",
        "--no-init",
        "--init",
        "--local",
        "--predict-overwrite",
        "--no-predict-overwrite",
        "--experimental-remote-ip=remote",
        "-4 --predict=adaptive -p 60001:60005 --bind-server=ssh",
    ],
    ids=[
        "p_range",
        "p_attached",
        "port_eq_range",
        "port_sp",
        "flag_a",
        "flag_n",
        "flag_4",
        "flag_6",
        "predict_eq",
        "predict_sp",
        "family_eq",
        "family_sp",
        "bind_server_ssh_eq",
        "bind_server_ip_sp",
        "ssh_agent",
        "no_ssh_agent",
        "ssh_pty",
        "no_ssh_pty",
        "no_init",
        "init",
        "local",
        "predict_overwrite",
        "no_predict_overwrite",
        "experimental_remote_ip",
        "combined_valid",
    ],
)
def test_mosh_allows_valid_mosh_options_and_tags_ssh_options(valid_opts: str) -> None:
    n = node(
        "m_ok",
        "10.0.0.1",
        user="admin",
        protocol="mosh",
        options=valid_opts,
        tags={"mosh_ssh_options": "-i /tmp/id_ed25519 -o StrictHostKeyChecking=no"},
    )
    cmd = n._get_cmd()
    assert cmd.startswith("mosh ")
    assert valid_opts in cmd
    assert cmd.endswith(" -- admin@10.0.0.1")
    tokens = shlex.split(cmd)
    assert "--ssh=ssh -i /tmp/id_ed25519 -o StrictHostKeyChecking=no" in tokens


# ---------------------------------------------------------------------------
# 4. Prompt Compilation: Anchor Preservation, ANSI/Charset, Unicode & ReDoS
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("protocol", ["mosh", "ssh"], ids=["mosh", "ssh"])
def test_unanchored_prompts_preserve_unanchored_matching(protocol: str) -> None:
    cases = [
        (r"\uF054", "\uf054\x1b[0m tmux[0]".encode()),
        ("\uf054", "\uf054 | byobu status".encode()),
        (r"router#", b"router# status bar trailing text"),
        (r"user\$", b"user$ trailing tmux status"),
    ]
    for prompt_str, sample in cases:
        pat = _extract_compiled_prompt_pattern(protocol, {"prompt": prompt_str})
        assert pat.search(sample) is not None, f"Failed unanchored {prompt_str!r} on {sample!r}"


@pytest.mark.parametrize("protocol", ["mosh", "ssh"], ids=["mosh", "ssh"])
def test_anchored_prompts_tolerate_trailing_ansi_csi_and_charset_and_reject_non_prompt(
    protocol: str,
) -> None:
    # 1. Powerline Unicode glyph anchored
    pat_uni = _extract_compiled_prompt_pattern(protocol, {"prompt": r"\uF054$"})
    for good in (
        "\uf054".encode(),
        "\uf054\x1b[00;38;5;255m ".encode(),
        "\uf054\x1b(B\x1b[m ".encode(),
        "\uf054\x1b(0\x1b[?2004h".encode(),
        "\uf054\x1b[1;15H".encode(),
    ):
        assert pat_uni.search(good) is not None, f"Expected match for {good!r}"
    for bad in (
        "\uf054 trailing plain text".encode(),
        b"\x1b[?1049h\x1b[1;1H",
    ):
        assert pat_uni.search(bad) is None, f"Unexpected match for {bad!r}"

    # 2. Anchored router prompt
    pat_router = _extract_compiled_prompt_pattern(protocol, {"prompt": r"router#$"})
    for good in (
        b"router#",
        b"router#\x1b[00;38;5;255m ",
        b"router#\x1b(B\x1b[m ",
        b"router#\x1b[1;15H",
        b"router#\x1b[?2004h",
    ):
        assert pat_router.search(good) is not None
    assert pat_router.search(b"router# trailing plain text") is None
    assert pat_router.search(b"\x1b[?1049h\x1b[1;1H") is None
    if protocol == "ssh":
        assert pat_router.search(b"router#   ") is None
    else:
        assert pat_router.search(b"router#   ") is not None

    # 3. Anchored literal dollar
    pat_dollar = _extract_compiled_prompt_pattern(protocol, {"prompt": r"user\$$"})
    assert pat_dollar.search(b"user$") is not None
    assert pat_dollar.search(b"user$\x1b[0m ") is not None
    assert pat_dollar.search(b"user$\x1b(B\x1b[m ") is not None
    assert pat_dollar.search(b"user$ trailing plain text") is None

    # 4. Grouped alternation, character classes with '|' / ']', and inline (?iu) flags
    pat_grp = _extract_compiled_prompt_pattern(protocol, {"prompt": r"(?:router|switch)[>#]$"})
    assert pat_grp.search(b"router#") is not None
    assert pat_grp.search(b"switch>\x1b[0m ") is not None
    assert pat_grp.search(b"router# trailing") is None

    pat_cls = _extract_compiled_prompt_pattern(protocol, {"prompt": r"[>|#]$"})
    assert pat_cls.search(b"#") is not None
    assert pat_cls.search(b">\x1b(B") is not None
    assert pat_cls.search(b"# trailing") is None

    pat_cls_bracket = _extract_compiled_prompt_pattern(protocol, {"prompt": r"[]|a]$"})
    assert pat_cls_bracket.search(b"]") is not None
    assert pat_cls_bracket.search(b"a\x1b[0m ") is not None
    assert pat_cls_bracket.search(b"a trailing") is None

    pat_neg_bracket = _extract_compiled_prompt_pattern(protocol, {"prompt": r"[^]|a]$"})
    assert pat_neg_bracket.search(b"#") is not None
    assert pat_neg_bracket.search(b"|") is None
    assert pat_neg_bracket.search(b"]") is None

    pat_flags = _extract_compiled_prompt_pattern(protocol, {"prompt": r"(?iu)router#$"})
    assert pat_flags.search(b"ROUTER#") is not None
    assert pat_flags.search(b"Router#\x1b[0m ") is not None
    assert pat_flags.search(b"ROUTER# foo") is None

    # 5. Default prompt (including empty/None prompt tag fallback)
    for empty_tags in (None, {"prompt": ""}, {"prompt": None}):
        pat_default = _extract_compiled_prompt_pattern(protocol, empty_tags)
        for good in (
            b"admin@host:~$ ",
            b"admin@host:~$",
            b"admin@host:~$ \x1b[?2004h",
            b"admin@host:~$\x1b[00;38;5;255m ",
            b"router#\x1b(B\x1b[m ",
        ):
            assert pat_default.search(good) is not None
        for bad in (
            b"\x1b[?1049h\x1b[1;1H",
            b"\x1b[?1049h\r\n",
            b"MOTD: System is supported",
        ):
            assert pat_default.search(bad) is None


@pytest.mark.parametrize("protocol", ["mosh", "ssh"], ids=["mosh", "ssh"])
def test_mixed_branches_and_unicode_escape_edge_cases(protocol: str) -> None:
    # 1. Mixed anchored + unanchored branches
    pat_mixed = _extract_compiled_prompt_pattern(protocol, {"prompt": r"router#$|\uf054"})
    assert pat_mixed.search(b"router#") is not None
    assert pat_mixed.search(b"router#\x1b[0m ") is not None
    assert pat_mixed.search(b"router# trailing text") is None
    assert pat_mixed.search("\uf054 tmux status".encode()) is not None

    # 2. Regex escapes \s, \d, \w, \$ preserved
    pat_esc = _extract_compiled_prompt_pattern(protocol, {"prompt": r"\w+\d+\s+\$$"})
    assert pat_esc.search(b"srv01 $") is not None
    assert pat_esc.search(b"srv01 $\x1b[0m ") is not None
    assert pat_esc.search(b"srv01 $ extra") is None

    # 3. Escaped backslash before uF054 stays literal \\uf054
    pat_bs2 = _extract_compiled_prompt_pattern(protocol, {"prompt": r"\\uf054"})
    assert pat_bs2.search(rb"\uf054") is not None
    assert pat_bs2.search("\uf054".encode()) is None

    # 4. Triple backslash + uF054 matches literal backslash + U+F054
    pat_bs3 = _extract_compiled_prompt_pattern(protocol, {"prompt": r"\\\uf054"})
    assert pat_bs3.search(b"\\" + "\uf054".encode()) is not None

    # 5. ASCII \u0024 stays literal '$' (never mistaken for anchor) and \u005cuf054 never double-decodes
    pat_u24_unanchored = _extract_compiled_prompt_pattern(protocol, {"prompt": r"user\u0024"})
    assert pat_u24_unanchored.search(b"user$ tmux") is not None
    assert pat_u24_unanchored.search(b"user") is None

    pat_u24_anchored = _extract_compiled_prompt_pattern(protocol, {"prompt": r"user\u0024$"})
    assert pat_u24_anchored.search(b"user$") is not None
    assert pat_u24_anchored.search(b"user$ extra") is None

    pat_u5c = _extract_compiled_prompt_pattern(protocol, {"prompt": r"\u005cuf054"})
    assert pat_u5c.search(rb"\uf054") is not None
    assert pat_u5c.search("\uf054".encode()) is None


@pytest.mark.parametrize("protocol", ["mosh", "ssh"], ids=["mosh", "ssh"])
def test_prompt_redos_linear_time_counterexamples(protocol: str) -> None:
    payload_ansi = b"router#" + (b"\x1b[0m" + b" " * 8) * 32 + b"X"
    for prompt_str in (r"router#$", r"router#\s*$"):
        pat = _extract_compiled_prompt_pattern(protocol, {"prompt": prompt_str})
        t0 = time.perf_counter()
        m = pat.search(payload_ansi)
        elapsed = time.perf_counter() - t0
        assert m is None
        assert elapsed < 0.05, f"ReDoS exceeded budget ({elapsed:.4f}s) for {protocol}/{prompt_str}"

    payload_spaces = b"router#" + b" " * 65536 + b"X"
    pat_ws = _extract_compiled_prompt_pattern(protocol, {"prompt": r"router#\s*$"})
    t0_ws = time.perf_counter()
    m_ws = pat_ws.search(payload_spaces)
    elapsed_ws = time.perf_counter() - t0_ws
    assert m_ws is None
    assert elapsed_ws < 0.25, f"64KB whitespace scan exceeded budget ({elapsed_ws:.4f}s) for {protocol}"


# ---------------------------------------------------------------------------
# 5. SPEC-38: Interactive TUI Auto-Attach, Replay, skip_prompt_wait & Guards
# ---------------------------------------------------------------------------


class _StubLocalStream:
    """Minimal LocalStream subclass usable under pytest without live TTY fds."""

    @staticmethod
    def build(output_writer):
        import asyncio

        from connpy.tunnels import LocalStream

        class _Impl(LocalStream):
            def __init__(self, writer):
                self.stdin_fd = -1
                self.stdout_fd = -1
                self.original_tty_settings = None
                self.resize_callback = None
                self.winch_debounce_seconds = 0.0
                self.output_writer = writer
                self._winch_timer_handle = None
                self._reader_queue = asyncio.Queue()
                self._loop = None

            def setup(self, resize_callback=None):
                self._loop = asyncio.get_running_loop()
                self.resize_callback = resize_callback

            def stop_reading(self):
                pass

            def start_reading(self):
                pass

            def teardown(self):
                pass

        return _Impl(output_writer)


def _make_test_hud_mux(stdout_fd: int, *, protocol: str = "ssh", rows: int = 24, cols: int = 80):
    from connpy import printer
    from connpy.cli.hud_mux import (
        BootstrapCache,
        HudTerminalMux,
        LiveShadowInputTracker,
        compile_hud_hotkeys,
    )

    return HudTerminalMux(
        stdout_fd=stdout_fd,
        rows=rows,
        cols=cols,
        node_id="tui_node",
        os_alias="linux",
        protocol=protocol,
        is_remote=False,
        fallback_used=False,
        logging_active=False,
        history_enabled=False,
        incognito=True,
        hotkeys=compile_hud_hotkeys(None),
        bootstrap_cache=BootstrapCache(),
        tracker=LiveShadowInputTracker(protocol=protocol, os_family="linux"),
        theme=printer.get_active_styles(None),
    )


def _real_pty_spawn_factory(
    script: str,
    captured_kwargs: list[dict] | None = None,
    spawned: list | None = None,
):
    import sys

    real_spawn = pexpect.spawn

    def _spawn(_cmd, _args, **kwargs):
        if captured_kwargs is not None:
            captured_kwargs.append(dict(kwargs))
        child = real_spawn(sys.executable, ["-u", "-c", script], **kwargs)
        if spawned is not None:
            spawned.append(child)
        return child

    return _spawn


def _cleanup_spawned_children(spawned: list) -> None:
    from contextlib import suppress

    for ch in spawned:
        with suppress(Exception):
            ch.terminate(force=True)
        with suppress(Exception):
            ch.close(force=True)


def _make_servicer_provider(tmp_path: Path):
    from types import SimpleNamespace

    cfg = _make_config(tmp_path)
    return SimpleNamespace(
        mode="local",
        nodes=MagicMock(),
        profiles=MagicMock(),
        ai=MagicMock(),
        config=cfg,
        auth_tracker=None,
        is_remote_user_workspace=True,
    )


@pytest.mark.parametrize("protocol", ["ssh", "mosh"], ids=["ssh", "mosh"])
@pytest.mark.parametrize(
    "enter_seq",
    [b"\x1b[?1049h", b"\x1b[?1047h", b"\x1b[?47h", b"\x1b[?1000;1006;1049h"],
    ids=["decset_1049", "decset_1047", "decset_47", "compound_1000_1006_1049"],
)
def test_byobu_copy_mode_powerline_and_alt_modes_fast_handoff_ssh_and_mosh(
    protocol: str,
    enter_seq: bytes,
) -> None:
    body = (
        "\x1b[1;1H(null):0: no currenttarget [0/0]"
        "\x1b[24;1HCOPY 1  0:-*  45,429  24°C  12-21 23:39 \ue0d2"
        "\x1b[24;30H12-21 23:40"
    ).encode()
    payload = enter_seq + body
    logs: list[tuple[str, str]] = []
    n = node("byobu_node", "10.0.0.1", user="ray", protocol=protocol)

    if protocol == "ssh":
        def _expect_ssh(pats, timeout=None):
            alt_idx = len(pats) - 1
            m = pats[alt_idx].search(payload)
            assert m is not None
            child.before = payload[: m.start()]
            child.after = m.group(0)
            child.buffer = payload[m.end() :]
            return alt_idx

        child = _make_mock_child(expect_fn=_expect_ssh)
    else:
        step = {"i": 0}

        def _expect_mosh(pats, timeout=None):
            idx = step["i"]
            step["i"] += 1
            if idx == 0:
                assert len(pats) == 22
                child.before = b""
                child.after = enter_seq
                child.buffer = body
                return 21
            assert len(pats) == 21
            child.before = body
            child.after = pexpect.TIMEOUT
            return 12

        child = _make_mock_child(expect_fn=_expect_mosh)

    with (
        patch("connpy.core.shutil.which", return_value="/usr/bin/mosh"),
        patch("connpy.core.pexpect.spawn", return_value=child) as mock_spawn,
        patch("pexpect.fdpexpect.fdspawn", return_value=MagicMock()),
    ):
        res = n._connect(interactive=True, logger=lambda lvl, msg: logs.append((lvl, msg)))

    assert res is True
    assert mock_spawn.call_count == 1
    child.sendline.assert_not_called()
    assert getattr(n, "_handoff_is_tui", False) is True
    handoff = getattr(n, "_handoff_initial_bytes", b"")
    assert enter_seq in handoff
    assert "\ue0d2".encode() in handoff
    assert b"12-21 23:40" in handoff
    assert not any(lvl == "warning" for lvl, _ in logs)


def test_real_pty_byobu_interact_node_replay_and_winsize(tmp_path: Path) -> None:
    import json
    import queue
    import threading

    from connpy.grpc_layer import connpy_pb2
    from connpy.grpc_layer.server import NodeServicer

    child_script = r"""
import fcntl, os, select, struct, sys, termios, time
raw = fcntl.ioctl(1, termios.TIOCGWINSZ, struct.pack("HHHH", 0, 0, 0, 0))
rows, cols, _, _ = struct.unpack("HHHH", raw)
frame = (
    "\x1b[?1049h\x1b[1;1H(null):0: no currenttarget [0/0] "
    f"{rows}x{cols}"
    f"\x1b[{rows};1HCOPY 1  0:-*  45,429  24°C  12-21 23:39 \ue0d2"
)
sys.stdout.buffer.write(frame.encode("utf-8"))
sys.stdout.buffer.flush()
time.sleep(0.05)
sys.stdout.buffer.write(f"\x1b[{rows};30H12-21 23:40".encode("utf-8"))
sys.stdout.buffer.flush()
deadline = time.monotonic() + 1.0
while time.monotonic() < deadline:
    r, _, _ = select.select([0], [], [], 0.05)
    if r:
        data = os.read(0, 1024)
        if not data:
            break
        sys.stdout.buffer.write(b"STDIN_GOT:" + repr(data).encode("ascii"))
        sys.stdout.buffer.flush()
time.sleep(0.1)
"""
    captured_kwargs: list[dict] = []
    spawned: list = []
    done_evt = threading.Event()
    resp_q: queue.Queue = queue.Queue()
    sentinel = object()
    first_req = connpy_pb2.InteractRequest(
        id="dynamic",
        rows=48,
        cols=108,
        connection_params_json=json.dumps(
            {
                "host": "10.0.0.1",
                "user": "ray",
                "protocol": "ssh",
                "tags": {"connect_timeout": 5},
            }
        ),
    )

    def _req_iter():
        yield first_req
        done_evt.wait(timeout=5.0)

    provider = _make_servicer_provider(tmp_path)
    servicer = NodeServicer(provider)
    ctx = MagicMock()
    responses = []

    def _consume() -> None:
        try:
            for item in servicer.interact_node(_req_iter(), ctx):
                resp_q.put(item)
                if done_evt.is_set():
                    break
        except BaseException as exc:  # noqa: BLE001
            resp_q.put(exc)
        finally:
            resp_q.put(sentinel)

    t_consumer = threading.Thread(target=_consume, daemon=True)
    with (
        patch.dict(os.environ, {}, clear=True),
        patch(
            "connpy.core.pexpect.spawn",
            side_effect=_real_pty_spawn_factory(child_script, captured_kwargs, spawned),
        ),
    ):
        try:
            t_consumer.start()
            while True:
                item = resp_q.get(timeout=15.0)
                if item is sentinel:
                    break
                if isinstance(item, BaseException):
                    raise item
                responses.append(item)
                joined = b"".join(r.stdout_data for r in responses if r.stdout_data)
                if b"COPY 1" in joined and "\ue0d2".encode() in joined:
                    done_evt.set()
                    break
        finally:
            done_evt.set()
            t_consumer.join(timeout=2.0)
            _cleanup_spawned_children(spawned)
            if t_consumer.is_alive():
                t_consumer.join(timeout=1.0)

    assert captured_kwargs
    assert captured_kwargs[0]["dimensions"] == (48, 108)
    assert captured_kwargs[0]["env"]["TERM"] == "xterm-256color"
    assert captured_kwargs[0]["env"]["LANG"] == "C.UTF-8"
    assert responses[0].success is True
    assert responses[0].session_meta.protocol == "ssh"
    streamed = b"".join(r.stdout_data for r in responses[1:] if r.stdout_data)
    assert b"\x1b[?1049h" in streamed
    assert b"48x108" in streamed
    assert b"COPY 1" in streamed
    assert "\ue0d2".encode() in streamed
    assert b"STDIN_GOT:" not in streamed


@pytest.mark.parametrize("debug", [False, True], ids=["debug_false", "debug_true"])
def test_real_pty_async_loop_hud_keepalive_and_exit_debug_modes(debug: bool) -> None:
    import asyncio
    from contextlib import suppress

    child_script = r"""
import sys, time
frame = (
    "\x1b[?1049h\x1b[1;1H(null):0: no currenttarget [0/0]"
    "\x1b[24;1HCOPY 1  0:-*  45,429  24°C  12-21 23:39 \ue0d2"
)
sys.stdout.buffer.write(frame.encode("utf-8"))
sys.stdout.buffer.flush()
time.sleep(0.30)
sys.stdout.buffer.write(b"\x1b[5;1Hray@home:~$ ")
sys.stdout.buffer.flush()
time.sleep(0.35)
sys.stdout.buffer.write(b"\x1b[?1049lray@home:~$ ")
sys.stdout.buffer.flush()
time.sleep(0.45)
"""
    n = node("tui_hud", "10.0.0.1", user="ray", protocol="ssh")
    n.idletime = 0.04
    spawned: list = []
    r_fd, w_fd = os.pipe()
    os.set_blocking(r_fd, False)
    os.set_blocking(w_fd, False)

    try:
        hud_mux = _make_test_hud_mux(w_fd, protocol="ssh", rows=24, cols=80)
        with patch(
            "connpy.core.pexpect.spawn",
            side_effect=_real_pty_spawn_factory(child_script, spawned=spawned),
        ):
            res = n._connect(
                debug=debug,
                interactive=True,
                dimensions=(24, 80),
                connect_timeout=5,
                max_attempts=1,
            )
        assert res is True
        assert getattr(n, "_handoff_is_tui", False) is True

        n._setup_interact_environment(debug=debug, async_mode=True, hud_mux=hud_mux)
        stream = _StubLocalStream.build(hud_mux.write_remote_output)

        async def _driver():
            snapshots: dict[str, object] = {}
            loop_task = asyncio.create_task(
                n._async_interact_loop(stream, lambda _r, _c: None, hud_mux=hud_mux)
            )
            await asyncio.sleep(0.12)
            snapshots["init_hud_alt"] = hud_mux.alt_screen_active
            snapshots["init_lt_alt"] = n._completion_line_tracker.alt_screen_active
            snapshots["init_ka"] = n._should_send_keepalive()
            snapshots["init_mylog_count"] = n.mylog.getvalue().count(b"\x1b[?1049h")

            # After pane update ending in "$ " while still inside alternate screen
            await asyncio.sleep(0.32)
            snapshots["mid_hud_alt"] = hud_mux.alt_screen_active
            snapshots["mid_ka"] = n._should_send_keepalive()

            # After emitting "\x1b[?1049lray@home:~$ "
            await asyncio.sleep(0.40)
            snapshots["exit_hud_alt"] = hud_mux.alt_screen_active
            snapshots["exit_lt_alt"] = n._completion_line_tracker.alt_screen_active
            snapshots["exit_ka"] = n._should_send_keepalive()

            await stream._reader_queue.put(b"")
            await asyncio.wait_for(loop_task, timeout=2.0)
            return snapshots

        snaps = asyncio.run(_driver())
        assert snaps["init_hud_alt"] is True
        assert snaps["init_lt_alt"] is True
        assert snaps["init_ka"] is False
        assert snaps["init_mylog_count"] == 1
        assert snaps["mid_hud_alt"] is True
        assert snaps["mid_ka"] is False
        assert snaps["exit_hud_alt"] is False
        assert snaps["exit_lt_alt"] is False
        assert snaps["exit_ka"] is True
        assert n.mylog.getvalue().count(b"\x1b[?1049h") == 1
    finally:
        _cleanup_spawned_children(spawned)
        with suppress(OSError):
            os.close(r_fd)
        with suppress(OSError):
            os.close(w_fd)


def test_real_pty_mosh_split_chunk_udp_error_byobu_and_normal_motd(tmp_path: Path) -> None:
    import asyncio
    from contextlib import suppress

    # Subcase A: Split UDP error across 0.25s short-poll boundary
    udp_script = r"""
import sys, time
sys.stdout.buffer.write(b"\x1b[?1049h")
sys.stdout.buffer.flush()
time.sleep(0.05)
sys.stdout.buffer.write(b"mosh: Nothing ")
sys.stdout.buffer.flush()
time.sleep(0.32)
sys.stdout.buffer.write(b"received from server on UDP port 60001\r\n")
sys.stdout.buffer.flush()
time.sleep(0.5)
"""
    spawned_udp: list = []
    n_udp = node("m_split_udp", "10.0.0.1", user="ray", protocol="mosh")
    try:
        with (
            patch("connpy.core.shutil.which", return_value="/usr/bin/mosh"),
            patch(
                "connpy.core.pexpect.spawn",
                side_effect=_real_pty_spawn_factory(udp_script, spawned=spawned_udp),
            ),
        ):
            res_udp = n_udp._connect(
                interactive=True,
                dimensions=(24, 80),
                connect_timeout=5,
                max_attempts=1,
            )
    finally:
        _cleanup_spawned_children(spawned_udp)

    assert res_udp is not True
    assert "Connection failed code: 18" in str(res_udp)
    assert "UDP traffic is blocked" in str(res_udp)

    # Subcase B: Multi-chunk byobu frame across 0.25s short-poll boundary with zero byte loss/duplication
    byobu_script = r"""
import os, select, sys, time
sys.stdout.buffer.write(b"\x1b[?1049h\x1b[1;1H(null):0: no currenttarget [0/0]")
sys.stdout.buffer.flush()
time.sleep(0.30)
sys.stdout.buffer.write("\x1b[24;1HCOPY 1  0:-*  45,429  24°C  12-21 23:39 \ue0d2".encode("utf-8"))
sys.stdout.buffer.flush()
deadline = time.monotonic() + 1.5
while time.monotonic() < deadline:
    r, _, _ = select.select([0], [], [], 0.05)
    if r:
        data = os.read(0, 1024)
        if not data:
            break
        sys.stdout.buffer.write(b"GOT_STDIN:" + repr(data).encode("ascii"))
        sys.stdout.buffer.flush()
"""
    spawned_byobu: list = []
    n_byobu = node("m_split_byobu", "10.0.0.1", user="ray", protocol="mosh")
    try:
        with (
            patch("connpy.core.shutil.which", return_value="/usr/bin/mosh"),
            patch(
                "connpy.core.pexpect.spawn",
                side_effect=_real_pty_spawn_factory(byobu_script, spawned=spawned_byobu),
            ),
        ):
            res_byobu = n_byobu._connect(
                interactive=True,
                dimensions=(24, 80),
                connect_timeout=5,
                max_attempts=1,
            )

        assert res_byobu is True
        assert getattr(n_byobu, "_handoff_is_tui", False) is True
        init_b = getattr(n_byobu, "_handoff_initial_bytes", b"")
        assert init_b.count(b"\x1b[?1049h") == 1
        assert b"no currenttarget" in init_b
        assert b"COPY 1" in init_b
        assert b"GOT_STDIN:" not in init_b
    finally:
        _cleanup_spawned_children(spawned_byobu)

    # Subcase C: Normal Mosh bash session with multi-line MOTD and >0.6s prompt delay
    marker = tmp_path / "post_cmd_ran"
    motd_script = f"""
import os, select, sys, time
sys.stdout.buffer.write(b"\\x1b[?1049h\\x1b[1;1HWelcome to Ubuntu\\x1b[2;1HSystem load: 0.12\\x1b[3;1HLast login: Mon")
sys.stdout.buffer.flush()
time.sleep(0.70)
sys.stdout.buffer.write(b"ray@home:~$ ")
sys.stdout.buffer.flush()
deadline = time.monotonic() + 2.0
buf = b""
while time.monotonic() < deadline:
    r, _, _ = select.select([0], [], [], 0.05)
    if r:
        chunk = os.read(0, 1024)
        if not chunk:
            break
        buf += chunk
        if b"export FOO=1" in buf:
            with open({str(marker)!r}, "w", encoding="utf-8") as fh:
                fh.write("ok")
            time.sleep(0.05)
            sys.stdout.buffer.write(b"ray@home:~$ ")
            sys.stdout.buffer.flush()
            break
time.sleep(2.0)
"""
    spawned_motd: list = []
    n_motd = node(
        "m_normal_motd",
        "10.0.0.1",
        user="ray",
        protocol="mosh",
        tags={"post_connect_commands": "export FOO=1"},
    )
    n_motd.idletime = 0.04
    r_fd, w_fd = os.pipe()
    os.set_blocking(r_fd, False)
    os.set_blocking(w_fd, False)
    try:
        hud_mux = _make_test_hud_mux(w_fd, protocol="mosh", rows=24, cols=80)
        with (
            patch("connpy.core.shutil.which", return_value="/usr/bin/mosh"),
            patch(
                "connpy.core.pexpect.spawn",
                side_effect=_real_pty_spawn_factory(motd_script, spawned=spawned_motd),
            ),
        ):
            res_motd = n_motd._connect(
                interactive=True,
                dimensions=(24, 80),
                connect_timeout=5,
                max_attempts=1,
            )

        assert res_motd is True
        assert getattr(n_motd, "_handoff_is_tui", False) is False
        assert marker.exists()

        n_motd._setup_interact_environment(debug=False, async_mode=True, hud_mux=hud_mux)
        stream = _StubLocalStream.build(hud_mux.write_remote_output)

        async def _motd_loop():
            loop_task = asyncio.create_task(
                n_motd._async_interact_loop(stream, lambda _r, _c: None, hud_mux=hud_mux)
            )
            await asyncio.sleep(0.20)
            alt_val = hud_mux.alt_screen_active
            ka_val = n_motd._should_send_keepalive()
            await stream._reader_queue.put(b"")
            await asyncio.wait_for(loop_task, timeout=2.0)
            return alt_val, ka_val

        alt_val, ka_val = asyncio.run(_motd_loop())
        assert alt_val is False
        assert ka_val is True
    finally:
        _cleanup_spawned_children(spawned_motd)
        with suppress(OSError):
            os.close(r_fd)
        with suppress(OSError):
            os.close(w_fd)


@pytest.mark.parametrize("debug", [False, True], ids=["debug_false", "debug_true"])
def test_aaa_fallback_secret_redaction_splash_slice_and_redos_bound(debug: bool) -> None:
    import asyncio

    from connpy.core import (
        _extract_adjacent_ansi_init_prefix,
        _strip_outer_alt_screen_enter,
    )

    primary_secret = "PrimarySecret!"
    backup_secret = "S3cr3tBackup!"
    logs: list[tuple[str, str]] = []
    n = node(
        "fb_tui",
        "10.0.0.1",
        user="ray",
        password=primary_secret,
        fallback=[{"user": "ray", "password": backup_secret}],
        protocol="ssh",
    )
    attempt = {"num": 0}

    def _spawn(*_a, **_kw):
        attempt["num"] += 1
        cur_attempt = attempt["num"]
        step = {"i": 0}
        ch = _make_mock_child()

        def _expect(pats, timeout=None):
            i = step["i"]
            step["i"] += 1
            if cur_attempt == 1:
                if i == 0:
                    ch.before = b""
                    ch.after = b"Password:"
                    return 8
                ch.before = b""
                ch.after = b"Permission denied (publickey,password).\r\n"
                return 2
            if i == 0:
                ch.before = b""
                ch.after = b"Password:"
                return 8
            alt_idx = len(pats) - 1
            ch.before = f"Password:\r\n{backup_secret}\r\n".encode()
            ch.after = b"\x1b[?1049h"
            ch.buffer = (
                b"OLD_SPLASH\x1b[?1049l\x1b[?1049h\x1b[1;1HBYOBU_ACTIVE"
                + "\x1b[24;1HCOPY 1 \ue0d2".encode()
            )
            return alt_idx

        ch.expect.side_effect = _expect
        return ch

    with (
        patch("connpy.core.pexpect.spawn", side_effect=_spawn),
        patch("pexpect.fdpexpect.fdspawn", return_value=MagicMock()),
    ):
        res = n._connect(
            debug=debug,
            interactive=True,
            logger=lambda lvl, msg: logs.append((lvl, msg)),
        )

    assert res is True
    assert n.last_fallback_used is True
    assert any("[AAA-FALLBACK]" in msg for _, msg in logs)
    handoff = getattr(n, "_handoff_initial_bytes", b"")
    assert b"BYOBU_ACTIVE" in handoff
    assert b"OLD_SPLASH" not in handoff
    assert b"Password:" not in handoff
    assert primary_secret.encode() not in handoff
    assert backup_secret.encode() not in handoff

    # Replay via _async_interact_loop and confirm mylog contains zero secrets and no duplication
    r_fd, w_fd = os.pipe()
    try:
        n.child.child_fd = r_fd
        n._setup_interact_environment(debug=debug, async_mode=True)
        written: list[bytes] = []

        async def _write(data: bytes) -> None:
            written.append(data)

        fake_stream = MagicMock()
        fake_stream.setup = MagicMock()
        fake_stream.teardown = MagicMock()
        fake_stream.write = _write

        async def _fake_read() -> bytes:
            await asyncio.sleep(0.01)
            return b""

        fake_stream.read = _fake_read
        asyncio.run(
            asyncio.wait_for(
                n._async_interact_loop(fake_stream, lambda _r, _c: None),
                timeout=5.0,
            )
        )
        replayed = b"".join(written)
        mylog_val = n.mylog.getvalue()
        for blob in (replayed, mylog_val):
            assert b"BYOBU_ACTIVE" in blob
            assert b"OLD_SPLASH" not in blob
            assert b"Password:" not in blob
            assert primary_secret.encode() not in blob
            assert backup_secret.encode() not in blob
        assert mylog_val.count(b"BYOBU_ACTIVE") == 1
    finally:
        os.close(r_fd)
        os.close(w_fd)

    # O(1) bounded ANSI init prefix scan (zero ReDoS) and outer alt-screen stripper
    t0 = time.perf_counter()
    assert _extract_adjacent_ansi_init_prefix(b"\x1b=" * 32768 + b"X") == b""
    assert (time.perf_counter() - t0) < 0.02
    assert _extract_adjacent_ansi_init_prefix(b"banner\x1b[?1h\x1b=") == b"\x1b[?1h\x1b="
    assert (
        _strip_outer_alt_screen_enter(b"\x1b[?1000;1049;1006hhi\x1b[?47h")
        == b"\x1b[?1000;1006hhi"
    )


def test_alt_screen_immediate_exit_and_eof_fail_closed() -> None:
    n = node("alt_exit", "10.0.0.1", user="ray", protocol="ssh")
    step = {"i": 0}
    child = _make_mock_child()

    def _expect(pats, timeout=None):
        i = step["i"]
        step["i"] += 1
        if i == 0:
            child.before = b""
            child.after = b"\x1b[?1049h"
            child.buffer = b"transient\x1b[?1049lConnection to 10.0.0.1 closed.\r\n"
            return len(pats) - 1
        child.before = b"transient\x1b[?1049l"
        child.after = b"Connection to 10.0.0.1 closed.\r\n"
        return 7

    child.expect.side_effect = _expect
    with patch("connpy.core.pexpect.spawn", return_value=child):
        res = n._connect(interactive=True)

    assert res is not True
    assert "Connection failed code: 7" in str(res)
    assert not hasattr(n, "child")
    assert not hasattr(n, "_handoff_initial_bytes")
    assert not hasattr(n, "_handoff_is_tui")


def test_mosh_blank_alt_screen_and_overlay_udp_errors_fail_closed() -> None:
    # 1. Bare alt-screen then UDP-blocked error (code 18)
    n1 = node("m_blank_udp", "10.0.0.1", user="ray", protocol="mosh")
    step1 = {"i": 0}
    ch1 = _make_mock_child()

    def _exp1(pats, timeout=None):
        i = step1["i"]
        step1["i"] += 1
        if i == 0:
            ch1.after = b"\x1b[?1049h"
            ch1.buffer = b"\x1b[1;1H"
            return 21
        if i == 1:
            ch1.before = b"\x1b[1;1H"
            ch1.after = pexpect.TIMEOUT
            return 12
        ch1.before = b"\x1b[1;1H"
        ch1.after = b"mosh: Nothing received from server on UDP port 60001\r\n"
        return 18

    ch1.expect.side_effect = _exp1
    with (
        patch("connpy.core.shutil.which", return_value="/usr/bin/mosh"),
        patch("connpy.core.pexpect.spawn", return_value=ch1),
    ):
        res1 = n1._connect(interactive=True)

    assert res1 is not True
    assert "Connection failed code: 18" in str(res1)
    assert "UDP traffic is blocked" in str(res1)

    # 2. Local overlay "mosh: Connecting..." followed by EOF (code 11)
    n2 = node("m_overlay_eof", "10.0.0.1", user="ray", protocol="mosh")
    step2 = {"i": 0}
    ch2 = _make_mock_child()

    def _exp2(pats, timeout=None):
        i = step2["i"]
        step2["i"] += 1
        if i == 0:
            ch2.after = b"\x1b[?1049h"
            return 21
        if i == 1:
            ch2.before = b"mosh: Connecting..."
            ch2.after = pexpect.TIMEOUT
            return 12
        ch2.before = b"mosh: Connecting..."
        ch2.after = pexpect.EOF
        return 11

    ch2.expect.side_effect = _exp2
    with (
        patch("connpy.core.shutil.which", return_value="/usr/bin/mosh"),
        patch("connpy.core.pexpect.spawn", return_value=ch2),
    ):
        res2 = n2._connect(interactive=True)

    assert res2 is not True
    assert "Connection failed code: 11" in str(res2)

    # 3. Local overlay hanging past 15s stage timeout -> code 12 without retry
    n3 = node("m_overlay_to", "10.0.0.1", user="ray", protocol="mosh")
    fake_now = {"t": 0.0}
    step3 = {"i": 0}
    ch3 = _make_mock_child()

    def _exp3(pats, timeout=None):
        i = step3["i"]
        step3["i"] += 1
        if i == 0:
            ch3.after = b"\x1b[?1049h"
            return 21
        fake_now["t"] += 8.0
        ch3.before = b"mosh: Connecting..."
        ch3.after = pexpect.TIMEOUT
        return 12

    ch3.expect.side_effect = _exp3
    with (
        patch("connpy.core.shutil.which", return_value="/usr/bin/mosh"),
        patch("connpy.core.pexpect.spawn", return_value=ch3) as mock_spawn3,
    ):
        res3 = n3._connect(interactive=True, max_attempts=3, clock=lambda: fake_now["t"])

    assert res3 is not True
    assert mock_spawn3.call_count == 1
    assert "Connection failed code: 12" in str(res3)
    assert "Connection timeout" in str(res3)

    # 4. Single-call TIMEOUT mock containing UDP error after alt-screen never returns True
    n4 = node("m_single_to_udp", "10.0.0.1", user="ray", protocol="mosh")
    ch4 = _make_mock_child(
        expect_fn=lambda _p, timeout=None: (
            setattr(ch4, "before", b"\x1b[?1049hmosh: Nothing received from server on UDP port 60001\r\n"),
            setattr(ch4, "after", pexpect.TIMEOUT),
            12,
        )[-1]
    )
    with (
        patch("connpy.core.shutil.which", return_value="/usr/bin/mosh"),
        patch("connpy.core.pexpect.spawn", return_value=ch4),
    ):
        res4 = n4._connect(interactive=True)

    assert res4 is not True


def test_skip_prompt_wait_validation_banner_delay_blocked_tail_and_custom_prompt(
    tmp_path: Path,
) -> None:
    import json

    import grpc

    from connpy.auth_utils import validate_auth_budget_tags
    from connpy.grpc_layer import connpy_pb2
    from connpy.grpc_layer.server import NodeServicer

    # 1. Strict boolean validation
    for ok_val in (True, False, None):
        validate_auth_budget_tags({"skip_prompt_wait": ok_val})
    for bad_val in ("true", 1, [], {}):
        with pytest.raises(ValueError, match=r"tags\.skip_prompt_wait"):
            validate_auth_budget_tags({"skip_prompt_wait": bad_val})

    # 2. gRPC interact_node aborts INVALID_ARGUMENT on non-bool skip_prompt_wait
    class _AbortError(Exception):
        pass

    provider = _make_servicer_provider(tmp_path)
    servicer = NodeServicer(provider)
    ctx = MagicMock()
    ctx.abort.side_effect = _AbortError("aborted_invalid")
    bad_req = connpy_pb2.InteractRequest(
        id="dynamic",
        connection_params_json=json.dumps(
            {"host": "10.0.0.1", "protocol": "ssh", "tags": {"skip_prompt_wait": "true"}}
        ),
    )
    with pytest.raises(_AbortError, match="aborted_invalid"):
        list(servicer.interact_node(iter([bad_req]), ctx))
    ctx.abort.assert_called_once()
    assert ctx.abort.call_args[0][0] == grpc.StatusCode.INVALID_ARGUMENT

    # 3. Direct node._connect rejects non-bool skip_prompt_wait
    n_bad = node("spw_bad", "10.0.0.1", user="ray", protocol="ssh", tags={"skip_prompt_wait": "true"})
    res_bad = n_bad._connect(interactive=True)
    assert "Invalid tags.skip_prompt_wait: expected boolean" in str(res_bad)

    # 4. Pre-auth SSH warning + /etc/issue.net banner + delayed Password: + AAA fallback -> custom prompt
    now_box = {"t": 0.0}
    attempt = {"num": 0}
    sent_pws: list[str] = []
    n_spw = node(
        "spw_auth",
        "10.0.0.1",
        user="ray",
        password="p1",
        fallback=[{"user": "ray", "password": "p2"}],
        protocol="ssh",
        tags={"skip_prompt_wait": True},
    )

    def _spawn_spw(*_a, **_kw):
        attempt["num"] += 1
        cur = attempt["num"]
        step = {"i": 0}
        ch = _make_mock_child()
        ch.sendline.side_effect = lambda val="": sent_pws.append(val)

        def _expect(_p, timeout=None):
            i = step["i"]
            step["i"] += 1
            if cur == 1:
                if i == 0:
                    now_box["t"] = 0.0
                    ch.before = (
                        b"Warning: Permanently added '10.0.0.1' (ED25519) to the list of known hosts.\r\n"
                        b"Authorized users only!\r\n"
                    )
                    ch.after = pexpect.TIMEOUT
                    return 12
                if i == 1:
                    now_box["t"] = 0.6
                    ch.before = b""
                    ch.after = b"Password:"
                    return 8
                now_box["t"] = 0.7
                ch.before = b""
                ch.after = b"Permission denied (publickey,password).\r\n"
                return 2
            if i == 0:
                now_box["t"] = 0.8
                ch.before = b""
                ch.after = b"Password:"
                return 8
            if i == 1:
                now_box["t"] = 0.9
                ch.before = "ray@home ❯ ".encode()
                ch.after = pexpect.TIMEOUT
                return 12
            now_box["t"] = 1.5
            ch.before = "ray@home ❯ ".encode()
            ch.after = pexpect.TIMEOUT
            return 12

        ch.expect.side_effect = _expect
        return ch

    with (
        patch("connpy.core.pexpect.spawn", side_effect=_spawn_spw),
        patch("pexpect.fdpexpect.fdspawn", return_value=MagicMock()),
    ):
        res_spw = n_spw._connect(interactive=True, clock=lambda: now_box["t"])

    assert res_spw is True
    assert n_spw.last_fallback_used is True
    assert sent_pws == ["p1", "p2"]
    init_spw = getattr(n_spw, "_handoff_initial_bytes", b"")
    assert b"ray@home" in init_spw
    assert b"p1" not in init_spw
    assert b"p2" not in init_spw

    # 5. Blocked tail ("Verification code: "), silent TCP, and local-warning-only all fail closed
    for label, raw_before in [
        ("mfa_prompt", b"Verification code: "),
        ("silent_tcp", b""),
        ("local_warning_only", b"Warning: Permanently added '10.0.0.1' (ED25519) to the list of known hosts.\r\n"),
    ]:
        clk = {"t": 0.0}
        n_blk = node(
            f"spw_{label}",
            "10.0.0.1",
            user="ray",
            protocol="ssh",
            tags={"skip_prompt_wait": True},
        )
        ch_blk = _make_mock_child()

        def _exp_blk(_p, timeout=None, _clk=clk, _b=raw_before, _ch=ch_blk):
            _clk["t"] += 6.0
            _ch.before = _b
            _ch.after = pexpect.TIMEOUT
            return 12

        ch_blk.expect.side_effect = _exp_blk
        with patch("connpy.core.pexpect.spawn", return_value=ch_blk):
            res_blk = n_blk._connect(interactive=True, max_attempts=1, clock=lambda _c=clk: _c["t"])

        assert res_blk is not True, f"{label} should have failed closed"
        assert "Connection failed code: 12" in str(res_blk)

    # 6. Unattended run() and test() ignore skip_prompt_wait and TUI alt-screen fast-handoff
    n_batch = node(
        "spw_batch",
        "10.0.0.1",
        user="ray",
        protocol="ssh",
        tags={"skip_prompt_wait": True},
    )
    byobu_raw = (
        "\x1b[?1049h\x1b[1;1H(null):0: no currenttarget [0/0]"
        "\x1b[24;1HCOPY 1  0:-*  45,429  24°C  12-21 23:39 \ue0d2"
    ).encode()
    ch_batch = _make_mock_child(
        expect_fn=lambda _p, timeout=None: (
            setattr(ch_batch, "before", byobu_raw),
            setattr(ch_batch, "after", pexpect.TIMEOUT),
            12,
        )[-1]
    )
    with patch("connpy.core.pexpect.spawn", return_value=ch_batch):
        n_batch.run(["uptime"])
        assert n_batch.status == 1
        ch_batch.sendline.assert_not_called()

        n_batch.test(["uptime"], "load")
        assert n_batch.status == 1
        assert n_batch.result is None
        ch_batch.sendline.assert_not_called()


# ---------------------------------------------------------------------------
# 5. SPEC-43: Mosh --no-init Default, -n Non-Confusion, Precedence & Handoff
# ---------------------------------------------------------------------------


def test_spec43_mosh_no_init_hud_default_precedence_and_n_flag_counterexample() -> None:
    # Default: hud_active=True adds --no-init; hud_active=False omits it
    n_def = node("m43_def", "10.0.0.1", user="admin", protocol="mosh")
    assert n_def._generate_mosh_cmd(hud_active=True) == "mosh --no-init -- admin@10.0.0.1"
    assert n_def._generate_mosh_cmd(hud_active=False) == "mosh -- admin@10.0.0.1"
    assert n_def._get_cmd(hud_active=True) == "mosh --no-init -- admin@10.0.0.1"

    # Counterexample: -n is --predict=never in /usr/bin/mosh, NOT --no-init!
    n_pred = node("m43_pred", "10.0.0.1", user="admin", protocol="mosh", options="-n")
    assert n_pred._generate_mosh_cmd(hud_active=True) == "mosh --no-init -n -- admin@10.0.0.1"
    assert n_pred._generate_mosh_cmd(hud_active=False) == "mosh -n -- admin@10.0.0.1"

    # Explicit options (--init, --no-init, --noinit) ALWAYS win without duplication
    n_init = node("m43_init", "10.0.0.1", user="admin", protocol="mosh", options="--init", tags={"mosh_no_init": True})
    assert n_init._generate_mosh_cmd(hud_active=True) == "mosh --init -- admin@10.0.0.1"

    n_noinit1 = node("m43_ni1", "10.0.0.1", user="admin", protocol="mosh", options="--no-init")
    assert n_noinit1._generate_mosh_cmd(hud_active=True) == "mosh --no-init -- admin@10.0.0.1"

    n_noinit2 = node("m43_ni2", "10.0.0.1", user="admin", protocol="mosh", options="--noinit")
    assert n_noinit2._generate_mosh_cmd(hud_active=True) == "mosh --noinit -- admin@10.0.0.1"

    # Explicit tags.mosh_no_init bool overrides hud_active default
    n_tag_false = node("m43_tf", "10.0.0.1", user="admin", protocol="mosh", tags={"mosh_no_init": False})
    assert n_tag_false._generate_mosh_cmd(hud_active=True) == "mosh -- admin@10.0.0.1"

    n_tag_true = node("m43_tt", "10.0.0.1", user="admin", protocol="mosh", tags={"mosh_no_init": True})
    assert n_tag_true._generate_mosh_cmd(hud_active=False) == "mosh --no-init -- admin@10.0.0.1"

    # Validation order: non-bool tags.mosh_no_init raises ValueError before pexpect.spawn
    n_bad = node("m43_bad", "10.0.0.1", user="admin", protocol="mosh", tags={"mosh_no_init": "true"})
    with (
        patch("connpy.core.shutil.which", return_value="/usr/bin/mosh"),
        patch("connpy.core.pexpect.spawn") as mock_spawn,
    ):
        with pytest.raises(ValueError, match=r"tags\.mosh_no_init"):
            n_bad._connect(interactive=True, hud_active=True)
        mock_spawn.assert_not_called()
        assert not hasattr(n_bad, "child")


def test_spec43_mosh_no_init_interactive_fast_handoff_and_negative_controls() -> None:
    # 1. Login TUI frame under mosh --no-init hands off cleanly without ?1049h
    n_tui = node("m43_tui", "10.0.0.1", user="ray", protocol="mosh")
    ch_tui = _make_mock_child(
        expect_fn=lambda _p, timeout=None: (
            setattr(ch_tui, "before", b"\x1b[H\x1b[2J\x1b[?1h\x1b=Welcome TUI"),
            setattr(ch_tui, "after", pexpect.TIMEOUT),
            12,
        )[-1]
    )
    with (
        patch("connpy.core.shutil.which", return_value="/usr/bin/mosh"),
        patch("connpy.core.pexpect.spawn", return_value=ch_tui) as mock_sp,
        patch("pexpect.fdpexpect.fdspawn", return_value=MagicMock()),
    ):
        res_tui = n_tui._connect(interactive=True, hud_active=True)
    assert res_tui is True
    assert "--no-init" in mock_sp.call_args[0][1]
    assert getattr(n_tui, "_handoff_is_tui", False) is True
    assert b"Welcome TUI" in getattr(n_tui, "_handoff_initial_bytes", b"")

    # 2. Custom prompt (Starship) with skip_prompt_wait=True hands off cleanly
    clk = {"t": 0.0}
    step = {"i": 0}
    n_prompt = node("m43_spw", "10.0.0.1", user="ray", protocol="mosh", tags={"skip_prompt_wait": True})
    ch_p = _make_mock_child()

    def _exp_p(_p, timeout=None):
        clk["t"] += 0.6 if step["i"] > 0 else 0.0
        step["i"] += 1
        ch_p.before = "\x1b[H\x1b[2Jray@home ❯ ".encode()
        ch_p.after = pexpect.TIMEOUT
        return 12

    ch_p.expect.side_effect = _exp_p
    with (
        patch("connpy.core.shutil.which", return_value="/usr/bin/mosh"),
        patch("connpy.core.pexpect.spawn", return_value=ch_p),
        patch("pexpect.fdpexpect.fdspawn", return_value=MagicMock()),
    ):
        res_p = n_prompt._connect(interactive=True, hud_active=True, clock=lambda: clk["t"])
    assert res_p is True
    assert b"ray@home" in getattr(n_prompt, "_handoff_initial_bytes", b"")

    # 3. Negative control: options="-n" with hud_active=False does NOT activate mosh_no_init fast-handoff
    clk_n = {"t": 0.0}
    n_only_n = node("m43_n", "10.0.0.1", user="ray", protocol="mosh", options="-n")
    ch_n = _make_mock_child()

    def _exp_n(_p, timeout=None):
        clk_n["t"] += 8.0
        ch_n.before = b"\x1b[H\x1b[2J\x1b[?1h\x1b=Welcome TUI"
        ch_n.after = pexpect.TIMEOUT
        return 12

    ch_n.expect.side_effect = _exp_n
    with (
        patch("connpy.core.shutil.which", return_value="/usr/bin/mosh"),
        patch("connpy.core.pexpect.spawn", return_value=ch_n),
    ):
        res_n = n_only_n._connect(
            interactive=True, hud_active=False, max_attempts=1, clock=lambda: clk_n["t"]
        )
    assert res_n is not True
    assert "Connection failed code: 12" in str(res_n)

    # 4. Negative control: Password: prompt under mosh --no-init never prematurely fast-hands-off
    clk_pw = {"t": 0.0}
    n_pw = node("m43_pw", "10.0.0.1", user="ray", protocol="mosh")
    ch_pw = _make_mock_child()

    def _exp_pw(_p, timeout=None):
        clk_pw["t"] += 8.0
        ch_pw.before = b"\x1b[H\x1b[2JPassword: "
        ch_pw.after = pexpect.TIMEOUT
        return 12

    ch_pw.expect.side_effect = _exp_pw
    with (
        patch("connpy.core.shutil.which", return_value="/usr/bin/mosh"),
        patch("connpy.core.pexpect.spawn", return_value=ch_pw),
    ):
        res_pw = n_pw._connect(
            interactive=True, hud_active=True, max_attempts=1, clock=lambda: clk_pw["t"]
        )
    assert res_pw is not True
    assert "Connection failed code: 12" in str(res_pw)


# ---------------------------------------------------------------------------
# 6. SPEC-44: Mosh Initial Frame Preservation, Clear-Anchor Sanitization,
#    gRPC hud_active Propagation, Winsize Isolation & Safe SIGCONT Ordering
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "case_name,hud_active,raw_frame,expect_alt",
    [
        (
            "hud_no_init",
            True,
            b"\x1b[?1h\x1b[?5l\x1b[r\x1b[0m\x1b[H\x1b[2J\x1b[?25l\x1b[K\n\x1b[1;1H\r\nfluzzi32@norman:~$ ",
            False,
        ),
        (
            "non_hud_default_init",
            False,
            b"\x1b[?1049h\x1b[22;0;0t\x1b[?1h\x1b[?5l\x1b[r\x1b[0m\x1b[H\x1b[2J\x1b[?25l\x1b[K\n\x1b[1;1H\r\nfluzzi32@norman:~$ ",
            True,
        ),
        (
            "hud_strips_unexpected_alt",
            True,
            b"\x1b[?1049h\x1b[22;0;0t\x1b[?1h\x1b[?5l\x1b[r\x1b[0m\x1b[H\x1b[2J\x1b[?25l\x1b[K\n\x1b[1;1H\r\nfluzzi32@norman:~$ ",
            False,
        ),
    ],
    ids=["hud_no_init", "non_hud_default_init", "hud_strips_unexpected_alt"],
)
def test_spec44_mosh_fast_prompt_match_preserves_initial_frame_no_duplicate_sendline(
    case_name: str,
    hud_active: bool,
    raw_frame: bytes,
    expect_alt: bool,
) -> None:
    import asyncio
    import io
    import os
    from contextlib import suppress

    prompt_b = b"fluzzi32@norman:~$ "
    trailing_buf = b"\x1b[?25h"
    n = node(f"m44_{case_name}", "10.0.0.1", user="fluzzi32", protocol="mosh")
    n.idletime = 0.04

    ch_r, ch_w = os.pipe()
    os.set_blocking(ch_r, False)
    os.set_blocking(ch_w, False)
    r_fd = w_fd = -1
    try:
        child = _make_mock_child(child_fd=ch_r)
        child.isalive.return_value = True
        step = {"i": 0}

        def _expect_two(pats, timeout=None):
            cur = step["i"]
            step["i"] += 1
            if cur == 0 and len(pats) == 22:
                m_alt = pats[21].search(raw_frame)
                if m_alt is not None:
                    child.before = raw_frame[: m_alt.start()]
                    child.after = m_alt.group(0)
                    child.buffer = raw_frame[m_alt.end() :] + trailing_buf
                    return 21
            rem = raw_frame
            if cur > 0:
                m_alt = re.search(rb"\x1b\[\?1049h", raw_frame)
                rem = raw_frame[m_alt.end() :] if m_alt is not None else raw_frame
            pos = rem.index(prompt_b)
            child.before = rem[:pos]
            child.after = prompt_b
            child.buffer = trailing_buf
            return 9

        child.expect.side_effect = _expect_two
        with (
            patch("connpy.core.shutil.which", return_value="/usr/bin/mosh"),
            patch("connpy.core.pexpect.spawn", return_value=child) as mock_sp,
            patch("pexpect.fdpexpect.fdspawn", return_value=MagicMock()),
        ):
            res = n._connect(interactive=True, hud_active=hud_active, dimensions=(47, 76))

        assert res is True
        spawn_args = mock_sp.call_args[0][1]
        assert ("--no-init" in spawn_args) is hud_active
        child.sendline.assert_not_called()
        assert getattr(n, "_handoff_is_tui", False) is False

        init_bytes = getattr(n, "_mosh_initial_frame_bytes", b"")
        assert b"\x1b[H\x1b[2J" in init_bytes
        assert prompt_b in init_bytes
        assert trailing_buf in init_bytes
        assert (b"\x1b[?1049h" in init_bytes) is expect_alt

        # Replay via _async_interact_loop with HUD active (including non_hud_default_init direct caller)
        r_fd, w_fd = os.pipe()
        os.set_blocking(r_fd, False)
        os.set_blocking(w_fd, False)
        sent_chunks: list[bytes] = []
        hud_mux = _make_test_hud_mux(w_fd, protocol="mosh", rows=48, cols=76)
        n._setup_interact_environment(debug=False, async_mode=True, hud_mux=hud_mux)
        stream = _StubLocalStream.build(
            lambda data: (sent_chunks.append(data), hud_mux.write_remote_output(data))
        )

        async def _run():
            with patch("connpy.core._trigger_local_mosh_repaint") as mock_repaint:
                task = asyncio.create_task(
                    n._async_interact_loop(stream, lambda _r, _c: None, hud_mux=hud_mux)
                )
                await asyncio.sleep(0.05)
                alt_val = hud_mux.alt_screen_active
                ka_val = n._should_send_keepalive()
                await stream._reader_queue.put(b"")
                await asyncio.wait_for(task, timeout=2.0)
                return alt_val, ka_val, mock_repaint.call_count

        alt_val, ka_val, repaint_count = asyncio.run(_run())
        assert alt_val is False
        assert ka_val is True
        assert repaint_count == 0
        replayed = b"".join(sent_chunks)
        assert b"\x1b[H\x1b[2J" in replayed
        assert prompt_b in replayed
        assert b"?1049h" not in replayed
        assert b"?1049h" not in n.mylog.getvalue()
    finally:
        for fd in (ch_r, ch_w, r_fd, w_fd):
            if fd >= 0:
                with suppress(OSError):
                    os.close(fd)

    # Sync _setup_interact_environment pops all transient _mosh_* attrs cleanly
    n_sync = node("m44_sync", "10.0.0.1", user="fluzzi32", protocol="mosh")
    n_sync.child = _make_mock_child()
    n_sync._mosh_initial_frame_bytes = b"\x1b[?1049h\x1b[H\x1b[2Jray@norman:~$ "
    n_sync._mosh_hud_active = False
    n_sync._mosh_explicit_init = False
    n_sync._mosh_no_init_active = False
    n_sync._mosh_post_cmds_ran = False
    fake_stdout = type("_Out", (), {"buffer": io.BytesIO()})()
    with (
        patch("connpy.core.sys.stdout", fake_stdout),
        patch.object(n_sync, "_is_keepalive_session_eligible", return_value=False),
    ):
        n_sync._setup_interact_environment(debug=False, async_mode=False)
    for attr in (
        "_mosh_initial_frame_bytes",
        "_mosh_hud_active",
        "_mosh_explicit_init",
        "_mosh_no_init_active",
        "_mosh_post_cmds_ran",
    ):
        assert attr not in n_sync.__dict__
    assert fake_stdout.buffer.getvalue() == b"\x1b[?1049h\x1b[H\x1b[2Jray@norman:~$ "
    assert b"?1049h" not in n_sync.mylog.getvalue()


def test_spec44_mosh_no_init_same_line_password_prompt_and_secret_redaction_counterexample() -> None:
    import asyncio
    import os
    from contextlib import suppress

    secret = "S3cr3tPw!"
    same_line_raw = (
        b"Warning: Permanently added '10.0.0.1'\r\n"
        b"ray@10.0.0.1's password: "
        + secret.encode()
        + b"\x1b[?1h\x1b[?5l\x1b[r\x1b[0m\x1b[H\x1b[2J\x1b[?25l\x1b[K\n"
        + b"MOTD leaked="
        + secret.encode()
        + b"\r\nray@norman:~$ "
    )
    prompt_b = b"ray@norman:~$ "
    idx = same_line_raw.index(prompt_b)
    trailing_b = b"\x1b[?25h"

    n = node("m44_sameline", "10.0.0.1", user="ray", password=secret, protocol="mosh")
    ch_r, ch_w = os.pipe()
    os.set_blocking(ch_r, False)
    os.set_blocking(ch_w, False)
    r_fd = w_fd = -1
    captured: list[bytes] = []
    try:
        ch = _make_mock_child(child_fd=ch_r)
        ch.isalive.return_value = True
        ch.expect.side_effect = lambda _pats, timeout=None: (
            setattr(ch, "before", same_line_raw[:idx]),
            setattr(ch, "after", prompt_b),
            setattr(ch, "buffer", trailing_b),
            9,
        )[-1]

        with (
            patch("connpy.core.shutil.which", return_value="/usr/bin/mosh"),
            patch("connpy.core.pexpect.spawn", return_value=ch),
            patch("pexpect.fdpexpect.fdspawn", return_value=MagicMock()),
        ):
            res = n._connect(interactive=True, hud_active=True, dimensions=(47, 76))

        assert res is True
        ch.sendline.assert_not_called()
        init_b = getattr(n, "_mosh_initial_frame_bytes", b"")
        assert b"\x1b[?1h\x1b[?5l\x1b[r\x1b[0m\x1b[H\x1b[2J" in init_b
        assert prompt_b in init_b
        assert b"Warning:" not in init_b
        assert b"password:" not in init_b
        assert secret.encode() not in init_b
        assert b"MOTD leaked=***" in init_b

        # Replay verifies zero leakage in local_stream and mylog
        r_fd, w_fd = os.pipe()
        os.set_blocking(r_fd, False)
        os.set_blocking(w_fd, False)
        hud_mux = _make_test_hud_mux(w_fd, protocol="mosh", rows=48, cols=76)
        n._setup_interact_environment(debug=False, async_mode=True, hud_mux=hud_mux)
        stream = _StubLocalStream.build(lambda d: captured.append(d))

        async def _replay():
            t = asyncio.create_task(
                n._async_interact_loop(stream, lambda _r, _c: None, hud_mux=hud_mux)
            )
            await asyncio.sleep(0.05)
            await stream._reader_queue.put(b"")
            await asyncio.wait_for(t, timeout=2.0)

        asyncio.run(_replay())
        out_b = b"".join(captured)
        for blob in (out_b, n.mylog.getvalue()):
            assert b"Warning:" not in blob
            assert b"password:" not in blob
            assert secret.encode() not in blob
            assert b"\x1b[H\x1b[2J" in blob
            assert prompt_b in blob
    finally:
        for fd in (ch_r, ch_w, r_fd, w_fd):
            if fd >= 0:
                with suppress(OSError):
                    os.close(fd)

    # Multi-poll MagicMock timeout accumulation retains pre-prompt clear frame via pre_eof_mock_acc
    n_multi = node(
        "m44_multi",
        "10.0.0.1",
        user="ray",
        protocol="mosh",
        tags={"skip_prompt_wait": True},
    )
    ch_multi = _make_mock_child()
    step = {"i": 0}
    part1 = b"\x1b[?1h\x1b[?5l\x1b[r\x1b[0m\x1b[H\x1b[2J\x1b[?25l\x1b[K\n"

    def _exp_multi(_pats, timeout=None):
        i = step["i"]
        step["i"] += 1
        if i == 0:
            ch_multi.before = part1
            ch_multi.after = pexpect.TIMEOUT
            return 12
        ch_multi.before = b""
        ch_multi.after = b"ray@norman:~$ "
        ch_multi.buffer = b"\x1b[?25h"
        return 9

    ch_multi.expect.side_effect = _exp_multi
    with (
        patch("connpy.core.shutil.which", return_value="/usr/bin/mosh"),
        patch("connpy.core.pexpect.spawn", return_value=ch_multi),
        patch("pexpect.fdpexpect.fdspawn", return_value=MagicMock()),
    ):
        res_multi = n_multi._connect(interactive=True, hud_active=True)

    assert res_multi is True
    assert b"\x1b[H\x1b[2J" in getattr(n_multi, "_mosh_initial_frame_bytes", b"")


def test_spec44_grpc_interact_node_hud_active_propagation_winsize_isolation_and_sigcont(
    tmp_path: Path,
) -> None:
    import json
    import os
    import threading

    import grpc

    from connpy.auth_utils import validate_auth_budget_tags
    from connpy.grpc_layer import connpy_pb2
    from connpy.grpc_layer.server import NodeServicer

    # 1. Strict boolean validation for tags.mosh_no_init
    for ok_val in (True, False, None):
        validate_auth_budget_tags({"mosh_no_init": ok_val})
    for bad_val in ("true", 1, [], {}):
        with pytest.raises(ValueError, match=r"tags\.mosh_no_init"):
            validate_auth_budget_tags({"mosh_no_init": bad_val})

    class _AbortError(Exception):
        pass

    provider = _make_servicer_provider(tmp_path)
    servicer = NodeServicer(provider)
    ctx_bad = MagicMock()
    ctx_bad.abort.side_effect = _AbortError("aborted_invalid")
    bad_req = connpy_pb2.InteractRequest(
        id="dynamic",
        rows=47,
        cols=76,
        hud_active=True,
        connection_params_json=json.dumps(
            {"host": "10.0.0.1", "protocol": "mosh", "tags": {"mosh_no_init": "true"}}
        ),
    )
    with patch("connpy.core.pexpect.spawn") as mock_bad_spawn:
        with pytest.raises(_AbortError, match="aborted_invalid"):
            list(servicer.interact_node(iter([bad_req]), ctx_bad))
        mock_bad_spawn.assert_not_called()
    assert ctx_bad.abort.call_args[0][0] == grpc.StatusCode.INVALID_ARGUMENT

    # 2. hud_active=True spawns mosh --no-init on (47, 76), ignores server tty (24, 80),
    #    streams initial frame, and fires SIGCONT on same-size resize packet.
    init_script = (
        "import sys, time\n"
        "sys.stdout.buffer.write("
        "b'\\x1b[?1h\\x1b[?5l\\x1b[r\\x1b[0m\\x1b[H\\x1b[2J\\x1b[?25l\\x1b[K\\n"
        "\\x1b[1;1H\\r\\nfluzzi32@norman:~$ \\x1b[?25h')\n"
        "sys.stdout.buffer.flush()\n"
        "time.sleep(1.0)\n"
    )
    captured_spawn_kwargs: list[dict] = []
    captured_spawn_args: list[list[str]] = []
    spawned: list = []
    real_spawn = pexpect.spawn
    winsize_calls: list[tuple[int, int]] = []
    repaint_calls: list[tuple] = []
    send_repaint_evt = threading.Event()
    done_evt = threading.Event()

    def _spawn_spy(_cmd, args, **kwargs):
        import sys as _sys

        captured_spawn_args.append(list(args))
        captured_spawn_kwargs.append(dict(kwargs))
        ch = real_spawn(_sys.executable, ["-u", "-c", init_script], **kwargs)
        orig_setwinsize = ch.setwinsize

        def _ws(rows, cols):
            winsize_calls.append((rows, cols))
            return orig_setwinsize(rows, cols)

        ch.setwinsize = _ws
        spawned.append(ch)
        return ch

    def _req_gen():
        yield connpy_pb2.InteractRequest(
            id="dynamic",
            rows=47,
            cols=76,
            hud_active=True,
            connection_params_json=json.dumps(
                {"host": "10.0.0.1", "user": "fluzzi32", "protocol": "mosh"}
            ),
        )
        send_repaint_evt.wait(timeout=2.0)
        yield connpy_pb2.InteractRequest(rows=47, cols=76)
        done_evt.wait(timeout=2.0)

    def _fake_repaint(child_fd, child_pid):
        repaint_calls.append((child_fd, child_pid))
        done_evt.set()

    try:
        with (
            patch("connpy.core.shutil.which", return_value="/usr/bin/mosh"),
            patch("connpy.core.pexpect.spawn", side_effect=_spawn_spy),
            patch("connpy.core.os.get_terminal_size", return_value=os.terminal_size((80, 24))),
            patch("connpy.core._trigger_local_mosh_repaint", side_effect=_fake_repaint),
        ):
            frames: list = []
            for resp in servicer.interact_node(_req_gen(), MagicMock()):
                frames.append(resp)
                if resp.success:
                    send_repaint_evt.set()
                if done_evt.is_set() and any(f.stdout_data for f in frames):
                    break
    finally:
        send_repaint_evt.set()
        done_evt.set()
        _cleanup_spawned_children(spawned)

    assert captured_spawn_args and "--no-init" in captured_spawn_args[0]
    assert captured_spawn_kwargs[0]["dimensions"] == (47, 76)
    assert (24, 80) not in winsize_calls
    assert (47, 76) in winsize_calls
    ok_resp = next(f for f in frames if f.success)
    assert ok_resp.session_meta.protocol == "mosh"
    out_stream = b"".join(f.stdout_data for f in frames if f.stdout_data)
    assert b"\x1b[H\x1b[2J" in out_stream
    assert b"fluzzi32@norman:~$ " in out_stream
    assert len(repaint_calls) >= 1

    # 3. sftp=True ignores hud_active=True and preserves _orig_protocol == "mosh"
    connect_calls: list[dict] = []
    node_cls = getattr(node, "cls", node)

    def _fake_connect(self_n, **kw):
        connect_calls.append(dict(kw))
        return "stop_test"

    sftp_req = connpy_pb2.InteractRequest(
        id="dynamic",
        sftp=True,
        rows=47,
        cols=76,
        hud_active=True,
        connection_params_json=json.dumps(
            {"host": "10.0.0.1", "user": "fluzzi32", "protocol": "mosh"}
        ),
    )
    with patch.object(node_cls, "_connect", new=_fake_connect):
        sftp_frames = list(servicer.interact_node(iter([sftp_req]), MagicMock()))
    assert sftp_frames and sftp_frames[-1].success is False
    assert "hud_active" not in connect_calls[0]
    assert connect_calls[0]["interactive"] is False


def test_spec44_mosh_post_connect_commands_triggers_repaint_and_preserves_keepalive(
    tmp_path: Path,
) -> None:
    import asyncio
    import os
    from contextlib import suppress

    marker = tmp_path / "m44_post_cmd_ran"
    script = f"""
import os, select, sys, time
sys.stdout.buffer.write(b"\\x1b[?1h\\x1b[?5l\\x1b[r\\x1b[0m\\x1b[H\\x1b[2J\\x1b[?25l\\x1b[K\\n\\x1b[1;1H\\r\\nray@home:~$ \\x1b[?25h")
sys.stdout.buffer.flush()
deadline = time.monotonic() + 2.0
buf = b""
while time.monotonic() < deadline:
    r, _, _ = select.select([0], [], [], 0.05)
    if r:
        chunk = os.read(0, 1024)
        if not chunk:
            break
        buf += chunk
        if b"export FOO=1" in buf:
            with open({str(marker)!r}, "w", encoding="utf-8") as fh:
                fh.write("ok")
            time.sleep(0.05)
            sys.stdout.buffer.write(b"ray@home:~$ ")
            sys.stdout.buffer.flush()
            break
time.sleep(3.0)
"""
    spawned: list = []
    n = node(
        "m44_postcmd",
        "10.0.0.1",
        user="ray",
        protocol="mosh",
        tags={"post_connect_commands": "export FOO=1"},
    )
    n.idletime = 0.04
    r_fd, w_fd = os.pipe()
    os.set_blocking(r_fd, False)
    os.set_blocking(w_fd, False)
    try:
        hud_mux = _make_test_hud_mux(w_fd, protocol="mosh", rows=24, cols=80)
        with (
            patch("connpy.core.shutil.which", return_value="/usr/bin/mosh"),
            patch(
                "connpy.core.pexpect.spawn",
                side_effect=_real_pty_spawn_factory(script, spawned=spawned),
            ),
        ):
            res = n._connect(
                interactive=True,
                hud_active=True,
                dimensions=(23, 80),
                connect_timeout=5,
                max_attempts=1,
            )

        assert res is True
        assert getattr(n, "_handoff_is_tui", False) is False
        assert getattr(n, "_mosh_post_cmds_ran", False) is True
        assert marker.exists()

        n._setup_interact_environment(debug=False, async_mode=True, hud_mux=hud_mux)
        stream = _StubLocalStream.build(hud_mux.write_remote_output)

        async def _run():
            with patch("connpy.core._trigger_local_mosh_repaint") as mock_repaint:
                task = asyncio.create_task(
                    n._async_interact_loop(stream, lambda _r, _c: None, hud_mux=hud_mux)
                )
                await asyncio.sleep(0.15)
                alt_val = hud_mux.alt_screen_active
                ka_val = n._should_send_keepalive()
                await stream._reader_queue.put(b"")
                await asyncio.wait_for(task, timeout=2.0)
                return alt_val, ka_val, mock_repaint.call_count

        alt_val, ka_val, repaint_count = asyncio.run(_run())
        assert repaint_count == 1
        assert alt_val is False
        assert ka_val is True
    finally:
        _cleanup_spawned_children(spawned)
        with suppress(OSError):
            os.close(r_fd)
        with suppress(OSError):
            os.close(w_fd)


def test_spec44_mosh_spurious_prompt_eof_fallback_ordering_and_protocol_mutation_no_sigcont(
    tmp_path: Path,
) -> None:
    import asyncio
    import json
    import os
    import threading
    from contextlib import suppress

    from connpy.grpc_layer import connpy_pb2
    from connpy.grpc_layer.server import NodeServicer

    # (a1) Fallback candidate exceeds stream_limit on prompt match -> no AAA log, last_fallback_used False
    n_ovf = node(
        "m44_ovf",
        "10.0.0.1",
        user="ray",
        password="p1",
        fallback=[{"user": "ray", "password": "p2"}],
        protocol="mosh",
    )
    attempt_ovf = {"n": 0}

    def _spawn_ovf(*_a, **_kw):
        attempt_ovf["n"] += 1
        cur = attempt_ovf["n"]
        ch = _make_mock_child()
        step = {"i": 0}

        def _exp(_p, timeout=None):
            i = step["i"]
            step["i"] += 1
            if cur == 1:
                if i == 0:
                    ch.before = b""
                    ch.after = b"Password:"
                    return 8
                ch.before = b""
                ch.after = b"Permission denied (publickey,password).\r\n"
                return 2
            # Fallback candidate enters prompt match before AAA log can fire
            ch.before = b"X" * 65530
            ch.after = b"ray@norman:~$ "
            return 9

        ch.expect.side_effect = _exp
        return ch

    with (
        patch("connpy.core.shutil.which", return_value="/usr/bin/mosh"),
        patch("connpy.core.pexpect.spawn", side_effect=_spawn_ovf),
        patch.object(n_ovf, "_emit_aaa_fallback_log") as mock_aaa_ovf,
    ):
        res_ovf = n_ovf._connect(interactive=True, hud_active=True)

    assert "Pre-auth buffer exceeded maximum size" in str(res_ovf)
    mock_aaa_ovf.assert_not_called()
    assert n_ovf.last_fallback_used is False

    # (a2) Fallback candidate hits _saw_eof with UDP error after spurious prompt -> no AAA log
    n_udp = node(
        "m44_udp_fb",
        "10.0.0.1",
        user="ray",
        password="p1",
        fallback=[{"user": "ray", "password": "p2"}],
        protocol="mosh",
    )
    attempt_udp = {"n": 0}

    def _spawn_udp(*_a, **_kw):
        attempt_udp["n"] += 1
        cur = attempt_udp["n"]
        ch = _make_mock_child()
        step = {"i": 0}

        def _exp(_p, timeout=None):
            i = step["i"]
            step["i"] += 1
            if cur == 1:
                if i == 0:
                    ch.before = b""
                    ch.after = b"Password:"
                    return 8
                ch.before = b""
                ch.after = b"Permission denied (publickey,password).\r\n"
                return 2
            # Fallback candidate hits spurious prompt + _saw_eof UDP error before AAA log
            ch.before = b""
            ch.after = b"$"
            return 9

        ch.expect.side_effect = _exp
        return ch

    with (
        patch("connpy.core.shutil.which", return_value="/usr/bin/mosh"),
        patch("connpy.core.pexpect.spawn", side_effect=_spawn_udp),
        patch(
            "connpy.core._drain_post_alt_burst",
            return_value=(b"\r\nmosh: Nothing received from server on UDP port 60001\r\n", True),
        ),
        patch.object(n_udp, "_emit_aaa_fallback_log") as mock_aaa_udp,
    ):
        res_udp = n_udp._connect(interactive=True, hud_active=True)

    assert "Connection failed code: 18" in str(res_udp)
    assert "UDP traffic is blocked" in str(res_udp)
    mock_aaa_udp.assert_not_called()
    assert n_udp.last_fallback_used is False

    # (a3) Primary hits spurious prompt + _saw_eof Permission denied -> advances to backup candidate
    n_pd_adv = node(
        "m44_pd_adv",
        "10.0.0.1",
        user="ray",
        password="p1",
        fallback=[{"user": "ray", "password": "p2"}],
        protocol="mosh",
    )
    attempt_pd = {"n": 0}

    def _spawn_pd(*_a, **_kw):
        attempt_pd["n"] += 1
        cur = attempt_pd["n"]
        ch = _make_mock_child()
        step = {"i": 0}

        def _exp(_p, timeout=None):
            i = step["i"]
            step["i"] += 1
            if i == 0:
                ch.before = b""
                ch.after = b"Password:"
                return 8
            if cur == 1:
                ch.before = b""
                ch.after = b"$"
                return 9
            ch.before = b"\x1b[H\x1b[2J"
            ch.after = b"ray@norman:~$ "
            return 9

        ch.expect.side_effect = _exp
        return ch

    drain_pd = {"n": 0}

    def _drain_pd(*_a, **_kw):
        drain_pd["n"] += 1
        if drain_pd["n"] == 1:
            return (b"\r\nPermission denied (publickey,password).\r\n", True)
        return (b"\x1b[?25h", False)

    with (
        patch("connpy.core.shutil.which", return_value="/usr/bin/mosh"),
        patch("connpy.core.pexpect.spawn", side_effect=_spawn_pd),
        patch("connpy.core._drain_post_alt_burst", side_effect=_drain_pd),
        patch("pexpect.fdpexpect.fdspawn", return_value=MagicMock()),
        patch.object(n_pd_adv, "_emit_aaa_fallback_log") as mock_aaa_pd,
    ):
        res_pd = n_pd_adv._connect(interactive=True, hud_active=True)

    assert res_pd is True
    assert attempt_pd["n"] == 2
    assert n_pd_adv.last_fallback_used is True
    assert mock_aaa_pd.call_count == 1

    # (a4) Primary hits spurious prompt + plain SSH EOF (no mosh init) -> advances via next_candidate
    n_eof_adv = node(
        "m44_eof_adv",
        "10.0.0.1",
        user="ray",
        password="p1",
        fallback=[{"user": "ray", "password": "p2"}],
        protocol="mosh",
    )
    attempt_eof = {"n": 0}

    def _spawn_eof(*_a, **_kw):
        attempt_eof["n"] += 1
        cur = attempt_eof["n"]
        ch = _make_mock_child()
        step = {"i": 0}

        def _exp(_p, timeout=None):
            i = step["i"]
            step["i"] += 1
            if i == 0:
                ch.before = b""
                ch.after = b"Password:"
                return 8
            if cur == 1:
                ch.before = b""
                ch.after = b"$"
                return 9
            ch.before = b"\x1b[H\x1b[2J"
            ch.after = b"ray@norman:~$ "
            return 9

        ch.expect.side_effect = _exp
        return ch

    drain_eof = {"n": 0}

    def _drain_eof(*_a, **_kw):
        drain_eof["n"] += 1
        if drain_eof["n"] == 1:
            return (b"\r\nbye\r\n", True)
        return (b"\x1b[?25h", False)

    with (
        patch("connpy.core.shutil.which", return_value="/usr/bin/mosh"),
        patch("connpy.core.pexpect.spawn", side_effect=_spawn_eof),
        patch("connpy.core._drain_post_alt_burst", side_effect=_drain_eof),
        patch("pexpect.fdpexpect.fdspawn", return_value=MagicMock()),
        patch.object(n_eof_adv, "_emit_aaa_fallback_log") as mock_aaa_eof,
    ):
        res_eof = n_eof_adv._connect(interactive=True, hud_active=True)

    assert res_eof is True
    assert attempt_eof["n"] == 2
    assert n_eof_adv.last_fallback_used is True
    assert mock_aaa_eof.call_count == 1

    # (b1) gRPC interact_node: _orig_protocol="mosh" mutated to protocol="ssh" -> no SIGCONT & meta="ssh"
    provider = _make_servicer_provider(tmp_path)
    servicer = NodeServicer(provider)
    node_cls = getattr(node, "cls", node)
    r_fd, w_fd = os.pipe()
    w_fd_box = [w_fd]
    os.set_blocking(r_fd, False)
    send_same_evt = threading.Event()
    end_evt = threading.Event()

    def _mut_connect(self_n, **_kw):
        self_n._orig_protocol = "mosh"
        self_n.protocol = "ssh"
        ch = _make_mock_child()
        ch.child_fd = r_fd
        ch.pid = 424242
        ch.buffer = b""
        self_n.child = ch
        return True

    def _req_mut():
        yield connpy_pb2.InteractRequest(
            id="dynamic",
            rows=47,
            cols=76,
            hud_active=True,
            connection_params_json=json.dumps(
                {"host": "10.0.0.1", "user": "ray", "protocol": "mosh"}
            ),
        )
        send_same_evt.wait(timeout=2.0)
        yield connpy_pb2.InteractRequest(rows=47, cols=76)
        end_evt.wait(timeout=0.10)
        if w_fd_box[0] >= 0:
            fd_to_close = w_fd_box[0]
            w_fd_box[0] = -1
            with suppress(OSError):
                os.close(fd_to_close)

    try:
        with (
            patch.object(node_cls, "_connect", new=_mut_connect),
            patch("connpy.core._trigger_local_mosh_repaint") as mock_srv_repaint,
        ):
            mut_frames: list = []
            for resp in servicer.interact_node(_req_mut(), MagicMock()):
                mut_frames.append(resp)
                if resp.success:
                    send_same_evt.set()
        ok_mut = next(f for f in mut_frames if f.success)
        assert ok_mut.session_meta.protocol == "ssh"
        mock_srv_repaint.assert_not_called()
    finally:
        send_same_evt.set()
        end_evt.set()
        with suppress(OSError):
            if w_fd_box[0] >= 0:
                os.close(w_fd_box[0])
        with suppress(OSError):
            os.close(r_fd)

    # (b2) Local _async_interact_loop: _orig_protocol="mosh", protocol="ssh" -> never SIGCONT
    n_mut_loc = node("m44_mut_loc", "10.0.0.1", user="ray", protocol="ssh")
    n_mut_loc._orig_protocol = "mosh"
    n_mut_loc.protocol = "ssh"
    r2, w2 = os.pipe()
    os.set_blocking(r2, False)
    try:
        ch_loc = _make_mock_child()
        ch_loc.child_fd = r2
        ch_loc.pid = 424243
        ch_loc.buffer = b""
        n_mut_loc.child = ch_loc
        n_mut_loc._setup_interact_environment(debug=False, async_mode=True)
        stream_loc = _StubLocalStream.build(lambda _d: None)

        async def _loc_run():
            with patch("connpy.core._trigger_local_mosh_repaint") as mock_loc_repaint:
                task = asyncio.create_task(
                    n_mut_loc._async_interact_loop(stream_loc, lambda _r, _c: None)
                )
                await asyncio.sleep(0.05)
                await stream_loc._reader_queue.put(b"")
                await asyncio.wait_for(task, timeout=2.0)
                return mock_loc_repaint.call_count

        assert asyncio.run(_loc_run()) == 0
    finally:
        with suppress(OSError):
            os.close(w2)
        with suppress(OSError):
            os.close(r2)
