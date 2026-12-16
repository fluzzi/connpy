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
