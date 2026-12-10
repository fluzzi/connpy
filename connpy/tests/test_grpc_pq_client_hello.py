"""Loopback wire-level ClientHello, TLS 1.3/1.2/1.1 interop, and PQ readiness tests."""

from __future__ import annotations

import datetime
import ipaddress
import os
import socket
import ssl
import struct
import threading
import warnings
from concurrent import futures
from contextlib import suppress
from types import SimpleNamespace

import grpc
import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID
from google.protobuf.empty_pb2 import Empty

from connpy.grpc_layer import connpy_pb2_grpc, tls
from connpy.grpc_layer.server import AuthServicer
from connpy.grpc_layer.user_registry import UserRegistry

_UTC = datetime.timezone.utc  # noqa: UP017

TLS_1_3_VERSION = 0x0304
TLS_1_2_VERSION = 0x0303
TLS_1_1_VERSION = 0x0302
PQ_GROUP_X25519_MLKEM768 = 0x11EC  # gRFC A120 hybrid PQ KEM codepoint
TLS13_AEAD_SUITES = {0x1301, 0x1302, 0x1303}


def _recv_exact_tls_record(sock: socket.socket, timeout: float = 5.0) -> bytes:
    """Read one complete TLS record from a connected TCP socket."""
    sock.settimeout(timeout)
    chunks = bytearray()
    while len(chunks) < 5:
        data = sock.recv(4096)
        if not data:
            raise EOFError("EOF before TLS record header completed")
        chunks.extend(data)
    record_len = struct.unpack("!H", chunks[3:5])[0]
    total_len = 5 + record_len
    while len(chunks) < total_len:
        data = sock.recv(4096)
        if not data:
            raise EOFError("EOF before TLS record body completed")
        chunks.extend(data)
    return bytes(chunks[:total_len])


def _parse_tls_client_hello(raw_record: bytes) -> dict:
    """Minimal RFC 8446 wire parser for a TLS ClientHello record."""
    if len(raw_record) < 9:
        raise ValueError("TLS record too short")
    content_type = raw_record[0]
    legacy_record_version = struct.unpack("!H", raw_record[1:3])[0]
    record_len = struct.unpack("!H", raw_record[3:5])[0]
    if content_type != 0x16:
        raise ValueError(f"Expected Handshake record 0x16, got 0x{content_type:02x}")
    payload = raw_record[5 : 5 + record_len]
    if len(payload) < 4 or payload[0] != 0x01:
        raise ValueError(f"Expected ClientHello (0x01), got 0x{payload[0]:02x}")
    hs_len = int.from_bytes(payload[1:4], "big")
    ch = payload[4 : 4 + hs_len]

    client_version = struct.unpack("!H", ch[0:2])[0]
    pos = 2 + 32  # legacy_version + random
    sid_len = ch[pos]
    pos += 1 + sid_len

    cs_len = struct.unpack("!H", ch[pos : pos + 2])[0]
    pos += 2
    cipher_suites = [
        struct.unpack("!H", ch[pos + i : pos + i + 2])[0]
        for i in range(0, cs_len, 2)
    ]
    pos += cs_len

    comp_len = ch[pos]
    pos += 1 + comp_len

    supported_versions: list[int] = []
    supported_groups: list[int] = []
    key_share_groups: list[int] = []
    extensions_seen: list[int] = []

    if pos + 2 <= len(ch):
        exts_len = struct.unpack("!H", ch[pos : pos + 2])[0]
        pos += 2
        end_exts = min(pos + exts_len, len(ch))
        while pos + 4 <= end_exts:
            ext_type, ext_len = struct.unpack("!HH", ch[pos : pos + 4])
            ext_data = ch[pos + 4 : pos + 4 + ext_len]
            pos += 4 + ext_len
            extensions_seen.append(ext_type)

            if ext_type == 0x002B and len(ext_data) >= 1:  # supported_versions
                sv_len = ext_data[0]
                supported_versions = [
                    struct.unpack("!H", ext_data[1 + i : 1 + i + 2])[0]
                    for i in range(0, min(sv_len, len(ext_data) - 1), 2)
                ]
            elif ext_type == 0x000A and len(ext_data) >= 2:  # supported_groups
                sg_len = struct.unpack("!H", ext_data[0:2])[0]
                supported_groups = [
                    struct.unpack("!H", ext_data[2 + i : 2 + i + 2])[0]
                    for i in range(0, min(sg_len, len(ext_data) - 2), 2)
                ]
            elif ext_type == 0x0033 and len(ext_data) >= 2:  # key_share
                ks_len = struct.unpack("!H", ext_data[0:2])[0]
                kpos = 2
                kend = min(2 + ks_len, len(ext_data))
                while kpos + 4 <= kend:
                    grp, klen = struct.unpack("!HH", ext_data[kpos : kpos + 4])
                    key_share_groups.append(grp)
                    kpos += 4 + klen

    return {
        "content_type": content_type,
        "legacy_record_version": legacy_record_version,
        "client_version": client_version,
        "cipher_suites": cipher_suites,
        "supported_versions": supported_versions,
        "supported_groups": supported_groups,
        "key_share_groups": key_share_groups,
        "extensions_seen": extensions_seen,
    }


def _build_synthetic_client_hello(
    *,
    legacy_version: int = TLS_1_2_VERSION,
    cipher_suites: list[int] | None = None,
    supported_versions: list[int] | None = None,
    supported_groups: list[int] | None = None,
    key_share_groups: list[int] | None = None,
) -> bytes:
    """Build an RFC-valid synthetic ClientHello record for parser and gate tests."""
    suites = cipher_suites or [0x1301, 0x1302, 0x1303, 0xC02F]
    exts = bytearray()
    if supported_versions:
        sv_body = b"".join(struct.pack("!H", v) for v in supported_versions)
        sv_ext = bytes([len(sv_body)]) + sv_body
        exts.extend(struct.pack("!HH", 0x002B, len(sv_ext)) + sv_ext)
    if supported_groups:
        sg_body = b"".join(struct.pack("!H", g) for g in supported_groups)
        sg_ext = struct.pack("!H", len(sg_body)) + sg_body
        exts.extend(struct.pack("!HH", 0x000A, len(sg_ext)) + sg_ext)
    if key_share_groups:
        ks_entries = bytearray()
        for grp in key_share_groups:
            dummy_pub = b"\x42" * 32
            ks_entries.extend(struct.pack("!HH", grp, len(dummy_pub)) + dummy_pub)
        ks_ext = struct.pack("!H", len(ks_entries)) + bytes(ks_entries)
        exts.extend(struct.pack("!HH", 0x0033, len(ks_ext)) + ks_ext)

    cs_bytes = b"".join(struct.pack("!H", s) for s in suites)
    body = bytearray()
    body.extend(struct.pack("!H", legacy_version))
    body.extend(b"\x11" * 32)  # random
    body.append(0)  # session_id length = 0
    body.extend(struct.pack("!H", len(cs_bytes)) + cs_bytes)
    body.extend(b"\x01\x00")  # compression_methods: null
    body.extend(struct.pack("!H", len(exts)) + bytes(exts))

    hs = b"\x01" + len(body).to_bytes(3, "big") + bytes(body)
    return struct.pack("!BHH", 0x16, legacy_version, len(hs)) + hs


def _assert_pq_kem_ready(client_hello_bytes: bytes, *, require_pq: bool) -> dict:
    parsed = _parse_tls_client_hello(client_hello_bytes)
    if require_pq:
        if PQ_GROUP_X25519_MLKEM768 not in parsed["supported_groups"]:
            raise AssertionError(
                "REQUIRE_PQ_KEM=1 failed: X25519MLKEM768 (0x11ec) missing from supported_groups"
            )
        if PQ_GROUP_X25519_MLKEM768 not in parsed["key_share_groups"]:
            raise AssertionError(
                "REQUIRE_PQ_KEM=1 failed: X25519MLKEM768 (0x11ec) missing from key_share"
            )
    return parsed


def _create_ephemeral_ecdsa_cert_files(tmp_path) -> tuple[str, str]:
    key = ec.generate_private_key(ec.SECP256R1())
    now = datetime.datetime.now(_UTC)
    subject = issuer = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "127.0.0.1")])
    with warnings.catch_warnings():
        warnings.simplefilter("ignore", DeprecationWarning)
        cert = (
            x509.CertificateBuilder()
            .subject_name(subject)
            .issuer_name(issuer)
            .public_key(key.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(now - datetime.timedelta(minutes=5))
            .not_valid_after(now + datetime.timedelta(days=7))
            .add_extension(
                x509.SubjectAlternativeName(
                    [
                        x509.IPAddress(ipaddress.ip_address("127.0.0.1")),
                        x509.DNSName("localhost"),
                    ]
                ),
                critical=False,
            )
            .sign(key, hashes.SHA256())
        )
    key_path = tmp_path / "peer.key"
    crt_path = tmp_path / "peer.crt"
    key_path.write_bytes(
        key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )
    )
    key_path.chmod(0o600)
    crt_path.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    crt_path.chmod(0o644)
    return str(crt_path), str(key_path)


class TestGrpcWireClientHelloAndTlsVersions:
    def test_live_client_hello_advertises_tls13_and_bypasses_https_proxy(
        self, tmp_path, monkeypatch
    ):
        # Even when HTTPS_PROXY points to a dead proxy, loopback capture succeeds directly
        monkeypatch.setenv("HTTPS_PROXY", "http://127.0.0.1:1")
        monkeypatch.setenv("HTTP_PROXY", "http://127.0.0.1:1")
        crt_path, _ = _create_ephemeral_ecdsa_cert_files(tmp_path)

        captured: list[bytes] = []
        accept_errors: list[Exception] = []
        listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        listener.bind(("127.0.0.1", 0))
        listener.listen(2)
        port = listener.getsockname()[1]

        def _capture_once():
            try:
                listener.settimeout(5.0)
                conn, _ = listener.accept()
                try:
                    captured.append(_recv_exact_tls_record(conn, timeout=5.0))
                finally:
                    conn.close()
            except Exception as exc:  # noqa: BLE001
                accept_errors.append(exc)
            finally:
                with suppress(OSError):
                    listener.close()

        thread = threading.Thread(target=_capture_once, daemon=True)
        thread.start()

        cfg = SimpleNamespace(
            defaultdir=str(tmp_path),
            config={"tls": {"ca_cert": crt_path}},
        )
        chan, raw_chan, endpoint = tls.build_client_channel(f"grpcs://127.0.0.1:{port}", config=cfg)
        try:
            assert endpoint.scheme == "grpcs"
            stub = connpy_pb2_grpc.AuthServiceStub(chan)
            with suppress(grpc.RpcError):
                stub.get_sso_providers(Empty(), timeout=3.0)
        finally:
            raw_chan.close()
            thread.join(timeout=5.0)

        assert accept_errors == []
        assert len(captured) == 1
        require_pq = os.environ.get("REQUIRE_PQ_KEM", "").strip() == "1"
        parsed = _assert_pq_kem_ready(captured[0], require_pq=require_pq)

        assert TLS_1_3_VERSION in parsed["supported_versions"]
        assert TLS13_AEAD_SUITES & set(parsed["cipher_suites"])
        # No legacy RC4/3DES/non-FS RSA ciphers
        legacy_weak = {0x0004, 0x0005, 0x000A}
        assert not (legacy_weak & set(parsed["cipher_suites"]))

    def test_client_interoperates_with_tls12_pinned_server(self, tmp_path):
        crt_path, key_path = _create_ephemeral_ecdsa_cert_files(tmp_path)
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.load_cert_chain(certfile=crt_path, keyfile=key_path)
        ctx.minimum_version = ssl.TLSVersion.TLSv1_2
        ctx.maximum_version = ssl.TLSVersion.TLSv1_2
        ctx.set_alpn_protocols(["h2"])

        negotiated: list[tuple[str | None, tuple | None, str | None]] = []
        server_errors: list[Exception] = []
        listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        listener.bind(("127.0.0.1", 0))
        listener.listen(2)
        port = listener.getsockname()[1]

        def _serve_tls12():
            try:
                listener.settimeout(5.0)
                conn, _ = listener.accept()
                conn.settimeout(5.0)
                with conn, ctx.wrap_socket(conn, server_side=True) as ssock:
                    negotiated.append(
                        (ssock.version(), ssock.cipher(), ssock.selected_alpn_protocol())
                    )
            except Exception as exc:  # noqa: BLE001
                server_errors.append(exc)
            finally:
                with suppress(OSError):
                    listener.close()

        thread = threading.Thread(target=_serve_tls12, daemon=True)
        thread.start()

        cfg = SimpleNamespace(defaultdir=str(tmp_path), config={"tls": {"ca_cert": crt_path}})
        chan, raw_chan, _ = tls.build_client_channel(f"grpcs://127.0.0.1:{port}", config=cfg)
        try:
            with suppress(grpc.RpcError):
                connpy_pb2_grpc.AuthServiceStub(chan).get_sso_providers(Empty(), timeout=3.0)
        finally:
            raw_chan.close()
            thread.join(timeout=5.0)

        assert server_errors == []
        assert len(negotiated) == 1
        version, cipher, alpn = negotiated[0]
        assert version == "TLSv1.2"
        assert cipher is not None and "ECDHE" in cipher[0]
        assert alpn == "h2"

    def test_server_prefers_tls13_allows_tls12_and_rejects_tls11(self, tmp_path):
        server_dir = tmp_path / "srv"
        server_dir.mkdir(mode=0o700)
        registry = UserRegistry(str(server_dir))
        server_cfg = SimpleNamespace(defaultdir=str(server_dir), config={})
        server_creds = tls.build_server_credentials(server_cfg)
        ca_crt = str(server_dir / "certs" / "ca.crt")

        server = grpc.server(futures.ThreadPoolExecutor(max_workers=2))
        connpy_pb2_grpc.add_AuthServiceServicer_to_server(AuthServicer(registry), server)
        port = server.add_secure_port("127.0.0.1:0", server_creds)
        server.start()
        try:
            # 1. TLS 1.3 client negotiates TLSv1.3
            ctx13 = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
            ctx13.load_verify_locations(cafile=ca_crt)
            ctx13.minimum_version = ssl.TLSVersion.TLSv1_2
            ctx13.set_alpn_protocols(["h2"])
            with (
                socket.create_connection(("127.0.0.1", port), timeout=5.0) as raw,
                ctx13.wrap_socket(raw, server_hostname="localhost") as ssock,
            ):
                assert ssock.version() == "TLSv1.3"
                assert ssock.selected_alpn_protocol() == "h2"

            # 2. TLS 1.2-pinned client negotiates TLSv1.2 cleanly
            ctx12 = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
            ctx12.load_verify_locations(cafile=ca_crt)
            ctx12.minimum_version = ssl.TLSVersion.TLSv1_2
            ctx12.maximum_version = ssl.TLSVersion.TLSv1_2
            ctx12.set_alpn_protocols(["h2"])
            with (
                socket.create_connection(("127.0.0.1", port), timeout=5.0) as raw,
                ctx12.wrap_socket(raw, server_hostname="localhost") as ssock,
            ):
                assert ssock.version() == "TLSv1.2"
                assert ssock.selected_alpn_protocol() == "h2"

            # 3. Raw TLS 1.1 ClientHello MUST be rejected (no ServerHello 0x16/0x02)
            tls11_hello = _build_synthetic_client_hello(
                legacy_version=TLS_1_1_VERSION,
                cipher_suites=[0xC013, 0x002F],
                supported_versions=None,
            )
            with socket.create_connection(("127.0.0.1", port), timeout=5.0) as raw:
                raw.sendall(tls11_hello)
                raw.settimeout(3.0)
                reply = raw.recv(4096)
            if reply:
                # If server replied instead of immediate FIN/RST, must be a TLS Alert (0x15), not ServerHello
                assert reply[0] == 0x15
        finally:
            server.stop(0)

    def test_pq_kem_gate_rejects_classical_only_and_accepts_x25519_mlkem768(self):
        classical_hello = _build_synthetic_client_hello(
            supported_versions=[TLS_1_3_VERSION, TLS_1_2_VERSION],
            supported_groups=[0x001D, 0x0017],
            key_share_groups=[0x001D],
        )
        # Classical CI succeeds with require_pq=False
        parsed_classical = _assert_pq_kem_ready(classical_hello, require_pq=False)
        assert TLS_1_3_VERSION in parsed_classical["supported_versions"]
        # Gate catches missing PQ KEM when require_pq=True
        with pytest.raises(AssertionError, match="0x11ec"):
            _assert_pq_kem_ready(classical_hello, require_pq=True)

        # PQ-capable BoringSSL offering X25519MLKEM768 passes REQUIRE_PQ_KEM=1
        pq_hello = _build_synthetic_client_hello(
            supported_versions=[TLS_1_3_VERSION, TLS_1_2_VERSION],
            supported_groups=[PQ_GROUP_X25519_MLKEM768, 0x001D],
            key_share_groups=[PQ_GROUP_X25519_MLKEM768, 0x001D],
        )
        parsed_pq = _assert_pq_kem_ready(pq_hello, require_pq=True)
        assert PQ_GROUP_X25519_MLKEM768 in parsed_pq["supported_groups"]
        assert PQ_GROUP_X25519_MLKEM768 in parsed_pq["key_share_groups"]
