"""Direct gRPC TLS (>=1.2, 1.3 preferred), Auto-PKI lifecycle, live rotation, and channel credentials."""

from __future__ import annotations

import datetime
import fcntl
import hashlib
import ipaddress
import os
import re
import secrets
import socket
import ssl
import stat
import threading
import time
import warnings
from collections.abc import Callable
from contextlib import suppress
from dataclasses import dataclass
from typing import Any

import grpc
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

from .. import printer
from ..auth_token_store import (
    DEFAULT_GRPC_PORT,
    OPEN_AUTH_METHODS,
    SERVER_AUTH_UNAUTH_MARKERS,
    TokenStore,
    TokenStoreError,
    format_host_port,
    is_strict_loopback_host,
    normalize_endpoint_host,
    split_endpoint_raw,
)
from ..auth_utils import sanitize_log_message
from ..services.exceptions import InvalidConfigurationError

_UTC = datetime.timezone.utc  # noqa: UP017

MAX_EXTRA_SANS = 32
DEFAULT_CERT_CHECK_INTERVAL_SECONDS = 30.0
CA_VALIDITY_DAYS = 3650
LEAF_VALIDITY_DAYS = 365
RENEW_WINDOW = datetime.timedelta(days=30)

_PEM_CERT_BLOCK_RE = re.compile(
    rb"-----BEGIN CERTIFICATE-----.*?-----END CERTIFICATE-----",
    re.DOTALL,
)
_PRIVATE_KEY_PEM_RE = re.compile(rb"-----BEGIN [^-]*PRIVATE KEY-----")
_NO_RETRY_AUTH_METHODS = frozenset(OPEN_AUTH_METHODS) | {
    "/connpy.AuthService/change_password",
}
_CONTROL_CHAR_RE = re.compile(r"[\x00-\x1f\x7f]")
_PLAINTEXT_WARN_LOCK = threading.Lock()
_PLAINTEXT_WARNED_TARGETS: set[str] = set()

try:
    import grpc._channel as _grpc_channel_mod

    _GRPC_INACTIVE_RPC_ERROR = getattr(_grpc_channel_mod, "_InactiveRpcError", None)
    _GRPC_RENDEZVOUS = getattr(_grpc_channel_mod, "_Rendezvous", None)
except Exception:  # noqa: BLE001
    _GRPC_INACTIVE_RPC_ERROR = None
    _GRPC_RENDEZVOUS = None
_SYSTEM_CA_CANDIDATES = (
    "/etc/ssl/certs/ca-certificates.crt",
    "/etc/pki/tls/certs/ca-bundle.crt",
    "/etc/ssl/cert.pem",
)


@dataclass(frozen=True)
class GrpcEndpoint:
    """Validated canonical gRPC endpoint representation."""

    scheme: str
    host: str
    port: int
    raw: str = ""

    @property
    def target(self) -> str:
        """Return host:port target suitable for gRPC channel creation."""
        return format_host_port(self.host, self.port)

    @property
    def normalized_config_value(self) -> str:
        """Return canonical scheme://host:port string for config persistence."""
        return f"{self.scheme}://{self.target}"

    @property
    def is_loopback(self) -> bool:
        """Return True strictly for 127.0.0.1 or ::1."""
        return is_strict_loopback_host(self.host)


def parse_grpc_endpoint(
    raw_endpoint: str,
    *,
    default_port: int = DEFAULT_GRPC_PORT,
    allow_insecure_legacy: bool = False,
) -> GrpcEndpoint:
    """Parse and validate a gRPC endpoint URL or host[:port] specification."""
    raw_scheme, canonical_host, port = split_endpoint_raw(
        raw_endpoint,
        default_port=default_port,
    )
    scheme = "grpcs" if raw_scheme is None else raw_scheme
    if scheme == "grpc" and not (is_strict_loopback_host(canonical_host) or allow_insecure_legacy):
        raise InvalidConfigurationError(
            f"Insecure 'grpc://' endpoint {raw_endpoint!r} is restricted to loopback (127.0.0.1 / ::1). "
            "Use 'grpcs://' (or 'mtls://'), or pass --allow-insecure-legacy during migration."
        )
    return GrpcEndpoint(scheme=scheme, host=canonical_host, port=port, raw=raw_endpoint)


def _extract_tls_dict_and_defaultdir(
    config: Any,
    *,
    server_config: Any = None,
) -> tuple[dict[str, Any], str | None]:
    """Safely extract tls config dict (preferring ServerConfig / State A server.yaml) and defaultdir."""
    from ..server_config import ServerConfig, has_post_migration_evidence

    if server_config is not None and not hasattr(server_config, "assert_called"):
        srv_dir = getattr(server_config, "defaultdir", None)
        eff_dir = (
            os.path.abspath(os.fspath(srv_dir))
            if (srv_dir is not None and not hasattr(srv_dir, "assert_called") and isinstance(srv_dir, (str, os.PathLike)))
            else None
        )
        if getattr(server_config, "state", None) == "C":
            server_config.refresh_if_needed()
        raw_srv_cfg = getattr(server_config, "config", None)
        tls_dict = (
            dict(raw_srv_cfg.get("tls"))
            if isinstance(raw_srv_cfg, dict) and isinstance(raw_srv_cfg.get("tls"), dict)
            else {}
        )
        if (
            not tls_dict
            and getattr(server_config, "state", None) == "B"
            and config is not None
            and not hasattr(config, "assert_called")
        ):
            raw_cfg = getattr(config, "config", None)
            if isinstance(raw_cfg, dict) and isinstance(raw_cfg.get("tls"), dict) and raw_cfg["tls"]:
                return dict(raw_cfg["tls"]), eff_dir
        return tls_dict, eff_dir

    if config is None or hasattr(config, "assert_called"):
        return {}, None
    raw_dir = getattr(config, "defaultdir", None)
    if (
        raw_dir is not None
        and not hasattr(raw_dir, "assert_called")
        and isinstance(raw_dir, (str, os.PathLike))
    ):
        defaultdir = os.path.abspath(os.fspath(raw_dir)) or None
    else:
        defaultdir = None

    if defaultdir and (
        os.path.lexists(os.path.join(defaultdir, "server.yaml"))
        or has_post_migration_evidence(defaultdir)
    ):
        if isinstance(config, ServerConfig):
            srv_cfg = config
        else:
            srv_cfg = ServerConfig(defaultdir, raise_on_error=True)
        raw_srv = getattr(srv_cfg, "config", None)
        tls_dict = (
            dict(raw_srv.get("tls"))
            if isinstance(raw_srv, dict) and isinstance(raw_srv.get("tls"), dict)
            else {}
        )
        return tls_dict, defaultdir

    raw_cfg = getattr(config, "config", None)
    tls_dict = (
        dict(raw_cfg.get("tls"))
        if isinstance(raw_cfg, dict) and isinstance(raw_cfg.get("tls"), dict)
        else {}
    )
    return tls_dict, defaultdir


def parse_extra_sans(raw_env: str | None) -> list[tuple[str, str]]:
    """Parse and strictly validate CONNPY_TLS_EXTRA_SANS into ('DNS'|'IP', canonical_value) tuples."""
    if raw_env is None:
        return []
    if not isinstance(raw_env, str):
        raise InvalidConfigurationError("CONNPY_TLS_EXTRA_SANS must be a string")
    text = raw_env.strip()
    if not text:
        return []

    raw_items = [item.strip() for item in text.split(",")]
    if any(not item for item in raw_items):
        raise InvalidConfigurationError("CONNPY_TLS_EXTRA_SANS contains empty SAN entry")
    if len(raw_items) > MAX_EXTRA_SANS:
        raise InvalidConfigurationError(
            f"CONNPY_TLS_EXTRA_SANS exceeds maximum of {MAX_EXTRA_SANS} entries"
        )

    parsed: list[tuple[str, str]] = []
    seen: set[tuple[str, str]] = set()
    for item in raw_items:
        if any(ch.isspace() for ch in item) or "://" in item:
            raise InvalidConfigurationError(f"Invalid SAN entry in CONNPY_TLS_EXTRA_SANS: {item!r}")

        upper = item.upper()
        if upper.startswith("IP:"):
            val = item[3:]
            canonical = normalize_endpoint_host(val)
            try:
                ip_obj = ipaddress.ip_address(canonical)
            except ValueError:
                raise InvalidConfigurationError(
                    f"Invalid IP SAN in CONNPY_TLS_EXTRA_SANS: {item!r}"
                ) from None
            entry = ("IP", ip_obj.compressed)
        elif upper.startswith("DNS:"):
            val = item[4:]
            if ":" in val:
                raise InvalidConfigurationError(
                    f"Invalid DNS SAN in CONNPY_TLS_EXTRA_SANS: {item!r}"
                )
            canonical = normalize_endpoint_host(val)
            try:
                ipaddress.ip_address(canonical)
            except ValueError:
                entry = ("DNS", canonical)
            else:
                raise InvalidConfigurationError(
                    f"DNS: SAN must not be an IP address in CONNPY_TLS_EXTRA_SANS: {item!r}"
                )
        else:
            canonical = normalize_endpoint_host(item)
            try:
                ip_obj = ipaddress.ip_address(canonical)
            except ValueError:
                entry = ("DNS", canonical)
            else:
                entry = ("IP", ip_obj.compressed)

        if entry not in seen:
            seen.add(entry)
            parsed.append(entry)
    return parsed


def _cert_valid_from(cert: x509.Certificate) -> datetime.datetime:
    dt = getattr(cert, "not_valid_before_utc", None)
    if dt is None:
        with warnings.catch_warnings():
            warnings.simplefilter("ignore")
            dt = cert.not_valid_before
    if dt.tzinfo is None:
        return dt.replace(tzinfo=_UTC)
    return dt.astimezone(_UTC)


def _cert_valid_until(cert: x509.Certificate) -> datetime.datetime:
    dt = getattr(cert, "not_valid_after_utc", None)
    if dt is None:
        with warnings.catch_warnings():
            warnings.simplefilter("ignore")
            dt = cert.not_valid_after
    if dt.tzinfo is None:
        return dt.replace(tzinfo=_UTC)
    return dt.astimezone(_UTC)


def _parse_pem_certificates(pem_bytes: bytes, *, label: str) -> list[x509.Certificate]:
    if not pem_bytes or not pem_bytes.strip():
        raise InvalidConfigurationError(f"Empty PEM certificate file for {label}")
    blocks = _PEM_CERT_BLOCK_RE.findall(pem_bytes)
    if not blocks:
        raise InvalidConfigurationError(f"No PEM CERTIFICATE blocks found in {label}")
    certs: list[x509.Certificate] = []
    for block in blocks:
        try:
            certs.append(x509.load_pem_x509_certificate(block))
        except Exception as exc:
            raise InvalidConfigurationError(f"Invalid X.509 certificate in {label}: {exc}") from exc
    return certs


def _spki_der(pub_key: Any) -> bytes:
    return pub_key.public_bytes(
        serialization.Encoding.DER,
        serialization.PublicFormat.SubjectPublicKeyInfo,
    )


def _read_pem_file_follow_symlinks(
    path: str,
    *,
    label: str,
    is_private_key: bool = False,
) -> bytes:
    """Read an explicit TLS file (allowing kubelet ..data symlinks) and check regular/mode."""
    if not isinstance(path, str) or not path.strip():
        raise InvalidConfigurationError(f"Invalid {label} path")
    try:
        st = os.stat(path)
    except OSError as exc:
        raise InvalidConfigurationError(f"Cannot access {label} at {path}: {exc}") from exc
    if not stat.S_ISREG(st.st_mode):
        raise InvalidConfigurationError(f"{label} at {path} is not a regular file")
    if is_private_key and st.st_uid not in (os.getuid(), 0):
        raise InvalidConfigurationError(
            f"Private key {label} at {path} has unexpected owner UID {st.st_uid}"
        )
    if is_private_key and (st.st_mode & 0o007) != 0:
        raise InvalidConfigurationError(
            f"Private key {label} at {path} has world-accessible permissions (expected mode & 0o007 == 0)"
        )
    try:
        with open(path, "rb") as fp:
            return fp.read()
    except OSError as exc:
        raise InvalidConfigurationError(f"Failed to read {label} at {path}: {exc}") from exc


def _read_regular_nofollow(
    path: str,
    *,
    label: str,
    is_private_key: bool = False,
) -> bytes:
    """Read an Auto-PKI file refusing symlinks and verifying UID ownership."""
    open_flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
    try:
        fd = os.open(path, open_flags)
    except OSError as exc:
        raise InvalidConfigurationError(f"Cannot safely open {label} at {path}: {exc}") from exc

    fd_owned = True
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise InvalidConfigurationError(f"{label} at {path} is not a regular file")
        if st.st_uid != os.getuid():
            raise InvalidConfigurationError(f"{label} at {path} has unexpected owner UID {st.st_uid}")
        if is_private_key and (st.st_mode & 0o007) != 0:
            raise InvalidConfigurationError(
                f"Private key {label} at {path} has world-accessible permissions"
            )
        with os.fdopen(fd, "rb") as fp:
            fd_owned = False
            return fp.read()
    finally:
        if fd_owned:
            with suppress(OSError):
                os.close(fd)


def _validate_cert_and_key_pair(
    cert_pem: bytes,
    key_pem: bytes,
    *,
    cert_label: str,
    key_label: str,
) -> tuple[x509.Certificate, Any]:
    certs = _parse_pem_certificates(cert_pem, label=cert_label)
    try:
        priv_key = serialization.load_pem_private_key(key_pem, password=None)
    except Exception as exc:
        raise InvalidConfigurationError(f"Invalid private key in {key_label}: {exc}") from exc
    if _spki_der(certs[0].public_key()) != _spki_der(priv_key.public_key()):
        raise InvalidConfigurationError(
            f"Certificate public key ({cert_label}) does not match private key ({key_label})"
        )
    return certs[0], priv_key


def _atomic_write_bytes_pki(target_path: str, data: bytes, mode: int) -> None:
    if os.path.islink(target_path):
        raise InvalidConfigurationError(f"Refusing to overwrite symlink in Auto-PKI: {target_path}")
    target_dir = os.path.dirname(os.path.abspath(target_path)) or "."
    tmp_name = f".{os.path.basename(target_path)}.tmp.{os.getpid()}.{secrets.token_hex(8)}"
    tmp_path = os.path.join(target_dir, tmp_name)
    open_flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0)
    fd = os.open(tmp_path, open_flags, mode)
    try:
        try:
            os.fchmod(fd, mode)
        except OSError:
            os.close(fd)
            raise
        with os.fdopen(fd, "wb") as fp:
            fp.write(data)
            fp.flush()
            os.fsync(fp.fileno())
        os.replace(tmp_path, target_path)
    except BaseException:
        with suppress(OSError):
            os.unlink(tmp_path)
        raise


def _fsync_dir_nonfatal(dir_path: str) -> None:
    try:
        dir_fd = os.open(dir_path, os.O_RDONLY)
    except OSError:
        return
    try:
        os.fsync(dir_fd)
    except OSError:
        return
    finally:
        with suppress(OSError):
            os.close(dir_fd)


def _expected_auto_pki_sans() -> list[tuple[str, str]]:
    base: list[tuple[str, str]] = [
        ("DNS", "connpy-backend-svc"),
        ("DNS", "connpy-backend-svc.default.svc.cluster.local"),
        ("DNS", "localhost"),
        ("IP", "127.0.0.1"),
        ("IP", "::1"),
    ]
    seen = set(base)

    with suppress(Exception):
        raw_hostname = socket.gethostname()
        if raw_hostname:
            norm_host = normalize_endpoint_host(raw_hostname)
            try:
                ipaddress.ip_address(norm_host)
            except ValueError:
                entry = ("DNS", norm_host)
                if entry not in seen:
                    seen.add(entry)
                    base.append(entry)

    extra = parse_extra_sans(os.environ.get("CONNPY_TLS_EXTRA_SANS"))
    for entry in extra:
        if entry not in seen:
            seen.add(entry)
            base.append(entry)
    return base


def _san_tuples_to_general_names(sans: list[tuple[str, str]]) -> list[x509.GeneralName]:
    names: list[x509.GeneralName] = []
    for kind, value in sans:
        if kind == "IP":
            names.append(x509.IPAddress(ipaddress.ip_address(value)))
        else:
            names.append(x509.DNSName(value))
    return names


def _extract_san_set(cert: x509.Certificate) -> set[tuple[str, str]]:
    try:
        ext = cert.extensions.get_extension_for_class(x509.SubjectAlternativeName)
    except x509.ExtensionNotFound:
        return set()
    out: set[tuple[str, str]] = set()
    for name in ext.value:
        if isinstance(name, x509.DNSName):
            out.add(("DNS", name.value.lower().rstrip(".")))
        elif isinstance(name, x509.IPAddress):
            out.add(("IP", name.value.compressed))
    return out


def _build_ca_cert(now: datetime.datetime) -> tuple[ec.EllipticCurvePrivateKey, x509.Certificate]:
    ca_key = ec.generate_private_key(ec.SECP256R1())
    subject = x509.Name(
        [
            x509.NameAttribute(NameOID.ORGANIZATION_NAME, "connpy"),
            x509.NameAttribute(NameOID.COMMON_NAME, "connpy Auto-PKI Root CA"),
        ]
    )
    not_before = now - datetime.timedelta(minutes=5)
    not_after = now + datetime.timedelta(days=CA_VALIDITY_DAYS)
    builder = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(subject)
        .public_key(ca_key.public_key())
        .serial_number(x509.random_serial_number())
        .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
        .add_extension(
            x509.KeyUsage(
                digital_signature=True,
                content_commitment=False,
                key_encipherment=False,
                data_encipherment=False,
                key_agreement=False,
                key_cert_sign=True,
                crl_sign=True,
                encipher_only=False,
                decipher_only=False,
            ),
            critical=True,
        )
        .add_extension(
            x509.SubjectKeyIdentifier.from_public_key(ca_key.public_key()),
            critical=False,
        )
    )
    with warnings.catch_warnings():
        warnings.simplefilter("ignore", DeprecationWarning)
        builder = builder.not_valid_before(not_before).not_valid_after(not_after)
    ca_crt = builder.sign(private_key=ca_key, algorithm=hashes.SHA256())
    return ca_key, ca_crt


def _build_server_cert(
    ca_key: Any,
    ca_crt: x509.Certificate,
    sans: list[tuple[str, str]],
    now: datetime.datetime,
) -> tuple[ec.EllipticCurvePrivateKey, x509.Certificate]:
    srv_key = ec.generate_private_key(ec.SECP256R1())
    subject = x509.Name(
        [
            x509.NameAttribute(NameOID.ORGANIZATION_NAME, "connpy"),
            x509.NameAttribute(NameOID.COMMON_NAME, "connpy-backend-svc"),
        ]
    )
    not_before = now - datetime.timedelta(minutes=5)
    not_after = now + datetime.timedelta(days=LEAF_VALIDITY_DAYS)
    builder = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(ca_crt.subject)
        .public_key(srv_key.public_key())
        .serial_number(x509.random_serial_number())
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .add_extension(
            x509.KeyUsage(
                digital_signature=True,
                content_commitment=False,
                key_encipherment=True,
                data_encipherment=False,
                key_agreement=False,
                key_cert_sign=False,
                crl_sign=False,
                encipher_only=False,
                decipher_only=False,
            ),
            critical=True,
        )
        .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]), critical=False)
        .add_extension(
            x509.SubjectAlternativeName(_san_tuples_to_general_names(sans)),
            critical=False,
        )
        .add_extension(
            x509.SubjectKeyIdentifier.from_public_key(srv_key.public_key()),
            critical=False,
        )
        .add_extension(
            x509.AuthorityKeyIdentifier.from_issuer_public_key(ca_crt.public_key()),
            critical=False,
        )
    )
    with warnings.catch_warnings():
        warnings.simplefilter("ignore", DeprecationWarning)
        builder = builder.not_valid_before(not_before).not_valid_after(not_after)
    srv_crt = builder.sign(private_key=ca_key, algorithm=hashes.SHA256())
    return srv_key, srv_crt


def _verify_cert_signed_by_ca(leaf_cert: x509.Certificate, ca_cert: x509.Certificate) -> bool:
    if leaf_cert.issuer != ca_cert.subject:
        return False
    ca_pub = ca_cert.public_key()
    sig_alg = leaf_cert.signature_hash_algorithm
    if sig_alg is None:
        return False
    try:
        if isinstance(ca_pub, ec.EllipticCurvePublicKey):
            ca_pub.verify(leaf_cert.signature, leaf_cert.tbs_certificate_bytes, ec.ECDSA(sig_alg))
        else:
            from cryptography.hazmat.primitives.asymmetric import padding, rsa

            if isinstance(ca_pub, rsa.RSAPublicKey):
                ca_pub.verify(
                    leaf_cert.signature,
                    leaf_cert.tbs_certificate_bytes,
                    padding.PKCS1v15(),
                    sig_alg,
                )
            else:
                return False
        return True
    except Exception:  # noqa: BLE001
        return False


def ensure_local_server_pki(
    certs_dir: str,
    *,
    now_fn: Callable[[], datetime.datetime] | None = None,
    nonblocking_lock: bool = False,
) -> tuple[bytes, bytes, bytes]:
    """Ensure Auto-PKI CA + leaf server certs exist, are valid (>30d), and return PEM bytes."""
    clock = now_fn or (lambda: datetime.datetime.now(_UTC))
    abs_certs_dir = os.path.abspath(certs_dir)
    if os.path.lexists(abs_certs_dir):
        d_st = os.lstat(abs_certs_dir)
        if (
            stat.S_ISLNK(d_st.st_mode)
            or not stat.S_ISDIR(d_st.st_mode)
            or d_st.st_uid != os.getuid()
        ):
            raise InvalidConfigurationError(f"Unsafe Auto-PKI certs directory: {abs_certs_dir}")
    else:
        os.makedirs(abs_certs_dir, mode=0o700, exist_ok=True)
        os.chmod(abs_certs_dir, 0o700)

    lock_path = os.path.join(abs_certs_dir, ".pki.lock")
    lock_flags = os.O_WRONLY | os.O_CREAT | getattr(os, "O_NOFOLLOW", 0)
    lock_fd = os.open(lock_path, lock_flags, 0o600)
    try:
        l_st = os.fstat(lock_fd)
        if not stat.S_ISREG(l_st.st_mode) or l_st.st_uid != os.getuid():
            raise InvalidConfigurationError(f"Unsafe Auto-PKI lock file: {lock_path}")
        lock_mode = fcntl.LOCK_EX | (fcntl.LOCK_NB if nonblocking_lock else 0)
        fcntl.flock(lock_fd, lock_mode)
    except BaseException:
        with suppress(OSError):
            os.close(lock_fd)
        raise

    try:
        now = clock()
        if now.tzinfo is None:
            now = now.replace(tzinfo=_UTC)
        else:
            now = now.astimezone(_UTC)
        renew_cutoff = now + RENEW_WINDOW

        expected_sans = _expected_auto_pki_sans()
        expected_san_set = set(expected_sans)

        ca_key_path = os.path.join(abs_certs_dir, "ca.key")
        ca_crt_path = os.path.join(abs_certs_dir, "ca.crt")
        srv_key_path = os.path.join(abs_certs_dir, "server.key")
        srv_crt_path = os.path.join(abs_certs_dir, "server.crt")

        had_prior_ca = any(os.path.lexists(p) for p in (ca_key_path, ca_crt_path))
        ca_key_obj = None
        ca_crt_obj = None
        if os.path.lexists(ca_key_path) and os.path.lexists(ca_crt_path):
            try:
                ca_key_pem = _read_regular_nofollow(ca_key_path, label="ca.key", is_private_key=True)
                ca_crt_pem = _read_regular_nofollow(ca_crt_path, label="ca.crt", is_private_key=False)
                ca_crt_obj, ca_key_obj = _validate_cert_and_key_pair(
                    ca_crt_pem,
                    ca_key_pem,
                    cert_label="ca.crt",
                    key_label="ca.key",
                )
                bc_ext = ca_crt_obj.extensions.get_extension_for_class(x509.BasicConstraints)
                if not bc_ext.value.ca:
                    raise InvalidConfigurationError("ca.crt lacks CA=true BasicConstraints")
                if not (
                    _cert_valid_from(ca_crt_obj) <= now
                    and _cert_valid_until(ca_crt_obj) > renew_cutoff
                ):
                    ca_key_obj = None
                    ca_crt_obj = None
            except Exception:  # noqa: BLE001
                ca_key_obj = None
                ca_crt_obj = None

        if ca_key_obj is None or ca_crt_obj is None:
            # Tier 2: generate new CA + leaf server cert
            ca_key_obj, ca_crt_obj = _build_ca_cert(now)
            srv_key_obj, srv_crt_obj = _build_server_cert(ca_key_obj, ca_crt_obj, expected_sans, now)

            ca_key_bytes = ca_key_obj.private_bytes(
                serialization.Encoding.PEM,
                serialization.PrivateFormat.PKCS8,
                serialization.NoEncryption(),
            )
            ca_crt_bytes = ca_crt_obj.public_bytes(serialization.Encoding.PEM)
            srv_key_bytes = srv_key_obj.private_bytes(
                serialization.Encoding.PEM,
                serialization.PrivateFormat.PKCS8,
                serialization.NoEncryption(),
            )
            srv_crt_bytes = srv_crt_obj.public_bytes(serialization.Encoding.PEM)

            _atomic_write_bytes_pki(ca_key_path, ca_key_bytes, 0o600)
            _atomic_write_bytes_pki(ca_crt_path, ca_crt_bytes, 0o644)
            _atomic_write_bytes_pki(srv_key_path, srv_key_bytes, 0o600)
            _atomic_write_bytes_pki(srv_crt_path, srv_crt_bytes, 0o644)
            _fsync_dir_nonfatal(abs_certs_dir)

            ca_sha256 = hashlib.sha256(
                ca_crt_obj.public_bytes(serialization.Encoding.DER)
            ).hexdigest()
            if had_prior_ca:
                printer.warning(
                    f"Auto-PKI regenerated Root CA at {ca_crt_path} (SHA-256: {ca_sha256}). "
                    "Remote clients pinning the old CA must trust the new ca.crt."
                )
            else:
                printer.info(
                    f"Auto-PKI initialized Root CA at {ca_crt_path} (SHA-256: {ca_sha256}). "
                    "Copy ca.crt to remote clients and set CONNPY_TLS_CA_CERT or tls.ca_cert."
                )
        else:
            # Tier 1: verify leaf server.key + server.crt against valid CA
            leaf_valid = False
            if os.path.lexists(srv_key_path) and os.path.lexists(srv_crt_path):
                try:
                    srv_key_pem = _read_regular_nofollow(
                        srv_key_path, label="server.key", is_private_key=True
                    )
                    srv_crt_pem = _read_regular_nofollow(
                        srv_crt_path, label="server.crt", is_private_key=False
                    )
                    srv_crt_obj, _ = _validate_cert_and_key_pair(
                        srv_crt_pem,
                        srv_key_pem,
                        cert_label="server.crt",
                        key_label="server.key",
                    )
                    if (
                        _verify_cert_signed_by_ca(srv_crt_obj, ca_crt_obj)
                        and _cert_valid_from(srv_crt_obj) <= now
                        and _cert_valid_until(srv_crt_obj) > renew_cutoff
                        and _extract_san_set(srv_crt_obj) == expected_san_set
                    ):
                        leaf_valid = True
                except Exception:  # noqa: BLE001
                    leaf_valid = False

            if not leaf_valid:
                srv_key_obj, srv_crt_obj = _build_server_cert(
                    ca_key_obj, ca_crt_obj, expected_sans, now
                )
                srv_key_bytes = srv_key_obj.private_bytes(
                    serialization.Encoding.PEM,
                    serialization.PrivateFormat.PKCS8,
                    serialization.NoEncryption(),
                )
                srv_crt_bytes = srv_crt_obj.public_bytes(serialization.Encoding.PEM)
                _atomic_write_bytes_pki(srv_key_path, srv_key_bytes, 0o600)
                _atomic_write_bytes_pki(srv_crt_path, srv_crt_bytes, 0o644)
                _fsync_dir_nonfatal(abs_certs_dir)

        final_srv_key = _read_regular_nofollow(srv_key_path, label="server.key", is_private_key=True)
        final_srv_crt = _read_regular_nofollow(srv_crt_path, label="server.crt", is_private_key=False)
        final_ca_crt = _read_regular_nofollow(ca_crt_path, label="ca.crt", is_private_key=False)
        return final_srv_key, final_srv_crt, final_ca_crt
    finally:
        with suppress(OSError):
            fcntl.flock(lock_fd, fcntl.LOCK_UN)
        with suppress(OSError):
            os.close(lock_fd)


def _stat_tuple_follow(path: str | None) -> tuple[int, int, int] | None:
    if not path:
        return None
    st = os.stat(path)
    return int(st.st_ino), int(st.st_mtime_ns), int(st.st_size)


def build_server_credentials(
    config: Any,
    *,
    server_config: Any = None,
    check_interval_sec: float = DEFAULT_CERT_CHECK_INTERVAL_SECONDS,
    clock: Callable[[], datetime.datetime] | None = None,
    mono_clock: Callable[[], float] | None = None,
) -> grpc.ServerCredentials:
    """Build dynamic live-reloading TLS ServerCredentials (explicit PEMs or Auto-PKI)."""
    tls_dict, defaultdir = _extract_tls_dict_and_defaultdir(config, server_config=server_config)
    now_fn = clock or (lambda: datetime.datetime.now(_UTC))
    mono_fn = mono_clock or time.monotonic

    cert_path = (os.environ.get("CONNPY_TLS_CERT") or "").strip() or tls_dict.get("cert")
    key_path = (os.environ.get("CONNPY_TLS_KEY") or "").strip() or tls_dict.get("key")
    client_ca_path = (
        os.environ.get("CONNPY_TLS_CLIENT_CA_CERT") or ""
    ).strip() or tls_dict.get("client_ca_cert")

    raw_env_req = os.environ.get("CONNPY_TLS_REQUIRE_CLIENT_CERT")
    if isinstance(raw_env_req, str) and raw_env_req.strip():
        env_req_client = raw_env_req.strip().lower()
        if env_req_client in ("1", "true", "yes"):
            require_client_cert = True
        elif env_req_client in ("0", "false", "no"):
            require_client_cert = False
        else:
            raise InvalidConfigurationError(
                f"Invalid boolean value for CONNPY_TLS_REQUIRE_CLIENT_CERT: {raw_env_req!r}"
            )
    elif "require_client_cert" in tls_dict:
        raw_cfg_req = tls_dict.get("require_client_cert")
        if not isinstance(raw_cfg_req, bool):
            raise InvalidConfigurationError("tls.require_client_cert must be a boolean")
        require_client_cert = raw_cfg_req
    else:
        require_client_cert = bool(client_ca_path)

    if require_client_cert and not client_ca_path:
        raise InvalidConfigurationError(
            "require_client_cert is enabled, but no client_ca_cert / CONNPY_TLS_CLIENT_CA_CERT is configured"
        )

    if bool(cert_path) ^ bool(key_path):
        raise InvalidConfigurationError(
            "Both tls.cert (CONNPY_TLS_CERT) and tls.key (CONNPY_TLS_KEY) must be configured together"
        )

    client_ca_pem: bytes | None = None
    if client_ca_path:
        client_ca_pem = _read_pem_file_follow_symlinks(
            str(client_ca_path),
            label="client_ca_cert",
            is_private_key=False,
        )
        _parse_pem_certificates(client_ca_pem, label="client_ca_cert")

    explicit_mode = bool(cert_path and key_path)
    certs_dir: str | None = None

    if explicit_mode:
        cert_path_str = str(cert_path)
        key_path_str = str(key_path)
        client_ca_str = str(client_ca_path) if client_ca_path else None
        init_key_pem = _read_pem_file_follow_symlinks(
            key_path_str, label="tls.key", is_private_key=True
        )
        init_cert_pem = _read_pem_file_follow_symlinks(
            cert_path_str, label="tls.cert", is_private_key=False
        )
        _validate_cert_and_key_pair(
            init_cert_pem,
            init_key_pem,
            cert_label="tls.cert",
            key_label="tls.key",
        )
        last_stats = (
            _stat_tuple_follow(key_path_str),
            _stat_tuple_follow(cert_path_str),
            _stat_tuple_follow(client_ca_str),
        )
    else:
        if not defaultdir:
            raise InvalidConfigurationError(
                "Auto-PKI requires a valid config.defaultdir when CONNPY_TLS_CERT/CONNPY_TLS_KEY are not set"
            )
        certs_dir = os.path.join(defaultdir, "certs")
        init_key_pem, init_cert_pem, _ = ensure_local_server_pki(
            certs_dir,
            now_fn=now_fn,
            nonblocking_lock=False,
        )
        last_stats = None

    def _bundle_digest(k_pem: bytes, c_pem: bytes, ca_pem: bytes | None) -> str:
        h = hashlib.sha256()
        h.update(k_pem)
        h.update(b"\x00")
        h.update(c_pem)
        h.update(b"\x00")
        if ca_pem:
            h.update(ca_pem)
        return h.hexdigest()

    active_digest = _bundle_digest(init_key_pem, init_cert_pem, client_ca_pem)
    initial_cfg = grpc.ssl_server_certificate_configuration(
        [(init_key_pem, init_cert_pem)],
        root_certificates=client_ca_pem,
    )

    fetch_lock = threading.Lock()
    last_check_mono = mono_fn()

    def cert_config_fetcher() -> grpc.ServerCertificateConfiguration | None:
        nonlocal last_check_mono, active_digest, last_stats
        try:
            if not fetch_lock.acquire(blocking=False):
                return None
            try:
                mono_now = mono_fn()
                if (mono_now - last_check_mono) < check_interval_sec:
                    return None
                last_check_mono = mono_now

                new_ca_pem = client_ca_pem
                if explicit_mode:
                    assert cert_path is not None and key_path is not None
                    c_str = str(cert_path)
                    k_str = str(key_path)
                    ca_str = str(client_ca_path) if client_ca_path else None
                    cur_stats = (
                        _stat_tuple_follow(k_str),
                        _stat_tuple_follow(c_str),
                        _stat_tuple_follow(ca_str),
                    )
                    if cur_stats == last_stats:
                        return None
                    new_key_pem = _read_pem_file_follow_symlinks(
                        k_str, label="tls.key", is_private_key=True
                    )
                    new_cert_pem = _read_pem_file_follow_symlinks(
                        c_str, label="tls.cert", is_private_key=False
                    )
                    _validate_cert_and_key_pair(
                        new_cert_pem,
                        new_key_pem,
                        cert_label="tls.cert",
                        key_label="tls.key",
                    )
                    if ca_str:
                        new_ca_pem = _read_pem_file_follow_symlinks(
                            ca_str, label="client_ca_cert", is_private_key=False
                        )
                        _parse_pem_certificates(new_ca_pem, label="client_ca_cert")
                    last_stats = cur_stats
                else:
                    assert certs_dir is not None
                    new_key_pem, new_cert_pem, _ = ensure_local_server_pki(
                        certs_dir,
                        now_fn=now_fn,
                        nonblocking_lock=True,
                    )

                new_digest = _bundle_digest(new_key_pem, new_cert_pem, new_ca_pem)
                if new_digest == active_digest:
                    return None

                new_cfg = grpc.ssl_server_certificate_configuration(
                    [(new_key_pem, new_cert_pem)],
                    root_certificates=new_ca_pem,
                )
                active_digest = new_digest
                return new_cfg
            finally:
                fetch_lock.release()
        except BaseException as exc:  # noqa: BLE001
            printer.warning(
                f"Live TLS certificate check skipped; keeping active certificate: {sanitize_log_message(str(exc))}"
            )
            return None

    return grpc.dynamic_ssl_server_credentials(
        initial_cfg,
        cert_config_fetcher,
        require_client_authentication=require_client_cert,
    )


def _load_system_ca_bytes() -> bytes:
    chunks: list[bytes] = []
    with suppress(Exception):
        import certifi

        certifi_path = certifi.where()
        if certifi_path and os.path.isfile(certifi_path):
            with open(certifi_path, "rb") as fp:
                chunks.append(fp.read())

    for path in _SYSTEM_CA_CANDIDATES:
        if os.path.isfile(path):
            try:
                with open(path, "rb") as fp:
                    chunks.append(fp.read())
                break
            except OSError:
                continue
    return b"\n".join(chunks)


def _host_matches_auto_pki_sans(canonical_host: str, ca_crt_bytes: bytes, certs_dir: str) -> bool:
    local_sans = {"127.0.0.1", "::1", "localhost", "connpy-backend-svc", "connpy-backend-svc.default.svc.cluster.local"}
    with suppress(Exception):
        hn = socket.gethostname()
        if hn:
            local_sans.add(normalize_endpoint_host(hn))
    with suppress(Exception):
        for _, san_val in parse_extra_sans(os.environ.get("CONNPY_TLS_EXTRA_SANS")):
            local_sans.add(san_val)

    srv_crt_path = os.path.join(certs_dir, "server.crt")
    if os.path.lexists(srv_crt_path):
        with suppress(Exception):
            srv_bytes = _read_regular_nofollow(srv_crt_path, label="server.crt", is_private_key=False)
            srv_certs = _parse_pem_certificates(srv_bytes, label="server.crt")
            san_values = {val for _, val in _extract_san_set(srv_certs[0])}
            return canonical_host in (san_values | local_sans)

    return canonical_host in local_sans


def validate_client_ca_cert_file(ca_path: str) -> dict[str, Any]:
    """Read and validate a client CA certificate PEM file (rejecting private keys and invalid PEMs)."""
    if not isinstance(ca_path, str) or not ca_path.strip():
        raise InvalidConfigurationError("Invalid ca_cert path")
    abs_path = os.path.abspath(os.path.expanduser(ca_path.strip()))
    pem_bytes = _read_pem_file_follow_symlinks(
        abs_path,
        label="ca_cert",
        is_private_key=False,
    )
    if _PRIVATE_KEY_PEM_RE.search(pem_bytes):
        raise InvalidConfigurationError(
            "Refusing private key PEM as tls.ca_cert; pass the public CA certificate PEM."
        )
    certs = _parse_pem_certificates(pem_bytes, label="ca_cert")
    now = datetime.datetime.now(_UTC)
    is_time_valid = any(
        _cert_valid_from(cert) <= now <= _cert_valid_until(cert) for cert in certs
    )
    is_expired = all(_cert_valid_until(cert) < now for cert in certs)
    is_not_yet_valid = (not is_time_valid) and all(_cert_valid_from(cert) > now for cert in certs)
    best_until = max(_cert_valid_until(cert) for cert in certs)
    days_remaining = (best_until - now).total_seconds() / 86400.0
    has_ca_bc = False
    for cert in certs:
        try:
            bc = cert.extensions.get_extension_for_class(x509.BasicConstraints)
            if bc.value.ca:
                has_ca_bc = True
                break
        except x509.ExtensionNotFound:
            continue
    sha256_hex = hashlib.sha256(certs[0].public_bytes(serialization.Encoding.DER)).hexdigest()
    subject_str = sanitize_log_message(certs[0].subject.rfc4514_string())
    return {
        "path": abs_path,
        "pem_bytes": pem_bytes,
        "cert_count": len(certs),
        "is_time_valid": is_time_valid,
        "is_expired": is_expired,
        "is_not_yet_valid": is_not_yet_valid,
        "days_remaining": days_remaining,
        "has_ca_basic_constraints": has_ca_bc,
        "sha256": sha256_hex,
        "subject": subject_str,
    }


def _resolve_client_ca_bundle(
    endpoint: GrpcEndpoint,
    config: Any,
    *,
    ca_cert_override: str | None = None,
) -> bytes | None:
    tls_dict, defaultdir = _extract_tls_dict_and_defaultdir(config)
    if ca_cert_override is not None:
        ov = str(ca_cert_override).strip()
        if ov.lower() not in ("none", "clear", ""):
            return validate_client_ca_cert_file(ov)["pem_bytes"]
    else:
        explicit_ca = os.environ.get("CONNPY_TLS_CA_CERT") or tls_dict.get("ca_cert")
        if explicit_ca:
            return validate_client_ca_cert_file(str(explicit_ca))["pem_bytes"]

    if defaultdir:
        certs_dir = os.path.join(defaultdir, "certs")
        auto_ca = os.path.join(certs_dir, "ca.crt")
        if os.path.lexists(auto_ca):
            try:
                auto_ca_bytes = _read_regular_nofollow(auto_ca, label="ca.crt", is_private_key=False)
                _parse_pem_certificates(auto_ca_bytes, label="ca.crt")
                if _host_matches_auto_pki_sans(endpoint.host, auto_ca_bytes, certs_dir):
                    sys_ca = _load_system_ca_bytes()
                    if sys_ca:
                        return auto_ca_bytes.rstrip() + b"\n" + sys_ca
                    return auto_ca_bytes
            except Exception:  # noqa: BLE001
                return None

    return None


def probe_tls_handshake(
    endpoint: GrpcEndpoint,
    *,
    config: Any = None,
    ca_cert_override: str | None = None,
    timeout: float = 5.0,
) -> dict[str, Any]:
    """Perform a live TLS handshake probe (or TCP reachability for grpc://) and inspect peer cert metadata."""
    if endpoint.scheme == "grpc":
        try:
            with socket.create_connection((endpoint.host, endpoint.port), timeout=timeout):
                pass
        except OSError as exc:
            raise InvalidConfigurationError(format_tls_error_hint(str(exc), endpoint)) from None
        return {
            "tls_enabled": False,
            "scheme": endpoint.scheme,
            "host": endpoint.host,
            "port": endpoint.port,
            "tls_version": "plaintext",
            "server_cn": None,
            "server_sans": [],
            "cert_not_after": None,
            "cert_days_remaining": None,
            "ca_source": None,
        }

    tls_dict, _ = _extract_tls_dict_and_defaultdir(config)
    ca_bundle = _resolve_client_ca_bundle(endpoint, config, ca_cert_override=ca_cert_override)
    if ca_cert_override is not None:
        ov = str(ca_cert_override).strip()
        if ov.lower() not in ("none", "clear", ""):
            ca_source = "--ca-cert"
        elif ca_bundle is not None:
            ca_source = "auto-pki"
        else:
            ca_source = "system"
    elif (os.environ.get("CONNPY_TLS_CA_CERT") or "").strip():
        ca_source = "CONNPY_TLS_CA_CERT"
    elif tls_dict.get("ca_cert"):
        ca_source = "tls.ca_cert"
    elif ca_bundle is not None:
        ca_source = "auto-pki"
    else:
        ca_source = "system"

    client_cert_path = (os.environ.get("CONNPY_TLS_CLIENT_CERT") or "").strip() or tls_dict.get("client_cert")
    client_key_path = (os.environ.get("CONNPY_TLS_CLIENT_KEY") or "").strip() or tls_dict.get("client_key")
    if endpoint.scheme == "mtls" and (not client_cert_path or not client_key_path):
        raise InvalidConfigurationError(
            "mTLS endpoint requires both tls.client_cert (CONNPY_TLS_CLIENT_CERT) "
            "and tls.client_key (CONNPY_TLS_CLIENT_KEY)"
        )
    if bool(client_cert_path) ^ bool(client_key_path):
        raise InvalidConfigurationError(
            "Both tls.client_cert and tls.client_key must be configured together"
        )

    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    ctx.check_hostname = True
    ctx.verify_mode = ssl.CERT_REQUIRED
    if ca_bundle is not None:
        try:
            ctx.load_verify_locations(cadata=ca_bundle.decode("utf-8"))
        except (ssl.SSLError, UnicodeDecodeError, ValueError) as exc:
            raise InvalidConfigurationError(f"Invalid CA bundle for TLS probe: {exc}") from None
    else:
        ctx.load_default_certs()

    if client_cert_path and client_key_path:
        client_key_pem = _read_pem_file_follow_symlinks(
            str(client_key_path), label="tls.client_key", is_private_key=True
        )
        client_cert_pem = _read_pem_file_follow_symlinks(
            str(client_cert_path), label="tls.client_cert", is_private_key=False
        )
        _validate_cert_and_key_pair(
            client_cert_pem,
            client_key_pem,
            cert_label="tls.client_cert",
            key_label="tls.client_key",
        )
        ctx.load_cert_chain(certfile=str(client_cert_path), keyfile=str(client_key_path))

    raw_sname = (os.environ.get("CONNPY_TLS_SERVER_NAME") or "").strip() or tls_dict.get("server_name")
    if isinstance(raw_sname, str) and raw_sname.strip():
        if _CONTROL_CHAR_RE.search(raw_sname):
            raise InvalidConfigurationError("Invalid control characters in server_name")
        server_hostname = raw_sname.strip()
    else:
        server_hostname = endpoint.host

    try:
        with socket.create_connection((endpoint.host, endpoint.port), timeout=timeout) as raw_sock:
            raw_sock.settimeout(timeout)
            with ctx.wrap_socket(raw_sock, server_hostname=server_hostname) as ssock:
                tls_version = ssock.version() or "TLS"
                der_cert = ssock.getpeercert(binary_form=True)
    except (ssl.SSLError, OSError) as exc:
        raise InvalidConfigurationError(format_tls_error_hint(str(exc), endpoint)) from None

    server_cn: str | None = None
    server_sans: list[str] = []
    cert_not_after: str | None = None
    cert_days_remaining: float | None = None
    if der_cert:
        cert = x509.load_der_x509_certificate(der_cert)
        cn_attrs = cert.subject.get_attributes_for_oid(NameOID.COMMON_NAME)
        if cn_attrs:
            server_cn = sanitize_log_message(str(cn_attrs[0].value))
        server_sans = sorted(
            f"{kind}:{sanitize_log_message(val)}" for kind, val in _extract_san_set(cert)
        )
        not_after_dt = _cert_valid_until(cert)
        cert_not_after = not_after_dt.strftime("%Y-%m-%d %H:%M:%S UTC")
        cert_days_remaining = (not_after_dt - datetime.datetime.now(_UTC)).total_seconds() / 86400.0

    return {
        "tls_enabled": True,
        "scheme": endpoint.scheme,
        "host": endpoint.host,
        "port": endpoint.port,
        "tls_version": tls_version,
        "server_cn": server_cn,
        "server_sans": server_sans,
        "cert_not_after": cert_not_after,
        "cert_days_remaining": cert_days_remaining,
        "ca_source": ca_source,
    }


class _BearerMetadataPlugin(grpc.AuthMetadataPlugin):
    """Fail-safe per-channel bearer AuthMetadataPlugin."""

    def __init__(self, token_provider: Callable[[], str | None] | None) -> None:
        self.token_provider = token_provider

    def __call__(self, context: Any, callback: Any) -> None:
        if self.token_provider is None:
            callback((), None)
            return
        try:
            token = self.token_provider()
        except BaseException as exc:  # noqa: BLE001
            callback(None, exc)
            return
        if isinstance(token, str) and token.strip():
            callback((("authorization", f"Bearer {token.strip()}"),), None)
        else:
            callback((), None)


class _FixedTokenMetadataPlugin(grpc.AuthMetadataPlugin):
    """Immutable per-attempt bearer AuthMetadataPlugin bound to a single RPC call."""

    def __init__(self, token_snapshot: str | None) -> None:
        clean = token_snapshot.strip() if isinstance(token_snapshot, str) else ""
        self._metadata: tuple[tuple[str, str], ...] = (
            (("authorization", f"Bearer {clean}"),) if clean else ()
        )

    def __call__(self, context: Any, callback: Any) -> None:
        callback(self._metadata, None)


class _InterceptorCallDetails(grpc.ClientCallDetails):
    def __init__(
        self,
        method: Any,
        timeout: Any,
        metadata: Any,
        credentials: Any,
        wait_for_ready: Any,
        compression: Any = None,
    ) -> None:
        self.method = method
        self.timeout = timeout
        self.metadata = metadata
        self.credentials = credentials
        self.wait_for_ready = wait_for_ready
        self.compression = compression


def _is_async_future(out: Any) -> bool:
    """Distinguish streaming/.future() rendezvous handles from blocking _InactiveRpcError."""
    if _GRPC_INACTIVE_RPC_ERROR is not None and isinstance(out, _GRPC_INACTIVE_RPC_ERROR):
        return False
    if isinstance(out, grpc.Future) and not isinstance(out, grpc.RpcError):
        return True
    if _GRPC_RENDEZVOUS is not None and isinstance(out, _GRPC_RENDEZVOUS):
        return True
    if type(out).__name__ in ("_MultiThreadedRendezvous", "_SingleThreadedRendezvous"):
        return True
    if hasattr(out, "done"):
        with suppress(Exception):
            return not bool(out.done())
    return False


class _StreamInvalidatingCallProxy(grpc.Call, grpc.Future):
    """Delegating stream Call/Future proxy that invalidates TokenStore synchronously on UNAUTHENTICATED."""

    def __init__(
        self,
        inner: Any,
        on_unauthenticated: Callable[[], None],
    ) -> None:
        self._inner = inner
        self._on_unauthenticated = on_unauthenticated

    def _check_rpc_error(self, exc: grpc.RpcError) -> None:
        with suppress(Exception):
            if exc.code() == grpc.StatusCode.UNAUTHENTICATED:
                self._on_unauthenticated()

    def __iter__(self):
        return self

    def __next__(self):
        try:
            return next(self._inner)
        except grpc.RpcError as exc:
            self._check_rpc_error(exc)
            raise

    def next(self):
        return self.__next__()

    def initial_metadata(self):
        return self._inner.initial_metadata()

    def trailing_metadata(self):
        return self._inner.trailing_metadata()

    def code(self):
        return self._inner.code()

    def details(self):
        return self._inner.details()

    def is_active(self):
        return self._inner.is_active()

    def time_remaining(self):
        return self._inner.time_remaining()

    def cancel(self):
        return self._inner.cancel()

    def add_callback(self, callback):
        return self._inner.add_callback(callback)

    def cancelled(self):
        return self._inner.cancelled()

    def running(self):
        return self._inner.running()

    def done(self):
        return self._inner.done()

    def result(self, timeout=None):
        try:
            return self._inner.result(timeout=timeout)
        except grpc.RpcError as exc:
            self._check_rpc_error(exc)
            raise

    def exception(self, timeout=None):
        return self._inner.exception(timeout=timeout)

    def traceback(self, timeout=None):
        return self._inner.traceback(timeout=timeout)

    def add_done_callback(self, fn):
        return self._inner.add_done_callback(fn)

    def __getattr__(self, name: str) -> Any:
        return getattr(self._inner, name)


class _UnauthCacheInvalidationInterceptor(
    grpc.UnaryUnaryClientInterceptor,
    grpc.UnaryStreamClientInterceptor,
    grpc.StreamUnaryClientInterceptor,
    grpc.StreamStreamClientInterceptor,
):
    """Thread-, future-, and 4-cardinality-stream-safe bearer + UNAUTHENTICATED cache invalidation interceptor."""

    def __init__(
        self,
        *,
        token_store: TokenStore | None,
        remote_host: str,
        token_provider: Callable[[], str | None],
        use_call_credentials: bool,
    ) -> None:
        self.token_store = token_store
        self.remote_host = remote_host
        self.token_provider = token_provider
        self.use_call_credentials = use_call_credentials

    def _invalidate(self) -> None:
        if self.token_store is not None:
            self.token_store.invalidate(self.remote_host)

    @staticmethod
    def _method_str(method: Any) -> str:
        if isinstance(method, bytes):
            return method.decode("utf-8", errors="ignore")
        return str(method or "")

    @staticmethod
    def _has_server_auth_marker(details: Any) -> bool:
        text = str(details or "").lower()
        return any(marker in text for marker in SERVER_AUTH_UNAUTH_MARKERS)

    def _resolve_sent_token(self, method_str: str) -> str | None:
        if method_str in OPEN_AUTH_METHODS:
            return None
        try:
            return self.token_provider()
        except TokenStoreError:
            raise
        except Exception as exc:
            if hasattr(exc, "grpc_code"):
                raise TokenStoreError(sanitize_log_message(str(exc))) from exc
            raise TokenStoreError("Failed to resolve authentication token") from exc

    def _attach_attempt_token(
        self,
        client_call_details: Any,
        sent_tok: str | None,
        *,
        method_str: str = "",
    ) -> _InterceptorCallDetails:
        clean_tok = sent_tok.strip() if isinstance(sent_tok, str) and sent_tok.strip() else None
        raw_meta = list(client_call_details.metadata) if client_call_details.metadata else []
        credentials = getattr(client_call_details, "credentials", None)

        if self.use_call_credentials:
            if (
                credentials is not None
                and method_str not in OPEN_AUTH_METHODS
                and clean_tok is not None
            ):
                raise TokenStoreError(
                    "Per-call custom credentials cannot be combined with channel TokenStore authentication"
                )
            metadata = raw_meta
            if clean_tok and credentials is None:
                credentials = grpc.metadata_call_credentials(
                    _FixedTokenMetadataPlugin(clean_tok)
                )
        else:
            metadata = [
                (k, v)
                for k, v in raw_meta
                if not (isinstance(k, str) and k.lower() == "authorization")
                and not (isinstance(k, bytes) and k.decode("utf-8", errors="ignore").lower() == "authorization")
            ]
            if clean_tok:
                metadata.append(("authorization", f"Bearer {clean_tok}"))

        return _InterceptorCallDetails(
            method=client_call_details.method,
            timeout=client_call_details.timeout,
            metadata=metadata,
            credentials=credentials,
            wait_for_ready=client_call_details.wait_for_ready,
            compression=getattr(client_call_details, "compression", None),
        )

    def _attach_done_callback(self, out: Any) -> Any:
        invalidated = False

        def _invalidate_once() -> None:
            nonlocal invalidated
            if not invalidated:
                invalidated = True
                self._invalidate()

        if hasattr(out, "done"):
            done = False
            with suppress(Exception):
                done = bool(out.done())
            if done:
                with suppress(Exception):
                    if out.code() == grpc.StatusCode.UNAUTHENTICATED:
                        _invalidate_once()
                return out

        if hasattr(out, "add_done_callback"):
            def _on_done(fut: Any) -> None:
                with suppress(Exception):
                    if fut.code() == grpc.StatusCode.UNAUTHENTICATED:
                        _invalidate_once()

            with suppress(Exception):
                out.add_done_callback(_on_done)
        return out

    def intercept_unary_unary(self, continuation, client_call_details, request):
        method_str = self._method_str(client_call_details.method)
        sent_tok = self._resolve_sent_token(method_str)
        d1 = self._attach_attempt_token(client_call_details, sent_tok, method_str=method_str)

        try:
            out = continuation(d1, request)
        except grpc.RpcError as exc:
            code = None
            detail = None
            with suppress(Exception):
                code = exc.code()
                detail = exc.details()
            if code == grpc.StatusCode.UNAUTHENTICATED:
                self._invalidate()
                if (
                    self.token_store is not None
                    and method_str not in _NO_RETRY_AUTH_METHODS
                    and self._has_server_auth_marker(detail)
                ):
                    new_tok = self._resolve_sent_token(method_str)
                    sent_clean = sent_tok.strip() if isinstance(sent_tok, str) else ""
                    new_clean = new_tok.strip() if isinstance(new_tok, str) else ""
                    if new_clean and new_clean != sent_clean:
                        d2 = self._attach_attempt_token(
                            client_call_details, new_clean, method_str=method_str
                        )
                        return continuation(d2, request)
            raise

        if _is_async_future(out):
            return self._attach_done_callback(out)

        if hasattr(out, "code"):
            code = None
            detail = None
            with suppress(Exception):
                code = out.code()
            if code == grpc.StatusCode.UNAUTHENTICATED:
                self._invalidate()
                with suppress(Exception):
                    detail = out.details()
                if (
                    self.token_store is not None
                    and method_str not in _NO_RETRY_AUTH_METHODS
                    and self._has_server_auth_marker(detail)
                ):
                    new_tok = self._resolve_sent_token(method_str)
                    sent_clean = sent_tok.strip() if isinstance(sent_tok, str) else ""
                    new_clean = new_tok.strip() if isinstance(new_tok, str) else ""
                    if new_clean and new_clean != sent_clean:
                        d2 = self._attach_attempt_token(
                            client_call_details, new_clean, method_str=method_str
                        )
                        return continuation(d2, request)
            return out

        return self._attach_done_callback(out)

    def _intercept_stream_like(self, continuation, client_call_details, request_or_iter, *, wrap_iter: bool):
        method_str = self._method_str(client_call_details.method)
        sent_tok = self._resolve_sent_token(method_str)
        d1 = self._attach_attempt_token(client_call_details, sent_tok, method_str=method_str)
        try:
            out = continuation(d1, request_or_iter)
        except grpc.RpcError as exc:
            with suppress(Exception):
                if exc.code() == grpc.StatusCode.UNAUTHENTICATED:
                    self._invalidate()
            raise

        invalidated = False

        def _invalidate_once() -> None:
            nonlocal invalidated
            if not invalidated:
                invalidated = True
                self._invalidate()

        out = self._attach_done_callback(out)
        if wrap_iter and hasattr(out, "__iter__") and hasattr(out, "__next__"):
            return _StreamInvalidatingCallProxy(out, _invalidate_once)
        return out

    def intercept_unary_stream(self, continuation, client_call_details, request):
        return self._intercept_stream_like(
            continuation, client_call_details, request, wrap_iter=True
        )

    def intercept_stream_unary(self, continuation, client_call_details, request_iterator):
        return self._intercept_stream_like(
            continuation, client_call_details, request_iterator, wrap_iter=False
        )

    def intercept_stream_stream(self, continuation, client_call_details, request_iterator):
        return self._intercept_stream_like(
            continuation, client_call_details, request_iterator, wrap_iter=True
        )


def build_client_channel(
    remote_host: str,
    *,
    config: Any = None,
    token_provider: Callable[[], str | None] | None = None,
    token_store: TokenStore | None = None,
    allow_insecure_legacy: bool = False,
    ca_cert_override: str | None = None,
) -> tuple[grpc.Channel, grpc.Channel, GrpcEndpoint]:
    """Construct a TLS (or loopback/legacy plaintext) gRPC channel with bearer auth and cache invalidation."""
    endpoint = parse_grpc_endpoint(
        remote_host,
        allow_insecure_legacy=allow_insecure_legacy,
    )
    tls_dict, _ = _extract_tls_dict_and_defaultdir(config)

    allow_persisted = not (endpoint.scheme == "grpc" and not endpoint.is_loopback)
    if token_provider is not None:
        effective_token_provider = token_provider
    elif token_store is not None:
        def _resolve_from_store() -> str | None:
            return token_store.resolve_token(
                endpoint.target,
                allow_persisted_store=allow_persisted,
            )

        effective_token_provider = _resolve_from_store
    else:
        effective_token_provider = None

    options: list[tuple[str, Any]] = [
        (
            "grpc.enable_http_proxy",
            1 if os.environ.get("CONNPY_GRPC_HTTP_PROXY", "").strip() == "1" else 0,
        )
    ]
    server_name = (os.environ.get("CONNPY_TLS_SERVER_NAME") or "").strip() or tls_dict.get("server_name")
    if isinstance(server_name, str) and server_name.strip():
        if _CONTROL_CHAR_RE.search(server_name):
            raise InvalidConfigurationError("Invalid control characters in server_name")
        options.append(("grpc.ssl_target_name_override", server_name.strip()))

    if endpoint.scheme == "grpc" and not endpoint.is_loopback:
        with _PLAINTEXT_WARN_LOCK:
            should_warn = endpoint.target not in _PLAINTEXT_WARNED_TARGETS
            if should_warn:
                _PLAINTEXT_WARNED_TARGETS.add(endpoint.target)
        if should_warn:
            printer.warning(
                f"Using insecure non-loopback plaintext endpoint '{endpoint.target}' "
                "(--allow-insecure-legacy); persisted keyring/.token credentials are withheld."
            )

    if endpoint.scheme in ("grpcs", "mtls"):
        root_certs = _resolve_client_ca_bundle(
            endpoint,
            config,
            ca_cert_override=ca_cert_override,
        )
        client_cert_path = (os.environ.get("CONNPY_TLS_CLIENT_CERT") or "").strip() or tls_dict.get("client_cert")
        client_key_path = (os.environ.get("CONNPY_TLS_CLIENT_KEY") or "").strip() or tls_dict.get("client_key")

        if endpoint.scheme == "mtls" and (not client_cert_path or not client_key_path):
            raise InvalidConfigurationError(
                "mTLS endpoint requires both tls.client_cert (CONNPY_TLS_CLIENT_CERT) "
                "and tls.client_key (CONNPY_TLS_CLIENT_KEY)"
            )
        if bool(client_cert_path) ^ bool(client_key_path):
            raise InvalidConfigurationError(
                "Both tls.client_cert and tls.client_key must be configured together"
            )

        client_cert_pem: bytes | None = None
        client_key_pem: bytes | None = None
        if client_cert_path and client_key_path:
            client_key_pem = _read_pem_file_follow_symlinks(
                str(client_key_path), label="tls.client_key", is_private_key=True
            )
            client_cert_pem = _read_pem_file_follow_symlinks(
                str(client_cert_path), label="tls.client_cert", is_private_key=False
            )
            _validate_cert_and_key_pair(
                client_cert_pem,
                client_key_pem,
                cert_label="tls.client_cert",
                key_label="tls.client_key",
            )

        ssl_creds = grpc.ssl_channel_credentials(
            root_certificates=root_certs,
            private_key=client_key_pem,
            certificate_chain=client_cert_pem,
        )
        plugin_provider = None if token_store is not None else effective_token_provider
        call_creds = grpc.metadata_call_credentials(_BearerMetadataPlugin(plugin_provider))
        composite_creds = grpc.composite_channel_credentials(ssl_creds, call_creds)
        raw_channel = grpc.secure_channel(endpoint.target, composite_creds, options=options)

        if token_store is not None and effective_token_provider is not None:
            interceptor = _UnauthCacheInvalidationInterceptor(
                token_store=token_store,
                remote_host=endpoint.target,
                token_provider=effective_token_provider,
                use_call_credentials=True,
            )
            channel = grpc.intercept_channel(raw_channel, interceptor)
        else:
            channel = raw_channel
        return channel, raw_channel, endpoint

    raw_channel = grpc.insecure_channel(endpoint.target, options=options)
    if effective_token_provider is not None:
        interceptor = _UnauthCacheInvalidationInterceptor(
            token_store=token_store,
            remote_host=endpoint.target,
            token_provider=effective_token_provider,
            use_call_credentials=False,
        )
        channel = grpc.intercept_channel(raw_channel, interceptor)
    else:
        channel = raw_channel
    return channel, raw_channel, endpoint


def format_tls_error_hint(message: str, endpoint: GrpcEndpoint | None) -> str:
    """Append actionable diagnostics for TLS handshake, CA trust, or scheme mismatches."""
    text = sanitize_log_message(message or "")
    lower = text.lower()
    if endpoint is None:
        return text

    if endpoint.scheme in ("grpcs", "mtls"):
        if any(
            marker in lower
            for marker in (
                "wrong_version_number",
                "wrong version number",
                "first record does not look like a tls handshake",
                "packet length too long",
            )
        ):
            return (
                f"{text} — Hint: server at {endpoint.target} appears to speak plaintext gRPC "
                "while client attempted TLS ('grpcs://'). Upgrade the server to TLS, or use "
                f"'grpc://{endpoint.target}' with --allow-insecure-legacy during cutover."
            )
        if any(
            marker in lower
            for marker in (
                "certificate_verify_failed",
                "certificate verify failed",
                "ssl handshake failed",
                "no match found for server name",
                "self-signed certificate",
                "self signed certificate",
                "unable to get local issuer certificate",
                "hostname mismatch",
                "handshake failed",
            )
        ):
            return (
                f"{text} — Hint: TLS verification failed for {endpoint.target}. "
                "Copy the server's <defaultdir>/certs/ca.crt, verify its SHA-256 fingerprint "
                "(openssl x509 -in ca.crt -noout -fingerprint -sha256), and configure "
                "CONNPY_TLS_CA_CERT=/path/to/ca.crt (or tls.ca_cert in config.yaml). "
                "If connecting via an extra IP/DNS SAN, set CONNPY_TLS_EXTRA_SANS on the server."
            )
    elif endpoint.scheme == "grpc" and any(
        marker in lower
        for marker in (
            "http1.x",
            "invalid frame",
            "unknown frame",
            "protocol error",
            "connection reset",
            "socket closed",
            "failed to connect to all addresses",
            "eof",
        )
    ):
        return (
            f"{text} — Hint: plaintext 'grpc://' client could not complete HTTP/2 RPC with "
            f"{endpoint.target}. If the server uses TLS, switch to 'grpcs://{endpoint.target}'."
        )

    return text
