"""Pre-bcrypt multi-scope rate limiting, stepped exponential backoff, and policy resolution."""

from __future__ import annotations

import hashlib
import ipaddress
import itertools
import math
import os
import threading
import time
import unicodedata
import urllib.parse
from collections import OrderedDict, deque
from collections.abc import Callable, Mapping
from dataclasses import dataclass, field
from typing import Any

from .services.exceptions import InvalidConfigurationError

ALLOWED_LOGIN_RATE_LIMIT_KEYS: frozenset[str] = frozenset(
    {
        "enabled",
        "window_seconds",
        "global_max_concurrent",
        "global_max_attempts",
        "ip_max_attempts",
        "ip_failure_threshold",
        "ip_user_failure_threshold",
        "username_failure_threshold",
        "base_backoff_seconds",
        "max_backoff_seconds",
        "username_max_backoff_seconds",
        "max_keys",
    }
)

POLICY_REFRESH_INTERVAL_SECONDS: float = 1.0
LOG_THROTTLE_SECONDS: float = 10.0
TRUSTED_PAIR_TTL_SECONDS: float = 604800.0
TRUSTED_CONCURRENT_RESERVE: int = 2
MAX_TRUSTED_PEERS_PER_USER: int = 8
MAX_EVICTION_SCAN_STEPS: int = 32
MAX_TRACKED_ORIGINS_PER_USER: int = 64

_ENV_KEY_TO_FIELD: dict[str, str] = {
    "CONNPY_LOGIN_RATE_LIMIT_ENABLED": "enabled",
    "CONNPY_LOGIN_RATE_LIMIT_WINDOW_SECONDS": "window_seconds",
    "CONNPY_LOGIN_RATE_LIMIT_GLOBAL_MAX_CONCURRENT": "global_max_concurrent",
    "CONNPY_LOGIN_RATE_LIMIT_GLOBAL_MAX_ATTEMPTS": "global_max_attempts",
    "CONNPY_LOGIN_RATE_LIMIT_IP_MAX_ATTEMPTS": "ip_max_attempts",
    "CONNPY_LOGIN_RATE_LIMIT_IP_FAILURE_THRESHOLD": "ip_failure_threshold",
    "CONNPY_LOGIN_RATE_LIMIT_IP_USER_FAILURE_THRESHOLD": "ip_user_failure_threshold",
    "CONNPY_LOGIN_RATE_LIMIT_USERNAME_FAILURE_THRESHOLD": "username_failure_threshold",
    "CONNPY_LOGIN_RATE_LIMIT_BASE_BACKOFF_SECONDS": "base_backoff_seconds",
    "CONNPY_LOGIN_RATE_LIMIT_MAX_BACKOFF_SECONDS": "max_backoff_seconds",
    "CONNPY_LOGIN_RATE_LIMIT_USERNAME_MAX_BACKOFF_SECONDS": "username_max_backoff_seconds",
    "CONNPY_LOGIN_RATE_LIMIT_MAX_KEYS": "max_keys",
}

_INT_FIELD_BOUNDS: dict[str, tuple[int, int]] = {
    "global_max_concurrent": (1, 1024),
    "global_max_attempts": (1, 1_000_000),
    "ip_max_attempts": (1, 100_000),
    "ip_failure_threshold": (1, 100_000),
    "ip_user_failure_threshold": (1, 100_000),
    "username_failure_threshold": (1, 100_000),
    "max_keys": (16, 1_000_000),
}

_FLOAT_FIELD_BOUNDS: dict[str, tuple[float, float]] = {
    "window_seconds": (1.0, 86400.0),
    "base_backoff_seconds": (0.1, 3600.0),
    "max_backoff_seconds": (0.1, 86400.0),
    "username_max_backoff_seconds": (0.1, 86400.0),
}

_DEFAULT_VALUES: dict[str, Any] = {
    "enabled": True,
    "window_seconds": 60.0,
    "global_max_concurrent": 4,
    "global_max_attempts": 120,
    "ip_max_attempts": 30,
    "ip_failure_threshold": 10,
    "ip_user_failure_threshold": 5,
    "username_failure_threshold": 20,
    "base_backoff_seconds": 2.0,
    "max_backoff_seconds": 300.0,
    "username_max_backoff_seconds": 30.0,
    "max_keys": 10_000,
}

_MAX_PEER_STR_LEN = 512
_MAX_USERNAME_DIRECT_LEN = 128
_MAX_USERNAME_KEY_LEN = 64
_SENTINEL = object()


def _validate_strict_int(
    val: Any,
    field_name: str,
    bounds: tuple[int, int],
    error_cls: type[Exception],
) -> int:
    lo, hi = bounds
    if type(val) is not int or val < lo or val > hi:
        raise error_cls(
            f"Invalid login_rate_limit.{field_name}: expected integer in [{lo}, {hi}], got {val!r}"
        )
    return val


def _validate_finite_float(
    val: Any,
    field_name: str,
    bounds: tuple[float, float],
    error_cls: type[Exception],
) -> float:
    lo, hi = bounds
    if isinstance(val, bool) or not isinstance(val, (int, float)):
        raise error_cls(
            f"Invalid login_rate_limit.{field_name}: expected finite number in [{lo}, {hi}], got {val!r}"
        )
    fval = float(val)
    if not math.isfinite(fval) or fval < lo or fval > hi:
        raise error_cls(
            f"Invalid login_rate_limit.{field_name}: expected finite number in [{lo}, {hi}], got {val!r}"
        )
    return fval


def _validate_cross_field_backoffs(
    base_backoff: float,
    max_backoff: float,
    error_cls: type[Exception],
) -> None:
    if base_backoff > max_backoff:
        raise error_cls(
            "Invalid login_rate_limit configuration: "
            f"base_backoff_seconds ({base_backoff}) must not exceed max_backoff_seconds ({max_backoff})"
        )


@dataclass(frozen=True)
class LoginRateLimitConfig:
    """Validated immutable policy for /connpy.AuthService/login rate limiting."""

    enabled: bool = True
    window_seconds: float = 60.0
    global_max_concurrent: int = 4
    global_max_attempts: int = 120
    ip_max_attempts: int = 30
    ip_failure_threshold: int = 10
    ip_user_failure_threshold: int = 5
    username_failure_threshold: int = 20
    base_backoff_seconds: float = 2.0
    max_backoff_seconds: float = 300.0
    username_max_backoff_seconds: float = 30.0
    max_keys: int = 10_000

    def __post_init__(self) -> None:
        if type(self.enabled) is not bool:
            raise InvalidConfigurationError(
                f"Invalid login_rate_limit.enabled: expected boolean, got {self.enabled!r}"
            )
        for fname, bounds in _INT_FIELD_BOUNDS.items():
            _validate_strict_int(getattr(self, fname), fname, bounds, InvalidConfigurationError)
        for fname, bounds in _FLOAT_FIELD_BOUNDS.items():
            fval = _validate_finite_float(
                getattr(self, fname), fname, bounds, InvalidConfigurationError
            )
            object.__setattr__(self, fname, fval)
        _validate_cross_field_backoffs(
            self.base_backoff_seconds,
            self.max_backoff_seconds,
            InvalidConfigurationError,
        )


def validate_login_rate_limit_section(
    raw_section: Any,
    *,
    error_cls: type[Exception] = InvalidConfigurationError,
) -> dict[str, Any]:
    """Strictly validate an optional server.yaml 'login_rate_limit' mapping."""
    if raw_section is None:
        return {}
    if not isinstance(raw_section, Mapping):
        raise error_cls("server.yaml 'login_rate_limit' must be a mapping")

    bad_keys = [
        k
        for k in raw_section
        if not isinstance(k, str) or k not in ALLOWED_LOGIN_RATE_LIMIT_KEYS
    ]
    if bad_keys:
        raise error_cls(
            f"Unknown keys under server.yaml 'login_rate_limit': {sorted(map(str, bad_keys))}"
        )

    cleaned: dict[str, Any] = {}
    for key, val in raw_section.items():
        if key == "enabled":
            if type(val) is not bool:
                raise error_cls(
                    f"Invalid login_rate_limit.enabled: expected boolean, got {val!r}"
                )
            cleaned["enabled"] = val
        elif key in _INT_FIELD_BOUNDS:
            cleaned[key] = _validate_strict_int(val, key, _INT_FIELD_BOUNDS[key], error_cls)
        elif key in _FLOAT_FIELD_BOUNDS:
            cleaned[key] = _validate_finite_float(val, key, _FLOAT_FIELD_BOUNDS[key], error_cls)

    eff_base = cleaned.get("base_backoff_seconds", _DEFAULT_VALUES["base_backoff_seconds"])
    eff_max = cleaned.get("max_backoff_seconds", _DEFAULT_VALUES["max_backoff_seconds"])
    _validate_cross_field_backoffs(eff_base, eff_max, error_cls)
    return cleaned


def parse_login_rate_limit_env(
    environ: Mapping[str, str] | None = None,
) -> dict[str, Any]:
    """Parse and fail-closed validate CONNPY_LOGIN_RATE_LIMIT_* overrides."""
    env = os.environ if environ is None else environ
    overrides: dict[str, Any] = {}

    for env_name, field_name in _ENV_KEY_TO_FIELD.items():
        if env_name not in env:
            continue
        raw = env[env_name]
        if not isinstance(raw, str):
            raise InvalidConfigurationError(
                f"Invalid {env_name} value {raw!r}: expected string"
            )
        if raw == "":
            continue
        stripped = raw.strip()
        if not stripped:
            raise InvalidConfigurationError(
                f"Invalid {env_name} value {raw!r}: whitespace-only override is not permitted"
            )

        if field_name == "enabled":
            low = stripped.lower()
            if low in ("1", "true", "yes"):
                overrides["enabled"] = True
            elif low in ("0", "false", "no"):
                overrides["enabled"] = False
            else:
                raise InvalidConfigurationError(
                    f"Invalid {env_name} value {raw!r}; expected 1/true/yes or 0/false/no"
                )
        elif field_name in _INT_FIELD_BOUNDS:
            if "_" in stripped or not stripped.isascii():
                raise InvalidConfigurationError(
                    f"Invalid {env_name} value {raw!r}; expected ASCII integer"
                )
            try:
                ival = int(stripped, 10)
            except ValueError:
                raise InvalidConfigurationError(
                    f"Invalid {env_name} value {raw!r}; expected integer"
                ) from None
            lo, hi = _INT_FIELD_BOUNDS[field_name]
            if ival < lo or ival > hi:
                raise InvalidConfigurationError(
                    f"Invalid {env_name} value {raw!r}; expected integer in [{lo}, {hi}]"
                )
            overrides[field_name] = ival
        elif field_name in _FLOAT_FIELD_BOUNDS:
            if "_" in stripped or not stripped.isascii():
                raise InvalidConfigurationError(
                    f"Invalid {env_name} value {raw!r}; expected finite ASCII float"
                )
            try:
                fval = float(stripped)
            except ValueError:
                raise InvalidConfigurationError(
                    f"Invalid {env_name} value {raw!r}; expected finite number"
                ) from None
            lo, hi = _FLOAT_FIELD_BOUNDS[field_name]
            if not math.isfinite(fval) or fval < lo or fval > hi:
                raise InvalidConfigurationError(
                    f"Invalid {env_name} value {raw!r}; expected finite number in [{lo}, {hi}]"
                )
            overrides[field_name] = fval

    return overrides


def build_login_rate_limit_config(
    values: Mapping[str, Any] | None = None,
) -> LoginRateLimitConfig:
    """Construct LoginRateLimitConfig from partial validated field values."""
    merged = dict(_DEFAULT_VALUES)
    if values:
        merged.update(values)
    return LoginRateLimitConfig(
        enabled=merged["enabled"],
        window_seconds=merged["window_seconds"],
        global_max_concurrent=merged["global_max_concurrent"],
        global_max_attempts=merged["global_max_attempts"],
        ip_max_attempts=merged["ip_max_attempts"],
        ip_failure_threshold=merged["ip_failure_threshold"],
        ip_user_failure_threshold=merged["ip_user_failure_threshold"],
        username_failure_threshold=merged["username_failure_threshold"],
        base_backoff_seconds=merged["base_backoff_seconds"],
        max_backoff_seconds=merged["max_backoff_seconds"],
        username_max_backoff_seconds=merged["username_max_backoff_seconds"],
        max_keys=merged["max_keys"],
    )


def resolve_login_rate_limit_config(
    *,
    server_config: Any = None,
    environ: Mapping[str, str] | None = None,
) -> LoginRateLimitConfig:
    """Resolve effective LoginRateLimitConfig via defaults <- State-A server.yaml <- env."""
    env_overrides = parse_login_rate_limit_env(environ)
    yaml_section: dict[str, Any] = {}
    if server_config is not None:
        srv_state = getattr(server_config, "state", None)
        raw_cfg = getattr(server_config, "config", None)
        if srv_state == "A" and isinstance(raw_cfg, Mapping):
            yaml_section = validate_login_rate_limit_section(
                raw_cfg.get("login_rate_limit")
            )
    merged = dict(yaml_section)
    merged.update(env_overrides)
    return build_login_rate_limit_config(merged)


def _has_control_chars(text: str) -> bool:
    return any(ord(ch) < 32 or ord(ch) == 127 for ch in text)


def _is_valid_port(port_str: str) -> bool:
    return bool(
        port_str
        and port_str.isascii()
        and port_str.isdigit()
        and 0 <= int(port_str) <= 65535
    )


def extract_peer_rate_limit_key(context_or_peer: Any) -> str:
    """Normalize transport peer string (or ServicerContext.peer()) into a bounded peer key."""
    peer_fn = getattr(context_or_peer, "peer", None)
    if callable(peer_fn):
        try:
            raw = peer_fn()
        except Exception:  # noqa: BLE001
            raw = None
    else:
        raw = context_or_peer

    if isinstance(raw, bytes):
        raw = raw.decode("utf-8", errors="replace")
    if not isinstance(raw, str):
        return "peer:unknown"

    if _has_control_chars(raw):
        return "peer:unknown"
    stripped = raw.strip()
    if not stripped or len(stripped) > _MAX_PEER_STR_LEN:
        return "peer:unknown"

    unquoted = urllib.parse.unquote(stripped)
    if _has_control_chars(unquoted):
        return "peer:unknown"
    decoded = unquoted.strip()
    if not decoded or len(decoded) > _MAX_PEER_STR_LEN:
        return "peer:unknown"

    scheme, sep, rest = decoded.partition(":")
    if not sep:
        return "peer:unknown"
    scheme_low = scheme.lower()

    if scheme_low == "ipv4":
        if ":" in rest:
            host_part, _, port_part = rest.rpartition(":")
            if not _is_valid_port(port_part):
                return "peer:unknown"
        else:
            host_part = rest
        try:
            ip4 = ipaddress.IPv4Address(host_part)
        except ValueError:
            return "peer:unknown"
        return f"ip:{ip4.compressed}"

    if scheme_low == "ipv6":
        if rest.startswith("["):
            close_idx = rest.find("]")
            if close_idx <= 1:
                return "peer:unknown"
            host_part = rest[1:close_idx]
            tail = rest[close_idx + 1 :]
            if tail and (not tail.startswith(":") or not _is_valid_port(tail[1:])):
                return "peer:unknown"
        else:
            host_part = rest

        addr_only, z_sep, zone_id = host_part.partition("%")
        if z_sep and not zone_id:
            return "peer:unknown"
        try:
            ip6 = ipaddress.IPv6Address(addr_only)
        except ValueError:
            return "peer:unknown"

        if ip6.ipv4_mapped is not None:
            return f"ip:{ip6.ipv4_mapped.compressed}"
        if ip6.is_loopback or ip6.is_unspecified:
            return f"ip:{ip6.compressed}"
        net64 = ipaddress.IPv6Network((ip6, 64), strict=False)
        return f"ip:{net64.network_address.compressed}/64"

    if scheme_low in ("unix", "unix-abstract"):
        return "peer:unix"

    return "peer:unknown"


def derive_scope3_origin_key(peer_key: str) -> str:
    """Coarsen unicast /64 IPv6 peer keys to /48 supernet keys for Scope 3 attribution."""
    if isinstance(peer_key, str) and peer_key.startswith("ip:") and peer_key.endswith("/64"):
        addr_part = peer_key[3:-3]
        try:
            addr6 = ipaddress.IPv6Address(addr_part)
        except ValueError:
            return peer_key
        net48 = ipaddress.IPv6Network((addr6, 48), strict=False)
        return f"ip6_48:{net48.network_address.compressed}/48"
    return peer_key


def normalize_username_rate_limit_key(raw_username: Any) -> str:
    """Canonicalize username via NFC + casefold (or SHA-256 for oversized/control inputs)."""
    s = raw_username.strip() if isinstance(raw_username, str) else ""
    if not s:
        return "user:<empty>"
    if len(s) > _MAX_USERNAME_DIRECT_LEN:
        digest = hashlib.sha256(s.encode("utf-8", errors="surrogatepass")).hexdigest()[:32]
        return f"user_sha256:{digest}"
    folded = unicodedata.normalize("NFC", s).casefold()
    if len(folded) > _MAX_USERNAME_KEY_LEN or _has_control_chars(folded):
        digest = hashlib.sha256(folded.encode("utf-8", errors="surrogatepass")).hexdigest()[:32]
        return f"user_sha256:{digest}"
    return f"user:{folded}"


@dataclass
class _LogMeta:
    last_log_mono: float = -math.inf


@dataclass
class _IpBucket:
    attempt_timestamps: deque[float] = field(default_factory=deque)
    failure_timestamps: deque[float] = field(default_factory=deque)
    consecutive_failures: int = 0
    blocked_until: float = -math.inf
    last_backoff_ttl: float = 0.0
    inflight: int = 0
    last_seen: float = 0.0
    last_log_mono: float = -math.inf


@dataclass
class _IpUserBucket:
    failure_timestamps: deque[float] = field(default_factory=deque)
    consecutive_failures: int = 0
    blocked_until: float = -math.inf
    last_backoff_ttl: float = 0.0
    inflight: int = 0
    last_seen: float = 0.0
    last_log_mono: float = -math.inf


@dataclass
class _UserBucket:
    failure_timestamps: deque[float] = field(default_factory=deque)
    origin_failures: OrderedDict[str, deque[float]] = field(default_factory=OrderedDict)
    consecutive_failures: int = 0
    blocked_until: float = -math.inf
    last_backoff_ttl: float = 0.0
    inflight: int = 0
    last_seen: float = 0.0
    last_log_mono: float = -math.inf


@dataclass(eq=False)
class _InflightLease:
    used_trusted_pool: bool
    ip_bucket: _IpBucket
    ip_user_bucket: _IpUserBucket
    user_bucket: _UserBucket | None
    released: bool = False


@dataclass(frozen=True)
class LoginRateLimitDecision:
    """Result returned by LoginRateLimiter.check_and_acquire()."""

    allowed: bool
    retry_after_seconds: int
    reason: str
    peer_key: str
    should_log: bool = False
    _lease: _InflightLease | None = field(default=None, repr=False, compare=False)


class LoginRateLimiter:
    """Thread-safe pre-bcrypt rate limiter with isolated trusted-pair anti-DoS pool."""

    def __init__(
        self,
        policy: LoginRateLimitConfig | None = None,
        *,
        clock: Callable[[], float] | None = None,
    ) -> None:
        self._policy = policy if policy is not None else LoginRateLimitConfig()
        self._clock = clock or time.monotonic
        self._lock = threading.Lock()
        self._ip_entries: OrderedDict[str, _IpBucket] = OrderedDict()
        self._ip_user_entries: OrderedDict[tuple[str, str], _IpUserBucket] = OrderedDict()
        self._user_entries: OrderedDict[str, _UserBucket] = OrderedDict()
        self._trusted_ip_user: OrderedDict[tuple[str, str], float] = OrderedDict()
        self._trusted_peers_by_user: dict[str, OrderedDict[str, None]] = {}
        self._untrusted_inflight: int = 0
        self._trusted_inflight: int = 0
        self._global_attempt_timestamps: deque[float] = deque()
        self._untrusted_global_meta = _LogMeta()
        self._trusted_global_meta = _LogMeta()

    @property
    def policy(self) -> LoginRateLimitConfig:
        with self._lock:
            return self._policy

    @staticmethod
    def _partition_caps(max_keys: int) -> tuple[int, int, int, int]:
        ip_cap = max(4, max_keys // 4)
        user_cap = max(4, max_keys // 4)
        trusted_cap = max(4, max_keys // 4)
        ip_user_cap = max(4, max_keys - ip_cap - user_cap - trusted_cap)
        return (ip_cap, user_cap, trusted_cap, ip_user_cap)

    @staticmethod
    def _trim_timestamps(dq: deque[float], cutoff: float, max_len: int) -> None:
        while dq and dq[0] <= cutoff:
            dq.popleft()
        while len(dq) > max_len:
            dq.popleft()

    @classmethod
    def _prune_failure_bucket_unlocked(
        cls,
        bucket: _IpBucket | _IpUserBucket | _UserBucket,
        thresh: int,
        p: LoginRateLimitConfig,
        now: float,
    ) -> None:
        cutoff = now - p.window_seconds
        if isinstance(bucket, _IpBucket):
            cls._trim_timestamps(bucket.attempt_timestamps, cutoff, p.ip_max_attempts + 1)
        cls._trim_timestamps(bucket.failure_timestamps, cutoff, thresh + 1)

        if isinstance(bucket, _UserBucket) and bucket.origin_failures:
            empty_origins: list[str] = []
            for ok, odq in bucket.origin_failures.items():
                while odq and odq[0] <= cutoff:
                    odq.popleft()
                if not odq:
                    empty_origins.append(ok)
            for ok in empty_origins:
                bucket.origin_failures.pop(ok, None)

        if bucket.consecutive_failures < thresh:
            bucket.consecutive_failures = len(bucket.failure_timestamps)
        elif not bucket.failure_timestamps and now >= bucket.blocked_until + p.window_seconds:
            bucket.consecutive_failures = 0
            bucket.last_backoff_ttl = 0.0
            if isinstance(bucket, _UserBucket):
                bucket.origin_failures.clear()

    @staticmethod
    def _evict_one_bucket_unlocked(
        table: OrderedDict[Any, Any],
        cap: int,
        p: LoginRateLimitConfig,
        now: float,
    ) -> None:
        if len(table) < cap:
            return
        expired_keys: list[Any] = []
        unblocked_idle_key: Any = _SENTINEL
        zero_inflight_key: Any = _SENTINEL
        for key, bucket in itertools.islice(table.items(), MAX_EVICTION_SCAN_STEPS):
            if bucket.inflight == 0 and now >= bucket.blocked_until:
                ttl_horizon = max(p.window_seconds, bucket.last_backoff_ttl)
                if (now - bucket.last_seen) >= ttl_horizon:
                    expired_keys.append(key)
                    continue
                if unblocked_idle_key is _SENTINEL:
                    unblocked_idle_key = key
            if bucket.inflight == 0 and zero_inflight_key is _SENTINEL:
                zero_inflight_key = key
        for ek in expired_keys:
            table.pop(ek, None)
        if len(table) >= cap:
            if unblocked_idle_key is not _SENTINEL:
                table.pop(unblocked_idle_key, None)
            elif zero_inflight_key is not _SENTINEL:
                table.pop(zero_inflight_key, None)
            else:
                table.popitem(last=False)

    def _get_or_create_ip_bucket_unlocked(
        self,
        peer_key: str,
        cap: int,
        p: LoginRateLimitConfig,
        now: float,
    ) -> _IpBucket:
        bucket = self._ip_entries.get(peer_key)
        if bucket is not None:
            self._ip_entries.move_to_end(peer_key)
            return bucket
        self._evict_one_bucket_unlocked(self._ip_entries, cap, p, now)
        bucket = _IpBucket(last_seen=now)
        self._ip_entries[peer_key] = bucket
        return bucket

    def _get_or_create_ip_user_bucket_unlocked(
        self,
        pair: tuple[str, str],
        cap: int,
        p: LoginRateLimitConfig,
        now: float,
    ) -> _IpUserBucket:
        bucket = self._ip_user_entries.get(pair)
        if bucket is not None:
            self._ip_user_entries.move_to_end(pair)
            return bucket
        self._evict_one_bucket_unlocked(self._ip_user_entries, cap, p, now)
        bucket = _IpUserBucket(last_seen=now)
        self._ip_user_entries[pair] = bucket
        return bucket

    def _get_or_create_user_bucket_unlocked(
        self,
        user_key: str,
        cap: int,
        p: LoginRateLimitConfig,
        now: float,
    ) -> _UserBucket:
        bucket = self._user_entries.get(user_key)
        if bucket is not None:
            self._user_entries.move_to_end(user_key)
            return bucket
        self._evict_one_bucket_unlocked(self._user_entries, cap, p, now)
        bucket = _UserBucket(last_seen=now)
        self._user_entries[user_key] = bucket
        return bucket

    def _remove_trusted_pair_unlocked(self, peer_key: str, user_key: str) -> None:
        self._trusted_ip_user.pop((peer_key, user_key), None)
        peers_od = self._trusted_peers_by_user.get(user_key)
        if peers_od is not None:
            peers_od.pop(peer_key, None)
            if not peers_od:
                self._trusted_peers_by_user.pop(user_key, None)

    def _upsert_trusted_pair_unlocked(
        self,
        peer_key: str,
        user_key: str,
        trusted_cap: int,
        now: float,
    ) -> None:
        pair = (peer_key, user_key)
        exp_ts = now + TRUSTED_PAIR_TTL_SECONDS
        per_user_cap = min(MAX_TRUSTED_PEERS_PER_USER, trusted_cap)

        if pair in self._trusted_ip_user:
            self._trusted_ip_user[pair] = exp_ts
            self._trusted_ip_user.move_to_end(pair)
            peers_od = self._trusted_peers_by_user.get(user_key)
            if peers_od is None:
                peers_od = OrderedDict()
                self._trusted_peers_by_user[user_key] = peers_od
            peers_od[peer_key] = None
            peers_od.move_to_end(peer_key)
            return

        peers_od = self._trusted_peers_by_user.get(user_key)
        if peers_od is not None:
            expired_user_peers = [
                pk
                for pk in list(peers_od.keys())
                if self._trusted_ip_user.get((pk, user_key), -math.inf) <= now
            ]
            for pk in expired_user_peers:
                self._remove_trusted_pair_unlocked(pk, user_key)
            peers_od = self._trusted_peers_by_user.get(user_key)
            while peers_od is not None and len(peers_od) >= per_user_cap:
                ev_peer, _ = peers_od.popitem(last=False)
                self._trusted_ip_user.pop((ev_peer, user_key), None)
                if not peers_od:
                    self._trusted_peers_by_user.pop(user_key, None)
                    peers_od = None

        if len(self._trusted_ip_user) >= trusted_cap:
            expired_pairs = [
                tp
                for tp, tp_exp in itertools.islice(
                    self._trusted_ip_user.items(), MAX_EVICTION_SCAN_STEPS
                )
                if now >= tp_exp
            ]
            for tp_peer, tp_user in expired_pairs:
                self._remove_trusted_pair_unlocked(tp_peer, tp_user)
            if len(self._trusted_ip_user) >= trusted_cap:
                ev_peer, ev_user = next(iter(self._trusted_ip_user))
                self._remove_trusted_pair_unlocked(ev_peer, ev_user)

        self._trusted_ip_user[pair] = exp_ts
        peers_od = self._trusted_peers_by_user.get(user_key)
        if peers_od is None:
            peers_od = OrderedDict()
            self._trusted_peers_by_user[user_key] = peers_od
        peers_od[peer_key] = None

    def _shrink_tables_to_caps_unlocked(self, p: LoginRateLimitConfig, now: float) -> None:
        ip_cap, user_cap, trusted_cap, ip_user_cap = self._partition_caps(p.max_keys)
        for table, cap in (
            (self._ip_entries, ip_cap),
            (self._user_entries, user_cap),
            (self._ip_user_entries, ip_user_cap),
        ):
            while len(table) > cap:
                self._evict_one_bucket_unlocked(table, len(table), p, now)

        per_user_cap = min(MAX_TRUSTED_PEERS_PER_USER, trusted_cap)
        for uk in list(self._trusted_peers_by_user.keys()):
            peers_od = self._trusted_peers_by_user.get(uk)
            while peers_od is not None and len(peers_od) > per_user_cap:
                ev_peer, _ = peers_od.popitem(last=False)
                self._trusted_ip_user.pop((ev_peer, uk), None)
                if not peers_od:
                    self._trusted_peers_by_user.pop(uk, None)
                    peers_od = None

        while len(self._trusted_ip_user) > trusted_cap:
            ev_peer, ev_user = next(iter(self._trusted_ip_user))
            self._remove_trusted_pair_unlocked(ev_peer, ev_user)

    def update_policy(self, policy: LoginRateLimitConfig) -> None:
        """Atomically swap policy (O(1) no-op if unchanged; shrinks tables if max_keys decreased)."""
        with self._lock:
            if policy == self._policy:
                return
            old_policy = self._policy
            self._policy = policy
            if policy.max_keys < old_policy.max_keys:
                self._shrink_tables_to_caps_unlocked(policy, self._clock())

    def check_and_acquire(self, peer_key: str, user_key: str) -> LoginRateLimitDecision:
        """Evaluate all applicable gates atomically and acquire an inflight lease if allowed."""
        with self._lock:
            p = self._policy
            now = self._clock()
            if not p.enabled:
                return LoginRateLimitDecision(
                    allowed=True,
                    retry_after_seconds=0,
                    reason="",
                    peer_key=peer_key,
                    should_log=False,
                    _lease=None,
                )

            pair = (peer_key, user_key)
            exp_ts = self._trusted_ip_user.get(pair)
            if exp_ts is not None and now >= exp_ts:
                self._remove_trusted_pair_unlocked(peer_key, user_key)
                is_trusted_pair = False
            else:
                is_trusted_pair = exp_ts is not None

            self._trim_timestamps(
                self._global_attempt_timestamps,
                now - p.window_seconds,
                p.global_max_attempts + 1,
            )

            ip_b = self._ip_entries.get(peer_key)
            if ip_b is not None:
                self._prune_failure_bucket_unlocked(ip_b, p.ip_failure_threshold, p, now)

            ipu_b = self._ip_user_entries.get(pair)
            if ipu_b is not None:
                self._prune_failure_bucket_unlocked(ipu_b, p.ip_user_failure_threshold, p, now)

            usr_b: _UserBucket | None = None
            if not is_trusted_pair:
                usr_b = self._user_entries.get(user_key)
                if usr_b is not None:
                    self._prune_failure_bucket_unlocked(
                        usr_b, p.username_failure_threshold, p, now
                    )

            violations: list[tuple[int, str, Any, float]] = []

            # Gate 0a: Global Concurrency (isolated untrusted vs trusted reserve pools)
            if is_trusted_pair:
                if self._trusted_inflight >= TRUSTED_CONCURRENT_RESERVE:
                    violations.append(
                        (
                            0,
                            "global_concurrency",
                            self._trusted_global_meta,
                            max(1.0, min(p.max_backoff_seconds, p.base_backoff_seconds)),
                        )
                    )
            else:
                if self._untrusted_inflight >= p.global_max_concurrent:
                    violations.append(
                        (
                            0,
                            "global_concurrency",
                            self._untrusted_global_meta,
                            max(1.0, min(p.max_backoff_seconds, p.base_backoff_seconds)),
                        )
                    )

            # Gate 0b: Global Rate (untrusted only)
            if not is_trusted_pair and len(self._global_attempt_timestamps) >= p.global_max_attempts:
                wait_0b = (self._global_attempt_timestamps[0] + p.window_seconds) - now
                violations.append((1, "global_rate", self._untrusted_global_meta, wait_0b))

            # Gate 1: Per-IP (always enforced)
            if ip_b is not None:
                ip_waits: list[float] = []
                if now < ip_b.blocked_until:
                    ip_waits.append(ip_b.blocked_until - now)
                cur_ip_fail = max(ip_b.consecutive_failures, len(ip_b.failure_timestamps))
                if ip_b.inflight >= max(1, p.ip_failure_threshold - cur_ip_fail):
                    proj_over = max(0, cur_ip_fail + ip_b.inflight - p.ip_failure_threshold)
                    ip_waits.append(
                        min(
                            p.max_backoff_seconds,
                            p.base_backoff_seconds * (2.0 ** min(proj_over, 10)),
                        )
                    )
                if len(ip_b.attempt_timestamps) >= p.ip_max_attempts:
                    ip_waits.append((ip_b.attempt_timestamps[0] + p.window_seconds) - now)
                if ip_waits:
                    violations.append((2, "ip", ip_b, max(ip_waits)))

            # Gate 2: Per-(IP, User) (always enforced)
            if ipu_b is not None:
                ipu_waits: list[float] = []
                if now < ipu_b.blocked_until:
                    ipu_waits.append(ipu_b.blocked_until - now)
                cur_ipu_fail = max(ipu_b.consecutive_failures, len(ipu_b.failure_timestamps))
                if ipu_b.inflight >= max(1, p.ip_user_failure_threshold - cur_ipu_fail):
                    proj_over = max(0, cur_ipu_fail + ipu_b.inflight - p.ip_user_failure_threshold)
                    ipu_waits.append(
                        min(
                            p.max_backoff_seconds,
                            p.base_backoff_seconds * (2.0 ** min(proj_over, 10)),
                        )
                    )
                if ipu_waits:
                    violations.append((3, "ip_user", ipu_b, max(ipu_waits)))

            # Gate 3: Global Per-User (untrusted only)
            if not is_trusted_pair and usr_b is not None:
                usr_waits: list[float] = []
                eff_user_max = min(p.username_max_backoff_seconds, p.max_backoff_seconds)
                if now < usr_b.blocked_until:
                    usr_waits.append(usr_b.blocked_until - now)
                cur_usr_fail = max(usr_b.consecutive_failures, len(usr_b.failure_timestamps))
                if usr_b.inflight >= max(1, p.username_failure_threshold - cur_usr_fail):
                    proj_over = max(0, cur_usr_fail + usr_b.inflight - p.username_failure_threshold)
                    usr_waits.append(
                        min(
                            eff_user_max,
                            p.base_backoff_seconds * (2.0 ** min(proj_over, 10)),
                        )
                    )
                if usr_waits:
                    violations.append((4, "user", usr_b, max(usr_waits)))

            if violations:
                _, win_reason, win_bucket, win_wait = min(
                    violations, key=lambda v: (-v[3], v[0])
                )
                retry_after = max(1, math.ceil(max(0.0, win_wait - 1e-9)))
                should_log = (now - win_bucket.last_log_mono) >= LOG_THROTTLE_SECONDS
                if should_log:
                    win_bucket.last_log_mono = now
                return LoginRateLimitDecision(
                    allowed=False,
                    retry_after_seconds=retry_after,
                    reason=win_reason,
                    peer_key=peer_key,
                    should_log=should_log,
                    _lease=None,
                )

            ip_cap, user_cap, _trusted_cap, ip_user_cap = self._partition_caps(p.max_keys)
            ip_b = self._get_or_create_ip_bucket_unlocked(peer_key, ip_cap, p, now)
            ip_b.attempt_timestamps.append(now)
            ip_b.last_seen = now
            ip_b.inflight += 1

            ipu_b = self._get_or_create_ip_user_bucket_unlocked(pair, ip_user_cap, p, now)
            ipu_b.last_seen = now
            ipu_b.inflight += 1

            if is_trusted_pair:
                self._trusted_inflight += 1
                committed_usr_b: _UserBucket | None = None
            else:
                self._untrusted_inflight += 1
                self._global_attempt_timestamps.append(now)
                committed_usr_b = self._get_or_create_user_bucket_unlocked(
                    user_key, user_cap, p, now
                )
                committed_usr_b.last_seen = now
                committed_usr_b.inflight += 1

            lease = _InflightLease(
                used_trusted_pool=is_trusted_pair,
                ip_bucket=ip_b,
                ip_user_bucket=ipu_b,
                user_bucket=committed_usr_b,
            )
            return LoginRateLimitDecision(
                allowed=True,
                retry_after_seconds=0,
                reason="",
                peer_key=peer_key,
                should_log=False,
                _lease=lease,
            )

    def release_inflight(
        self,
        decision_or_lease: LoginRateLimitDecision | _InflightLease | None,
    ) -> None:
        """Idempotently release direct-object inflight lease counters regardless of policy/eviction."""
        lease = getattr(decision_or_lease, "_lease", decision_or_lease)
        if lease is None or not isinstance(lease, _InflightLease):
            return
        with self._lock:
            if lease.released:
                return
            lease.released = True
            if lease.used_trusted_pool:
                self._trusted_inflight = max(0, self._trusted_inflight - 1)
            else:
                self._untrusted_inflight = max(0, self._untrusted_inflight - 1)
            lease.ip_bucket.inflight = max(0, lease.ip_bucket.inflight - 1)
            lease.ip_user_bucket.inflight = max(0, lease.ip_user_bucket.inflight - 1)
            if lease.user_bucket is not None:
                lease.user_bucket.inflight = max(0, lease.user_bucket.inflight - 1)

    def record_failure(self, peer_key: str, user_key: str) -> None:
        """Record an authentication failure across Scope 1, Scope 2, and (if untrusted) Scope 3."""
        with self._lock:
            p = self._policy
            if not p.enabled:
                return
            now = self._clock()
            pair = (peer_key, user_key)
            exp_ts = self._trusted_ip_user.get(pair)
            if exp_ts is not None and now >= exp_ts:
                self._remove_trusted_pair_unlocked(peer_key, user_key)
                is_trusted_pair = False
            else:
                is_trusted_pair = exp_ts is not None

            ip_cap, user_cap, _trusted_cap, ip_user_cap = self._partition_caps(p.max_keys)

            # Scope 1: Per-IP
            ip_b = self._get_or_create_ip_bucket_unlocked(peer_key, ip_cap, p, now)
            self._prune_failure_bucket_unlocked(ip_b, p.ip_failure_threshold, p, now)
            ip_b.last_seen = now
            ip_b.failure_timestamps.append(now)
            ip_b.consecutive_failures += 1
            if ip_b.consecutive_failures >= p.ip_failure_threshold:
                over = ip_b.consecutive_failures - p.ip_failure_threshold
                ttl = min(
                    p.max_backoff_seconds,
                    p.base_backoff_seconds * (2.0 ** min(over, 20)),
                )
                ip_b.blocked_until = max(ip_b.blocked_until, now + ttl)
                ip_b.last_backoff_ttl = max(ip_b.last_backoff_ttl, ttl)

            # Scope 2: Per-(IP, User)
            ipu_b = self._get_or_create_ip_user_bucket_unlocked(pair, ip_user_cap, p, now)
            self._prune_failure_bucket_unlocked(ipu_b, p.ip_user_failure_threshold, p, now)
            ipu_b.last_seen = now
            ipu_b.failure_timestamps.append(now)
            ipu_b.consecutive_failures += 1
            if ipu_b.consecutive_failures >= p.ip_user_failure_threshold:
                over = ipu_b.consecutive_failures - p.ip_user_failure_threshold
                ttl = min(
                    p.max_backoff_seconds,
                    p.base_backoff_seconds * (2.0 ** min(over, 20)),
                )
                ipu_b.blocked_until = max(ipu_b.blocked_until, now + ttl)
                ipu_b.last_backoff_ttl = max(ipu_b.last_backoff_ttl, ttl)
                if is_trusted_pair:
                    self._remove_trusted_pair_unlocked(peer_key, user_key)

            # Scope 3: Global Per-User (untrusted pairs only, origin-capped)
            if not is_trusted_pair:
                usr_b = self._get_or_create_user_bucket_unlocked(user_key, user_cap, p, now)
                self._prune_failure_bucket_unlocked(usr_b, p.username_failure_threshold, p, now)
                usr_b.last_seen = now

                per_origin_cap = min(
                    p.ip_user_failure_threshold,
                    max(1, p.username_failure_threshold - 1),
                )
                origin_key = derive_scope3_origin_key(peer_key)
                orig_dq = usr_b.origin_failures.get(origin_key)
                if orig_dq is None:
                    if len(usr_b.origin_failures) >= MAX_TRACKED_ORIGINS_PER_USER:
                        usr_b.origin_failures.popitem(last=False)
                    orig_dq = deque()
                    usr_b.origin_failures[origin_key] = orig_dq
                else:
                    usr_b.origin_failures.move_to_end(origin_key)
                    cutoff = now - p.window_seconds
                    while orig_dq and orig_dq[0] <= cutoff:
                        orig_dq.popleft()

                if len(orig_dq) < per_origin_cap:
                    orig_dq.append(now)
                    usr_b.failure_timestamps.append(now)
                    usr_b.consecutive_failures += 1
                    if usr_b.consecutive_failures >= p.username_failure_threshold:
                        over = usr_b.consecutive_failures - p.username_failure_threshold
                        eff_user_max = min(
                            p.username_max_backoff_seconds, p.max_backoff_seconds
                        )
                        ttl = min(
                            eff_user_max,
                            p.base_backoff_seconds * (2.0 ** min(over, 20)),
                        )
                        usr_b.blocked_until = max(usr_b.blocked_until, now + ttl)
                        usr_b.last_backoff_ttl = max(usr_b.last_backoff_ttl, ttl)

    def record_success(self, peer_key: str, user_key: str) -> None:
        """Reset Scope 2 for (peer, user) and upsert trusted pair (never resetting Scope 1 or 3)."""
        with self._lock:
            p = self._policy
            if not p.enabled:
                return
            now = self._clock()
            pair = (peer_key, user_key)
            ipu_b = self._ip_user_entries.get(pair)
            if ipu_b is not None:
                ipu_b.failure_timestamps.clear()
                ipu_b.consecutive_failures = 0
                ipu_b.blocked_until = -math.inf
                ipu_b.last_backoff_ttl = 0.0
                ipu_b.last_seen = now
                self._ip_user_entries.move_to_end(pair)

            _, _, trusted_cap, _ = self._partition_caps(p.max_keys)
            self._upsert_trusted_pair_unlocked(peer_key, user_key, trusted_cap, now)
