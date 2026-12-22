"""Pure-stdlib VT100 fixed bottom HUD mux, stream sanitizer, hotkey engine, and shadow tracker.

Zero top-level imports of prompt_toolkit, rich, grpc, or litellm.
Strictly event-driven: zero clocks, uptime timers, byte counters, or background polling threads.
"""

from __future__ import annotations

import asyncio
import codecs
import contextlib
import datetime
import errno
import fcntl
import os
import re
import select
import struct
import sys
import termios
import threading
import time
import tty
import unicodedata
from collections import deque
from collections.abc import Mapping
from dataclasses import dataclass
from typing import TYPE_CHECKING, Any

if TYPE_CHECKING:
    from collections.abc import Callable, Iterable, Iterator

_UTC = datetime.timezone.utc  # noqa: UP017

DEFAULT_HUD_HOTKEYS: dict[str, str] = {
    "accept": "ctrl+f",
    "next": "alt+]",
    "prev": "alt+[",
    "popup": "ctrl+/",
}
MAX_HUD_HOTKEYS_FILE_BYTES = 16 * 1024

MIN_HUD_ROWS = 8
MIN_HUD_COLS = 40
MAX_WRITE_RETRIES = 50
DECSC_ORPHAN_TTL_SECONDS = 0.250
MAX_DECSC_DEFER_SECONDS = 0.500
SYNC_OUTPUT_ORPHAN_TTL_SECONDS = 0.250
MAX_HUD_TRACE_CHUNK_BYTES = 4096
HUD_TRACE_ENV_VAR = "CONNPY_HUD_TRACE"
ESC_PENDING_TIMEOUT_SECONDS = 0.025
WINCH_DEBOUNCE_SECONDS = 0.020
MAX_MODAL_BACKLOG_BYTES = 256 * 1024
MAX_ANSI_TAIL_BYTES = 32
MAX_ESC_PENDING_BYTES = 256

ESC_INTRODUCER_SECONDS: frozenset[int] = frozenset(b"[]OP_^X\\()*+")
_BRACKETED_PASTE_START = b"\x1b[200~"
_BRACKETED_PASTE_END = b"\x1b[201~"
_TRUNCATION_MARKER = b"\r\n[... output truncated while popup open ...]\r\n"

_ANSI_STRIP_RE = re.compile(
    r"\x1b\][^\x07\x1b]*(?:\x07|\x1b\\)"
    r"|\x1b\[[0-?]*[ -/]*[@-~]"
    r"|\x1b[ -/]+[0-~]"
    r"|\x1b[0-Z\\^_\x60a-~]"
    r"|\x1b\[[0-?]*[ -/]*\Z"
    r"|\x1b[ -/]*\Z"
)
_CTRL_AND_BIDI_RE = re.compile(
    r"[\x00-\x1f\x7f-\x9f\u200e\u200f\u202a-\u202e\u2066-\u2069]"
)

# Lazy-safe copy fallback matches connpy.utils when run standalone.
try:
    from ..exceptions import InvalidConfigurationError
    from ..utils import (
        KEEPALIVE_BLOCKED_TAIL_RE,
        VERTICAL_CURSOR_UP_RE,
        resolve_os_family,
    )
except ImportError:  # pragma: no cover - standalone spec_from_file_location safety
    class InvalidConfigurationError(Exception):  # type: ignore[no-redef]
        pass

    VERTICAL_CURSOR_UP_RE = re.compile(r"\x1b\[[0-9;]{0,32}[AHf]|\x1bM")
    KEEPALIVE_BLOCKED_TAIL_RE = re.compile(
        r"(?i:"
        r"enter[ \t]+passphrase(?:[ \t]+for[ \t]+key)?\b"
        r"|\b(?:password|passphrase|passcode)\b[^\r\n]{0,96}:[ \t]*$"
        r"|^[ \t]*(?:enable[ \t]+)?secret[ \t]*:[ \t]*$"
        r"|\b(?:username|user[ \t]+name|login[ \t]+as)[ \t]*:[ \t]*$"
        r"|(?:^|[ \t])login[ \t]*:[ \t]*$"
        r"|(?:^|[ \t])(?:password|passphrase|passcode|username|verification[ \t]+code|otp|mfa|2fa)[ \t]*[?:>][ \t]*$"
        r"|\byes/no\b"
        r"|[\(\[](?:y/n|yes/no)(?:/[^)\]\r\n]{1,32})?[\)\]][ \t]*[?:>]?[ \t]*$"
        r"|are[ \t]+you[ \t]+sure[ \t]+you[ \t]+want[ \t]+to[ \t]+continue"
        r"|\b(?:verification[ \t]+code|security[ \t]+code|authenticator[ \t]+code"
        r"|one-time[ \t]+(?:password|code)|mfa(?:[ \t]+(?:code|token))?"
        r"|2fa(?:[ \t]+(?:code|token))?|totp|otp|token[ \t]+code|pin)"
        r"[ \t]*(?:\([^)\r\n]{0,32}\))?[ \t]*:[ \t]*$"
        r"|\benter[ \t]+(?:verification[ \t]+code|security[ \t]+code|authenticator[ \t]+code|otp|mfa|2fa|totp|passcode|token|pin)\b"
        r"|^[ \t]*\[\?\](?:[ \t]+|$)"
        r"|(?:^|[ \t])(?:--+[ \t]*more[ \t]*--+|<---+[ \t]*more[ \t]*---+>|---\([ \t]*more[^)\r\n]{0,24}\)---)[ \t]*$"
        r"|^[ \t]*(?:lines[ \t]+\d+-\d+(?:/\d+)?[ \t]*)?\(END\)[ \t]*$"
        r")"
    )

    OS_FAMILIES: dict[str, frozenset[str]] = {
        "nos_6wind": frozenset({"6wind", "vrouter", "6wind_vrouter", "nos_6wind"}),
        "nos_cisco": frozenset({
            "cisco",
            "cisco_ios",
            "cisco_xe",
            "cisco_xr",
            "ios",
            "iosxe",
            "iosxr",
            "nxos",
            "nos_cisco",
        }),
        "nos_junos": frozenset({"junos", "juniper", "nos_junos"}),
        "nos_arista": frozenset({"arista", "arista_eos", "eos", "nos_arista"}),
        "linux": frozenset({
            "linux",
            "ubuntu",
            "debian",
            "rhel",
            "centos",
            "rocky",
            "alma",
            "fedora",
            "alpine",
        }),
    }

    _OS_RAW_ALLOWED_RE = re.compile(r"\A[A-Za-z0-9 ._-]+\Z", re.ASCII)
    _OS_ALIAS_TOKEN_RE = re.compile(r"\A[a-z0-9][a-z0-9 ._-]{0,63}\Z", re.ASCII)

    OS_ALIAS_MAP: dict[str, str] = {
        "cisco ios xr": "iosxr",
        "cisco_xr": "iosxr",
        "cisco-xr": "iosxr",
        "cisco ios-xr": "iosxr",
        "ios-xr": "iosxr",
        "ios xr": "iosxr",
        "iosxr": "iosxr",
        "cisco ios xe": "iosxe",
        "cisco_xe": "iosxe",
        "cisco-xe": "iosxe",
        "cisco ios-xe": "iosxe",
        "ios-xe": "iosxe",
        "ios xe": "iosxe",
        "iosxe": "iosxe",
        "cisco nx-os": "nxos",
        "cisco nxos": "nxos",
        "cisco_nxos": "nxos",
        "nx-os": "nxos",
        "nx os": "nxos",
        "nxos": "nxos",
        "cisco ios": "cisco",
        "cisco_ios": "cisco",
        "cisco-ios": "cisco",
        "ios": "cisco",
        "nos_cisco": "cisco",
        "cisco": "cisco",
        "junos router": "junos",
        "juniper": "junos",
        "juniper junos": "junos",
        "nos_junos": "junos",
        "junos": "junos",
        "debian": "linux",
        "ubuntu": "linux",
        "openwrt": "linux",
        "rhel": "linux",
        "centos": "linux",
        "rocky": "linux",
        "alma": "linux",
        "fedora": "linux",
        "alpine": "linux",
        "linux": "linux",
        "6wind": "6wind",
        "vrouter": "6wind",
        "6wind_vrouter": "6wind",
        "6wind vrouter": "6wind",
        "nos_6wind": "6wind",
        "arista": "arista",
        "arista_eos": "arista",
        "arista eos": "arista",
        "eos": "arista",
        "nos_arista": "arista",
    }

    def normalize_os_raw(raw_os: Any) -> str:
        """Normalize a raw OS tag/string into lowercase collapsed form or 'unknown'."""
        if not isinstance(raw_os, str) or len(raw_os) > 256:
            return "unknown"
        if not _OS_RAW_ALLOWED_RE.fullmatch(raw_os):
            return "unknown"
        stripped = raw_os.strip(" ").lower()
        collapsed = re.sub(r" +", " ", stripped)
        if not _OS_ALIAS_TOKEN_RE.fullmatch(collapsed):
            return "unknown"
        return collapsed

    def normalize_os_alias(raw_os: Any) -> str:
        """Normalize a raw OS string and map known vendor/platform aliases to canonical tokens."""
        collapsed = normalize_os_raw(raw_os)
        if collapsed == "unknown":
            return "unknown"
        return OS_ALIAS_MAP.get(collapsed, collapsed)

    def resolve_os_family(raw_os: Any) -> str:
        """Normalize an OS string into a known OS family or 'unknown'."""
        norm = normalize_os_alias(raw_os)
        if norm == "unknown":
            return "unknown"
        for family, aliases in OS_FAMILIES.items():
            if norm in aliases:
                return family
        return "unknown"


class HudWriteStalledError(OSError):
    """Raised internally by _write_all_locked after retry exhaustion on EAGAIN/BlockingIOError."""


# Pure-stdlib theme engine (mirrors connpy.printer without importing printer or rich).
_DEFAULT_DARK_STYLES: dict[str, str] = {
    "info": "#00ffff",
    "warning": "#ffff00",
    "error": "#ff0000",
    "success": "#00ff00",
    "debug": "#888888",
    "header": "bold #00ffff",
    "key": "bold #00ffff",
    "border": "#00ffff",
    "pass": "bold #00ff00",
    "fail": "bold #ff0000",
    "engineer": "#5fafff",
    "architect": "#9370db",
    "ai_status": "bold #00ff00",
    "user_prompt": "bold #00afd7",
    "unavailable": "#d78700",
    "contrast": "#bbbbbb",
    "hud_bg": "#262626",
    "hud_fg": "#e4e4e4",
}

_DEFAULT_LIGHT_STYLES: dict[str, str] = {
    "info": "#00008b",
    "warning": "#d78700",
    "error": "#cd0000",
    "success": "#006400",
    "debug": "#777777",
    "header": "bold #00008b",
    "key": "bold #00008b",
    "border": "#00008b",
    "pass": "bold #006400",
    "fail": "bold #cd0000",
    "engineer": "#00008b",
    "architect": "#8b008b",
    "ai_status": "bold #006400",
    "user_prompt": "bold #00008b",
    "unavailable": "#666666",
    "contrast": "#777777",
    "hud_bg": "#e4e4e4",
    "hud_fg": "#1c1c1c",
}

LUMINANCE_SAMPLE_KEYS: tuple[str, ...] = (
    "info",
    "user_prompt",
    "engineer",
    "architect",
    "header",
    "success",
)

_STYLE_MODIFIERS: frozenset[str] = frozenset({
    "bold",
    "dim",
    "italic",
    "underline",
    "underline2",
    "blink",
    "blink2",
    "reverse",
    "conceal",
    "strike",
    "frame",
    "encircle",
    "overline",
    "not",
    "default",
    "none",
})

_NAMED_COLOR_RGB: dict[str, tuple[int, int, int]] = {
    "black": (0, 0, 0),
    "red": (128, 0, 0),
    "green": (0, 128, 0),
    "yellow": (128, 128, 0),
    "blue": (0, 0, 128),
    "magenta": (128, 0, 128),
    "cyan": (0, 128, 128),
    "white": (192, 192, 192),
    "bright_black": (128, 128, 128),
    "bright_red": (255, 0, 0),
    "bright_green": (0, 255, 0),
    "bright_yellow": (255, 255, 0),
    "bright_blue": (0, 0, 255),
    "bright_magenta": (255, 0, 255),
    "bright_cyan": (0, 255, 255),
    "bright_white": (255, 255, 255),
    "grey": (128, 128, 128),
    "gray": (128, 128, 128),
    "navy_blue": (0, 0, 135),
    "navy": (0, 0, 128),
    "dark_blue": (0, 0, 139),
    "dark_green": (0, 100, 0),
    "dark_red": (135, 0, 0),
    "dark_magenta": (139, 0, 139),
    "dark_cyan": (0, 139, 139),
    "dark_orange": (255, 135, 0),
    "orange": (215, 135, 0),
    "orange3": (215, 135, 0),
    "orange1": (255, 175, 0),
    "gold1": (255, 215, 0),
    "purple": (128, 0, 128),
    "medium_purple": (147, 112, 219),
    "sky_blue": (95, 175, 255),
    "sky_blue1": (95, 175, 255),
    "deep_sky_blue3": (0, 175, 215),
}

_STYLE_TOKEN_RE = re.compile(r"rgb\([^)]*\)|color\([^)]*\)|\S+")
_HEX6_RE = re.compile(r"^#([0-9a-f]{6})$")
_HEX3_RE = re.compile(r"^#([0-9a-f]{3})$")
_GREY_NN_RE = re.compile(r"^gr[ea]y(\d{1,3})$")
_COLOR_IDX_RE = re.compile(r"^color\(\s*(\d{1,3})\s*\)$")
_RGB_FUNC_RE = re.compile(r"^rgb\(\s*(\d{1,3})\s*,\s*(\d{1,3})\s*,\s*(\d{1,3})\s*\)$")
_ANSI_16_RGB: tuple[tuple[int, int, int], ...] = (
    (0, 0, 0),
    (128, 0, 0),
    (0, 128, 0),
    (128, 128, 0),
    (0, 0, 128),
    (128, 0, 128),
    (0, 128, 128),
    (192, 192, 192),
    (128, 128, 128),
    (255, 0, 0),
    (0, 255, 0),
    (255, 255, 0),
    (0, 0, 255),
    (255, 0, 255),
    (0, 255, 255),
    (255, 255, 255),
)
_CUBE_LEVELS: tuple[int, ...] = (0, 95, 135, 175, 215, 255)


def _xterm256_to_rgb(idx: int) -> tuple[int, int, int]:
    if idx < 16:
        return _ANSI_16_RGB[idx]
    if idx < 232:
        n = idx - 16
        return (
            _CUBE_LEVELS[n // 36],
            _CUBE_LEVELS[(n // 6) % 6],
            _CUBE_LEVELS[n % 6],
        )
    v = 8 + 10 * (idx - 232)
    return (v, v, v)


def _rgb_to_xterm256(r: int, g: int, b: int) -> int:
    def _nearest_cube(val: int) -> int:
        best_i = 0
        best_d = 10**9
        for i, lvl in enumerate(_CUBE_LEVELS):
            d = (val - lvl) ** 2
            if d < best_d:
                best_d = d
                best_i = i
        return best_i

    ri, gi, bi = _nearest_cube(r), _nearest_cube(g), _nearest_cube(b)
    cr, cg, cb = _CUBE_LEVELS[ri], _CUBE_LEVELS[gi], _CUBE_LEVELS[bi]
    cube_dist = (r - cr) ** 2 + (g - cg) ** 2 + (b - cb) ** 2
    cube_idx = 16 + 36 * ri + 6 * gi + bi

    avg = (r + g + b) / 3.0
    gray_i = max(0, min(23, round((avg - 8.0) / 10.0)))
    gv = 8 + 10 * gray_i
    gray_dist = (r - gv) ** 2 + (g - gv) ** 2 + (b - gv) ** 2
    gray_idx = 232 + gray_i
    return gray_idx if gray_dist < cube_dist else cube_idx


def _rgb_to_hex(rgb: tuple[int, int, int]) -> str:
    return f"#{rgb[0]:02x}{rgb[1]:02x}{rgb[2]:02x}"


def _resolve_color_token_rgb(token: str) -> tuple[int, int, int] | None:
    if token in _NAMED_COLOR_RGB:
        return _NAMED_COLOR_RGB[token]
    m6 = _HEX6_RE.match(token)
    if m6:
        hx = m6.group(1)
        return (int(hx[0:2], 16), int(hx[2:4], 16), int(hx[4:6], 16))
    m3 = _HEX3_RE.match(token)
    if m3:
        hx = m3.group(1)
        return (int(hx[0] * 2, 16), int(hx[1] * 2, 16), int(hx[2] * 2, 16))
    mg = _GREY_NN_RE.match(token)
    if mg:
        pct = int(mg.group(1))
        if 0 <= pct <= 100:
            v = round(pct * 255 / 100)
            return (v, v, v)
        return None
    mc = _COLOR_IDX_RE.match(token)
    if mc:
        idx = int(mc.group(1))
        if 0 <= idx <= 255:
            return _xterm256_to_rgb(idx)
        return None
    mr = _RGB_FUNC_RE.match(token)
    if mr:
        r, g, b = int(mr.group(1)), int(mr.group(2)), int(mr.group(3))
        if 0 <= r <= 255 and 0 <= g <= 255 and 0 <= b <= 255:
            return (r, g, b)
        return None
    return None


def _parse_style_rgb(spec: str, *, mode: str = "fg") -> tuple[int, int, int] | None:
    """Pure-stdlib Rich style foreground/background RGB parser."""
    if not isinstance(spec, str) or not spec.strip():
        return None
    tokens = _STYLE_TOKEN_RE.findall(spec.strip().lower())
    if mode == "bg":
        for i, tok in enumerate(tokens):
            if tok == "on" and i + 1 < len(tokens):
                return _resolve_color_token_rgb(tokens[i + 1])
        for tok in tokens:
            if tok in _STYLE_MODIFIERS or tok == "on":
                continue
            rgb = _resolve_color_token_rgb(tok)
            if rgb is not None:
                return rgb
        return None

    i = 0
    while i < len(tokens):
        tok = tokens[i]
        if tok == "on":
            i += 2
            continue
        if tok in _STYLE_MODIFIERS:
            i += 1
            continue
        rgb = _resolve_color_token_rgb(tok)
        if rgb is not None:
            return rgb
        i += 1
    return None


def _relative_luminance(rgb: tuple[int, int, int]) -> float:
    return (0.2126 * rgb[0] + 0.7152 * rgb[1] + 0.0722 * rgb[2]) / 255.0


def _fg_sgr(rgb: tuple[int, int, int], *, bold: bool = False, truecolor: bool = False) -> str:
    if truecolor:
        color = f"38;2;{rgb[0]};{rgb[1]};{rgb[2]}"
    else:
        color = f"38;5;{_rgb_to_xterm256(rgb[0], rgb[1], rgb[2])}"
    return f"\x1b[1;{color}m" if bold else f"\x1b[{color}m"


def _bg_sgr(rgb: tuple[int, int, int], *, truecolor: bool = False) -> str:
    if truecolor:
        return f"\x1b[48;2;{rgb[0]};{rgb[1]};{rgb[2]}m"
    return f"\x1b[48;5;{_rgb_to_xterm256(rgb[0], rgb[1], rgb[2])}m"


@dataclass(frozen=True)
class HudPalette:
    """Theme-compiled SGR palette for HUD, Copilot Row-R overlays, and completion popup."""

    is_light_bg: bool
    bg_hex: str
    fg_hex: str
    bg_sgr: str
    fg_sgr: str
    reset_span_sgr: str
    bce_tail: bytes
    dim_sgr: str
    info_sgr: str
    bold_info_sgr: str
    success_sgr: str
    bold_success_sgr: str
    warning_sgr: str
    bold_warning_sgr: str
    error_sgr: str
    bold_error_sgr: str
    engineer_sgr: str
    bold_engineer_sgr: str
    architect_sgr: str
    bold_architect_sgr: str
    user_prompt_sgr: str
    border_sgr: str
    selected_sgr: str = "\x1b[1;7m"


def compile_hud_palette(
    styles: Mapping[str, str] | HudPalette | str | None = None,
    *,
    truecolor: bool | None = None,
) -> HudPalette:
    """Compile a connpy theme mapping (or preset name) into a pure-stdlib HudPalette."""
    if isinstance(styles, HudPalette):
        return styles

    if isinstance(styles, str):
        active = (
            _DEFAULT_LIGHT_STYLES.copy()
            if styles.strip().lower() == "light"
            else _DEFAULT_DARK_STYLES.copy()
        )
    elif isinstance(styles, Mapping) and styles:
        active = {k: v for k, v in _DEFAULT_DARK_STYLES.items() if k not in ("hud_bg", "hud_fg")}
        for key, value in styles.items():
            if key in _DEFAULT_DARK_STYLES and isinstance(value, str) and value.strip():
                active[key] = value.strip()
    else:
        active = _DEFAULT_DARK_STYLES.copy()

    if "hud_bg" not in active:
        samples: list[tuple[int, int, int]] = []
        for sample_key in LUMINANCE_SAMPLE_KEYS:
            spec = active.get(sample_key)
            if spec:
                rgb = _parse_style_rgb(spec, mode="fg")
                if rgb is not None:
                    samples.append(rgb)
        if samples and (sum(_relative_luminance(rgb) for rgb in samples) / len(samples)) < 0.42:
            active["hud_bg"] = "#e4e4e4"
            active.setdefault("hud_fg", "#1c1c1c")
        else:
            active["hud_bg"] = "#262626"
            active.setdefault("hud_fg", "#e4e4e4")
    elif "hud_fg" not in active:
        bg_check = _parse_style_rgb(active["hud_bg"], mode="bg")
        active["hud_fg"] = (
            "#1c1c1c"
            if (bg_check is not None and _relative_luminance(bg_check) >= 0.50)
            else "#e4e4e4"
        )

    bg_rgb = _parse_style_rgb(active.get("hud_bg", ""), mode="bg") or (38, 38, 38)
    is_light_bg = _relative_luminance(bg_rgb) >= 0.50
    default_fg = (28, 28, 28) if is_light_bg else (228, 228, 228)
    fg_rgb = _parse_style_rgb(active.get("hud_fg", ""), mode="fg") or default_fg
    use_tc = (
        os.environ.get("COLORTERM", "").strip().lower() in ("truecolor", "24bit")
        if truecolor is None
        else bool(truecolor)
    )

    bg_sgr = _bg_sgr(bg_rgb, truecolor=use_tc)
    fg_sgr = _fg_sgr(fg_rgb, truecolor=use_tc)

    def _sem(key: str, fallback: tuple[int, int, int], *, bold: bool = False) -> str:
        rgb = _parse_style_rgb(active.get(key, ""), mode="fg") or fallback
        return _fg_sgr(rgb, bold=bold, truecolor=use_tc)

    user_prompt_spec = active.get("user_prompt", "")
    user_prompt_bold = "bold" in _STYLE_TOKEN_RE.findall(user_prompt_spec.lower())

    return HudPalette(
        is_light_bg=is_light_bg,
        bg_hex=_rgb_to_hex(bg_rgb),
        fg_hex=_rgb_to_hex(fg_rgb),
        bg_sgr=bg_sgr,
        fg_sgr=fg_sgr,
        reset_span_sgr=f"\x1b[22m{fg_sgr}",
        bce_tail=f"{bg_sgr}\x1b[K\x1b[0m".encode("ascii"),
        dim_sgr=f"\x1b[2m{fg_sgr}",
        info_sgr=_sem("info", (0, 255, 255)),
        bold_info_sgr=_sem("info", (0, 255, 255), bold=True),
        success_sgr=_sem("success", (0, 255, 0)),
        bold_success_sgr=_sem("success", (0, 255, 0), bold=True),
        warning_sgr=_sem("warning", (255, 255, 0)),
        bold_warning_sgr=_sem("warning", (255, 255, 0), bold=True),
        error_sgr=_sem("error", (255, 0, 0)),
        bold_error_sgr=_sem("error", (255, 0, 0), bold=True),
        engineer_sgr=_sem("engineer", (95, 175, 255)),
        bold_engineer_sgr=_sem("engineer", (95, 175, 255), bold=True),
        architect_sgr=_sem("architect", (147, 112, 219)),
        bold_architect_sgr=_sem("architect", (147, 112, 219), bold=True),
        user_prompt_sgr=_sem("user_prompt", (0, 175, 215), bold=user_prompt_bold),
        border_sgr=_sem("border", (0, 255, 255)),
        selected_sgr="\x1b[1;7m",
    )


@dataclass(frozen=True)
class KeyEvent:
    kind: str
    text: str = ""


class AsyncRawStdinReader:
    """Single turn-scoped raw-TTY asyncio stdin reader with incremental UTF-8 and EOF guard."""

    def __init__(
        self,
        stdin_fd: int,
        loop: asyncio.AbstractEventLoop | None = None,
        *,
        esc_timeout: float = ESC_PENDING_TIMEOUT_SECONDS,
    ) -> None:
        self.stdin_fd = stdin_fd
        self._loop = loop
        self._esc_timeout = esc_timeout
        self._queue: asyncio.Queue[bytes] = asyncio.Queue()
        self._pending_buf = bytearray()
        self._unconsumed_events: deque[KeyEvent] = deque()
        self._utf8_decoder = codecs.getincrementaldecoder("utf-8")("replace")
        self._reader_attached = False
        self._eof = False
        self._orig_fl: int | None = None
        self._orig_termios: list | None = None

    def __enter__(self) -> AsyncRawStdinReader:  # noqa: PYI034
        if self._loop is None:
            self._loop = asyncio.get_running_loop()
        with contextlib.suppress(OSError, ValueError):
            self._orig_fl = fcntl.fcntl(self.stdin_fd, fcntl.F_GETFL)
            fcntl.fcntl(self.stdin_fd, fcntl.F_SETFL, self._orig_fl | os.O_NONBLOCK)
        is_tty = False
        with contextlib.suppress(OSError, ValueError):
            is_tty = os.isatty(self.stdin_fd)
        if is_tty:
            with contextlib.suppress(OSError, termios.error, ValueError):
                self._orig_termios = termios.tcgetattr(self.stdin_fd)
                tty.setraw(self.stdin_fd, when=termios.TCSANOW)
        self._loop.add_reader(self.stdin_fd, self._on_read_ready)
        self._reader_attached = True
        return self

    def __exit__(self, exc_type, exc, tb) -> None:
        self.close()

    def close(self) -> None:
        if self._reader_attached and self._loop is not None:
            with contextlib.suppress(Exception):
                self._loop.remove_reader(self.stdin_fd)
            self._reader_attached = False
        if self._orig_fl is not None:
            with contextlib.suppress(OSError, ValueError):
                fcntl.fcntl(self.stdin_fd, fcntl.F_SETFL, self._orig_fl)
            self._orig_fl = None
        if self._orig_termios is not None:
            with contextlib.suppress(OSError, termios.error, ValueError):
                termios.tcsetattr(self.stdin_fd, termios.TCSANOW, self._orig_termios)
            self._orig_termios = None

    def _detach_reader_eof(self) -> None:
        self._eof = True
        if self._reader_attached and self._loop is not None:
            with contextlib.suppress(Exception):
                self._loop.remove_reader(self.stdin_fd)
            self._reader_attached = False

    def _on_read_ready(self) -> None:
        try:
            data = os.read(self.stdin_fd, 1024)
        except BlockingIOError:
            return
        except OSError as exc:
            if exc.errno in (errno.EAGAIN, errno.EWOULDBLOCK, errno.EINTR):
                return
            data = b""
        if not data:
            self._detach_reader_eof()
            self._queue.put_nowait(b"")
            return
        self._queue.put_nowait(data)

    def _drain_queue_nowait(self) -> None:
        while True:
            try:
                chunk = self._queue.get_nowait()
            except asyncio.QueueEmpty:
                break
            if not chunk:
                self._eof = True
            else:
                self._pending_buf.extend(chunk)

    @staticmethod
    def _classify_esc_sequence(seq: bytes) -> KeyEvent | None:
        exact: dict[bytes, str] = {
            b"\x1b\r": "newline",
            b"\x1b\n": "newline",
            b"\x1b[13u": "enter",
            b"\x1b[13;1u": "enter",
            b"\x1b[10;5u": "newline",
            b"\x1b[13;2u": "newline",
            b"\x1b[13;3u": "newline",
            b"\x1b[13;5u": "newline",
            b"\x1b[27;2;13~": "newline",
            b"\x1b[27;3;13~": "newline",
            b"\x1b[27;5;13~": "newline",
            b"\x1b[47;5u": "c-slash",
            b"\x1b[31;5u": "c-slash",
            b"\x1b[27;5;47~": "c-slash",
            b"\x1b[27;5;31~": "c-slash",
            b"\x1b[27u": "escape",
            b"\x1b[27;1u": "escape",
            b"\x1b[9u": "tab",
            b"\x1b[9;1u": "tab",
            b"\x1b[1;5A": "c-up",
            b"\x1b[5A": "c-up",
            b"\x1b[1;5B": "c-down",
            b"\x1b[5B": "c-down",
            b"\x1b[A": "up",
            b"\x1bOA": "up",
            b"\x1b[B": "down",
            b"\x1bOB": "down",
            b"\x1b[C": "right",
            b"\x1bOC": "right",
            b"\x1b[D": "left",
            b"\x1bOD": "left",
            b"\x1b[H": "home",
            b"\x1bOH": "home",
            b"\x1b[1~": "home",
            b"\x1b[7~": "home",
            b"\x1b[F": "end",
            b"\x1bOF": "end",
            b"\x1b[4~": "end",
            b"\x1b[8~": "end",
            b"\x1b[3~": "delete",
            b"\x1b[5~": "pageup",
            b"\x1b[6~": "pagedown",
        }
        kind = exact.get(seq)
        return KeyEvent(kind) if kind is not None else None

    @staticmethod
    def _inspect_esc_prefix(buf: bytearray) -> tuple[str, int]:
        """Return (status, length): 'complete', 'incomplete', or 'paste_start'."""
        n = len(buf)
        if n == 0:
            return "incomplete", 0
        if n == 1:
            return "incomplete", 1
        second = buf[1]
        if second == 0x1B:
            return "complete", 1
        if second == ord("["):
            if buf.startswith(_BRACKETED_PASTE_START):
                return "paste_start", len(_BRACKETED_PASTE_START)
            if n < len(_BRACKETED_PASTE_START) and _BRACKETED_PASTE_START.startswith(buf):
                return "incomplete", n
            j = 2
            while j < n and 0x20 <= buf[j] <= 0x3F:
                j += 1
            if j >= n:
                return ("incomplete", n) if n < 64 else ("complete", n)
            return "complete", j + 1
        if second == ord("O"):
            return ("incomplete", n) if n < 3 else ("complete", 3)
        if second == ord("]"):
            bel = buf.find(b"\x07", 2)
            st = buf.find(b"\x1b\\", 2)
            if bel != -1 and (st == -1 or bel < st):
                return "complete", bel + 1
            if st != -1:
                return "complete", st + 2
            return ("incomplete", n) if n < 128 else ("complete", n)
        return "complete", 2

    def _flush_pending_utf8(self) -> KeyEvent | None:
        flushed = self._utf8_decoder.decode(b"", final=True)
        self._utf8_decoder.reset()
        if flushed:
            return KeyEvent("char", flushed)
        return None

    async def _read_next_wire_key(self) -> KeyEvent:
        """Read strictly fresh wire events without popping _unconsumed_events."""
        while True:
            self._drain_queue_nowait()

            if not self._pending_buf:
                if self._eof:
                    flushed = self._flush_pending_utf8()
                    if flushed is not None:
                        return flushed
                    return KeyEvent("eof")
                chunk = await self._queue.get()
                if not chunk:
                    self._eof = True
                else:
                    self._pending_buf.extend(chunk)
                continue

            b = self._pending_buf[0]
            if b < 0x20 or b == 0x7F:
                flushed = self._flush_pending_utf8()
                if flushed is not None:
                    return flushed

            if b == 0x1B:
                status, seq_len = self._inspect_esc_prefix(self._pending_buf)
                if status == "incomplete":
                    if self._eof:
                        raw_esc = bytes(self._pending_buf)
                        self._pending_buf.clear()
                        return KeyEvent("escape") if len(raw_esc) == 1 else (
                            self._classify_esc_sequence(raw_esc) or KeyEvent("escape")
                        )
                    # Keep partial ESC bytes intact in _pending_buf across cancellation.
                    try:
                        chunk = await asyncio.wait_for(
                            self._queue.get(),
                            timeout=self._esc_timeout,
                        )
                    except (asyncio.TimeoutError, TimeoutError):  # noqa: UP041
                        raw_esc = bytes(self._pending_buf)
                        self._pending_buf.clear()
                        if raw_esc == b"\x1b":
                            return KeyEvent("escape")
                        ev = self._classify_esc_sequence(raw_esc)
                        if ev is not None:
                            return ev
                        continue
                    if not chunk:
                        self._eof = True
                    else:
                        self._pending_buf.extend(chunk)
                    continue

                if status == "paste_start":
                    del self._pending_buf[:seq_len]
                    paste_bytes = bytearray()
                    while True:
                        self._drain_queue_nowait()
                        end_pos = self._pending_buf.find(_BRACKETED_PASTE_END)
                        if end_pos != -1:
                            paste_bytes.extend(self._pending_buf[:end_pos])
                            del self._pending_buf[: end_pos + len(_BRACKETED_PASTE_END)]
                            break
                        if self._eof:
                            paste_bytes.extend(self._pending_buf)
                            self._pending_buf.clear()
                            break
                        keep = min(len(self._pending_buf), len(_BRACKETED_PASTE_END) - 1)
                        if keep < len(self._pending_buf):
                            paste_bytes.extend(self._pending_buf[:-keep])
                            del self._pending_buf[:-keep]
                        chunk = await self._queue.get()
                        if not chunk:
                            self._eof = True
                        else:
                            self._pending_buf.extend(chunk)
                    return KeyEvent("paste", paste_bytes.decode("utf-8", errors="replace"))

                seq = bytes(self._pending_buf[:seq_len])
                del self._pending_buf[:seq_len]
                ev = self._classify_esc_sequence(seq)
                if ev is not None:
                    return ev
                continue

            if b == 0x0D:
                del self._pending_buf[0]
                return KeyEvent("enter")
            if b == 0x0A:
                del self._pending_buf[0]
                return KeyEvent("newline")
            if b == 0x03:
                del self._pending_buf[0]
                return KeyEvent("c-c")
            if b == 0x04:
                del self._pending_buf[0]
                return KeyEvent("c-d")
            if b == 0x09:
                del self._pending_buf[0]
                return KeyEvent("tab")
            if b in (0x7F, 0x08):
                del self._pending_buf[0]
                return KeyEvent("backspace")
            if b == 0x01:
                del self._pending_buf[0]
                return KeyEvent("home")
            if b == 0x05:
                del self._pending_buf[0]
                return KeyEvent("end")
            if b == 0x0E:
                del self._pending_buf[0]
                return KeyEvent("c-n")
            if b == 0x10:
                del self._pending_buf[0]
                return KeyEvent("c-p")
            if b == 0x15:
                del self._pending_buf[0]
                return KeyEvent("c-u")
            if b == 0x17:
                del self._pending_buf[0]
                return KeyEvent("c-w")
            if b == 0x0B:
                del self._pending_buf[0]
                return KeyEvent("c-k")
            if b == 0x1F:
                del self._pending_buf[0]
                return KeyEvent("c-slash")
            if b < 0x20:
                del self._pending_buf[0]
                continue

            # Printable / UTF-8 byte: decode incrementally one byte at a time
            del self._pending_buf[0]
            decoded = self._utf8_decoder.decode(bytes([b]), final=False)
            if decoded:
                return KeyEvent("char", decoded)

    async def read_key(self) -> KeyEvent:
        if self._unconsumed_events:
            return self._unconsumed_events.popleft()
        return await self._read_next_wire_key()

    async def wait_cancel_key(self) -> bool:
        """Await fresh wire input for Esc/Ctrl+C/EOF while queuing pipelined non-cancel keys."""
        while True:
            ev = await self._read_next_wire_key()
            if ev.kind in ("escape", "c-c", "eof"):
                self._unconsumed_events.clear()
                return True
            self._unconsumed_events.append(ev)


@dataclass(frozen=True)
class CompiledHotkey:
    action: str
    spec: str
    byte_sequences: frozenset[bytes]
    display_hint: str


@dataclass(frozen=True)
class SanitizeResult:
    data: bytes
    need_repaint: bool = False
    saw_vertical_jump: bool = False
    alt_screen_changed: bool = False
    decsc_released: bool = False
    osc133_b_positions: tuple[int, ...] = ()
    decsc_release_pos: int | None = None
    margins_repinned: bool = False
    margins_repinned_before_decsc_release: bool = False


def _ctrl_wire_variants(key: str) -> frozenset[bytes]:
    """Return canonical C0 + Kitty CSI-u + xterm modifyOtherKeys sequences for Ctrl+<key>."""
    k = key.lower()
    if k == "space":
        c0 = b"\x00"
        cp = 32
    elif len(k) == 1 and "a" <= k <= "z":
        c0 = bytes([ord(k) - 96])
        cp = ord(k)
    elif k == "@":
        c0 = b"\x00"
        cp = 64
    elif k == "[":
        c0 = b"\x1b"
        cp = 91
    elif k == "\\":
        c0 = b"\x1c"
        cp = 92
    elif k == "]":
        c0 = b"\x1d"
        cp = 93
    elif k == "^":
        c0 = b"\x1e"
        cp = 94
    elif k in ("_", "/"):
        c0 = b"\x1f"
        cp = ord(k)
    elif k == "?":
        c0 = b"\x7f"
        cp = 63
    else:
        raise InvalidConfigurationError(f"Unsupported ctrl hotkey target: {key!r}")

    variants = {
        c0,
        f"\x1b[{cp};5u".encode("ascii"),
        f"\x1b[27;5;{cp}~".encode("ascii"),
    }
    if k == "/":
        # Terminals commonly send ASCII 47 or 31 for Ctrl+/
        variants.add(b"\x1b[31;5u")
    return frozenset(variants)


def _alt_wire_variants(key: str) -> frozenset[bytes]:
    """Return 2-byte ESC + Kitty CSI-u + xterm modifyOtherKeys sequences for Alt+<key>."""
    if key.lower() == "space":
        ch = " "
    elif len(key) == 1 and 0x21 <= ord(key) <= 0x7E:
        ch = key.lower() if "A" <= key <= "Z" else key
    else:
        raise InvalidConfigurationError(f"Unsupported alt hotkey target: {key!r}")
    cp = ord(ch)
    return frozenset({
        b"\x1b" + ch.encode("ascii"),
        f"\x1b[{cp};3u".encode("ascii"),
        f"\x1b[27;3;{cp}~".encode("ascii"),
    })


def _ctrl_alt_wire_variants(key: str) -> frozenset[bytes]:
    base_ctrl = _ctrl_wire_variants(key)
    k = key.lower()
    if k == "space":
        c0 = b"\x00"
        cp = 32
    elif len(k) == 1 and "a" <= k <= "z":
        c0 = bytes([ord(k) - 96])
        cp = ord(k)
    else:
        c0 = next(s for s in base_ctrl if len(s) == 1)
        cp = ord(k[0])
    return frozenset({
        b"\x1b" + c0,
        f"\x1b[{cp};7u".encode("ascii"),
        f"\x1b[27;7;{cp}~".encode("ascii"),
    })


def _build_reserved_passthrough_sequences() -> frozenset[bytes]:
    seqs: set[bytes] = {
        b"\t",
        b"\x1b[9;1u",
        b"\x1b[9u",
        b"\r",
        b"\n",
        b"\x1b[13;1u",
        b"\x1b[13u",
        b"\x7f",
        b"\x08",
        b"\x1b[127;1u",
        b"\x1b[127u",
        b"\x1b",
        b"\x1b[27;1u",
        b"\x1b[27u",
        # Arrows (CSI and SS3)
        b"\x1b[A",
        b"\x1b[B",
        b"\x1b[C",
        b"\x1b[D",
        b"\x1bOA",
        b"\x1bOB",
        b"\x1bOC",
        b"\x1bOD",
    }
    for ctrl_key in ("c", "d", "z", "r", "a", "e", "u", "w", "l", "h", "space"):
        seqs.update(_ctrl_wire_variants(ctrl_key))
    return frozenset(seqs)


RESERVED_PASSTHROUGH_SEQUENCES: frozenset[bytes] = _build_reserved_passthrough_sequences()


def _parse_hotkey_spec(spec: Any) -> tuple[str, frozenset[bytes], str]:
    if not isinstance(spec, str):
        raise InvalidConfigurationError(f"Hotkey binding must be a string, got {type(spec).__name__}")
    raw = spec.strip()
    if not raw or len(raw) > 32:
        raise InvalidConfigurationError(f"Invalid hotkey binding: {spec!r}")
    parts = [p.strip() for p in raw.split("+")]
    if not parts or any(p == "" for p in parts):
        raise InvalidConfigurationError(f"Invalid hotkey binding syntax: {spec!r}")
    if len(parts) < 2:
        raise InvalidConfigurationError(
            f"Hotkey binding {spec!r} must include a modifier (ctrl+, alt+, or ctrl+alt+)"
        )
    mods = [p.lower() for p in parts[:-1]]
    key = parts[-1]
    if len(set(mods)) != len(mods) or any(m not in ("ctrl", "alt") for m in mods):
        raise InvalidConfigurationError(f"Unsupported modifiers in hotkey binding: {spec!r}")

    mod_set = set(mods)
    label_key = "Space" if key.lower() == "space" else key.upper() if len(key) == 1 and key.isalpha() else key
    if mod_set == {"ctrl"}:
        return raw.lower(), _ctrl_wire_variants(key), f"^{label_key}"
    if mod_set == {"alt"}:
        return raw.lower(), _alt_wire_variants(key), f"M-{label_key}"
    if mod_set == {"ctrl", "alt"}:
        return raw.lower(), _ctrl_alt_wire_variants(key), f"M-^{label_key}"
    raise InvalidConfigurationError(f"Unsupported hotkey binding: {spec!r}")


def compile_hud_hotkeys(user_hotkeys: Any = None) -> dict[str, CompiledHotkey]:
    """Compile and validate HUD hotkey bindings with byte-sequence disjointness checks."""
    if user_hotkeys is not None and not isinstance(user_hotkeys, dict):
        raise InvalidConfigurationError("hud_hotkeys must be a mapping of action -> hotkey string")
    merged = dict(DEFAULT_HUD_HOTKEYS)
    if user_hotkeys:
        unknown = set(user_hotkeys.keys()) - set(DEFAULT_HUD_HOTKEYS.keys())
        if unknown:
            raise InvalidConfigurationError(
                f"Unknown hud_hotkeys action(s): {sorted(unknown)}; "
                f"allowed: {sorted(DEFAULT_HUD_HOTKEYS.keys())}"
            )
        for k, v in user_hotkeys.items():
            if v is not None:
                merged[k] = v

    compiled: dict[str, CompiledHotkey] = {}
    for action, spec in merged.items():
        norm_spec, byte_seqs, hint = _parse_hotkey_spec(spec)
        reserved_hit = byte_seqs & RESERVED_PASSTHROUGH_SEQUENCES
        if reserved_hit:
            raise InvalidConfigurationError(
                f"hud_hotkeys.{action} ({spec!r}) conflicts with a reserved terminal sequence"
            )
        compiled[action] = CompiledHotkey(
            action=action,
            spec=norm_spec,
            byte_sequences=byte_seqs,
            display_hint=hint,
        )

    actions = list(compiled.keys())
    for i, a1 in enumerate(actions):
        for a2 in actions[i + 1 :]:
            overlap = compiled[a1].byte_sequences & compiled[a2].byte_sequences
            if overlap:
                raise InvalidConfigurationError(
                    f"hud_hotkeys collision: '{a1}' ({compiled[a1].spec!r}) and "
                    f"'{a2}' ({compiled[a2].spec!r}) share wire byte sequence(s)"
                )
    return compiled


def validate_hud_settings(cfg_sec: Any) -> None:
    """Validate optional hud_enabled, shell_hud_enabled, and hud_hotkeys in a config dict."""
    if not isinstance(cfg_sec, dict):
        return
    for key in ("hud_enabled", "shell_hud_enabled"):
        if key in cfg_sec and cfg_sec[key] is not None and type(cfg_sec[key]) is not bool:
            raise InvalidConfigurationError(f"{key} must be a boolean")
    if "hud_hotkeys" in cfg_sec and cfg_sec["hud_hotkeys"] is not None:
        compile_hud_hotkeys(cfg_sec["hud_hotkeys"])


def resolve_effective_hud_enabled(
    config: Any,
    *,
    cli_hud: bool | None = None,
    is_shell: bool = False,
) -> bool:
    """Resolve effective HUD enablement separating hud_enabled (True) vs shell_hud_enabled (False)."""
    if type(cli_hud) is bool:
        return cli_hud
    if isinstance(config, dict):
        cfg_dict = config
    else:
        cfg_dict = getattr(config, "config", None)
    key = "shell_hud_enabled" if is_shell else "hud_enabled"
    default = not is_shell
    if isinstance(cfg_dict, dict) and key in cfg_dict:
        raw = cfg_dict[key]
        if type(raw) is bool:
            return raw
    return default


def query_terminal_winsize(fd: int | None, default: tuple[int, int] = (24, 80)) -> tuple[int, int]:
    """Query live (rows, cols) via TIOCGWINSZ without mutating terminal state."""
    if type(fd) is int and fd >= 0:
        try:
            packed = struct.pack("HHHH", 0, 0, 0, 0)
            res = fcntl.ioctl(fd, termios.TIOCGWINSZ, packed)
            rows, cols, _, _ = struct.unpack("HHHH", res)
            if rows > 0 and cols > 0:
                return int(rows), int(cols)
        except OSError:
            pass
    try:
        sz = os.get_terminal_size()
        if sz.lines > 0 and sz.columns > 0:
            return int(sz.lines), int(sz.columns)
    except OSError:
        pass
    return default


def should_enable_hud(
    config: Any,
    *,
    cli_hud: bool | None = None,
    is_shell: bool = False,
    stdin_fd: int | None = None,
    stdout_fd: int | None = None,
    term: str | None = None,
    rows: int | None = None,
    cols: int | None = None,
) -> tuple[bool, int, int]:
    """Silent auto-disable gate returning (enabled, rows, cols) with zero warnings/errors."""
    if rows is None or cols is None:
        qr, qc = query_terminal_winsize(stdout_fd)
        eff_rows = qr if rows is None else int(rows)
        eff_cols = qc if cols is None else int(cols)
    else:
        eff_rows = int(rows)
        eff_cols = int(cols)

    if not resolve_effective_hud_enabled(config, cli_hud=cli_hud, is_shell=is_shell):
        return False, eff_rows, eff_cols

    if stdin_fd is None or stdout_fd is None:
        return False, eff_rows, eff_cols
    try:
        if not os.isatty(stdin_fd) or not os.isatty(stdout_fd):
            return False, eff_rows, eff_cols
    except (OSError, ValueError, TypeError):
        return False, eff_rows, eff_cols

    eff_term = (os.environ.get("TERM", "") if term is None else term).strip().lower()
    if eff_term in ("", "dumb"):
        return False, eff_rows, eff_cols

    if eff_rows < MIN_HUD_ROWS or eff_cols < MIN_HUD_COLS:
        return False, eff_rows, eff_cols

    return True, eff_rows, eff_cols


def _sanitize_hud_text(text: Any) -> str:
    if text is None:
        return ""
    s = str(text)
    s = _ANSI_STRIP_RE.sub("", s)
    s = _CTRL_AND_BIDI_RE.sub("", s)
    return s


def _char_cell_width(ch: str) -> int:
    if not ch:
        return 0
    cp = ord(ch)
    if cp in (0x26A0, 0x26A1) or 0x1F300 <= cp <= 0x1FAFF:
        return 2
    if unicodedata.combining(ch) or unicodedata.category(ch) in ("Mn", "Cf"):
        return 0
    if unicodedata.east_asian_width(ch) in ("W", "F"):
        return 2
    return 1


def _display_width(text: str) -> int:
    return sum(_char_cell_width(ch) for ch in text)


def _truncate_to_width(text: str, max_width: int) -> str:
    if max_width <= 0 or not text:
        return ""
    cur = 0
    out: list[str] = []
    for ch in text:
        w = _char_cell_width(ch)
        if cur + w > max_width:
            if max_width >= 1:
                while out and cur + 1 > max_width:
                    removed = out.pop()
                    cur -= _char_cell_width(removed)
                if cur + 1 <= max_width:
                    out.append("…")
            break
        out.append(ch)
        cur += w
    return "".join(out)


sanitize_hud_text = _sanitize_hud_text
display_width = _display_width
truncate_to_width = _truncate_to_width


def _split_display_clusters(text: str) -> list[tuple[str, int, int, int]]:
    """Group text into grapheme-safe (cluster_text, width, cp_start, cp_end) tuples."""
    clusters: list[tuple[str, int, int, int]] = []
    for idx, ch in enumerate(text):
        w = _char_cell_width(ch)
        if w == 0 and clusters:
            prev_txt, prev_w, prev_start, _prev_end = clusters[-1]
            clusters[-1] = (prev_txt + ch, prev_w, prev_start, idx + 1)
        else:
            clusters.append((ch, w, idx, idx + 1))
    return clusters


def _truncate_clusters(
    clusters: list[tuple[str, int, int, int]],
    max_width: int,
) -> str:
    if max_width <= 0 or not clusters:
        return ""
    if sum(c[1] for c in clusters) <= max_width:
        return "".join(c[0] for c in clusters)
    if max_width == 1:
        return "…"
    cur = 0
    parts: list[str] = []
    for txt, w, _cs, _ce in clusters:
        if cur + w > max_width - 1:
            break
        parts.append(txt)
        cur += w
    return "".join(parts) + "…"


def _take_head_clusters(
    clusters: list[tuple[str, int, int, int]],
    max_width: int,
) -> tuple[str, int]:
    if max_width <= 0 or not clusters:
        return "", 0
    cur = 0
    parts: list[str] = []
    for txt, w, _cs, _ce in clusters:
        if cur + w > max_width:
            break
        parts.append(txt)
        cur += w
    return "".join(parts), cur


def _take_tail_clusters(
    clusters: list[tuple[str, int, int, int]],
    max_width: int,
) -> tuple[str, int]:
    if max_width <= 0 or not clusters:
        return "", 0
    cur = 0
    parts: list[str] = []
    for txt, w, _cs, _ce in reversed(clusters):
        if cur + w > max_width:
            break
        parts.append(txt)
        cur += w
    parts.reverse()
    return "".join(parts), cur


def _find_ci_match_span(cmd: str, query: str) -> tuple[int, int] | None:
    """Return Unicode-length-safe case-insensitive (start, end) codepoint span in cmd."""
    if not query:
        return None
    if cmd.startswith(query):
        return (0, len(query))
    cmd_low = cmd.lower()
    q_low = query.lower()
    if not q_low:
        return None
    if len(cmd_low) == len(cmd) and len(q_low) == len(query):
        pos = cmd_low.find(q_low)
        return (pos, pos + len(query)) if pos != -1 else None
    lowered_chars: list[str] = []
    lower_to_orig: list[int] = []
    for idx, ch in enumerate(cmd):
        lc = ch.lower()
        lowered_chars.append(lc)
        lower_to_orig.extend([idx] * len(lc))
    norm_cmd = "".join(lowered_chars)
    pos = norm_cmd.find(q_low)
    if pos == -1:
        return None
    end_pos = pos + len(q_low)
    return (lower_to_orig[pos], lower_to_orig[end_pos - 1] + 1)


def fold_suggestion_command(
    command: str,
    query: str,
    max_width: int,
    *,
    prefix_tail_cells: int = 9,
) -> str:
    """Fold a suggestion command with prefix-tail preservation or substring centering."""
    cmd = _sanitize_hud_text(command)
    q = _sanitize_hud_text(query)
    if max_width <= 0 or not cmd:
        return ""
    clusters = _split_display_clusters(cmd)
    if sum(c[1] for c in clusters) <= max_width:
        return cmd
    if max_width == 1:
        return "…"
    if not q:
        return _truncate_clusters(clusters, max_width)

    span = _find_ci_match_span(cmd, q)
    if span is None:
        return _truncate_clusters(clusters, max_width)
    orig_start, orig_end = span
    c_start: int | None = None
    c_end = 0
    for ci, (_txt, _w, cs, ce) in enumerate(clusters):
        if ce > orig_start and cs < orig_end:
            if c_start is None:
                c_start = ci
            c_end = ci + 1
    if c_start is None:
        return _truncate_clusters(clusters, max_width)

    if c_start == 0:
        pref_c = clusters[:c_end]
        suff_c = clusters[c_end:]
        pref_w = sum(c[1] for c in pref_c)
        suff_w = sum(c[1] for c in suff_c)
        eff_tail = min(max(1, int(prefix_tail_cells)), max(1, (max_width - 1) // 2))
        if pref_w <= eff_tail:
            return _truncate_clusters(clusters, max_width)
        if 1 + suff_w <= max_width and (max_width - 1 - suff_w) >= min(eff_tail, pref_w):
            suff_s = "".join(c[0] for c in suff_c)
            tail_s, _ = _take_tail_clusters(pref_c, max_width - 1 - suff_w)
            return f"…{tail_s}{suff_s}"
        tail_s, tail_w = _take_tail_clusters(pref_c, eff_tail)
        rem_right = max(0, max_width - 1 - tail_w)
        suff_fit = _truncate_clusters(suff_c, rem_right)
        return f"…{tail_s}{suff_fit}"

    before_c = clusters[:c_start]
    match_c = clusters[c_start:c_end]
    after_c = clusters[c_end:]
    before_w = sum(c[1] for c in before_c)
    match_w = sum(c[1] for c in match_c)
    after_w = sum(c[1] for c in after_c)
    match_s = "".join(c[0] for c in match_c)
    after_s = "".join(c[0] for c in after_c)

    if match_w >= max_width - 1:
        return "…" + _truncate_clusters(match_c + after_c, max_width - 1)
    if before_w <= (max_width - match_w) // 2 and before_w + match_w + 1 <= max_width:
        return _truncate_clusters(clusters, max_width)
    if 1 + match_w + after_w <= max_width:
        left_s, _ = _take_tail_clusters(before_c, max_width - 1 - match_w - after_w)
        return f"…{left_s}{match_s}{after_s}"
    avail_ctx = max_width - 2 - match_w
    left_s, left_used = _take_tail_clusters(before_c, avail_ctx // 2)
    right_s, right_used = _take_head_clusters(after_c, avail_ctx - left_used)
    if left_used + right_used < avail_ctx:
        left_s, _ = _take_tail_clusters(before_c, avail_ctx - right_used)
    return f"…{left_s}{match_s}{right_s}…"


def _select_risk_badge(risk_tier: str, cols: int, pal: HudPalette) -> tuple[str, str]:
    """Return responsive (badge_plain, badge_sgr) for a risk tier at terminal width cols."""
    if risk_tier == "L2_DESTRUCTIVE":
        if cols >= 80:
            return "⚠ DESTRUCTIVE ", pal.bold_error_sgr
        if cols >= 60:
            return "⚠ DESTR ", pal.bold_error_sgr
        return "⚠ ", pal.bold_error_sgr
    if risk_tier == "L1_CONFIGURE":
        if cols >= 60:
            return "⚙ CFG ", pal.warning_sgr
        return "⚙ ", pal.warning_sgr
    if risk_tier == "L0_READONLY":
        return "⚡ ", pal.success_sgr
    return "", pal.fg_sgr


def _format_suggestion_suffix(
    *,
    total: int,
    idx: int,
    accept_hint: str,
    cols: int,
    avail_after_badge: int,
    cmd_w: int,
) -> str:
    """Apply ordered narrow-width suffix degradation for (+M)/k/N and [accept_hint]."""
    count_full = (
        f" {idx + 1}/{total}"
        if (total > 1 and idx > 0)
        else (f" (+{total - 1})" if total > 1 else "")
    )
    count_cycled = f" {idx + 1}/{total}" if (total > 1 and idx > 0) else ""
    hint_full = f" [{accept_hint}]"
    full_suffix = f"{count_full}{hint_full}"

    if cmd_w + _display_width(full_suffix) <= avail_after_badge:
        return full_suffix

    if cols >= 56:
        for cand in (full_suffix, f"{count_cycled}{hint_full}", hint_full, count_cycled, ""):
            if avail_after_badge - _display_width(cand) >= 16:
                return cand
        return ""

    if cols >= 48:
        for cand in (f"{count_cycled}{hint_full}", hint_full, count_cycled, ""):
            if avail_after_badge - _display_width(cand) >= 16:
                return cand
        return ""

    if count_cycled and avail_after_badge - _display_width(count_cycled) >= 12:
        return count_cycled
    return ""


def _render_takeover_zone3(
    *,
    cols: int,
    max_vis: int,
    anchor_w: int,
    pal: HudPalette,
    logging_active: bool,
    incognito: bool,
    history_enabled: bool,
    copilot_trust: bool,
    persona_short: str,
    context_count: int,
) -> tuple[str, str, int]:
    """Render responsive Zone 3 right-hand block during active suggestion takeover."""
    if cols < 55:
        return "", "", 0
    rst = pal.reset_span_sgr
    persona_sgr = pal.architect_sgr if persona_short == "Arch" else pal.engineer_sgr
    parts: list[tuple[str, str]] = []
    if cols >= 120:
        if logging_active:
            parts.append(("📝LOG", pal.warning_sgr))
        if incognito or not history_enabled:
            parts.append(("🕶INC", pal.architect_sgr))
        if copilot_trust:
            parts.append(("⚡TRUST", pal.bold_warning_sgr))
        parts.append((f"🤖{persona_short}({context_count})", persona_sgr))
        z3_plain = " ".join(p[0] for p in parts)
        z3_ansi = " ".join(f"{p[1]}{p[0]}{rst}" for p in parts)
    elif cols >= 80:
        if logging_active:
            parts.append(("📝", pal.warning_sgr))
        if incognito or not history_enabled:
            parts.append(("🕶", pal.architect_sgr))
        if copilot_trust:
            parts.append(("⚡", pal.bold_warning_sgr))
        parts.append((f"🤖{context_count}", persona_sgr))
        z3_plain = "".join(p[0] for p in parts)
        z3_ansi = "".join(f"{p[1]}{p[0]}{rst}" for p in parts)
    else:
        if copilot_trust:
            parts.append(("⚡", pal.bold_warning_sgr))
        parts.append((f"🤖{context_count}", persona_sgr))
        z3_plain = "".join(p[0] for p in parts)
        z3_ansi = "".join(f"{p[1]}{p[0]}{rst}" for p in parts)

    z3_w = _display_width(z3_plain)
    if z3_w > 0 and anchor_w + 1 + z3_w > max_vis:
        return "", "", 0
    return z3_plain, z3_ansi, z3_w


def _render_non_takeover_zones(
    *,
    max_vis: int,
    pal: HudPalette,
    dot_color: str,
    is_remote: bool,
    node_label: str,
    proto_label: str,
    cli_mode: str,
    logging_active: bool,
    incognito: bool,
    history_enabled: bool,
    copilot_trust: bool,
    persona_short: str,
    context_count: int,
) -> tuple[str, str, int, str, str, int]:
    """Compute SGR-preserving Zone 1 & Zone 3 while protecting Zone 2 visibility floor."""
    rst = pal.reset_span_sgr
    persona_sgr = pal.architect_sgr if persona_short == "Arch" else pal.engineer_sgr

    z1_parts: list[tuple[str, str, str]] = [("●", dot_color, rst)]
    if is_remote:
        z1_parts.append((" R", pal.bold_info_sgr, rst))
    mode_badge = " CONF" if cli_mode == "config" else ""

    z3_parts: list[tuple[str, str, str]] = []
    if logging_active:
        z3_parts.append(("📝LOG", pal.warning_sgr, rst))
    if incognito or not history_enabled:
        z3_parts.append(("🕶INC", pal.architect_sgr, rst))
    if copilot_trust:
        z3_parts.append(("⚡TRUST", pal.bold_warning_sgr, rst))
    z3_parts.append((f"🤖{persona_short}({context_count})", persona_sgr, rst))

    def _fmt_parts(parts: list[tuple[str, str, str]], sep: str = "") -> tuple[str, str]:
        return sep.join(p[0] for p in parts), sep.join(f"{p[1]}{p[0]}{p[2]}" for p in parts)

    def _build_z1_with_proto(head_p: str, head_a: str, node_s: str) -> tuple[str, str, int]:
        if node_s:
            p = f"{head_p} {node_s} {proto_label}{mode_badge}"
            a = f"{head_a} \x1b[1m{node_s}\x1b[22m \x1b[2m{proto_label}\x1b[22m"
        else:
            p = f"{head_p} {proto_label}{mode_badge}"
            a = f"{head_a} \x1b[2m{proto_label}\x1b[22m"
        if mode_badge:
            a += f"{pal.bold_warning_sgr}{mode_badge}{rst}"
        return p, a, _display_width(p)

    z1_head_plain, z1_head_ansi = _fmt_parts(z1_parts)
    z1_plain, z1_ansi, z1_w = _build_z1_with_proto(z1_head_plain, z1_head_ansi, node_label)
    z3_plain, z3_ansi = _fmt_parts(z3_parts, " ")
    z3_w = _display_width(z3_plain)

    min_z2 = min(16, max(12, max_vis // 3)) if max_vis >= 39 else max(0, max_vis // 3)

    def _needed(w1: int, w3: int) -> int:
        return w1 + (1 + min_z2 if min_z2 > 0 else 0) + (1 + w3 if w3 > 0 else 0)

    # Step 1: Shorten node_label to >= 4 cells while keeping proto_label & full z3
    if _needed(z1_w, z3_w) > max_vis:
        fixed_z1 = _display_width(f"{z1_head_plain}  {proto_label}{mode_badge}")
        avail_node = max_vis - (1 + min_z2 if min_z2 > 0 else 0) - (1 + z3_w if z3_w > 0 else 0) - fixed_z1
        if avail_node >= 4:
            short_node = _truncate_to_width(node_label, avail_node)
            z1_plain, z1_ansi, z1_w = _build_z1_with_proto(z1_head_plain, z1_head_ansi, short_node)

    # Step 2: Collapse secondary z3 badges to 🤖{persona_short}({N}) & re-fit node_label
    if _needed(z1_w, z3_w) > max_vis:
        z3_plain = f"🤖{persona_short}({context_count})"
        z3_ansi = f"{persona_sgr}{z3_plain}{rst}"
        z3_w = _display_width(z3_plain)
        z1_plain, z1_ansi, z1_w = _build_z1_with_proto(z1_head_plain, z1_head_ansi, node_label)
        if _needed(z1_w, z3_w) > max_vis:
            fixed_z1 = _display_width(f"{z1_head_plain}  {proto_label}{mode_badge}")
            avail_node = max_vis - (1 + min_z2 if min_z2 > 0 else 0) - (1 + z3_w if z3_w > 0 else 0) - fixed_z1
            if avail_node >= 4:
                short_node = _truncate_to_width(node_label, avail_node)
                z1_plain, z1_ansi, z1_w = _build_z1_with_proto(z1_head_plain, z1_head_ansi, short_node)

    # Step 3: Drop proto_label & compact CONF -> ⚙ before sacrificing node_label
    if _needed(z1_w, z3_w) > max_vis:
        is_cfg = cli_mode == "config"
        head_variants: list[tuple[str, str]] = []
        if is_cfg:
            if is_remote:
                head_variants.append((
                    "●⚙ R",
                    f"{dot_color}●{rst}{pal.bold_warning_sgr}⚙{rst}{pal.bold_info_sgr} R{rst}",
                ))
            head_variants.append(("●⚙", f"{dot_color}●{rst}{pal.bold_warning_sgr}⚙{rst}"))
        else:
            if is_remote:
                head_variants.append(("● R", f"{dot_color}●{rst}{pal.bold_info_sgr} R{rst}"))
            head_variants.append(("●", f"{dot_color}●{rst}"))

        z1_budget = max_vis - (1 + min_z2 if min_z2 > 0 else 0) - (1 + z3_w if z3_w > 0 else 0)
        chosen = False
        for hp, ha in head_variants:
            hw = _display_width(hp)
            avail_node = z1_budget - hw - 1
            if avail_node >= 3:
                node_fit = _truncate_to_width(node_label, avail_node)
                z1_plain = f"{hp} {node_fit}"
                z1_ansi = f"{ha} \x1b[1m{node_fit}\x1b[22m"
                z1_w = _display_width(z1_plain)
                chosen = True
                break
        if not chosen:
            hp, ha = head_variants[-1]
            if _display_width(hp) <= max_vis:
                z1_plain = hp
                z1_ansi = ha
                z1_w = _display_width(hp)
            else:
                z1_plain = "●"
                z1_ansi = f"{dot_color}●{rst}"
                z1_w = 1

    # Step 4: Ultra-tight z3 fallback (e.g. huge context_count at cols=40)
    if _needed(z1_w, z3_w) > max_vis:
        z3_plain = f"🤖{context_count}"
        z3_ansi = f"{persona_sgr}{z3_plain}{rst}"
        z3_w = _display_width(z3_plain)
    if _needed(z1_w, z3_w) > max_vis:
        avail_z3 = max(0, max_vis - z1_w - (1 + min_z2 if min_z2 > 0 else 0) - 1)
        z3_plain = _truncate_to_width(z3_plain, avail_z3)
        z3_ansi = f"{persona_sgr}{z3_plain}{rst}" if z3_plain else ""
        z3_w = _display_width(z3_plain)
    if z1_w > max_vis:
        z1_plain = _truncate_to_width(z1_plain, max_vis)
        z1_ansi = f"{dot_color}{z1_plain}{rst}" if z1_plain else ""
        z1_w = _display_width(z1_plain)
        z3_plain = ""
        z3_ansi = ""
        z3_w = 0

    return z1_plain, z1_ansi, z1_w, z3_plain, z3_ansi, z3_w


def _trailing_marker_prefix_len(buf: bytes, start: int, markers: tuple[bytes, ...]) -> int:
    rem_len = len(buf) - start
    if rem_len <= 0:
        return 0
    max_check = min(rem_len, max(len(m) - 1 for m in markers))
    for k in range(max_check, 0, -1):
        suffix = buf[-k:]
        for marker in markers:
            if marker.startswith(suffix):
                return k
    return 0


class BracketedPasteSpanScanner:
    """Pure-stdlib stateful scanner detecting unpasted 0x00 bytes across split chunks."""

    def __init__(self) -> None:
        self.in_paste: bool = False
        self._tail: bytes = b""

    def contains_unpasted_nul(self, data: bytes) -> bool:
        """Advance paste-span state over data; return True iff any 0x00 occurs outside paste."""
        if not data:
            return False
        buf = self._tail + data
        self._tail = b""
        i = 0
        n = len(buf)
        found_unpasted_nul = False
        while i < n:
            if self.in_paste:
                end_pos = buf.find(_BRACKETED_PASTE_END, i)
                if end_pos != -1:
                    self.in_paste = False
                    i = end_pos + len(_BRACKETED_PASTE_END)
                    continue
                tail_len = _trailing_marker_prefix_len(buf, i, (_BRACKETED_PASTE_END,))
                self._tail = buf[n - tail_len :] if tail_len else b""
                break
            start_pos = buf.find(_BRACKETED_PASTE_START, i)
            nul_pos = buf.find(b"\x00", i)
            if nul_pos != -1 and (start_pos == -1 or nul_pos < start_pos):
                found_unpasted_nul = True
                i = nul_pos + 1
                continue
            if start_pos != -1:
                self.in_paste = True
                i = start_pos + len(_BRACKETED_PASTE_START)
                continue
            tail_len = _trailing_marker_prefix_len(buf, i, (_BRACKETED_PASTE_START,))
            self._tail = buf[n - tail_len :] if tail_len else b""
            break
        return found_unpasted_nul


def _is_canonical_echo_off(fd: int | None) -> bool:
    """Return True only for canonical echo-off prompts (e.g. getpass/sudo), never readline."""
    if type(fd) is not int or fd < 0:
        return False
    try:
        attrs = termios.tcgetattr(fd)
        lflag = int(attrs[3])
        return bool((lflag & termios.ICANON) and not (lflag & termios.ECHO))
    except (OSError, termios.error, ValueError, TypeError):
        return False


def _tokenize_cmd_lower(cmd: str) -> tuple[str, ...]:
    """Split a command string into lowercase non-empty whitespace-delimited tokens."""
    return tuple(cmd.lower().split())


def _match_anchored_tokens(
    q_tokens: tuple[str, ...],
    cmd_tokens: tuple[str, ...],
    *,
    has_trailing_space: bool,
) -> float | None:
    """Anchored multi-token prefix matcher starting strictly at token 0."""
    if len(q_tokens) < 2 or len(cmd_tokens) < len(q_tokens):
        return None
    exact_token_bonus = 0.0
    for qt, ct in zip(q_tokens, cmd_tokens, strict=False):
        if not ct.startswith(qt):
            return None
        if ct == qt:
            exact_token_bonus += 2.0
    extra = len(cmd_tokens) - len(q_tokens)
    t_score = 100.0 + exact_token_bonus - (extra * 0.5)
    if has_trailing_space and len(cmd_tokens) == len(q_tokens):
        t_score -= 10.0
    return t_score


class BootstrapCache:
    """Thread-safe 0 ms in-RAM completion cache (leaf lock _pool_lock)."""

    def __init__(self) -> None:
        self._pool_lock = threading.Lock()
        self._candidates: list[dict[str, Any]] = []
        self._session_cmds: list[dict[str, Any]] = []
        self._token_cache: dict[str, tuple[str, ...]] = {}
        self.meta: dict[str, Any] = {}
        self.generation: int = 0

    def replace_from_bootstrap(
        self,
        candidates: Iterable[dict[str, Any]],
        meta: dict[str, Any] | None = None,
    ) -> None:
        normalized = [dict(c) for c in candidates if isinstance(c, dict) and c.get("command")]
        new_tokens = {
            str(d["command"]): _tokenize_cmd_lower(str(d["command"]))
            for d in normalized
        }
        with self._pool_lock:
            sess_tokens = {
                str(item["command"]): (
                    self._token_cache.get(str(item["command"]))
                    or _tokenize_cmd_lower(str(item["command"]))
                )
                for item in self._session_cmds
                if item.get("command")
            }
            self._token_cache = sess_tokens | new_tokens
            self._candidates = normalized
            if isinstance(meta, dict):
                self.meta = dict(meta)
            self.generation += 1

    def clear(self) -> None:
        """Clear cached candidates, session commands, token cache, and metadata."""
        with self._pool_lock:
            self._candidates = []
            self._session_cmds = []
            self._token_cache = {}
            self.meta = {}
            self.generation += 1

    def observe_session_command(
        self,
        command: str,
        *,
        cli_mode: str = "exec",
        risk_tier: str = "UNKNOWN_CMD",
    ) -> None:
        """Record a submitted command strictly in RAM for immediate 0 ms recall."""
        if not isinstance(command, str) or command.startswith((" ", "\t")):
            return
        cmd = command.strip()
        if len(cmd) < 2 or _CTRL_AND_BIDI_RE.search(cmd):
            return
        cmd_tokens = _tokenize_cmd_lower(cmd)
        now_ms = int(time.time() * 1000)
        with self._pool_lock:
            for idx, item in enumerate(self._session_cmds):
                if item["command"] == cmd and item["cli_mode"] == cli_mode:
                    updated = dict(item)
                    updated["use_count"] = int(updated.get("use_count", 1)) + 1
                    updated["last_used_ms"] = now_ms
                    if (
                        updated.get("risk_tier") in (None, "", "UNKNOWN_CMD")
                        and risk_tier not in (None, "", "UNKNOWN_CMD")
                    ):
                        updated["risk_tier"] = risk_tier
                    self._session_cmds[idx] = updated
                    self._token_cache[cmd] = cmd_tokens
                    self.generation += 1
                    return
            self._session_cmds.insert(
                0,
                {
                    "command": cmd,
                    "source": "node_history",
                    "risk_tier": risk_tier,
                    "cli_mode": cli_mode,
                    "score": 1500.0,
                    "use_count": 1,
                    "last_used_ms": now_ms,
                    "title": "",
                    "description": "",
                    "snippet_id": "",
                    "history_id": 0,
                    "cmd_hash": "",
                    "pinned": False,
                },
            )
            self._token_cache[cmd] = cmd_tokens
            if len(self._session_cmds) > 200:
                evicted = self._session_cmds[200:]
                del self._session_cmds[200:]
                active_cmds = {
                    str(c.get("command") or "")
                    for c in (*self._session_cmds, *self._candidates)
                }
                for ev in evicted:
                    ev_cmd = str(ev.get("command") or "")
                    if ev_cmd and ev_cmd not in active_cmds:
                        self._token_cache.pop(ev_cmd, None)
            self.generation += 1

    def remove_history_candidate(
        self,
        *,
        history_id: int = 0,
        cmd_hash: str = "",
        command: str = "",
        source: str = "",
    ) -> int:
        """Remove matching history entry from RAM cache (call ONLY after backend delete succeeds)."""
        def _matches(item: dict[str, Any]) -> bool:
            if source and item.get("source") != source:
                return False
            if item.get("source") not in ("node_history", "os_history"):
                return False
            if history_id > 0 and int(item.get("history_id") or 0) == history_id:
                return True
            if cmd_hash and str(item.get("cmd_hash") or "") == cmd_hash:
                return True
            return bool(command and str(item.get("command") or "") == command)

        removed = 0
        with self._pool_lock:
            kept_base = []
            for c in self._candidates:
                if _matches(c):
                    removed += 1
                else:
                    kept_base.append(c)
            self._candidates = kept_base

            kept_sess = []
            for c in self._session_cmds:
                if _matches(c):
                    removed += 1
                else:
                    kept_sess.append(c)
            self._session_cmds = kept_sess
            if removed:
                active_cmds = {
                    str(c.get("command") or "")
                    for c in (*self._session_cmds, *self._candidates)
                }
                self._token_cache = {
                    k: v for k, v in self._token_cache.items() if k in active_cmds
                }
                self.generation += 1
        return removed

    def _merged_with_tokens_locked(
        self,
        *,
        cli_mode: str = "",
    ) -> list[tuple[dict[str, Any], tuple[str, ...]]]:
        seen: set[tuple[str, str]] = set()
        out: list[tuple[dict[str, Any], tuple[str, ...]]] = []
        for pool in (self._session_cmds, self._candidates):
            for c in pool:
                cm = str(c.get("cli_mode") or "exec")
                if cli_mode and cm != cli_mode:
                    continue
                cmd = str(c.get("command") or "")
                key = (cm, cmd)
                if key in seen:
                    continue
                seen.add(key)
                toks = self._token_cache.get(cmd)
                if toks is None:
                    toks = _tokenize_cmd_lower(cmd)
                out.append((dict(c), toks))
        return out

    def _merged_locked(self, *, cli_mode: str = "") -> list[dict[str, Any]]:
        return [c for c, _ in self._merged_with_tokens_locked(cli_mode=cli_mode)]

    def all_candidates(self, *, cli_mode: str = "") -> list[dict[str, Any]]:
        with self._pool_lock:
            return self._merged_locked(cli_mode=cli_mode)

    def match(
        self,
        shadow_line: str,
        *,
        cli_mode: str = "exec",
        limit: int = 20,
    ) -> list[dict[str, Any]]:
        """Match candidates in 0 ms: exact prefix > ci prefix > anchored token prefix > substr."""
        query = shadow_line or ""
        q_low = query.lower()
        with self._pool_lock:
            pool = self._merged_with_tokens_locked(cli_mode=cli_mode)
            if not pool and cli_mode:
                pool = self._merged_with_tokens_locked(cli_mode="")

        if not query:
            return [c for c, _ in pool[:limit]]

        q_tokens = _tokenize_cmd_lower(q_low)
        has_trailing_space = query[-1].isspace()
        use_token_match = len(q_tokens) >= 2

        exact_prefix: list[tuple[float, dict[str, Any]]] = []
        ci_prefix: list[tuple[float, dict[str, Any]]] = []
        token_prefix: list[tuple[float, float, dict[str, Any]]] = []
        substr: list[tuple[float, dict[str, Any]]] = []
        for cand, cmd_tokens in pool:
            cmd = str(cand.get("command") or "")
            if cmd == query:
                continue
            cmd_low = cmd.lower()
            score = float(cand.get("score") or 0.0)
            if cmd.startswith(query):
                exact_prefix.append((score, cand))
            elif cmd_low.startswith(q_low):
                ci_prefix.append((score, cand))
            elif (
                use_token_match
                and (
                    t_score := _match_anchored_tokens(
                        q_tokens,
                        cmd_tokens,
                        has_trailing_space=has_trailing_space,
                    )
                )
                is not None
            ):
                token_prefix.append((t_score, score, cand))
            elif q_low in cmd_low:
                substr.append((score, cand))
            else:
                title_low = str(cand.get("title") or "").lower()
                if q_low in title_low:
                    substr.append((score - 10.0, cand))

        exact_prefix.sort(key=lambda x: (-x[0], str(x[1].get("command") or "")))
        ci_prefix.sort(key=lambda x: (-x[0], str(x[1].get("command") or "")))
        token_prefix.sort(key=lambda x: (-x[0], -x[1], str(x[2].get("command") or "")))
        substr.sort(key=lambda x: (-x[0], str(x[1].get("command") or "")))
        merged = (
            [c for _, c in exact_prefix]
            + [c for _, c in ci_prefix]
            + [c for _, _, c in token_prefix]
            + [c for _, c in substr]
        )
        return merged[:limit]


class HudStreamSanitizer:
    """O(N) VT100 stream sanitizer clamping DECSTBM/CUP/HVP/VPA and tracking terminal state."""

    def __init__(self, rows: int, cols: int) -> None:
        self.rows = max(1, int(rows))
        self.cols = max(1, int(cols))
        self.alt_screen_active: bool = False
        self.remote_sync_output_active: bool = False
        self.remote_sync_output_since: float | None = None
        self.remote_cursor_saved: bool = False
        self.remote_cursor_saved_at: float | None = None
        self.deferred_repaint_after_decrc: bool = False
        self.active_margin_top: int = 1
        self.active_margin_bot: int = max(1, self.rows - 1)
        self.normal_screen_shrunk_in_alt: bool = False
        self._tail: bytes = b""

    def update_dimensions(self, new_rows: int, new_cols: int) -> None:
        """Update terminal dimensions and reset tracked sub-margins to full scroll region."""
        self.rows = max(1, int(new_rows))
        self.cols = max(1, int(new_cols))
        self.active_margin_top = 1
        self.active_margin_bot = max(1, self.rows - 1)

    def reset_tail(self) -> None:
        self._tail = b""

    def advance_state_only(self, data: bytes, *, now: float | None = None) -> SanitizeResult:
        """Advance alt_screen/sync/DECSC state on dropped/dormant bytes without emitting output."""
        return self._process(data, now=now, state_only=True)

    def sanitize(self, data: bytes, *, now: float | None = None) -> SanitizeResult:
        """Sanitize PTY output bytes for safe fixed bottom HUD display."""
        return self._process(data, now=now, state_only=False)

    @staticmethod
    def _parse_int_param(raw: bytes, default: int) -> int:
        if not raw:
            return default
        try:
            val = int(raw)
            return val if val >= 0 else default
        except ValueError:
            return default

    def _process(self, data: bytes, *, now: float | None, state_only: bool) -> SanitizeResult:
        if not data:
            return SanitizeResult(data=b"")
        eff_now = time.monotonic() if now is None else float(now)
        buf = self._tail + data
        self._tail = b""
        n = len(buf)
        i = 0
        out = bytearray() if not state_only else None
        need_repaint = False
        saw_vert = False
        alt_changed = False
        decsc_released = False
        decsc_release_pos: int | None = None
        margins_repinned = False
        margins_repinned_before_decsc_release = False
        osc_positions: list[int] = []
        max_row = max(1, self.rows - 1)

        def _request_repaint() -> None:
            nonlocal need_repaint
            if self.remote_cursor_saved:
                self.deferred_repaint_after_decrc = True
            else:
                need_repaint = True

        while i < n:
            esc = buf.find(b"\x1b", i)
            if esc == -1:
                if out is not None:
                    out.extend(buf[i:])
                break
            if esc > i and out is not None:
                out.extend(buf[i:esc])
            i = esc

            if i + 1 >= n:
                self._tail = buf[i:]
                break

            nxt = buf[i + 1]

            # Charset designation sequences ESC ( X, ESC ) X, ESC * X, ESC + X
            if nxt in (ord("("), ord(")"), ord("*"), ord("+")):
                if i + 2 >= n:
                    self._tail = buf[i:]
                    break
                if out is not None:
                    out.extend(buf[i : i + 3])
                i += 3
                continue

            # 2-byte ESC controls
            if nxt == ord("7"):  # DECSC
                self.remote_cursor_saved = True
                self.remote_cursor_saved_at = eff_now
                if out is not None:
                    out.extend(b"\x1b7")
                i += 2
                continue
            if nxt == ord("8"):  # DECRC
                was_saved = self.remote_cursor_saved
                self.remote_cursor_saved = False
                self.remote_cursor_saved_at = None
                decsc_released = True
                if self.deferred_repaint_after_decrc:
                    need_repaint = True
                    self.deferred_repaint_after_decrc = False
                if out is not None:
                    out.extend(b"\x1b8")
                    if was_saved and decsc_release_pos is None:
                        decsc_release_pos = len(out)
                        margins_repinned_before_decsc_release = margins_repinned
                i += 2
                continue
            if nxt == ord("c"):  # RIS full reset
                was_saved = self.remote_cursor_saved
                if self.alt_screen_active:
                    alt_changed = True
                self.alt_screen_active = False
                self.normal_screen_shrunk_in_alt = False
                self.remote_sync_output_active = False
                self.remote_sync_output_since = None
                self.remote_cursor_saved = False
                self.remote_cursor_saved_at = None
                self.deferred_repaint_after_decrc = False
                self.active_margin_top = 1
                self.active_margin_bot = max_row
                need_repaint = True
                saw_vert = True
                if was_saved:
                    decsc_released = True
                if out is not None:
                    out.extend(b"\x1bc")
                    if self.rows >= 2:
                        out.extend(f"\x1b[1;{max_row}r\x1b[?6l".encode("ascii"))
                        margins_repinned = True
                    if was_saved and decsc_release_pos is None:
                        decsc_release_pos = len(out)
                        margins_repinned_before_decsc_release = margins_repinned
                i += 2
                continue
            if nxt in (ord("D"), ord("E"), ord("M")):  # IND, NEL, RI
                saw_vert = True
                if out is not None:
                    out.extend(buf[i : i + 2])
                i += 2
                continue

            # OSC: ESC ] ... (BEL or ST)
            if nxt == ord("]"):
                bel = buf.find(b"\x07", i + 2)
                st = buf.find(b"\x1b\\", i + 2)
                end_pos = -1
                if bel != -1 and (st == -1 or bel < st):
                    end_pos = bel + 1
                elif st != -1:
                    end_pos = st + 2
                if end_pos != -1:
                    term_start = end_pos - 1 if buf[end_pos - 1] == 0x07 else end_pos - 2
                    osc_body = buf[i + 2 : term_start]
                    if not self.alt_screen_active and osc_body.startswith(b"133;B;"):
                        digits = osc_body[6:]
                        if 1 <= len(digits) <= 20 and digits.isdigit():
                            osc_positions.append(int(digits))
                    if out is not None:
                        out.extend(buf[i:end_pos])
                    i = end_pos
                    continue
                if n - i < MAX_ANSI_TAIL_BYTES:
                    self._tail = buf[i:]
                    break
                if out is not None:
                    out.extend(buf[i : i + 2])
                i += 2
                continue

            # CSI: ESC [ params intermediates final
            if nxt == ord("["):
                j = i + 2
                while j < n and 0x20 <= buf[j] <= 0x3F:
                    j += 1
                if j >= n:
                    if n - i < MAX_ANSI_TAIL_BYTES:
                        self._tail = buf[i:]
                        break
                    # Runaway unterminated CSI >= 32 bytes: flush pass-through immediately.
                    if out is not None:
                        out.extend(buf[i:])
                    i = n
                    break
                final = buf[j]
                seq = buf[i : j + 1]
                params_raw = buf[i + 2 : j]
                i = j + 1

                if not (0x40 <= final <= 0x7E):
                    if out is not None:
                        out.extend(seq)
                    continue

                # DEC private mode ?...h / ?...l
                if params_raw.startswith(b"?") and final in (ord("h"), ord("l")):
                    is_set = final == ord("h")
                    saw_alt_transition = False
                    saw_1049 = False
                    for part in params_raw[1:].split(b";"):
                        if part in (b"47", b"1047", b"1049"):
                            saw_alt_transition = True
                            if part == b"1049":
                                saw_1049 = True
                            if self.alt_screen_active != is_set:
                                alt_changed = True
                            self.alt_screen_active = is_set
                            saw_vert = True
                            if is_set or saw_1049:
                                need_repaint = True
                        elif part == b"2026":
                            if is_set:
                                if not self.remote_sync_output_active:
                                    self.remote_sync_output_active = True
                                    self.remote_sync_output_since = eff_now
                            else:
                                self.remote_sync_output_active = False
                                self.remote_sync_output_since = None
                        elif part == b"6":
                            saw_vert = True
                    if saw_alt_transition:
                        self.active_margin_top = 1
                        self.active_margin_bot = max_row
                        if is_set:
                            if out is not None:
                                out.extend(seq)
                                if self.rows >= 2:
                                    out.extend(f"\x1b[1;{max_row}r\x1b[?6l".encode("ascii"))
                                    margins_repinned = True
                        else:
                            had_normal_shrink = self.normal_screen_shrunk_in_alt
                            self.normal_screen_shrunk_in_alt = False
                            if not saw_1049 and not state_only:
                                self.remote_cursor_saved = True
                                self.remote_cursor_saved_at = eff_now
                                self.deferred_repaint_after_decrc = True
                                need_repaint = False
                            if out is not None:
                                out.extend(seq)
                                if self.rows >= 2:
                                    next_is_restore = buf[i:].startswith((b"\x1b8", b"\x1b[u"))
                                    if (
                                        not saw_1049
                                        or self.remote_cursor_saved
                                        or next_is_restore
                                    ):
                                        out.extend(f"\x1b[1;{max_row}r\x1b[?6l".encode("ascii"))
                                    else:
                                        clamp_b = b"\x1bD\x1b[A" if had_normal_shrink else b""
                                        out.extend(
                                            clamp_b
                                            + f"\x1b7\x1b[1;{max_row}r\x1b[?6l\x1b8".encode("ascii")
                                        )
                                        need_repaint = True
                                    margins_repinned = True
                    elif out is not None:
                        out.extend(seq)
                    continue

                # DECSTR soft reset ESC [ ! p
                if params_raw == b"!" and final == ord("p"):
                    was_saved = self.remote_cursor_saved
                    self.remote_sync_output_active = False
                    self.remote_sync_output_since = None
                    self.remote_cursor_saved = False
                    self.remote_cursor_saved_at = None
                    self.deferred_repaint_after_decrc = False
                    self.active_margin_top = 1
                    self.active_margin_bot = max_row
                    need_repaint = True
                    if was_saved:
                        decsc_released = True
                    if out is not None:
                        out.extend(seq)
                        if self.rows >= 2:
                            out.extend(
                                b"\x1bD\x1b[A"
                                + f"\x1b7\x1b[1;{max_row}r\x1b[?6l\x1b8".encode("ascii")
                            )
                            margins_repinned = True
                        if was_saved and decsc_release_pos is None:
                            decsc_release_pos = len(out)
                            margins_repinned_before_decsc_release = margins_repinned
                    continue

                # SCOSC / SCORC
                if params_raw == b"" and final == ord("s"):
                    self.remote_cursor_saved = True
                    self.remote_cursor_saved_at = eff_now
                    if out is not None:
                        out.extend(seq)
                    continue
                if params_raw == b"" and final == ord("u"):
                    was_saved = self.remote_cursor_saved
                    self.remote_cursor_saved = False
                    self.remote_cursor_saved_at = None
                    decsc_released = True
                    if self.deferred_repaint_after_decrc:
                        need_repaint = True
                        self.deferred_repaint_after_decrc = False
                    if out is not None:
                        out.extend(seq)
                        if was_saved and decsc_release_pos is None:
                            decsc_release_pos = len(out)
                            margins_repinned_before_decsc_release = margins_repinned
                    continue

                # DECSTBM: ESC [ r | ESC [ ; r | ESC [ top r | ESC [ top ; bot r
                if final == ord("r") and all(c in b"0123456789;" for c in params_raw):
                    parts = params_raw.split(b";") if params_raw else []
                    top_raw = parts[0] if len(parts) >= 1 else b""
                    bot_raw = parts[1] if len(parts) >= 2 else b""
                    top = self._parse_int_param(top_raw, 1)
                    bot = self._parse_int_param(bot_raw, max_row)
                    if top <= 0:
                        top = 1
                    if bot <= 0 or bot > max_row:
                        bot = max_row
                    if top >= bot:
                        top = 1
                        bot = max_row
                    self.active_margin_top = top
                    self.active_margin_bot = bot
                    saw_vert = True
                    _request_repaint()
                    if out is not None:
                        out.extend(f"\x1b[{top};{bot}r".encode("ascii"))
                        if self.rows >= 2:
                            margins_repinned = True
                    continue

                # CUP / HVP: ESC [ row H | ESC [ row ; col H | f
                if final in (ord("H"), ord("f")) and all(c in b"0123456789;" for c in params_raw):
                    saw_vert = True
                    final_ch = chr(final)
                    if not params_raw:
                        if out is not None:
                            out.extend(seq)
                        continue
                    if b";" in params_raw:
                        row_raw, col_raw = params_raw.split(b";", 1)
                        row_val = self._parse_int_param(row_raw, 1)
                        if row_val <= 0:
                            row_val = 1
                        clamped_row = min(row_val, max_row)
                        if row_val > max_row:
                            _request_repaint()
                        if out is not None:
                            if clamped_row != row_val:
                                col_str = col_raw.decode("ascii")
                                out.extend(f"\x1b[{clamped_row};{col_str}{final_ch}".encode("ascii"))
                            else:
                                out.extend(seq)
                    else:
                        row_val = self._parse_int_param(params_raw, 1)
                        if row_val <= 0:
                            row_val = 1
                        clamped_row = min(row_val, max_row)
                        if row_val > max_row:
                            _request_repaint()
                        if out is not None:
                            if clamped_row != row_val:
                                out.extend(f"\x1b[{clamped_row}{final_ch}".encode("ascii"))
                            else:
                                out.extend(seq)
                    continue

                # VPA: ESC [ row d
                if final == ord("d") and all(c in b"0123456789;" for c in params_raw):
                    saw_vert = True
                    row_raw = params_raw.split(b";", 1)[0]
                    row_val = self._parse_int_param(row_raw, 1)
                    if row_val <= 0:
                        row_val = 1
                    clamped_row = min(row_val, max_row)
                    if row_val > max_row:
                        _request_repaint()
                    if out is not None:
                        if clamped_row != row_val:
                            out.extend(f"\x1b[{clamped_row}d".encode("ascii"))
                        else:
                            out.extend(seq)
                    continue

                # CUU / CPL: ESC [ n A | ESC [ n F
                if final in (ord("A"), ord("F")) and all(c in b"0123456789" for c in params_raw):
                    saw_vert = True
                    if out is not None:
                        out.extend(seq)
                    continue

                # CUD / CNL / VPR: ESC [ n B | E | e
                if final in (ord("B"), ord("E"), ord("e")) and all(
                    c in b"0123456789" for c in params_raw
                ):
                    amt = max(1, self._parse_int_param(params_raw, 1))
                    saw_vert = True
                    _request_repaint()
                    if out is not None:
                        has_submargin = (self.active_margin_top > 1) or (
                            self.active_margin_bot < max_row
                        )
                        if (
                            self.rows >= 2
                            and not has_submargin
                            and (max_row == 1 or amt >= max_row - 1)
                        ):
                            if final == ord("E"):
                                out.extend(f"\x1b[{max_row};1H".encode("ascii"))
                            else:
                                out.extend(f"\x1b[{max_row}d".encode("ascii"))
                        elif self.rows >= 2 and has_submargin and max_row >= 2:
                            max_step = max_row - 1
                            if amt > max_step:
                                out.extend(f"\x1b[{max_step}{chr(final)}".encode("ascii"))
                            else:
                                out.extend(seq)
                        else:
                            out.extend(seq)
                    continue

                # IL / DL / SU / SD: single-integer ESC [ n L | M | S | T
                if final in (ord("L"), ord("M"), ord("S"), ord("T")) and all(
                    c in b"0123456789" for c in params_raw
                ):
                    amt = max(1, self._parse_int_param(params_raw, 1))
                    saw_vert = True
                    _request_repaint()
                    if out is not None:
                        if amt > max_row:
                            out.extend(f"\x1b[{max_row}{chr(final)}".encode("ascii"))
                        else:
                            out.extend(seq)
                    continue

                # ED / DECSED: ESC [ Ps J | ESC [ ? Ps J for Ps in {empty, 0, 1, 2, 3}
                if final == ord("J"):
                    ed_body = params_raw[1:] if params_raw.startswith(b"?") else params_raw
                    if ed_body == b"" or (ed_body.isdigit() and int(ed_body) in (0, 1, 2, 3)):
                        _request_repaint()
                        if out is not None:
                            out.extend(seq)
                        continue

                if out is not None:
                    out.extend(seq)
                continue

            # Other 2-byte ESC sequences
            if out is not None:
                out.extend(buf[i : i + 2])
            i += 2

        return SanitizeResult(
            data=bytes(out) if out is not None else b"",
            need_repaint=need_repaint,
            saw_vertical_jump=saw_vert,
            alt_screen_changed=alt_changed,
            decsc_released=decsc_released,
            osc133_b_positions=tuple(osc_positions),
            decsc_release_pos=decsc_release_pos,
            margins_repinned=margins_repinned,
            margins_repinned_before_decsc_release=margins_repinned_before_decsc_release,
        )


class HudHotkeyScanner:
    """Generalized 25 ms ESC disambiguator & byte-set hotkey scanner.

    R2 rule: on 25 ms timeout expiry, interpret _esc_pending as Alt+<ch> ONLY when
    len(_esc_pending) == 2; len == 1 or len > 2 always flushes intact to PTY.
    """

    def __init__(
        self,
        compiled_hotkeys: dict[str, CompiledHotkey],
        *,
        include_copilot_hotkey: bool = False,
    ) -> None:
        self._compiled = compiled_hotkeys
        self._exact_map: dict[bytes, str] = {}
        self._single_byte_map: dict[int, str] = {}
        self._multi_prefixes: set[bytes] = set()
        for action, ch in compiled_hotkeys.items():
            for seq in ch.byte_sequences:
                self._exact_map[seq] = action
                if len(seq) == 1:
                    self._single_byte_map[seq[0]] = action
                elif len(seq) > 1:
                    for k in range(1, len(seq)):
                        self._multi_prefixes.add(seq[:k])
        if include_copilot_hotkey:
            for seq in _ctrl_wire_variants("space"):
                self._exact_map[seq] = "copilot"
                if len(seq) == 1:
                    self._single_byte_map[seq[0]] = "copilot"
                elif len(seq) > 1:
                    for k in range(1, len(seq)):
                        self._multi_prefixes.add(seq[:k])
        self._esc_pending: bytes = b""
        self._esc_deadline: float | None = None
        self.bracketed_paste_active: bool = False
        self._paste_tail: bytes = b""

    def next_deadline(self) -> float | None:
        return self._esc_deadline

    def has_pending(self) -> bool:
        return bool(self._esc_pending)

    def flush_expired(self, now: float) -> list[tuple[str, str | None, bytes]]:
        """Flush _esc_pending if 25 ms timeout expired; Alt+<ch> ONLY when len == 2."""
        if not self._esc_pending or self._esc_deadline is None:
            return []
        if now < self._esc_deadline:
            return []
        pending = self._esc_pending
        self._esc_pending = b""
        self._esc_deadline = None
        if len(pending) == 2:
            action = self._exact_map.get(pending)
            if action is not None:
                return [("hotkey", action, pending)]
        return [("bytes", None, pending)]

    @staticmethod
    def _is_incomplete_esc_sequence(seq: bytes) -> bool:
        if len(seq) >= MAX_ESC_PENDING_BYTES or not seq or seq[0] != 0x1B:
            return False
        if len(seq) == 1:
            return True
        second = seq[1]
        if second not in ESC_INTRODUCER_SECONDS:
            return False
        if len(seq) == 2:
            return True
        # Charset designation ESC ( X / ) X / * X / + X finishes at 3 bytes
        if second in (ord("("), ord(")"), ord("*"), ord("+")):
            return len(seq) < 3
        # CSI: terminated by byte in 0x40..0x7E
        if second == ord("["):
            for idx in range(2, len(seq)):
                b = seq[idx]
                if 0x40 <= b <= 0x7E:
                    return False
                if not (0x20 <= b <= 0x3F):
                    return False
            return True
        # SS3: ESC O <final>
        if second == ord("O"):
            return len(seq) < 3
        # OSC: terminated by BEL (0x07) or ST (ESC \)
        if second == ord("]"):
            return (b"\x07" not in seq[2:]) and (b"\x1b\\" not in seq[2:])
        # DCS / APC / PM / SOS: terminated by ST (ESC \)
        if second in (ord("P"), ord("_"), ord("^"), ord("X")):
            return b"\x1b\\" not in seq[2:]
        # ESC \ (ST) is already complete at len 2
        return False

    @staticmethod
    def _match_complete_esc_len(buf: bytes, start: int) -> int | None:
        """Return length of complete ESC sequence starting at buf[start], or None if incomplete."""
        rem_len = len(buf) - start
        if rem_len < 2 or buf[start] != 0x1B:
            return None
        second = buf[start + 1]
        if second in (ord("("), ord(")"), ord("*"), ord("+")):
            return 3 if rem_len >= 3 else None
        if second == ord("["):
            for j in range(start + 2, len(buf)):
                b = buf[j]
                if 0x40 <= b <= 0x7E:
                    return (j - start) + 1
                if not (0x20 <= b <= 0x3F):
                    return (j - start) + 1
            return None
        if second == ord("O"):
            return 3 if rem_len >= 3 else None
        if second == ord("]"):
            bel = buf.find(b"\x07", start + 2)
            st = buf.find(b"\x1b\\", start + 2)
            if bel != -1 and (st == -1 or bel < st):
                return (bel - start) + 1
            if st != -1:
                return (st - start) + 2
            return None
        if second in (ord("P"), ord("_"), ord("^"), ord("X")):
            st = buf.find(b"\x1b\\", start + 2)
            if st != -1:
                return (st - start) + 2
            return None
        return 2

    def feed(self, data: bytes, now: float) -> list[tuple[str, str | None, bytes]]:
        """Process raw stdin bytes into ('hotkey', action, raw) and ('bytes', None, raw) events."""
        events: list[tuple[str, str | None, bytes]] = []
        if not data:
            return events

        buf = self._esc_pending + data
        self._esc_pending = b""
        self._esc_deadline = None

        i = 0
        n = len(buf)
        plain = bytearray()

        def _flush_plain() -> None:
            if plain:
                events.append(("bytes", None, bytes(plain)))
                plain.clear()

        while i < n:
            if self.bracketed_paste_active:
                paste_buf = self._paste_tail + buf[i:]
                self._paste_tail = b""
                end_pos = paste_buf.find(_BRACKETED_PASTE_END)
                if end_pos != -1:
                    chunk_end = end_pos + len(_BRACKETED_PASTE_END)
                    plain.extend(paste_buf[:chunk_end])
                    self.bracketed_paste_active = False
                    consumed_from_buf = chunk_end - (len(paste_buf) - (n - i))
                    i += max(0, consumed_from_buf)
                    continue
                tail_len = _trailing_marker_prefix_len(paste_buf, 0, (_BRACKETED_PASTE_END,))
                if tail_len:
                    plain.extend(paste_buf[:-tail_len])
                    self._paste_tail = paste_buf[-tail_len:]
                else:
                    plain.extend(paste_buf)
                i = n
                break

            b = buf[i]
            if b != 0x1B:
                action = self._single_byte_map.get(b)
                if action is not None:
                    _flush_plain()
                    events.append(("hotkey", action, bytes([b])))
                    i += 1
                    continue
                plain.append(b)
                i += 1
                continue

            rem = buf[i:]
            # Check bracketed paste start first
            if rem.startswith(_BRACKETED_PASTE_START):
                plain.extend(_BRACKETED_PASTE_START)
                self.bracketed_paste_active = True
                i += len(_BRACKETED_PASTE_START)
                continue
            if _BRACKETED_PASTE_START.startswith(rem):
                _flush_plain()
                self._esc_pending = rem
                self._esc_deadline = now + ESC_PENDING_TIMEOUT_SECONDS
                break

            # Bare trailing ESC
            if len(rem) == 1:
                _flush_plain()
                self._esc_pending = rem
                self._esc_deadline = now + ESC_PENDING_TIMEOUT_SECONDS
                break

            # Two consecutive ESCs: emit first ESC raw, keep scanning at second.
            if rem[1] == 0x1B:
                plain.append(0x1B)
                i += 1
                continue

            # If rem starts with an ESC introducer ([, ], O, P, _, ^, X, \, (, ), *, +)
            if rem[1] in ESC_INTRODUCER_SECONDS:
                # Special exact check for multi-byte hotkey match (e.g. CSI-u / modifyOtherKeys)
                matched_len = self._match_complete_esc_len(buf, i)
                if matched_len is not None:
                    seq = buf[i : i + matched_len]
                    action = self._exact_map.get(seq)
                    if action is not None:
                        _flush_plain()
                        events.append(("hotkey", action, seq))
                    else:
                        plain.extend(seq)
                    i += matched_len
                    continue

                if len(rem) < MAX_ESC_PENDING_BYTES and (
                    self._is_incomplete_esc_sequence(rem) or rem in self._multi_prefixes
                ):
                    _flush_plain()
                    self._esc_pending = rem
                    self._esc_deadline = now + ESC_PENDING_TIMEOUT_SECONDS
                    break

                # Overflow >= MAX_ESC_PENDING_BYTES: flush intact, never treat as Alt+<ch>.
                plain.extend(rem)
                i = n
                break

            # Non-introducer 2-byte ESC+<ch> (e.g., Alt+a)
            pair = buf[i : i + 2]
            action = self._exact_map.get(pair)
            if action is not None:
                _flush_plain()
                events.append(("hotkey", action, pair))
            else:
                plain.extend(pair)
            i += 2

        _flush_plain()
        return events


MAX_PASTE_SKIP_CHARS = 256 * 1024
MAX_TAIL_LINE_COLS = 4096
_CANONICAL_OS_FAMILIES: frozenset[str] = frozenset({
    "nos_6wind",
    "nos_cisco",
    "nos_junos",
    "nos_arista",
    "linux",
    "unknown",
})
_FAINT_256_GRAYS: frozenset[int] = frozenset(range(232, 248)) | frozenset({8, 59, 102})
_CTRL_STR_SEQ_RE = re.compile(r"\x1b[\]PX^_][^\x07\x1b]*(?:\x07|\x1b\\)")
_TRAILING_INCOMPLETE_STR_ESC_RE = re.compile(r"\x1b[\]PX^_][^\x07\x1b]*\x1b?\Z")
_TRAILING_INCOMPLETE_ESC_RE = re.compile(r"(?:\x1b\[[0-?]*[ -/]*|\x1bO|\x1b[ -/]+|\x1b)\Z")
_DEFAULT_PROMPT_REGEX = r">$|#$|\$$|>.$|#.$|\$.$"
_FALLBACK_PROMPT_RE = re.compile(r"\$[ \t]|#[ \t]|>[ \t]|%[ \t]|\$|#|>|%")
_PERCENT_PROMPT_TOKEN_CHAR_RE = re.compile(r"[A-Za-z_~\]]")
_REVERSE_SEARCH_RE = re.compile(
    r"\((?:(?:failed[ \t]+)?reverse(?:-i)?|i|bck-i)-search[^)]*\)"
)
_DISPLAY_POSSIBILITIES_RE = re.compile(
    r"(?i)display all \d+ possibilities\?\s*\(y or n\)"
)
_OSC_SEQ_RE = re.compile(r"\x1b\][^\x07\x1b]*(?:\x07|\x1b\\)")
_TAIL_LINE_TOKEN_RE = re.compile(
    r"(\x1b(?:\[[0-?]*[ -/]*[@-~]|O[@-~]|[ -/]+[0-~]|[0-NP-Z\\^_\x60a-~]|\[[0-?]*[ -/]*\Z|O\Z|[ -/]*\Z)|\r|\x08|\x7f|[\x00-\x1f]|[^\x1b\r\x08\x7f\x00-\x1f]+)"
)
_STANDALONE_PAGER_PROMPT_RE = re.compile(
    r"^(?::|(?:lines[ \t]+\d+-\d+(?:/\d+)?[ \t]*)?\(END\)|(?i:--+[ \t]*more(?:\([0-9]+%\)|[ \t]+[^-\r\n]{1,24})?[ \t]*--+[ \t]*(?:\([0-9]+%\))?|<---+[ \t]*more[^>\r\n]{0,24}---+>|---\([ \t]*more[^)\r\n]{0,24}\)---))$"
)
_VERBOSE_PAGER_STATUS_RE = re.compile(
    r"(?i)^(?:[^\r\n]{0,48}\blines[ \t]+\d+-\d+(?:/\d+)?(?:[ \t]+\d+%)?|more[ \t]*\([0-9]+%\))$"
)
_SGR_TOKEN_RE = re.compile(
    r"\x1b\][^\x07\x1b]*(?:\x07|\x1b\\)"
    r"|\x1b\[([0-9;:]*)m"
    r"|\x1b\[[0-?]*[ -/]*[@-ln-~]"
    r"|\x1b[ -/]+[0-~]"
    r"|\x1b[0-Z\\^_\x60a-~]"
    r"|\x1b\[[0-?]*[ -/]*\Z"
    r"|\x1b[ -/]*\Z"
    r"|[\x00-\x1f\x7f]"
    r"|([^\x1b\x00-\x1f\x7f]+)"
)


def _word_left_pos(s: str, pos: int) -> int:
    p = max(0, min(pos, len(s)))
    while p > 0 and not s[p - 1].isalnum():
        p -= 1
    while p > 0 and s[p - 1].isalnum():
        p -= 1
    return p


def _word_right_pos(s: str, pos: int) -> int:
    n = len(s)
    p = max(0, min(pos, n))
    while p < n and not s[p].isalnum():
        p += 1
    while p < n and s[p].isalnum():
        p += 1
    return p


def _parse_tail_csi_param(param_str: str, default: int = 1, max_val: int = MAX_TAIL_LINE_COLS + 1) -> int:
    if param_str and param_str.isascii() and param_str.isdigit():
        nz = param_str.lstrip("0")
        if not nz:
            return 0
        if len(nz) > 12:
            return max_val
        return min(int(nz), max_val)
    return default


def _parse_sgr_int(raw: str) -> int | None:
    if raw and raw.isascii() and raw.isdigit():
        return int(raw)
    return None


def _is_faint_gray_rgb(r: int, g: int, b: int) -> bool:
    if not (0 <= r <= 255 and 0 <= g <= 255 and 0 <= b <= 255):
        return False
    if (max(r, g, b) - min(r, g, b)) > 24:
        return False
    return (0.2126 * r + 0.7152 * g + 0.0722 * b) <= 165.0


def _apply_sgr_dim_state(param_str: str, sgr_dim: bool, fg_dim: bool) -> tuple[bool, bool]:
    """Update (sgr_dim, fg_dim) from a CSI SGR parameter string."""
    if any(c in "?><=" or (0x20 <= ord(c) <= 0x2F) for c in param_str):
        return sgr_dim, fg_dim
    if not param_str:
        return False, False
    toks = param_str.split(";")
    k = 0
    tlen = len(toks)
    while k < tlen:
        raw = toks[k]
        if ":" in raw:
            sub = raw.split(":")
            head = sub[0].lstrip("0") or "0"
            if head == "38" and len(sub) >= 3:
                mode = sub[1]
                if mode == "5":
                    idx = _parse_sgr_int(sub[2])
                    if idx is not None and 0 <= idx <= 255:
                        fg_dim = idx in _FAINT_256_GRAYS
                elif mode == "2":
                    if len(sub) >= 6:
                        r = _parse_sgr_int(sub[3])
                        g = _parse_sgr_int(sub[4])
                        b = _parse_sgr_int(sub[5])
                    elif len(sub) >= 5:
                        r = _parse_sgr_int(sub[2])
                        g = _parse_sgr_int(sub[3])
                        b = _parse_sgr_int(sub[4])
                    else:
                        r = g = b = None
                    if r is not None and g is not None and b is not None:
                        fg_dim = _is_faint_gray_rgb(r, g, b)
            k += 1
            continue
        norm = raw.lstrip("0")
        if norm in ("", "0"):
            sgr_dim = False
            fg_dim = False
        elif norm == "2":
            sgr_dim = True
        elif norm == "22":
            sgr_dim = False
        elif norm == "39":
            fg_dim = False
        elif norm == "90":
            fg_dim = True
        elif norm in (
            "30",
            "31",
            "32",
            "33",
            "34",
            "35",
            "36",
            "37",
            "91",
            "92",
            "93",
            "94",
            "95",
            "96",
            "97",
        ):
            fg_dim = False
        elif norm == "38":
            nxt = toks[k + 1] if k + 1 < tlen else ""
            if nxt == "5":
                if k + 2 < tlen:
                    idx = _parse_sgr_int(toks[k + 2])
                    if idx is not None and 0 <= idx <= 255:
                        fg_dim = idx in _FAINT_256_GRAYS
                k += 3
                continue
            if nxt == "2":
                if k + 4 < tlen:
                    r = _parse_sgr_int(toks[k + 2])
                    g = _parse_sgr_int(toks[k + 3])
                    b = _parse_sgr_int(toks[k + 4])
                    if r is not None and g is not None and b is not None:
                        fg_dim = _is_faint_gray_rgb(r, g, b)
                k += 5
                continue
        elif norm in ("48", "58"):
            nxt = toks[k + 1] if k + 1 < tlen else ""
            if nxt == "5":
                k += 3
                continue
            if nxt == "2":
                k += 5
                continue
        k += 1
    return sgr_dim, fg_dim


def _strip_unescaped_dollar_anchors(pattern: str) -> str:
    """Strip unescaped regex '$' end-anchors outside '[...]' while preserving '\\$' and '[...$...]'."""
    out: list[str] = []
    in_class = False
    class_start = -1
    escaped = False
    for idx, ch in enumerate(pattern):
        if escaped:
            out.append(ch)
            escaped = False
            continue
        if ch == "\\":
            out.append(ch)
            escaped = True
            continue
        if in_class:
            out.append(ch)
            if ch == "]":
                is_leading_close = (idx == class_start + 1) or (
                    idx == class_start + 2 and pattern[class_start + 1] == "^"
                )
                if not is_leading_close:
                    in_class = False
            continue
        if ch == "[":
            in_class = True
            class_start = idx
            out.append(ch)
            continue
        if ch == "$":
            continue
        out.append(ch)
    return "".join(out)


def _normalize_prompt_key(raw: str) -> str:
    if not raw or raw == _DEFAULT_PROMPT_REGEX:
        return ""
    return _strip_unescaped_dollar_anchors(raw)


def _is_valid_percent_prompt_prefix(prefix: str) -> bool:
    """Accept '%' prompt delimiters only when preceded by a shell/user/host token."""
    core = prefix.rstrip(" \t")
    if not core.endswith("%"):
        return False
    body = core[:-1]
    if not body or body[-1].isspace():
        return False
    last_tok = body.rsplit(None, 1)[-1]
    return bool(_PERCENT_PROMPT_TOKEN_CHAR_RE.search(last_tok))


def _iter_fallback_prompt_matches(line: str) -> list[re.Match[str]]:
    return [
        m
        for m in _FALLBACK_PROMPT_RE.finditer(line)
        if m.end() > 0
        and (
            not line[: m.end()].rstrip(" \t").endswith("%")
            or _is_valid_percent_prompt_prefix(line[: m.end()])
        )
    ]


def _merge_typeahead_overlap(rem: str, typed: str, pre_sync_shadow: str = "") -> str:
    """Merge post-Tab typed chars onto echoed remainder without eating pre-Tab suffix matches."""
    if not typed:
        return rem
    if pre_sync_shadow and rem.lower().startswith(pre_sync_shadow.lower()):
        avail = max(0, len(rem) - len(pre_sync_shadow))
    else:
        avail = len(rem)
    max_k = min(avail, len(typed))
    for k in range(max_k, 0, -1):
        if rem.endswith(typed[:k]):
            return rem + typed[k:]
    return rem + typed


def _chunk_has_literal_bel(
    text: str,
    *,
    starts_in_ctrl_str: bool = False,
    prev_ends_with_esc: bool = False,
) -> bool:
    """Return True iff text contains a literal BEL outside complete or split control strings."""
    if "\x07" not in text:
        return False
    rem_text = text
    if starts_in_ctrl_str:
        if prev_ends_with_esc and rem_text.startswith("\\"):
            rem_text = rem_text[1:]
        else:
            bel_idx = rem_text.find("\x07")
            st_idx = rem_text.find("\x1b\\")
            if st_idx != -1 and st_idx < bel_idx:
                rem_text = rem_text[st_idx + 2 :]
            else:
                rem_text = rem_text[bel_idx + 1 :]
    if "\x07" not in rem_text:
        return False
    return "\x07" in _CTRL_STR_SEQ_RE.sub("", rem_text)


def _clean_active_tail_line_state(raw_last_lf: str) -> tuple[str, int, str, bool]:
    """Resolve ECMA-48 cursor/edit/SGR sequences -> (full_text, cursor_pos, visible_text, has_incomplete_tail)."""
    if not raw_last_lf:
        return "", 0, "", False
    no_str = _CTRL_STR_SEQ_RE.sub("", raw_last_lf)
    m_unclosed = _TRAILING_INCOMPLETE_STR_ESC_RE.search(no_str)
    if m_unclosed is not None:
        unclosed_len = len(no_str) - m_unclosed.start()
        no_str = no_str[: m_unclosed.start()]
        incomplete_str = unclosed_len < 256
    else:
        incomplete_str = False
    m_inc_esc = _TRAILING_INCOMPLETE_ESC_RE.search(no_str)
    incomplete_esc = (
        m_inc_esc is not None and (len(no_str) - m_inc_esc.start()) < MAX_ANSI_TAIL_BYTES
    )
    bare_trailing_cr = no_str.endswith("\r")
    has_incomplete_tail = bool(incomplete_str or incomplete_esc or bare_trailing_cr)

    buf: list[str] = []
    dim_buf: list[bool] = []
    cursor = 0
    sgr_dim = False
    fg_dim = False
    insert_mode = False

    def _pad_to_cursor() -> None:
        if cursor > len(buf):
            pad = min(cursor, MAX_TAIL_LINE_COLS) - len(buf)
            if pad > 0:
                buf.extend([" "] * pad)
                dim_buf.extend([False] * pad)

    for tok in _TAIL_LINE_TOKEN_RE.findall(no_str):
        if tok == "\r":
            cursor = 0
        elif tok == "\x1bc":
            buf.clear()
            dim_buf.clear()
            cursor = 0
            sgr_dim = False
            fg_dim = False
            insert_mode = False
        elif tok in ("\x08", "\x7f"):
            if cursor > 0:
                cursor -= 1
        elif tok.startswith("\x1b[") and len(tok) >= 3 and 0x40 <= ord(tok[-1]) <= 0x7E:
            final = tok[-1]
            body = tok[2:-1]
            if any(c in "?><=" or (0x20 <= ord(c) <= 0x2F) for c in body):
                continue
            param_str = body
            if final == "m":
                sgr_dim, fg_dim = _apply_sgr_dim_state(param_str, sgr_dim, fg_dim)
            elif final == "h" and param_str == "4":
                insert_mode = True
            elif final == "l" and param_str == "4":
                insert_mode = False
            else:
                n = _parse_tail_csi_param(param_str, default=1, max_val=MAX_TAIL_LINE_COLS + 1)
                if final == "D":
                    cursor = max(0, cursor - max(1, n))
                elif final == "C":
                    cursor = min(MAX_TAIL_LINE_COLS, cursor + max(1, n))
                elif final == "G":
                    cursor = min(MAX_TAIL_LINE_COLS, max(0, n - 1))
                elif final == "K":
                    if n == 0 or param_str == "":
                        if cursor < len(buf):
                            del buf[cursor:]
                            del dim_buf[cursor:]
                    elif n == 1:
                        _pad_to_cursor()
                        eff_c = min(cursor, len(buf))
                        buf[:eff_c] = [" "] * eff_c
                        dim_buf[:eff_c] = [False] * eff_c
                    elif n == 2:
                        buf.clear()
                        dim_buf.clear()
                        cursor = 0
                        insert_mode = False
                elif final == "P":
                    if cursor < len(buf):
                        del_n = max(1, n)
                        del buf[cursor : cursor + del_n]
                        del dim_buf[cursor : cursor + del_n]
                elif final == "@":
                    _pad_to_cursor()
                    ins_n = min(max(1, n), max(0, MAX_TAIL_LINE_COLS - cursor))
                    if ins_n > 0:
                        buf[cursor:cursor] = [" "] * ins_n
                        dim_buf[cursor:cursor] = [False] * ins_n
                        if len(buf) > MAX_TAIL_LINE_COLS:
                            del buf[MAX_TAIL_LINE_COLS:]
                            del dim_buf[MAX_TAIL_LINE_COLS:]
        elif tok.startswith("\x1b") or (len(tok) == 1 and ord(tok) < 32):
            continue
        else:
            is_dim = sgr_dim or fg_dim
            _pad_to_cursor()
            for ch in tok:
                if insert_mode and cursor < len(buf):
                    buf.insert(cursor, ch)
                    dim_buf.insert(cursor, is_dim)
                    cursor = min(MAX_TAIL_LINE_COLS, cursor + 1)
                    if len(buf) > MAX_TAIL_LINE_COLS:
                        buf.pop()
                        dim_buf.pop()
                elif cursor == len(buf):
                    if len(buf) < MAX_TAIL_LINE_COLS:
                        buf.append(ch)
                        dim_buf.append(is_dim)
                        cursor += 1
                else:
                    buf[cursor] = ch
                    dim_buf[cursor] = is_dim
                    cursor += 1

    full_text = "".join(buf)
    trim_end = len(buf)
    while trim_end > cursor and dim_buf[trim_end - 1]:
        trim_end -= 1
    visible_text = "".join(buf[:trim_end]) if trim_end < len(buf) else full_text
    return full_text, cursor, visible_text, has_incomplete_tail


def _clean_active_tail_line_detailed(raw_last_lf: str) -> tuple[str, int, str]:
    """Return (full_text, cursor_pos, visible_text) for the last LF segment."""
    return _clean_active_tail_line_state(raw_last_lf)[:3]


def _clean_active_tail_line(raw_last_lf: str) -> str:
    """Resolve single-line cursor movement/erase/SGR-dim sequences on the last LF segment."""
    return _clean_active_tail_line_state(raw_last_lf)[2]


def _is_wholly_reverse_video_sgr(last_cr: str) -> bool:
    """Return True iff every visible non-whitespace character in last_cr has SGR reverse-video (7) active."""
    rev_on = False
    saw_visible = False
    for m in _SGR_TOKEN_RE.finditer(last_cr):
        sgr_params = m.group(1)
        vis = m.group(2)
        if sgr_params is not None:
            toks = sgr_params.split(";")
            k = 0
            tlen = len(toks)
            while k < tlen:
                tok = toks[k]
                if tok in ("38", "48", "58"):
                    nxt = toks[k + 1] if k + 1 < tlen else ""
                    if nxt == "5":
                        k += 3
                    elif nxt == "2":
                        k += 5
                    else:
                        k += 1
                    continue
                norm = tok.lstrip("0")
                if norm == "7":
                    rev_on = True
                elif norm in ("", "27"):
                    rev_on = False
                k += 1
        elif vis is not None:
            for ch in vis:
                if not ch.isspace():
                    if not rev_on:
                        return False
                    saw_visible = True
    return saw_visible


def _is_pager_footer_line(active_line: str, raw_last_lf: str) -> bool:
    """Identify standalone ':', (END), --More--, or wholly reverse-video verbose pager footers."""
    stripped = active_line.strip()
    if not stripped:
        return False
    if _STANDALONE_PAGER_PROMPT_RE.match(stripped):
        return True
    if stripped.endswith(("#", ">", "$")):
        return False
    if not _VERBOSE_PAGER_STATUS_RE.match(stripped):
        return False
    last_cr = raw_last_lf.rstrip("\r").rsplit("\r", 1)[-1]
    return _is_wholly_reverse_video_sgr(last_cr)


class LiveShadowInputTracker:
    """Tracks live shadow command line, Tab echo resync, sensitive guard, cli_mode, and mosh guard."""

    def __init__(
        self,
        *,
        protocol: str = "ssh",
        os_family: str = "unknown",
        child_fd: int | None = None,
        prompt_regex: str = "",
    ) -> None:
        self.protocol = str(protocol or "ssh").lower()
        self.os_family = resolve_os_family(os_family) if os_family else "unknown"
        self.child_fd = child_fd
        self._raw_prompt_regex: str = str(prompt_regex or "")
        self._prompt_re, self._has_custom_prompt_re = self._compile_prompt_regex(prompt_regex)
        self.shadow_line: str = ""
        self.cursor_pos: int = 0
        self.mid_line_edited: bool = False
        self.mosh_conservative_active: bool = False
        self.bracketed_paste_active: bool = False
        self.is_sensitive_or_echo_off: bool = False
        self.line_invalidated: bool = False
        self.pager_active: bool = False
        self.cli_mode: str = "exec"
        self._raw_tail: str = ""
        self._in_esc_tail: str = ""
        self._paste_skipped_chars: int = 0
        self._paste_saw_newline: bool = False
        self._last_prompt_prefix: str = ""
        self._prompt_from_resting: bool = False
        self._first_input_was_ws: bool = False
        self._raw_tail_truncated_since_prompt: bool = False
        self._sync_state: str = "none"
        self._synced_once: bool = False
        self._pre_sync_shadow: str = ""
        self._pre_sync_cursor: int = 0
        self._post_sync_typed: str = ""
        self._sync_saw_cr_or_lf: bool = False
        self._sync_saw_lf: bool = False
        self._pending_recovery_lf: bool = False
        self._sync_pre_raw_last_lf: str = ""

    @staticmethod
    def _compile_prompt_regex(prompt_regex: str) -> tuple[re.Pattern[str], bool]:
        if not prompt_regex or prompt_regex == _DEFAULT_PROMPT_REGEX:
            return _FALLBACK_PROMPT_RE, False
        stripped = _strip_unescaped_dollar_anchors(prompt_regex)
        if not stripped:
            return _FALLBACK_PROMPT_RE, False
        try:
            return re.compile(stripped), True
        except re.error:
            return _FALLBACK_PROMPT_RE, False

    def configure(
        self,
        *,
        prompt_regex: str | None = None,
        os_family: str | None = None,
        protocol: str | None = None,
    ) -> None:
        """Dynamically reconfigure prompt_regex, os_family, or protocol safely mid-input."""
        if os_family is not None:
            self.os_family = resolve_os_family(os_family) if os_family else "unknown"
        if protocol is not None:
            self.protocol = str(protocol or "ssh").lower()
        if prompt_regex is not None:
            new_raw = str(prompt_regex)
            if _normalize_prompt_key(new_raw) == _normalize_prompt_key(self._raw_prompt_regex):
                self._raw_prompt_regex = new_raw
                if os_family is not None and self._last_prompt_prefix:
                    self.cli_mode = self._detect_cli_mode(self._last_prompt_prefix)
                return
            self._raw_prompt_regex = new_raw
            self._prompt_re, self._has_custom_prompt_re = self._compile_prompt_regex(new_raw)
            if (
                self._sync_state == "none"
                and not self.shadow_line
                and not self.line_invalidated
                and not self.is_sensitive_or_echo_off
                and not self.pager_active
                and not self._raw_tail_truncated_since_prompt
            ):
                active_tail = _clean_active_tail_line_detailed(
                    self._raw_tail.rsplit("\n", 1)[-1]
                )[2]
                resting = self._match_resting_prompt(active_tail)
                if resting is not None:
                    self._last_prompt_prefix = resting
                    self._prompt_from_resting = True
                    self.cli_mode = self._detect_cli_mode(resting)
                else:
                    self._last_prompt_prefix = ""
                    self._prompt_from_resting = False
            elif self._last_prompt_prefix:
                if self._has_custom_prompt_re:
                    keep = (
                        not KEEPALIVE_BLOCKED_TAIL_RE.search(self._last_prompt_prefix)
                        and any(
                            m.end() > 0
                            and not self._last_prompt_prefix[m.end() :].strip()
                            for m in self._prompt_re.finditer(self._last_prompt_prefix)
                        )
                    )
                else:
                    keep = self._match_resting_prompt(self._last_prompt_prefix) is not None
                if keep:
                    self.cli_mode = self._detect_cli_mode(self._last_prompt_prefix)
                else:
                    self._last_prompt_prefix = ""
                    self._prompt_from_resting = False
        elif os_family is not None and self._last_prompt_prefix:
            self.cli_mode = self._detect_cli_mode(self._last_prompt_prefix)

    def _effective_os_family(self) -> str:
        fam = str(self.os_family or "unknown")
        if fam in _CANONICAL_OS_FAMILIES:
            return fam
        return resolve_os_family(fam)

    def _clear_sync_state(self) -> None:
        self._sync_state = "none"
        self._post_sync_typed = ""
        self._pre_sync_shadow = ""
        self._pre_sync_cursor = 0
        self._sync_saw_cr_or_lf = False
        self._sync_saw_lf = False
        self._sync_pre_raw_last_lf = ""

    def _reset_ws_flag_if_empty(self) -> None:
        if not self.shadow_line:
            self._first_input_was_ws = False

    def clear_mosh_conservative(self) -> None:
        self.mosh_conservative_active = False

    def reset_line(self) -> None:
        self.shadow_line = ""
        self.cursor_pos = 0
        self.mid_line_edited = False
        self.mosh_conservative_active = False
        self.line_invalidated = False
        self._first_input_was_ws = False
        self._synced_once = False
        self._pending_recovery_lf = False
        self._clear_sync_state()

    def _invalidate_line(self) -> None:
        self.shadow_line = ""
        self.cursor_pos = 0
        self.mid_line_edited = False
        self.line_invalidated = True
        self._pending_recovery_lf = False
        self._clear_sync_state()

    def _enter_tab_sync(self) -> None:
        if (
            self.is_sensitive_or_echo_off
            or self.pager_active
            or self.mosh_conservative_active
        ):
            self._invalidate_line()
            return
        if self._sync_state in ("none", "tab_settled"):
            if self.line_invalidated:
                return
            self._pre_sync_shadow = self.shadow_line
            self._pre_sync_cursor = self.cursor_pos
            self._post_sync_typed = ""
            self._sync_saw_cr_or_lf = False
            self._sync_saw_lf = False
            self._pending_recovery_lf = False
            self._sync_pre_raw_last_lf = self._raw_tail.rsplit("\n", 1)[-1]
        else:
            self._post_sync_typed = ""
            self._sync_saw_lf = False
            self._pending_recovery_lf = False
            self._sync_pre_raw_last_lf = self._raw_tail.rsplit("\n", 1)[-1]
        self._sync_state = "tab"
        self.shadow_line = ""
        self.cursor_pos = 0
        self.mid_line_edited = False
        self.line_invalidated = True

    def apply_accepted_command(self, command: str) -> None:
        clean = command.replace("\r", "").replace("\n", "")
        self.shadow_line = clean
        self.cursor_pos = len(clean)
        self.mid_line_edited = False
        self.mosh_conservative_active = False
        self.line_invalidated = False
        self.pager_active = False
        self.bracketed_paste_active = False
        self._in_esc_tail = ""
        self._paste_skipped_chars = 0
        self._paste_saw_newline = False
        self._synced_once = False
        self._pending_recovery_lf = False
        self._first_input_was_ws = clean.startswith((" ", "\t"))
        self._clear_sync_state()

    def _match_resting_prompt(self, line: str) -> str | None:
        if (
            not line
            or not line.strip()
            or _REVERSE_SEARCH_RE.search(line)
            or _DISPLAY_POSSIBILITIES_RE.search(line)
            or KEEPALIVE_BLOCKED_TAIL_RE.search(line)
        ):
            return None
        if self._has_custom_prompt_re:
            matches = [m for m in self._prompt_re.finditer(line) if m.end() > 0]
        else:
            matches = _iter_fallback_prompt_matches(line)
        if not matches or line[matches[-1].end() :].strip():
            fb = _iter_fallback_prompt_matches(line)
            if fb and not line[fb[-1].end() :].strip():
                matches = fb
        if not matches:
            return None
        last = matches[-1]
        if line[last.end() :].strip():
            return None
        end_idx = last.end()
        if (
            not line[:end_idx].endswith((" ", "\t"))
            and line[end_idx : end_idx + 1] in (" ", "\t")
            and line[end_idx + 1 :] == ""
        ):
            end_idx += 1
        prefix = line[:end_idx]
        if not prefix.strip():
            return None
        return prefix

    def _strip_single_prompt_delimiter(self, prefix: str, remainder: str) -> str:
        if prefix.endswith((" ", "\t")):
            return remainder
        had_leading_ws = self._first_input_was_ws or (
            self._sync_state in ("tab", "tab_settled")
            and self._pre_sync_shadow.startswith((" ", "\t"))
        )
        if self._prompt_from_resting and had_leading_ws:
            return remainder
        if remainder.startswith((" ", "\t")):
            return remainder[1:]
        return remainder

    def _extract_after_prompt(self, line: str) -> tuple[str, int, str] | None:
        if (
            not line
            or _REVERSE_SEARCH_RE.search(line)
            or _DISPLAY_POSSIBILITIES_RE.search(line)
        ):
            return None
        if self._last_prompt_prefix:
            if line.startswith(self._last_prompt_prefix):
                if KEEPALIVE_BLOCKED_TAIL_RE.search(self._last_prompt_prefix):
                    return None
                raw_rem = line[len(self._last_prompt_prefix) :]
                rem = self._strip_single_prompt_delimiter(
                    self._last_prompt_prefix, raw_rem
                )
                stripped_chars = len(raw_rem) - len(rem)
                return (
                    self._last_prompt_prefix,
                    len(self._last_prompt_prefix) + stripped_chars,
                    rem,
                )
            base_p = self._last_prompt_prefix.rstrip(" \t")
            if base_p and line.startswith(base_p):
                after_base = line[len(base_p) :]
                if after_base == "":
                    return (base_p, len(base_p), "")
                if after_base[0] in (" ", "\t"):
                    rem = self._strip_single_prompt_delimiter(base_p, after_base)
                    stripped_chars = len(after_base) - len(rem)
                    return (
                        base_p + after_base[:stripped_chars],
                        len(base_p) + stripped_chars,
                        rem,
                    )
            return None

        if not self._sync_saw_cr_or_lf and not self._has_custom_prompt_re:
            return None
        matches = (
            [m for m in self._prompt_re.finditer(line) if m.end() > 0]
            if self._has_custom_prompt_re
            else _iter_fallback_prompt_matches(line)
        )
        if not matches:
            return None
        m = matches[0]
        prefix = line[: m.end()]
        if not self._has_custom_prompt_re and not (
            line.startswith("$ ")
            or (
                m.start() >= 1
                and not line[0].isspace()
                and bool(prefix.rstrip("#>$% \t"))
            )
        ):
            return None
        if KEEPALIVE_BLOCKED_TAIL_RE.search(prefix):
            return None
        raw_rem = line[m.end() :]
        rem = self._strip_single_prompt_delimiter(prefix, raw_rem)
        stripped_chars = len(raw_rem) - len(rem)
        return (prefix, m.end() + stripped_chars, rem)

    def _detect_cli_mode(self, tail: str) -> str:
        low = tail.lower()
        if "(config" in low or "config-" in low:
            return "config"
        eff_fam = self._effective_os_family()
        if eff_fam == "nos_6wind" and (
            "running" in low or "candidate" in low or "config" in low
        ):
            return "config"
        stripped = tail.rstrip()
        if eff_fam == "nos_junos":
            if stripped.endswith("#"):
                return "config"
            if stripped.endswith(">"):
                return "exec"
        return "exec"

    def refresh_echo_state(self) -> bool:
        """Re-evaluate sensitive/echo-off flag from last active tail + local termios."""
        prev = self.is_sensitive_or_echo_off
        active_line = _clean_active_tail_line(self._raw_tail.rsplit("\n", 1)[-1])
        blocked_re = bool(KEEPALIVE_BLOCKED_TAIL_RE.search(active_line))
        canon_echo_off = (
            self.protocol == "local"
            and self.child_fd is not None
            and _is_canonical_echo_off(self.child_fd)
        )
        self.is_sensitive_or_echo_off = blocked_re or canon_echo_off
        if self.is_sensitive_or_echo_off:
            self.shadow_line = ""
            self.cursor_pos = 0
            self.mid_line_edited = False
            self._pending_recovery_lf = False
            self._clear_sync_state()
        return self.is_sensitive_or_echo_off != prev

    def _try_resync_from_tail(
        self,
        data: bytes,
        raw_last_lf: str,
        full_text: str,
        cursor_abs: int,
        vis_text: str,
        has_incomplete_tail: bool,
        *,
        alt_screen_active: bool,
        has_bel: bool = False,
    ) -> bool:
        if (
            self._sync_state not in ("tab", "tab_settled")
            or self.is_sensitive_or_echo_off
            or self.pager_active
            or alt_screen_active
            or self.mosh_conservative_active
            or self._raw_tail_truncated_since_prompt
        ):
            return False
        if data and (b"\r" in data or b"\n" in data):
            self._sync_saw_cr_or_lf = True
        if has_incomplete_tail:
            return False
        if (
            _REVERSE_SEARCH_RE.search(full_text)
            or _DISPLAY_POSSIBILITIES_RE.search(full_text)
        ):
            self._sync_state = "tab"
            self.shadow_line = ""
            self.cursor_pos = 0
            self.mid_line_edited = False
            self.line_invalidated = True
            return False

        extracted = self._extract_after_prompt(vis_text)
        if extracted is None:
            self._sync_state = "tab"
            self.shadow_line = ""
            self.cursor_pos = 0
            self.mid_line_edited = False
            self.line_invalidated = True
            return False

        prompt_used, offset, rem = extracted
        # Case A: BEL no-op restore (preserve post-Tab typeahead without overlap stripping).
        if has_bel and rem == self._pre_sync_shadow:
            if self._post_sync_typed:
                restored = (rem + self._post_sync_typed)[-1024:]
                rel_cursor = len(restored)
            else:
                restored = rem
                rel_cursor = max(0, min(len(restored), self._pre_sync_cursor))
            self.shadow_line = restored
            self.cursor_pos = rel_cursor
            self.mid_line_edited = rel_cursor < len(restored)
            self.line_invalidated = False
            self._synced_once = True
            self._sync_state = "tab_settled"
            self._sync_saw_lf = False
            self.cli_mode = self._detect_cli_mode(prompt_used)
            if not self._last_prompt_prefix:
                self._last_prompt_prefix = prompt_used
            return True

        # Case B: Multi-chunk prompt reprint awaiting echoed command bytes.
        if rem == "" and self._pre_sync_shadow:
            self._sync_state = "tab"
            self.shadow_line = ""
            self.cursor_pos = 0
            self.mid_line_edited = False
            self.line_invalidated = True
            return False

        # Case C: Unchanged visible tail without literal BEL/CR/LF while awaiting first echo.
        if (
            self._sync_state == "tab"
            and not has_bel
            and not self._sync_saw_cr_or_lf
            and rem == self._pre_sync_shadow
            and (
                raw_last_lf == self._sync_pre_raw_last_lf
                or vis_text == _clean_active_tail_line_state(self._sync_pre_raw_last_lf)[2]
            )
        ):
            return False

        # Case D: Commit or refine resynced echo across split chunks.
        rel_cursor = max(0, min(len(rem), cursor_abs - offset))
        if self._post_sync_typed and rel_cursor == len(rem):
            final_line = _merge_typeahead_overlap(
                rem, self._post_sync_typed, self._pre_sync_shadow
            )[-1024:]
            final_cursor = len(final_line)
        else:
            final_line = rem[-1024:]
            final_cursor = min(rel_cursor, len(final_line))
        self.shadow_line = final_line
        self.cursor_pos = final_cursor
        self.mid_line_edited = final_cursor < len(final_line)
        self.line_invalidated = False
        self._synced_once = True
        self._sync_state = "tab_settled"
        self._sync_saw_lf = False
        self.cli_mode = self._detect_cli_mode(prompt_used)
        if not self._last_prompt_prefix:
            self._last_prompt_prefix = prompt_used
        return True

    def on_output(
        self,
        data: bytes,
        *,
        saw_vertical_cursor_jump: bool = False,
        alt_screen_active: bool = False,
    ) -> bool:
        """Update sensitive/echo-off, pager, Tab resync, cli_mode, and mosh state from PTY output."""
        prev_sens = self.is_sensitive_or_echo_off
        prev_mode = self.cli_mode
        prev_mosh = self.mosh_conservative_active
        prev_pager = self.pager_active
        prev_inv = self.line_invalidated
        prev_shadow = self.shadow_line
        prev_cursor = self.cursor_pos
        prev_mid = self.mid_line_edited

        has_lf = bool(data and b"\n" in data)
        need_vertical_scan = (
            self.protocol == "mosh"
            or self._sync_state in ("tab", "tab_settled")
            or (has_lf and (self.line_invalidated or self.bracketed_paste_active))
        )
        if data:
            if need_vertical_scan:
                text = data.decode("utf-8", errors="replace")
            else:
                tail_bytes = data[-4099:] if len(data) > 4099 else data
                text = tail_bytes.decode("utf-8", errors="replace")
        else:
            text = ""
        has_vertical_up = bool(saw_vertical_cursor_jump) or (
            need_vertical_scan
            and bool(text)
            and bool(VERTICAL_CURSOR_UP_RE.search(text))
        )

        has_bel = False
        if data and b"\x07" in data and self._sync_state in ("tab", "tab_settled"):
            prev_last_lf = self._raw_tail.rsplit("\n", 1)[-1]
            prev_no_str = _CTRL_STR_SEQ_RE.sub("", prev_last_lf)
            prev_unclosed = _TRAILING_INCOMPLETE_STR_ESC_RE.search(prev_no_str)
            starts_in_ctrl_str = prev_unclosed is not None
            prev_ends_with_esc = starts_in_ctrl_str and prev_no_str.endswith("\x1b")
            has_bel = _chunk_has_literal_bel(
                text,
                starts_in_ctrl_str=starts_in_ctrl_str,
                prev_ends_with_esc=prev_ends_with_esc,
            )

        if data:
            if self.protocol == "mosh" and has_vertical_up:
                self.mosh_conservative_active = True
            combined = self._raw_tail + text
            if len(combined) > 1024:
                self._raw_tail = combined[-1024:]
                self._raw_tail_truncated_since_prompt = "\n" not in self._raw_tail
            else:
                self._raw_tail = combined
                if has_lf:
                    self._raw_tail_truncated_since_prompt = False

        if has_lf:
            if self._sync_state in ("tab", "tab_settled"):
                self._sync_saw_lf = True
            elif (
                (self.line_invalidated or self.bracketed_paste_active)
                and not has_vertical_up
            ):
                self._pending_recovery_lf = True

        raw_last_lf = self._raw_tail.rsplit("\n", 1)[-1]
        full_text, cursor_abs, active_line, has_incomplete_tail = (
            _clean_active_tail_line_state(raw_last_lf)
        )

        is_pager_footer = (not alt_screen_active) and _is_pager_footer_line(
            active_line, raw_last_lf
        )
        if alt_screen_active:
            self.pager_active = False
        elif is_pager_footer:
            self.pager_active = True
            self.shadow_line = ""
            self.cursor_pos = 0
            self.mid_line_edited = False
            self.line_invalidated = False
            self._pending_recovery_lf = False
            self._clear_sync_state()
        elif self.pager_active:
            keep_pager = not active_line.strip() or (
                not has_lf
                and active_line.lstrip().startswith(
                    ("/", "?", "Pattern not found", "Examine:")
                )
                and not active_line.rstrip().endswith(("#", ">", "$", "%"))
            )
            if not keep_pager:
                self.pager_active = False

        blocked_re = bool(KEEPALIVE_BLOCKED_TAIL_RE.search(active_line))
        canon_echo_off = (
            self.protocol == "local"
            and self.child_fd is not None
            and _is_canonical_echo_off(self.child_fd)
        )
        self.is_sensitive_or_echo_off = blocked_re or canon_echo_off
        if self.is_sensitive_or_echo_off:
            self.shadow_line = ""
            self.cursor_pos = 0
            self.mid_line_edited = False
            self._pending_recovery_lf = False
            self._clear_sync_state()
        elif (
            self._sync_state in ("tab", "tab_settled")
            and (
                has_vertical_up
                or alt_screen_active
                or self.mosh_conservative_active
                or self._raw_tail_truncated_since_prompt
            )
        ):
            self._invalidate_line()
        elif not alt_screen_active and not self.pager_active:
            if self._sync_state in ("tab", "tab_settled"):
                resynced = self._try_resync_from_tail(
                    data,
                    raw_last_lf,
                    full_text,
                    cursor_abs,
                    active_line,
                    has_incomplete_tail,
                    alt_screen_active=alt_screen_active,
                    has_bel=has_bel,
                )
                if (
                    not resynced
                    and self._sync_saw_lf
                    and not has_incomplete_tail
                    and not self._raw_tail_truncated_since_prompt
                    and self._last_prompt_prefix
                ):
                    resting = self._match_resting_prompt(active_line)
                    if (
                        resting is not None
                        and resting.rstrip(" \t")
                        != self._last_prompt_prefix.rstrip(" \t")
                    ):
                        prev_mosh_now = self.mosh_conservative_active
                        self.reset_line()
                        self.mosh_conservative_active = prev_mosh_now
                        self._last_prompt_prefix = resting
                        self._prompt_from_resting = True
                        self.cli_mode = self._detect_cli_mode(resting)
            elif active_line.strip() and not has_incomplete_tail:
                stripped = active_line.rstrip()
                if stripped.endswith(("#", ">", "$", "%")) or self._has_custom_prompt_re:
                    resting = self._match_resting_prompt(active_line)
                    can_update_prompt = (
                        (not self.shadow_line and not self.line_invalidated)
                        or (
                            has_lf
                            and not (
                                bool(self.shadow_line)
                                and stripped.endswith(self.shadow_line.rstrip())
                            )
                        )
                    )
                    if can_update_prompt and (
                        resting is not None
                        or (
                            stripped.endswith(("#", ">", "$"))
                            and not KEEPALIVE_BLOCKED_TAIL_RE.search(active_line)
                            and not _REVERSE_SEARCH_RE.search(active_line)
                            and not _DISPLAY_POSSIBILITIES_RE.search(active_line)
                        )
                    ):
                        self.cli_mode = self._detect_cli_mode(resting or active_line)
                        if resting is not None:
                            self._last_prompt_prefix = resting
                            self._prompt_from_resting = True
                    if (
                        self._pending_recovery_lf
                        and not self._raw_tail_truncated_since_prompt
                        and (self.line_invalidated or self.bracketed_paste_active)
                        and (
                            resting is not None
                            or (
                                stripped.endswith(("#", ">", "$"))
                                and not KEEPALIVE_BLOCKED_TAIL_RE.search(active_line)
                                and not _REVERSE_SEARCH_RE.search(active_line)
                                and not _DISPLAY_POSSIBILITIES_RE.search(active_line)
                            )
                        )
                    ):
                        prev_mosh_now = self.mosh_conservative_active
                        self.reset_line()
                        self.mosh_conservative_active = prev_mosh_now
                        self.bracketed_paste_active = False
                        self._paste_skipped_chars = 0
                        self._paste_saw_newline = False
                        if resting is not None:
                            self._last_prompt_prefix = resting
                            self._prompt_from_resting = True
                            self.cli_mode = self._detect_cli_mode(resting)

        return (
            self.is_sensitive_or_echo_off != prev_sens
            or self.cli_mode != prev_mode
            or self.mosh_conservative_active != prev_mosh
            or self.pager_active != prev_pager
            or self.line_invalidated != prev_inv
            or self.shadow_line != prev_shadow
            or self.cursor_pos != prev_cursor
            or self.mid_line_edited != prev_mid
        )

    def _submit_current_line(self, observed: list[str]) -> None:
        if (
            not self.is_sensitive_or_echo_off
            and not self.pager_active
            and not self.line_invalidated
            and self.shadow_line.strip()
        ):
            observed.append(self.shadow_line)
        self.reset_line()

    def on_input(self, data: bytes) -> list[str]:
        """Update shadow_line from bytes forwarded to PTY; return submitted commands."""
        observed: list[str] = []
        if not data:
            return observed

        # Keep echo-off fresh for local getpass/sudo before capturing typed characters.
        if self.protocol == "local" and self.child_fd is not None:
            self.refresh_echo_state()

        text = self._in_esc_tail + data.decode("utf-8", errors="replace")
        self._in_esc_tail = ""
        i = 0
        n = len(text)
        while i < n:
            ch = text[i]
            if self.bracketed_paste_active:
                if ch == "\x03":
                    self.bracketed_paste_active = False
                    self._paste_skipped_chars = 0
                    self._paste_saw_newline = False
                    self.reset_line()
                    i += 1
                    continue
                if ch == "\x1b":
                    if i + 1 >= n:
                        self._in_esc_tail = text[i:]
                        break
                    if text[i + 1] != "[":
                        i += 1
                        self._paste_skipped_chars += 1
                    else:
                        j = i + 2
                        while j < n and 0x20 <= ord(text[j]) <= 0x3F:
                            j += 1
                        if j >= n:
                            if n - i < 32:
                                self._in_esc_tail = text[i:]
                                break
                            self._paste_skipped_chars += n - i
                            i = n
                        elif 0x40 <= ord(text[j]) <= 0x7E:
                            if text[i + 2 : j] == "201" and text[j] == "~":
                                self.bracketed_paste_active = False
                                self._paste_skipped_chars = 0
                                if self._paste_saw_newline:
                                    self.reset_line()
                                self._paste_saw_newline = False
                                i = j + 1
                                continue
                            self._paste_skipped_chars += j + 1 - i
                            i = j + 1
                        else:
                            self._paste_skipped_chars += j - i
                            i = j
                else:
                    if ch in ("\r", "\n"):
                        self._paste_saw_newline = True
                    i += 1
                    self._paste_skipped_chars += 1
                if (
                    self.bracketed_paste_active
                    and self._paste_skipped_chars >= MAX_PASTE_SKIP_CHARS
                ):
                    self.bracketed_paste_active = False
                    self._paste_skipped_chars = 0
                    self._paste_saw_newline = False
                    self._invalidate_line()
                continue

            if ch == "\x1b":
                if i + 1 >= n:
                    self._in_esc_tail = text[i:]
                    break
                nxt = text[i + 1]
                if nxt == "[":
                    j = i + 2
                    while j < n and 0x20 <= ord(text[j]) <= 0x3F:
                        j += 1
                    if j >= n:
                        if n - i < 32:
                            self._in_esc_tail = text[i:]
                            break
                        i = n
                        break
                    if not (0x40 <= ord(text[j]) <= 0x7E):
                        i = j
                        continue
                    params = text[i + 2 : j]
                    final = text[j]
                    seq = text[i : j + 1]
                    i = j + 1
                    if self.pager_active:
                        continue
                    if seq in ("\x1b[9u", "\x1b[9;1u"):
                        self._enter_tab_sync()
                        continue
                    if self._sync_state == "tab_settled":
                        self._clear_sync_state()
                    if seq == "\x1b[200~":
                        self.bracketed_paste_active = True
                        self._paste_skipped_chars = 0
                        self._paste_saw_newline = False
                        self._invalidate_line()
                        continue
                    if seq in ("\x1b[13u", "\x1b[13;1u"):
                        self._submit_current_line(observed)
                        continue
                    if seq in (
                        "\x1b[A",
                        "\x1b[B",
                        "\x1b[1;5A",
                        "\x1b[1;5B",
                        "\x1b[5A",
                        "\x1b[5B",
                    ):
                        self._invalidate_line()
                        continue
                    if self._sync_state == "tab":
                        if seq in ("\x1b[127u", "\x1b[127;1u"):
                            if self._post_sync_typed:
                                self._post_sync_typed = self._post_sync_typed[:-1]
                            else:
                                self._invalidate_line()
                        else:
                            self._invalidate_line()
                        continue
                    if self.line_invalidated or self.is_sensitive_or_echo_off:
                        continue
                    if seq in ("\x1b[H", "\x1b[1~", "\x1b[7~"):
                        if self.cursor_pos > 0:
                            self.mid_line_edited = True
                        self.cursor_pos = 0
                    elif seq in ("\x1b[F", "\x1b[4~", "\x1b[8~"):
                        self.cursor_pos = len(self.shadow_line)
                    elif seq in ("\x1b[1;5D", "\x1b[5D", "\x1b[1;3D", "\x1b[3D"):
                        new_p = _word_left_pos(self.shadow_line, self.cursor_pos)
                        if new_p < self.cursor_pos:
                            self.cursor_pos = new_p
                            self.mid_line_edited = True
                    elif seq in ("\x1b[1;5C", "\x1b[5C", "\x1b[1;3C", "\x1b[3C"):
                        self.cursor_pos = _word_right_pos(
                            self.shadow_line, self.cursor_pos
                        )
                    elif final == "D" and (params == "" or params.isdigit()):
                        cnt = int(params) if params else 1
                        if self.cursor_pos > 0:
                            self.cursor_pos = max(0, self.cursor_pos - cnt)
                            self.mid_line_edited = True
                    elif final == "C" and (params == "" or params.isdigit()):
                        cnt = int(params) if params else 1
                        self.cursor_pos = min(
                            len(self.shadow_line), self.cursor_pos + cnt
                        )
                    elif seq in ("\x1b[127u", "\x1b[127;1u"):
                        if self.cursor_pos > 0:
                            was_mid = self.cursor_pos < len(self.shadow_line)
                            self.shadow_line = (
                                self.shadow_line[: self.cursor_pos - 1]
                                + self.shadow_line[self.cursor_pos :]
                            )
                            self.cursor_pos -= 1
                            if was_mid:
                                self.mid_line_edited = True
                            self._reset_ws_flag_if_empty()
                    elif seq == "\x1b[3~":
                        if self.cursor_pos < len(self.shadow_line):
                            self.shadow_line = (
                                self.shadow_line[: self.cursor_pos]
                                + self.shadow_line[self.cursor_pos + 1 :]
                            )
                            self.mid_line_edited = True
                            self._reset_ws_flag_if_empty()
                    elif (
                        seq in ("\x1b[3;5~", "\x1b[3;3~")
                        and self.cursor_pos < len(self.shadow_line)
                    ):
                        end_p = _word_right_pos(
                            self.shadow_line, self.cursor_pos
                        )
                        self.shadow_line = (
                            self.shadow_line[: self.cursor_pos]
                            + self.shadow_line[end_p:]
                        )
                        self.mid_line_edited = True
                        self._reset_ws_flag_if_empty()
                    continue
                if nxt == "O":
                    if i + 2 >= n:
                        self._in_esc_tail = text[i:]
                        break
                    final = text[i + 2]
                    i += 3
                    if self.pager_active:
                        continue
                    if self._sync_state == "tab_settled":
                        self._clear_sync_state()
                    if final in ("A", "B") or self._sync_state == "tab":
                        self._invalidate_line()
                        continue
                    if self.line_invalidated or self.is_sensitive_or_echo_off:
                        continue
                    if final == "H":
                        if self.cursor_pos > 0:
                            self.mid_line_edited = True
                        self.cursor_pos = 0
                    elif final == "F":
                        self.cursor_pos = len(self.shadow_line)
                    elif final == "D":
                        if self.cursor_pos > 0:
                            self.cursor_pos -= 1
                            self.mid_line_edited = True
                    elif final == "C":
                        if self.cursor_pos < len(self.shadow_line):
                            self.cursor_pos += 1
                    elif final == "d":
                        new_p = _word_left_pos(self.shadow_line, self.cursor_pos)
                        if new_p < self.cursor_pos:
                            self.cursor_pos = new_p
                            self.mid_line_edited = True
                    elif final == "c":
                        self.cursor_pos = _word_right_pos(
                            self.shadow_line, self.cursor_pos
                        )
                    continue
                i += 2
                if self.pager_active:
                    continue
                if self._sync_state == "tab_settled":
                    self._clear_sync_state()
                if self._sync_state == "tab":
                    self._invalidate_line()
                    continue
                if self.line_invalidated or self.is_sensitive_or_echo_off:
                    continue
                if nxt in ("b", "B"):
                    new_p = _word_left_pos(self.shadow_line, self.cursor_pos)
                    if new_p < self.cursor_pos:
                        self.cursor_pos = new_p
                        self.mid_line_edited = True
                elif nxt in ("f", "F"):
                    self.cursor_pos = _word_right_pos(
                        self.shadow_line, self.cursor_pos
                    )
                elif nxt in ("\x7f", "\x08"):
                    new_p = _word_left_pos(self.shadow_line, self.cursor_pos)
                    if new_p < self.cursor_pos:
                        was_mid = self.cursor_pos < len(self.shadow_line)
                        self.shadow_line = (
                            self.shadow_line[:new_p]
                            + self.shadow_line[self.cursor_pos :]
                        )
                        self.cursor_pos = new_p
                        if was_mid:
                            self.mid_line_edited = True
                        self._reset_ws_flag_if_empty()
                elif nxt in ("d", "D") and self.cursor_pos < len(self.shadow_line):
                    end_p = _word_right_pos(self.shadow_line, self.cursor_pos)
                    self.shadow_line = (
                        self.shadow_line[: self.cursor_pos]
                        + self.shadow_line[end_p:]
                    )
                    self.mid_line_edited = True
                    self._reset_ws_flag_if_empty()
                continue

            if ch == "\x03":  # Ctrl+C
                self.reset_line()
                i += 1
                continue

            if self.pager_active:
                i += 1
                continue

            if ch == "\t":
                self._enter_tab_sync()
                i += 1
                continue

            if self._sync_state == "tab_settled":
                self._clear_sync_state()

            if ch in ("\r", "\n"):
                self._submit_current_line(observed)
                i += 1
                continue

            if ch == "\x15":  # Ctrl+U
                self.reset_line()
                i += 1
                continue

            if ch in ("\x10", "\x0e", "\x12"):  # ^P, ^N, ^R (remain fail-closed)
                self._invalidate_line()
                i += 1
                continue

            if self._sync_state == "tab":
                if ch in ("\x7f", "\x08"):
                    if self._post_sync_typed:
                        self._post_sync_typed = self._post_sync_typed[:-1]
                    else:
                        self._invalidate_line()
                elif ch == "?" and self._effective_os_family().startswith("nos_"):
                    pass
                elif ord(ch) >= 32:
                    if self.is_sensitive_or_echo_off:
                        pass
                    elif len(self._post_sync_typed) < 1024:
                        self._post_sync_typed += ch
                    else:
                        self._invalidate_line()
                else:
                    self._invalidate_line()
                i += 1
                continue

            if self.line_invalidated or self.is_sensitive_or_echo_off:
                i += 1
                continue

            if ch == "\x01":  # Ctrl+A (Home)
                if self.cursor_pos > 0:
                    self.mid_line_edited = True
                self.cursor_pos = 0
                i += 1
                continue

            if ch == "\x05":  # Ctrl+E (End)
                self.cursor_pos = len(self.shadow_line)
                i += 1
                continue

            if ch == "\x02":  # Ctrl+B (Left)
                if self.cursor_pos > 0:
                    self.cursor_pos -= 1
                    self.mid_line_edited = True
                i += 1
                continue

            if ch == "\x06":  # Ctrl+F (Right)
                if self.cursor_pos < len(self.shadow_line):
                    self.cursor_pos += 1
                i += 1
                continue

            if ch in ("\x7f", "\x08"):  # Backspace / Ctrl+H
                if self.cursor_pos > 0:
                    was_mid = self.cursor_pos < len(self.shadow_line)
                    self.shadow_line = (
                        self.shadow_line[: self.cursor_pos - 1]
                        + self.shadow_line[self.cursor_pos :]
                    )
                    self.cursor_pos -= 1
                    if was_mid:
                        self.mid_line_edited = True
                    self._reset_ws_flag_if_empty()
                i += 1
                continue

            if ch == "\x04":  # Ctrl+D (delete char under cursor; no-op at EOL/empty)
                if self.shadow_line and self.cursor_pos < len(self.shadow_line):
                    self.shadow_line = (
                        self.shadow_line[: self.cursor_pos]
                        + self.shadow_line[self.cursor_pos + 1 :]
                    )
                    self.mid_line_edited = True
                    self._reset_ws_flag_if_empty()
                i += 1
                continue

            if ch == "\x0b":  # Ctrl+K (kill to end of line)
                if self.cursor_pos < len(self.shadow_line):
                    self.shadow_line = self.shadow_line[: self.cursor_pos]
                    self.mid_line_edited = True
                    self._reset_ws_flag_if_empty()
                i += 1
                continue

            if ch == "\x17":  # Ctrl+W delete whitespace-delimited word backwards
                if self.cursor_pos > 0:
                    was_mid = self.cursor_pos < len(self.shadow_line)
                    before = self.shadow_line[: self.cursor_pos].rstrip(" \t")
                    sp = max(before.rfind(" "), before.rfind("\t"))
                    cut = sp + 1 if sp != -1 else 0
                    self.shadow_line = (
                        self.shadow_line[:cut] + self.shadow_line[self.cursor_pos :]
                    )
                    self.cursor_pos = cut
                    if was_mid:
                        self.mid_line_edited = True
                    self._reset_ws_flag_if_empty()
                i += 1
                continue

            if ch == "?" and self._effective_os_family().startswith("nos_"):
                # NOS contextual help '?' executes immediately without staying in buffer
                i += 1
                continue

            if ord(ch) < 32:
                i += 1
                continue

            if not self.shadow_line:
                self._first_input_was_ws = ch == " "
            if self.cursor_pos < len(self.shadow_line):
                self.mid_line_edited = True
            self.shadow_line = (
                self.shadow_line[: self.cursor_pos]
                + ch
                + self.shadow_line[self.cursor_pos :]
            )
            self.cursor_pos += 1
            if len(self.shadow_line) > 1024:
                self.shadow_line = self.shadow_line[-1024:]
                self.cursor_pos = min(self.cursor_pos, len(self.shadow_line))
            i += 1

        return observed

    def build_accept_payload(self, command: str) -> bytes:
        """Build safe PTY insertion bytes for accepted completion (NEVER includes \\r/\\n)."""
        safe_cmd = command.replace("\r", "").replace("\n", "")
        if (
            not self._synced_once
            and len(self.shadow_line) > 0
            and not self.mid_line_edited
            and self.cursor_pos == len(self.shadow_line)
            and safe_cmd.startswith(self.shadow_line)
        ):
            return safe_cmd[len(self.shadow_line) :].encode("utf-8")
        return b"\x05\x15" + safe_cmd.encode("utf-8")


class _HudTraceSink:
    """Opt-in pure-stdlib non-blocking JSONL diagnostic trace sink (anti-FIFO-deadlock)."""

    def __init__(self, fd: int) -> None:
        self._fd = fd

    @classmethod
    def open(cls, raw_path: str) -> _HudTraceSink | None:
        if not raw_path or "\x00" in raw_path:
            return None
        import stat

        resolved = os.path.abspath(os.path.expanduser(raw_path))
        parent = os.path.dirname(resolved)
        if not parent or not os.path.isdir(parent):
            return None
        flags = (
            os.O_WRONLY
            | os.O_CREAT
            | os.O_APPEND
            | getattr(os, "O_CLOEXEC", 0)
            | getattr(os, "O_NOFOLLOW", 0)
            | getattr(os, "O_NONBLOCK", 0)
        )
        try:
            fd = os.open(resolved, flags, 0o600)
        except OSError:
            return None
        try:
            st = os.fstat(fd)
        except OSError:
            with contextlib.suppress(OSError):
                os.close(fd)
            return None
        if not stat.S_ISREG(st.st_mode):
            with contextlib.suppress(OSError):
                os.close(fd)
            return None
        nonblock_bit = getattr(os, "O_NONBLOCK", 0)
        if nonblock_bit:
            with contextlib.suppress(OSError):
                cur_fl = fcntl.fcntl(fd, fcntl.F_GETFL)
                fcntl.fcntl(fd, fcntl.F_SETFL, cur_fl & ~nonblock_bit)
        with contextlib.suppress(OSError):
            os.fchmod(fd, 0o600)
        return cls(fd)

    @staticmethod
    def preview_bytes(raw: bytes, *, redact: bool) -> dict[str, Any]:
        if redact:
            return {"len": len(raw), "preview": "<redacted:sensitive>", "truncated": False}
        sliced = raw[:MAX_HUD_TRACE_CHUNK_BYTES]
        return {
            "len": len(raw),
            "preview": sliced.decode("latin1"),
            "truncated": len(raw) > MAX_HUD_TRACE_CHUNK_BYTES,
        }

    def record(self, event: str, **fields: Any) -> bool:
        if self._fd < 0:
            return False
        import json

        payload: dict[str, Any] = {"event": event, **fields}
        try:
            line = (json.dumps(payload, ensure_ascii=True, separators=(",", ":")) + "\n").encode(
                "ascii"
            )
            mv = memoryview(line)
            while mv:
                written = os.write(self._fd, mv)
                if written <= 0:
                    self.close()
                    return False
                mv = mv[written:]
        except OSError:
            self.close()
            return False
        return True

    def close(self) -> None:
        fd = getattr(self, "_fd", -1)
        if fd >= 0:
            self._fd = -1
            with contextlib.suppress(OSError):
                os.close(fd)

    def __del__(self) -> None:
        self.close()


class HudTerminalMux:
    """Thread-safe single-lock VT100 DECSTBM 1-line fixed bottom HUD multiplexer."""

    _RESET = "\x1b[0m"

    def __init__(
        self,
        *,
        stdout_fd: int,
        rows: int,
        cols: int,
        node_id: str = "",
        os_alias: str = "",
        protocol: str = "ssh",
        is_remote: bool = False,
        fallback_used: bool = False,
        logging_active: bool = False,
        history_enabled: bool = True,
        incognito: bool = False,
        hotkeys: dict[str, CompiledHotkey] | None = None,
        bootstrap_cache: BootstrapCache | None = None,
        tracker: LiveShadowInputTracker | None = None,
        timer_scheduler: Callable[[float, Callable[[], None]], Callable[[], None]] | None = None,
        clock: Callable[[], float] = time.monotonic,
        write_fn: Callable[[int, memoryview | bytes], int] | None = None,
        wait_writable_fn: Callable[[int], None] | None = None,
        theme: Mapping[str, str] | HudPalette | None = None,
        prompt_regex: str = "",
        trace_path: str | os.PathLike[str] | None = None,
    ) -> None:
        self._lock = threading.RLock()
        if theme is None:
            printer_mod = sys.modules.get("connpy.printer")
            raw_styles = (
                getattr(printer_mod, "_global_active_styles", None)
                if printer_mod is not None
                else None
            )
            self.palette = compile_hud_palette(raw_styles)
        else:
            self.palette = compile_hud_palette(theme)
        self.stdout_fd = stdout_fd
        self.rows = max(1, int(rows))
        self.cols = max(1, int(cols))
        self.node_id = _sanitize_hud_text(node_id)
        self.os_alias = _sanitize_hud_text(os_alias)
        self.protocol = _sanitize_hud_text(protocol) or "ssh"
        self.is_remote = bool(is_remote)
        self.fallback_used = bool(fallback_used)
        self.logging_active = bool(logging_active)
        self.history_enabled = bool(history_enabled)
        self.incognito = bool(incognito)

        self.hotkeys = hotkeys if hotkeys is not None else compile_hud_hotkeys(None)
        self.bootstrap_cache = bootstrap_cache if bootstrap_cache is not None else BootstrapCache()
        self.tracker = (
            tracker
            if tracker is not None
            else LiveShadowInputTracker(
                protocol=self.protocol,
                os_family=self.os_alias,
                prompt_regex=prompt_regex,
            )
        )
        self.sanitizer = HudStreamSanitizer(self.rows, self.cols)
        self._local_overlay_sanitizer = HudStreamSanitizer(self.rows, self.cols)
        self._row_overlay_renderer: Callable[[int], bytes] | None = None

        self._clock = clock
        self._timer_scheduler = timer_scheduler
        self._write_fn = write_fn if write_fn is not None else os.write
        self._wait_writable_fn = wait_writable_fn

        self._entered = False
        self._left = False
        self._dormant_small_tty = self.rows < MIN_HUD_ROWS or self.cols < MIN_HUD_COLS
        self._pending_dormant_teardown = False
        self._resize_observer: Callable[[int, int], None] | None = None
        self._hud_dirty = False
        self._stale_hud_rows: set[int] = set()
        self._needs_full_resync = False
        self._last_rendered_frame = b""
        self._last_saw_vertical_jump = False

        self._modal_suspended = False
        self._modal_reset_scroll_region = False
        self._modal_pre_alt_screen = False
        self._modal_pre_remote_sync = False
        self._post_drop_alt_screen = False
        self._modal_output_backlog = bytearray()
        self._modal_backlog_truncated = False

        self._decsc_timer_cancel: Callable[[], None] | None = None
        self._decsc_defer_since: float | None = None
        self._sync_timer_cancel: Callable[[], None] | None = None
        self._pending_sync_close: bool = False
        self._hw_margin_bot: int = self.rows
        self._normal_hw_margin_bot: int = self.rows
        self._clamp_cursor_off_hud_row: bool = False
        eff_trace_path = (
            str(trace_path).strip()
            if trace_path is not None
            else os.environ.get(HUD_TRACE_ENV_VAR, "").strip()
        )
        self._trace_sink: _HudTraceSink | None = (
            _HudTraceSink.open(eff_trace_path) if eff_trace_path else None
        )
        self._hotkey_callbacks: dict[str, Callable[[], None]] = {}

        # Zone 2 selection state
        self._selected_match_idx = 0
        self._last_match_query = ""
        self._last_match_gen = -1

        # Zone 3 Copilot state (TKT-025 hooks)
        self._copilot_persona = "engineer"
        self._copilot_context_count = 0
        self._copilot_trust = False
        self._copilot_status_msg = ""
        self._last_osc133_pos: int | None = None

    @property
    def active(self) -> bool:
        with self._lock:
            return self._entered and not self._left and not self._dormant_small_tty

    @property
    def alt_screen_active(self) -> bool:
        with self._lock:
            return self.sanitizer.alt_screen_active

    @property
    def dormant_small_tty(self) -> bool:
        with self._lock:
            return self._dormant_small_tty

    @property
    def modal_suspended(self) -> bool:
        with self._lock:
            return self._modal_suspended

    # --- TKT-025 Public Extension Hooks ---

    def _ingest_osc133_positions_locked(self, positions: tuple[int, ...]) -> bool:
        if not positions or self.tracker.is_sensitive_or_echo_off:
            return False
        changed = False
        for pos in positions:
            if self._last_osc133_pos is None or pos > self._last_osc133_pos:
                self._last_osc133_pos = pos
                self._copilot_context_count += 1
                changed = True
        return changed

    def update_copilot_state(
        self,
        *,
        persona: str | None = None,
        context_count: int | None = None,
        trust: bool | None = None,
        status_msg: str | None = None,
        synced_log_len: int | None = None,
    ) -> None:
        with self._lock:
            if persona is not None:
                self._copilot_persona = _sanitize_hud_text(persona).lower() or "engineer"
            if context_count is not None and type(context_count) is int:
                self._copilot_context_count = max(0, context_count)
            if trust is not None:
                self._copilot_trust = bool(trust)
            if status_msg is not None:
                self._copilot_status_msg = _sanitize_hud_text(status_msg)
            if synced_log_len is not None and type(synced_log_len) is int:
                self._last_osc133_pos = (synced_log_len - 1) if synced_log_len > 0 else None
            self._hud_dirty = True
            self._refresh_hud_locked()

    def clear_transient_status(self) -> bool:
        """Clear event-driven transient Zone 2 Copilot status message."""
        with self._lock:
            if not self._copilot_status_msg:
                return False
            self._copilot_status_msg = ""
            self._hud_dirty = True
            return True

    def set_theme(self, styles: Mapping[str, str] | HudPalette | None) -> None:
        """Update active HUD palette and force an event-driven refresh."""
        with self._lock:
            self.palette = compile_hud_palette(styles)
            self._hud_dirty = True
            self._refresh_hud_locked(force=True)

    def render_static_bar(
        self,
        text: str,
        cols: int | None = None,
        *,
        fg_sgr: str = "",
    ) -> bytes:
        """Render a themed single-row bar strictly within cols - 1 without locking."""
        pal = self.palette
        eff_cols = self.cols if cols is None else cols
        max_vis = max(1, eff_cols - 1)
        clean = _sanitize_hud_text(text)
        fit = _truncate_to_width(clean, max_vis)
        pad = max(0, max_vis - _display_width(fit))
        eff_fg = fg_sgr or pal.info_sgr
        return (
            f"{pal.bg_sgr}{pal.fg_sgr}{eff_fg}{fit}{pal.reset_span_sgr}{' ' * pad}".encode()
            + pal.bce_tail
        )

    def write_modal_frame(self, payload: bytes) -> None:
        """Write raw modal popup VT100 bytes serialized through the HUD writer lock."""
        if not payload:
            return
        with self._lock, contextlib.suppress(HudWriteStalledError):
            self._write_all_locked(payload)

    def set_resize_observer(
        self,
        observer: Callable[[int, int], None] | None,
    ) -> None:
        """Register or clear a callback invoked outside _lock on every resize (rows, cols)."""
        with self._lock:
            self._resize_observer = observer

    def set_row_overlay(self, renderer: Callable[[int], bytes] | None) -> None:
        """Install or clear a pure row-R overlay renderer (int cols -> bytes)."""
        with self._lock:
            self._row_overlay_renderer = renderer
            self._hud_dirty = True
            if renderer is not None:
                self._copilot_status_msg = ""
                if (
                    self._dormant_small_tty
                    and self._pending_dormant_teardown
                    and self._entered
                    and not self._left
                ):
                    self._drain_pending_dormant_teardown_locked()
            else:
                self._local_overlay_sanitizer.reset_tail()
            self._refresh_hud_locked(force=True)

    def register_hotkey_callback(self, action: str, callback: Callable[[], None]) -> None:
        with self._lock:
            self._hotkey_callbacks[action] = callback

    def get_hotkey_callback(self, action: str) -> Callable[[], None] | None:
        with self._lock:
            return self._hotkey_callbacks.get(action)

    @contextlib.contextmanager
    def modal_overlay_scope(self, *, reset_scroll_region: bool = False) -> Iterator[None]:
        self.suspend_for_modal(reset_scroll_region=reset_scroll_region)
        try:
            yield
        finally:
            self.resume_from_modal()

    def set_session_meta(
        self,
        *,
        node_id: str | None = None,
        os_alias: str | None = None,
        protocol: str | None = None,
        fallback_used: bool | None = None,
        logging_active: bool | None = None,
        history_enabled: bool | None = None,
        incognito: bool | None = None,
    ) -> None:
        with self._lock:
            if node_id is not None:
                self.node_id = _sanitize_hud_text(node_id)
            if os_alias is not None:
                self.os_alias = _sanitize_hud_text(os_alias)
            if protocol is not None:
                self.protocol = _sanitize_hud_text(protocol) or self.protocol
            if fallback_used is not None:
                self.fallback_used = bool(fallback_used)
            if logging_active is not None:
                self.logging_active = bool(logging_active)
            if history_enabled is not None:
                self.history_enabled = bool(history_enabled)
            if incognito is not None:
                self.incognito = bool(incognito)
            self._hud_dirty = True

    def set_timer_scheduler(
        self,
        scheduler: Callable[[float, Callable[[], None]], Callable[[], None]] | None,
    ) -> None:
        with self._lock:
            self._timer_scheduler = scheduler

    # --- Selection helpers ---

    def _current_matches_locked(self) -> tuple[list[dict[str, Any]], int]:
        query = self.tracker.shadow_line
        if (
            not query
            or self.tracker.is_sensitive_or_echo_off
            or self.tracker.mosh_conservative_active
            or self.sanitizer.alt_screen_active
        ):
            self._selected_match_idx = 0
            self._last_match_query = query
            self._last_match_gen = self.bootstrap_cache.generation
            return [], 0
        matches = self.bootstrap_cache.match(query, cli_mode=self.tracker.cli_mode, limit=20)
        if query != self._last_match_query or self.bootstrap_cache.generation != self._last_match_gen:
            self._selected_match_idx = 0
            self._last_match_query = query
            self._last_match_gen = self.bootstrap_cache.generation
        if not matches:
            self._selected_match_idx = 0
            return [], 0
        idx = self._selected_match_idx % len(matches)
        self._selected_match_idx = idx
        return matches, idx

    def get_active_match(self) -> tuple[dict[str, Any] | None, int, int]:
        with self._lock:
            matches, idx = self._current_matches_locked()
            if not matches:
                return None, 0, 0
            return matches[idx], idx, len(matches)

    def cycle_match(self, delta: int) -> bool:
        with self._lock:
            matches, idx = self._current_matches_locked()
            if not matches:
                return False
            self._copilot_status_msg = ""
            self._selected_match_idx = (idx + delta) % len(matches)
            self._hud_dirty = True
            self._refresh_hud_locked(force=True)
        return True

    # --- Trace & Effective Margin Helpers ---

    def _trace_event_locked(self, event: str, **fields: Any) -> None:
        sink = self._trace_sink
        if sink is None:
            return
        if not sink.record(event, ts=self._clock(), **fields):
            self._trace_sink = None

    def _effective_margins_locked(self) -> tuple[int, int]:
        margin_end = max(1, self.rows - 1)
        if self._row_overlay_renderer is not None or margin_end == 1:
            return (1, margin_end)
        eff_top = max(1, min(self.sanitizer.active_margin_top, margin_end - 1))
        eff_bot = max(eff_top + 1, min(self.sanitizer.active_margin_bot, margin_end))
        return (eff_top, eff_bot)

    # --- DECSC Orphan TTL & Anti-Starvation ---

    def _decsc_remaining_delay_locked(self, now: float) -> float:
        saved_at = self.sanitizer.remote_cursor_saved_at
        ttl_rem = (
            DECSC_ORPHAN_TTL_SECONDS
            if saved_at is None
            else max(0.001, DECSC_ORPHAN_TTL_SECONDS - max(0.0, now - saved_at))
        )
        if self._decsc_defer_since is not None:
            defer_rem = max(
                0.001,
                MAX_DECSC_DEFER_SECONDS - max(0.0, now - self._decsc_defer_since),
            )
            return min(ttl_rem, defer_rem)
        return ttl_rem

    def _is_decsc_blocking(self, now: float) -> bool:
        if not self.sanitizer.remote_cursor_saved:
            self._decsc_defer_since = None
            return False
        saved_at = self.sanitizer.remote_cursor_saved_at
        defer_expired = (
            self._decsc_defer_since is not None
            and (now - self._decsc_defer_since) >= MAX_DECSC_DEFER_SECONDS
        )
        if saved_at is None or (now - saved_at) >= DECSC_ORPHAN_TTL_SECONDS or defer_expired:
            self.sanitizer.remote_cursor_saved = False
            self.sanitizer.remote_cursor_saved_at = None
            self._decsc_defer_since = None
            if self.sanitizer.deferred_repaint_after_decrc:
                self.sanitizer.deferred_repaint_after_decrc = False
                self._hud_dirty = True
            self._cancel_decsc_timer_locked()
            return False
        return True

    def _cancel_decsc_timer_locked(self) -> None:
        cancel = self._decsc_timer_cancel
        self._decsc_timer_cancel = None
        if cancel is not None:
            with contextlib.suppress(Exception):
                cancel()

    def _on_decsc_timeout(self) -> None:
        should_refresh = False
        with self._lock:
            self._decsc_timer_cancel = None
            if self.sanitizer.remote_cursor_saved:
                saved_at = self.sanitizer.remote_cursor_saved_at
                now = self._clock()
                defer_expired = (
                    self._decsc_defer_since is not None
                    and (now - self._decsc_defer_since) >= MAX_DECSC_DEFER_SECONDS
                )
                if (
                    saved_at is None
                    or (now - saved_at) >= DECSC_ORPHAN_TTL_SECONDS
                    or defer_expired
                ):
                    self.sanitizer.remote_cursor_saved = False
                    self.sanitizer.remote_cursor_saved_at = None
                    self._decsc_defer_since = None
                    if self.sanitizer.deferred_repaint_after_decrc:
                        self.sanitizer.deferred_repaint_after_decrc = False
                        self._hud_dirty = True
                    should_refresh = self._hud_dirty or bool(self._stale_hud_rows)
                else:
                    self._arm_decsc_timer_locked(self._decsc_remaining_delay_locked(now))
        if should_refresh:
            self.refresh_hud(force=True)

    def _arm_decsc_timer_locked(self, delay: float | None = None) -> None:
        if self._decsc_timer_cancel is not None:
            return
        eff_delay = (
            self._decsc_remaining_delay_locked(self._clock()) if delay is None else max(0.001, delay)
        )
        if self._timer_scheduler is not None:
            self._decsc_timer_cancel = self._timer_scheduler(eff_delay, self._on_decsc_timeout)
        else:
            t = threading.Timer(eff_delay, self._on_decsc_timeout)
            t.daemon = True
            self._decsc_timer_cancel = t.cancel
            t.start()

    # --- Synchronized Output (?2026h) Orphan TTL & Close Liveness ---

    def _cancel_sync_timer_locked(self) -> None:
        cancel = self._sync_timer_cancel
        self._sync_timer_cancel = None
        if cancel is not None:
            with contextlib.suppress(Exception):
                cancel()

    def _expire_stale_sync_locked(self, now: float) -> bool:
        if not self.sanitizer.remote_sync_output_active:
            self._cancel_sync_timer_locked()
            return False
        since = self.sanitizer.remote_sync_output_since
        if since is None or (now - since) >= SYNC_OUTPUT_ORPHAN_TTL_SECONDS:
            self.sanitizer.remote_sync_output_active = False
            self.sanitizer.remote_sync_output_since = None
            self._pending_sync_close = True
            self._hud_dirty = True
            self._cancel_sync_timer_locked()
            return True
        return False

    def _flush_pending_sync_close_locked(self) -> None:
        if not self._pending_sync_close or self.sanitizer.remote_sync_output_active:
            return
        if not self._entered or self._left or (
            self._modal_suspended and self._row_overlay_renderer is None
        ):
            return
        try:
            self._write_all_locked(b"\x1b[?2026l")
        except HudWriteStalledError:
            pass
        else:
            self._pending_sync_close = False

    def _arm_sync_timer_locked(self, delay: float | None = None) -> None:
        if self._sync_timer_cancel is not None:
            return
        if delay is None:
            now = self._clock()
            since = self.sanitizer.remote_sync_output_since
            eff_delay = (
                SYNC_OUTPUT_ORPHAN_TTL_SECONDS
                if since is None
                else max(0.001, SYNC_OUTPUT_ORPHAN_TTL_SECONDS - max(0.0, now - since))
            )
        else:
            eff_delay = max(0.001, delay)
        if self._timer_scheduler is not None:
            self._sync_timer_cancel = self._timer_scheduler(eff_delay, self._on_sync_timeout)
        else:
            t = threading.Timer(eff_delay, self._on_sync_timeout)
            t.daemon = True
            self._sync_timer_cancel = t.cancel
            t.start()

    def _on_sync_timeout(self) -> None:
        with self._lock:
            self._sync_timer_cancel = None
            now = self._clock()
            if self.sanitizer.remote_sync_output_active and not self._expire_stale_sync_locked(now):
                since = self.sanitizer.remote_sync_output_since or now
                self._arm_sync_timer_locked(
                    max(0.001, SYNC_OUTPUT_ORPHAN_TTL_SECONDS - max(0.0, now - since))
                )
                return
            if self._hud_dirty or self._stale_hud_rows:
                self._refresh_hud_locked(force=True)
            if self._pending_sync_close:
                self._flush_pending_sync_close_locked()

    # --- Bounded Serialized Writer ---

    def _default_wait_writable(self, fd: int) -> None:
        if self._wait_writable_fn is not None:
            self._wait_writable_fn(fd)
            return
        try:
            select.select([], [fd], [], 0.010)
        except (OSError, ValueError, TypeError):
            time.sleep(0.005)

    def _write_all_locked(self, payload: bytes) -> None:
        if not payload:
            return
        full_payload = payload
        if self._needs_full_resync:
            self._needs_full_resync = False
            if self._entered and not self._left and not self._dormant_small_tty:
                resync_prefix = b"\x1b[0m\x1b[?2026l\x1b[?2026h" + self._build_repaint_block_locked()
            else:
                resync_prefix = b"\x1b[0m\x1b[?2026l"
            full_payload = resync_prefix + payload

        mv = memoryview(full_payload)
        retries = 0
        while mv:
            try:
                written = self._write_fn(self.stdout_fd, mv)
            except BlockingIOError:
                retries += 1
                if retries >= MAX_WRITE_RETRIES:
                    self._needs_full_resync = True
                    self._hud_dirty = True
                    raise HudWriteStalledError("HUD terminal write stalled after 50 retries") from None
                self._default_wait_writable(self.stdout_fd)
                continue
            except OSError as exc:
                if exc.errno in (errno.EAGAIN, errno.EWOULDBLOCK, errno.EINTR):
                    retries += 1
                    if retries >= MAX_WRITE_RETRIES:
                        self._needs_full_resync = True
                        self._hud_dirty = True
                        raise HudWriteStalledError("HUD terminal write stalled after 50 retries") from None
                    if exc.errno != errno.EINTR:
                        self._default_wait_writable(self.stdout_fd)
                    continue
                raise
            if written is None:
                written = len(mv)
            if written <= 0:
                retries += 1
                if retries >= MAX_WRITE_RETRIES:
                    self._needs_full_resync = True
                    self._hud_dirty = True
                    raise HudWriteStalledError("HUD terminal write made no progress") from None
                self._default_wait_writable(self.stdout_fd)
                continue
            mv = mv[written:]

    # --- 3-Zone Responsive Renderer ---

    def _render_hud_line_locked(self) -> bytes:
        max_vis = max(1, self.cols - 1)
        pal = self.palette
        dot_color = pal.warning_sgr if self.fallback_used else pal.success_sgr
        rst = pal.reset_span_sgr
        persona_short = "Arch" if self._copilot_persona.startswith("arch") else "Eng"

        # Classify active HUD mode upfront (strict precedence)
        matches: list[dict[str, Any]] = []
        idx = 0
        if self.sanitizer.alt_screen_active:
            mode = "alt_screen"
        elif self.tracker.is_sensitive_or_echo_off:
            mode = "sensitive"
        elif self._copilot_status_msg:
            mode = "copilot_status"
        else:
            matches, idx = self._current_matches_locked()
            mode = "suggestion" if matches else "idle"

        # Unconditional left-anchored Zone 1 takeover whenever suggestions are active
        if mode == "suggestion":
            if self.tracker.cli_mode == "config":
                if max_vis >= 3:
                    anchor_plain = "●⚙ "
                    anchor_ansi = f"{dot_color}●{rst}{pal.bold_warning_sgr}⚙{rst} "
                elif max_vis == 2:
                    anchor_plain = "●⚙"
                    anchor_ansi = f"{dot_color}●{rst}{pal.bold_warning_sgr}⚙{rst}"
                else:
                    anchor_plain = "●"
                    anchor_ansi = f"{dot_color}●{rst}"
            else:
                if max_vis >= 2:
                    anchor_plain = "● "
                    anchor_ansi = f"{dot_color}●{rst} "
                else:
                    anchor_plain = "●"
                    anchor_ansi = f"{dot_color}●{rst}"
            anchor_w = _display_width(anchor_plain)

            _z3_plain, z3_ansi, z3_w = _render_takeover_zone3(
                cols=self.cols,
                max_vis=max_vis,
                anchor_w=anchor_w,
                pal=pal,
                logging_active=self.logging_active,
                incognito=self.incognito,
                history_enabled=self.history_enabled,
                copilot_trust=self._copilot_trust,
                persona_short=persona_short,
                context_count=self._copilot_context_count,
            )
            sug_budget = max(0, max_vis - anchor_w - (z3_w + 1 if z3_w > 0 else 0))

            top = matches[idx]
            tier = str(top.get("risk_tier") or "UNKNOWN_CMD")
            cmd_clean = _sanitize_hud_text(top.get("command") or "")
            badge, color = _select_risk_badge(tier, self.cols, pal)
            badge_w = _display_width(badge)

            if sug_budget <= 0:
                sug_plain = ""
                sug_ansi = ""
            elif badge_w >= sug_budget:
                sug_plain = _truncate_to_width(f"{badge}{cmd_clean}", sug_budget)
                sug_ansi = f"{color}{sug_plain}{rst}"
            else:
                suffix = _format_suggestion_suffix(
                    total=len(matches),
                    idx=idx,
                    accept_hint=self.hotkeys["accept"].display_hint,
                    cols=self.cols,
                    avail_after_badge=sug_budget - badge_w,
                    cmd_w=_display_width(cmd_clean),
                )
                cmd_budget = max(0, sug_budget - badge_w - _display_width(suffix))
                cmd_fit = fold_suggestion_command(cmd_clean, self.tracker.shadow_line, cmd_budget)
                sug_plain = f"{badge}{cmd_fit}{suffix}"
                sug_ansi = (
                    f"{color}{badge}{cmd_fit}{rst}"
                    + (f"{pal.dim_sgr}{suffix}{rst}" if suffix else "")
                )

            sug_w = _display_width(sug_plain)
            pad_gap = max(0, max_vis - anchor_w - sug_w - z3_w)
            assert anchor_w + sug_w + pad_gap + z3_w <= max_vis

            line = f"{pal.bg_sgr}{pal.fg_sgr}{anchor_ansi}{sug_ansi}{' ' * pad_gap}{z3_ansi}"
            return line.encode("utf-8") + pal.bce_tail

        # Non-takeover 3-zone layout (alt_screen, sensitive, copilot_status, idle)
        node_label = _sanitize_hud_text(self.node_id) or "session"
        proto_label = f"{self.os_alias}:{self.protocol}" if self.os_alias else self.protocol
        _z1_plain, z1_ansi, z1_w, _z3_plain, z3_ansi, z3_w = _render_non_takeover_zones(
            max_vis=max_vis,
            pal=pal,
            dot_color=dot_color,
            is_remote=self.is_remote,
            node_label=node_label,
            proto_label=proto_label,
            cli_mode=self.tracker.cli_mode,
            logging_active=self.logging_active,
            incognito=self.incognito,
            history_enabled=self.history_enabled,
            copilot_trust=self._copilot_trust,
            persona_short=persona_short,
            context_count=self._copilot_context_count,
        )

        # Zone 2 elastic center budget (protect min_z2 visibility floor)
        min_z2 = min(16, max(12, max_vis // 3)) if max_vis >= 39 else max(0, max_vis // 3)
        rem_z2 = max_vis - z1_w - z3_w
        sep_left = 2 if rem_z2 >= min_z2 + 4 else 1 if rem_z2 >= 2 else 0
        sep_right = sep_left if z3_w > 0 else 0
        z2_budget = max(0, rem_z2 - sep_left - sep_right)

        popup_hint = self.hotkeys["popup"].display_hint
        z2_plain = ""
        z2_ansi = ""

        if z2_budget > 0:
            if mode == "alt_screen":
                z2_plain = _truncate_to_width("🖥 Alt-Screen", z2_budget)
                z2_ansi = f"{pal.info_sgr}{z2_plain}{rst}"
            elif mode == "sensitive":
                z2_plain = _truncate_to_width("🔒 Entrada oculta", z2_budget)
                z2_ansi = f"{pal.warning_sgr}{z2_plain}{rst}"
            elif mode == "copilot_status":
                z2_plain = _truncate_to_width(self._copilot_status_msg, z2_budget)
                z2_ansi = f"{pal.warning_sgr}{z2_plain}{rst}"
            else:
                idle = f"{popup_hint} Completions · ^Space Copilot"
                z2_plain = _truncate_to_width(idle, z2_budget)
                z2_ansi = f"{pal.dim_sgr}{z2_plain}{rst}"

        z2_w = _display_width(z2_plain)
        gap_total = max(0, max_vis - z1_w - z2_w - z3_w)
        left_gap = gap_total // 2 if z2_w > 0 else gap_total
        right_gap = max(0, gap_total - left_gap) if z2_w > 0 else 0

        # Final hard safety invariant: visible cells NEVER exceed cols - 1
        assert z1_w + left_gap + z2_w + right_gap + z3_w <= max_vis

        line = (
            f"{pal.bg_sgr}{pal.fg_sgr}{z1_ansi}{' ' * left_gap}{z2_ansi}{' ' * right_gap}{z3_ansi}"
        )
        return line.encode("utf-8") + pal.bce_tail

    def _render_active_bar_locked(self) -> bytes:
        renderer = self._row_overlay_renderer
        if renderer is not None:
            return renderer(self.cols)
        return self._render_hud_line_locked()

    def _build_stale_clear_prefix_locked(self, *, apply_cursor_clamp: bool = False) -> bytes:
        rows_to_clear = sorted(r for r in self._stale_hud_rows if 1 <= r <= self.rows)
        if not rows_to_clear:
            return b""
        margin_end = max(1, self.rows - 1)
        clamp_prefix = (
            b"\x1bD\x1b[A"
            if (apply_cursor_clamp and self._clamp_cursor_off_hud_row and self.rows >= 2)
            else b""
        )
        return (
            clamp_prefix
            + f"\x1b7\x1b[0m\x1b[1;{margin_end}r\x1b[?6l".encode("ascii")
            + b"".join(f"\x1b[{r};1H\x1b[2K".encode("ascii") for r in rows_to_clear)
            + b"\x1b8"
        )

    def _drain_pending_dormant_teardown_locked(self) -> None:
        if not (
            self._dormant_small_tty
            and self._pending_dormant_teardown
            and self._entered
            and not self._left
        ):
            return
        rows_to_clear = sorted(r for r in self._stale_hud_rows if 1 <= r <= self.rows)
        if self.sanitizer.remote_sync_output_active:
            self.sanitizer.remote_sync_output_active = False
            self.sanitizer.remote_sync_output_since = None
            self._cancel_sync_timer_locked()
            self._pending_sync_close = True
        frame = (
            b"\x1b[?2026h"
            + b"\x1b7\x1b[0m\x1b[r\x1b[?6l"
            + b"".join(f"\x1b[{r};1H\x1b[2K".encode("ascii") for r in rows_to_clear)
            + b"\x1b8"
            + b"\x1b[?2026l"
        )
        try:
            self._write_all_locked(frame)
        except HudWriteStalledError:
            pass
        else:
            self._last_rendered_frame = b""
            self._stale_hud_rows.clear()
            self._pending_dormant_teardown = False
            self._pending_sync_close = False
            self._hw_margin_bot = self.rows
            if not self.sanitizer.alt_screen_active:
                self._normal_hw_margin_bot = self.rows

    def _prepare_repaint_block_locked(
        self,
        *,
        force_clear_row_r: bool = False,
        include_stale_clears: bool = True,
        apply_cursor_clamp: bool = True,
    ) -> tuple[bytes, bytes]:
        hud_bytes = self._render_active_bar_locked()
        eff_top, eff_bot = self._effective_margins_locked()
        clamp_prefix = (
            b"\x1bD\x1b[A"
            if (apply_cursor_clamp and self._clamp_cursor_off_hud_row and self.rows >= 2)
            else b""
        )
        if include_stale_clears and (force_clear_row_r or bool(self._stale_hud_rows)):
            rows_to_clear = sorted(r for r in self._stale_hud_rows if 1 <= r < self.rows)
            block = (
                clamp_prefix
                + f"\x1b7\x1b[0m\x1b[{eff_top};{eff_bot}r\x1b[?6l".encode("ascii")
                + b"".join(f"\x1b[{r};1H\x1b[2K".encode("ascii") for r in rows_to_clear)
                + f"\x1b[{self.rows};1H\x1b[2K".encode("ascii")
                + hud_bytes
                + b"\x1b8"
            )
        else:
            block = (
                clamp_prefix
                + f"\x1b7\x1b[{eff_top};{eff_bot}r\x1b[?6l\x1b[{self.rows};1H".encode("ascii")
                + hud_bytes
                + b"\x1b8"
            )
        return block, hud_bytes

    def _commit_repaint_locked(self, hud_bytes: bytes) -> None:
        self._last_rendered_frame = hud_bytes
        self._hud_dirty = False
        self._stale_hud_rows.clear()
        self._pending_dormant_teardown = False
        self._clamp_cursor_off_hud_row = False
        self._decsc_defer_since = None
        self._hw_margin_bot = self._effective_margins_locked()[1]
        if not self.sanitizer.alt_screen_active:
            self._normal_hw_margin_bot = self._hw_margin_bot

    def _build_repaint_block_locked(self) -> bytes:
        block, _hud_bytes = self._prepare_repaint_block_locked()
        return block

    def _emit_enter_locked(self) -> None:
        self._hud_dirty = True
        margin_end = max(1, self.rows - 1)
        hud_bytes = self._render_active_bar_locked()
        frame = (
            b"\x1b[?2026h\r\n\x1b[A\x1b7"
            + f"\x1b[1;{margin_end}r\x1b[?6l\x1b[{self.rows};1H".encode("ascii")
            + hud_bytes
            + b"\x1b8\x1b[?2026l"
        )
        try:
            self._write_all_locked(frame)
        except HudWriteStalledError:
            pass
        else:
            self._last_rendered_frame = hud_bytes
            self._hud_dirty = False
            self._pending_dormant_teardown = False
            self._clamp_cursor_off_hud_row = False
            self._pending_sync_close = False
            self._hw_margin_bot = margin_end
            self._normal_hw_margin_bot = margin_end
            if self._trace_sink is not None:
                self._trace_event_locked(
                    "enter",
                    rows=self.rows,
                    cols=self.cols,
                    frame=_HudTraceSink.preview_bytes(
                        frame, redact=bool(self.tracker.is_sensitive_or_echo_off)
                    ),
                )

    # --- Lifecycle & Stream I/O ---

    def enter(self) -> tuple[int, int]:
        """Enter HUD mode; returns effective PTY (rows, cols)."""
        with self._lock:
            self._entered = True
            self._left = False
            self._dormant_small_tty = self.rows < MIN_HUD_ROWS or self.cols < MIN_HUD_COLS
            if self._dormant_small_tty:
                return self.rows, self.cols
            self._emit_enter_locked()
            return self.rows - 1, self.cols

    def leave(self) -> None:
        """Idempotent terminal cleanup restoring full scroll region and clearing row R."""
        with self._lock:
            self._cancel_decsc_timer_locked()
            self._cancel_sync_timer_locked()
            self._row_overlay_renderer = None
            self._resize_observer = None
            sink = self._trace_sink
            self._trace_sink = None
            try:
                if self._left or not self._entered:
                    self._left = True
                    return
                self._left = True
                rows_to_clear = sorted(
                    {r for r in self._stale_hud_rows if 1 <= r <= self.rows}
                    | ({self.rows} if not self._dormant_small_tty else set())
                )
                frame = bytearray(b"\x1b[?2026h\x1b[0m\x1b[r\x1b[?6l")
                for r in rows_to_clear:
                    frame.extend(f"\x1b[{r};1H\x1b[2K".encode("ascii"))
                frame.extend(b"\x1b[0m\x1b[?2026l")
                try:
                    self._write_all_locked(bytes(frame))
                except (HudWriteStalledError, OSError):
                    pass
                else:
                    self._stale_hud_rows.clear()
                    self._pending_dormant_teardown = False
                    self._pending_sync_close = False
                    self._hw_margin_bot = self.rows
                    if not self.sanitizer.alt_screen_active:
                        self._normal_hw_margin_bot = self.rows
                        if self.rows >= 2:
                            self._clamp_cursor_off_hud_row = True
            finally:
                if sink is not None:
                    sink.close()

    def consume_vertical_jump(self) -> bool:
        with self._lock:
            val = self._last_saw_vertical_jump
            self._last_saw_vertical_jump = False
            return val

    def write_scroll_region_output(self, data: bytes) -> None:
        """Write local overlay output inside scroll region 1..R-1 preserving cursor via DECSC/DECRC."""
        if not data:
            return
        with self._lock:
            if not self._entered or self._left or self._dormant_small_tty:
                if (
                    self._dormant_small_tty
                    and self._pending_dormant_teardown
                    and self._entered
                    and not self._left
                    and not (self._modal_suspended and self._modal_reset_scroll_region)
                ):
                    self._drain_pending_dormant_teardown_locked()
                with contextlib.suppress(HudWriteStalledError):
                    self._write_all_locked(data)
                if self._trace_sink is not None:
                    self._trace_event_locked(
                        "scroll_overlay",
                        dormant=True,
                        raw=_HudTraceSink.preview_bytes(
                            data, redact=bool(self.tracker.is_sensitive_or_echo_off)
                        ),
                    )
                return
            self._local_overlay_sanitizer.update_dimensions(self.rows, self.cols)
            res = self._local_overlay_sanitizer.sanitize(data, now=self._clock())
            if not res.data:
                return
            eff_top, eff_bot = self._effective_margins_locked()
            stale_prefix = self._build_stale_clear_prefix_locked(apply_cursor_clamp=True)
            clamp_in_prefix = bool(stale_prefix)
            fallback_clamp = (
                b"\x1bD\x1b[A"
                if (not stale_prefix and self._clamp_cursor_off_hud_row and self.rows >= 2)
                else b""
            )
            self._hud_dirty = True
            repaint_block, hud_bytes = self._prepare_repaint_block_locked(
                include_stale_clears=not clamp_in_prefix,
                apply_cursor_clamp=False,
            )
            frame = (
                b"\x1b[?2026h"
                + (
                    stale_prefix
                    or fallback_clamp
                    + f"\x1b7\x1b[{eff_top};{eff_bot}r\x1b[?6l\x1b8".encode("ascii")
                )
                + res.data
                + repaint_block
                + b"\x1b[?2026l"
            )
            try:
                self._write_all_locked(frame)
            except HudWriteStalledError:
                pass
            else:
                self._commit_repaint_locked(hud_bytes)
                self._pending_sync_close = False
            if self._trace_sink is not None:
                self._trace_event_locked(
                    "scroll_overlay",
                    dormant=False,
                    raw=_HudTraceSink.preview_bytes(
                        data, redact=bool(self.tracker.is_sensitive_or_echo_off)
                    ),
                    frame=_HudTraceSink.preview_bytes(
                        frame, redact=bool(self.tracker.is_sensitive_or_echo_off)
                    ),
                )

    def write_remote_output(self, data: bytes) -> None:
        """Thread-safe sanitized write of remote PTY output (non-blocking 256 KiB modal backlog)."""
        if not data:
            return
        with self._lock:
            was_sensitive_before = bool(self.tracker.is_sensitive_or_echo_off)
            if self._modal_suspended:
                self._modal_output_backlog.extend(data)
                if len(self._modal_output_backlog) > MAX_MODAL_BACKLOG_BYTES:
                    excess = len(self._modal_output_backlog) - MAX_MODAL_BACKLOG_BYTES
                    dropped = bytes(self._modal_output_backlog[:excess])
                    del self._modal_output_backlog[:excess]
                    res_drop = self.sanitizer.advance_state_only(dropped, now=self._clock())
                    if self._ingest_osc133_positions_locked(res_drop.osc133_b_positions):
                        self._hud_dirty = True
                    self._post_drop_alt_screen = self.sanitizer.alt_screen_active
                    # Trim up to 3 leading UTF-8 continuation bytes at the cut boundary
                    trim = 0
                    while (
                        trim < 3
                        and trim < len(self._modal_output_backlog)
                        and (self._modal_output_backlog[trim] & 0xC0) == 0x80
                    ):
                        trim += 1
                    if trim:
                        del self._modal_output_backlog[:trim]
                    self._modal_backlog_truncated = True
                if self._trace_sink is not None:
                    redact = bool(was_sensitive_before or self.tracker.is_sensitive_or_echo_off)
                    self._trace_event_locked(
                        "remote_out",
                        modal_buffered=True,
                        raw=_HudTraceSink.preview_bytes(data, redact=redact),
                    )
                return

            if not self._entered or self._left or self._dormant_small_tty:
                if (
                    self._dormant_small_tty
                    and self._pending_dormant_teardown
                    and self._entered
                    and not self._left
                    and not (self._modal_suspended and self._modal_reset_scroll_region)
                ):
                    self._drain_pending_dormant_teardown_locked()
                now_dorm = self._clock()
                self._expire_stale_sync_locked(now_dorm)
                res_dorm = self.sanitizer.advance_state_only(data, now=now_dorm)
                if self._ingest_osc133_positions_locked(res_dorm.osc133_b_positions):
                    self._hud_dirty = True
                if self.sanitizer.remote_sync_output_active:
                    self._arm_sync_timer_locked()
                else:
                    self._cancel_sync_timer_locked()
                dorm_payload = data
                closing_sync_dorm = False
                if (
                    self._entered
                    and not self._left
                    and self._pending_sync_close
                    and not self.sanitizer.remote_sync_output_active
                ):
                    dorm_payload = data + b"\x1b[?2026l"
                    closing_sync_dorm = True
                try:
                    self._write_all_locked(dorm_payload)
                except HudWriteStalledError:
                    pass
                else:
                    if closing_sync_dorm:
                        self._pending_sync_close = False
                if self._trace_sink is not None:
                    redact = bool(was_sensitive_before or self.tracker.is_sensitive_or_echo_off)
                    self._trace_event_locked(
                        "remote_out",
                        dormant=True,
                        raw=_HudTraceSink.preview_bytes(data, redact=redact),
                        out=_HudTraceSink.preview_bytes(dorm_payload, redact=redact),
                    )
                return

            now = self._clock()
            self._expire_stale_sync_locked(now)
            pre_sync = self.sanitizer.remote_sync_output_active
            pre_alt = self.sanitizer.alt_screen_active
            pre_decsc_blocking = self._is_decsc_blocking(now)
            res = self.sanitizer.sanitize(data, now=now)
            if res.alt_screen_changed:
                self._decsc_defer_since = None
            if pre_alt != self.sanitizer.alt_screen_active:
                if self.sanitizer.alt_screen_active:
                    self._normal_hw_margin_bot = self._hw_margin_bot
                else:
                    self._hw_margin_bot = self._normal_hw_margin_bot
            osc_changed = self._ingest_osc133_positions_locked(res.osc133_b_positions)
            if osc_changed:
                self._hud_dirty = True
            if res.saw_vertical_jump:
                self._last_saw_vertical_jump = True
            decsc_blocking = self._is_decsc_blocking(now)
            want_repaint = (
                res.need_repaint
                or self._hud_dirty
                or bool(self._stale_hud_rows)
                or osc_changed
                or self.sanitizer.deferred_repaint_after_decrc
            )
            if decsc_blocking and want_repaint:
                self._hud_dirty = True
                if self._decsc_defer_since is None:
                    self._decsc_defer_since = now
            if self.sanitizer.remote_cursor_saved or (decsc_blocking and want_repaint):
                self._arm_decsc_timer_locked(self._decsc_remaining_delay_locked(now))
            else:
                self._cancel_decsc_timer_locked()
            if self.sanitizer.remote_sync_output_active:
                self._arm_sync_timer_locked()
            else:
                self._cancel_sync_timer_locked()

            frame = bytearray()
            if not pre_sync:
                frame.extend(b"\x1b[?2026h")

            prefix_emitted = False
            clamp_in_prefix = False
            if self._stale_hud_rows and not decsc_blocking:
                if not pre_decsc_blocking:
                    stale_prefix = self._build_stale_clear_prefix_locked(apply_cursor_clamp=True)
                    if stale_prefix:
                        frame.extend(stale_prefix)
                        frame.extend(res.data)
                        prefix_emitted = True
                        clamp_in_prefix = stale_prefix.startswith(b"\x1bD\x1b[A")
                    else:
                        frame.extend(res.data)
                elif res.decsc_released and res.decsc_release_pos is not None:
                    apply_c = not res.margins_repinned_before_decsc_release
                    stale_prefix = self._build_stale_clear_prefix_locked(apply_cursor_clamp=apply_c)
                    if stale_prefix:
                        pos = res.decsc_release_pos
                        frame.extend(res.data[:pos])
                        frame.extend(stale_prefix)
                        frame.extend(res.data[pos:])
                        prefix_emitted = True
                        clamp_in_prefix = apply_c
                    else:
                        frame.extend(res.data)
                else:
                    frame.extend(res.data)
            else:
                frame.extend(res.data)

            committed_hud_bytes: bytes | None = None
            if want_repaint and not decsc_blocking:
                self._hud_dirty = True
                repaint_block, committed_hud_bytes = self._prepare_repaint_block_locked(
                    include_stale_clears=not prefix_emitted,
                    apply_cursor_clamp=not (clamp_in_prefix or res.margins_repinned),
                )
                frame.extend(repaint_block)
            closing_sync = not self.sanitizer.remote_sync_output_active
            if closing_sync:
                frame.extend(b"\x1b[?2026l")

            frame_bytes = bytes(frame)
            try:
                self._write_all_locked(frame_bytes)
            except HudWriteStalledError:
                pass
            else:
                if committed_hud_bytes is not None:
                    self._commit_repaint_locked(committed_hud_bytes)
                elif clamp_in_prefix or res.margins_repinned:
                    self._hw_margin_bot = self._effective_margins_locked()[1]
                    if not self.sanitizer.alt_screen_active:
                        self._normal_hw_margin_bot = self._hw_margin_bot
                    self._clamp_cursor_off_hud_row = False
                if closing_sync:
                    self._pending_sync_close = False
            if self._trace_sink is not None:
                redact = bool(was_sensitive_before or self.tracker.is_sensitive_or_echo_off)
                self._trace_event_locked(
                    "remote_out",
                    alt_screen=self.sanitizer.alt_screen_active,
                    decsc_blocking=decsc_blocking,
                    margins_repinned=res.margins_repinned,
                    hw_margin_bot=self._hw_margin_bot,
                    raw=_HudTraceSink.preview_bytes(data, redact=redact),
                    out=_HudTraceSink.preview_bytes(frame_bytes, redact=redact),
                )

    def _refresh_hud_locked(self, *, force: bool = False) -> None:
        overlay_owns_row_r = self._row_overlay_renderer is not None
        if not self._entered or self._left or (self._modal_suspended and not overlay_owns_row_r):
            self._hud_dirty = True
            return
        now = self._clock()
        self._expire_stale_sync_locked(now)
        if self._dormant_small_tty:
            if self._pending_dormant_teardown:
                self._drain_pending_dormant_teardown_locked()
            elif self._pending_sync_close:
                self._flush_pending_sync_close_locked()
            self._hud_dirty = True
            return
        if not overlay_owns_row_r and self._is_decsc_blocking(now):
            self._hud_dirty = True
            if self._decsc_defer_since is None:
                self._decsc_defer_since = now
            self._arm_decsc_timer_locked(self._decsc_remaining_delay_locked(now))
            if self._pending_sync_close:
                self._flush_pending_sync_close_locked()
            return
        has_pending = self._hud_dirty or bool(self._stale_hud_rows)
        self._hud_dirty = True
        repaint_block, hud_bytes = self._prepare_repaint_block_locked()
        if not force and not has_pending and hud_bytes == self._last_rendered_frame:
            self._hud_dirty = False
            if self._pending_sync_close:
                self._flush_pending_sync_close_locked()
            return
        pre_sync = False if overlay_owns_row_r else self.sanitizer.remote_sync_output_active
        closing_sync = not pre_sync
        frame = bytearray()
        if not pre_sync:
            frame.extend(b"\x1b[?2026h")
        frame.extend(repaint_block)
        if closing_sync:
            frame.extend(b"\x1b[?2026l")
        frame_bytes = bytes(frame)
        try:
            self._write_all_locked(frame_bytes)
        except HudWriteStalledError:
            pass
        else:
            self._commit_repaint_locked(hud_bytes)
            if closing_sync:
                self._pending_sync_close = False
        if self._trace_sink is not None:
            self._trace_event_locked(
                "refresh",
                force=force,
                hw_margin_bot=self._hw_margin_bot,
                frame=_HudTraceSink.preview_bytes(
                    frame_bytes, redact=bool(self.tracker.is_sensitive_or_echo_off)
                ),
            )

    def refresh_hud(self, *, force: bool = False) -> None:
        """Event-driven repaint of row R, deferring when DECSC is active."""
        with self._lock:
            self._refresh_hud_locked(force=force)

    def on_terminal_resize(self, new_rows: int, new_cols: int) -> tuple[int, int]:
        """Handle resize atomically, clearing ghost rows and managing < 8x40 dormant mode."""
        observer: Callable[[int, int], None] | None = None
        obs_r = 1
        obs_c = 1
        with self._lock:
            now = self._clock()
            self._expire_stale_sync_locked(now)
            old_r, old_c = self.rows, self.cols
            pre_alt = self.sanitizer.alt_screen_active
            overlay_owns_row_r = self._row_overlay_renderer is not None
            was_active_bar = (
                self._entered
                and not self._left
                and not self._dormant_small_tty
                and not (self._modal_suspended and self._modal_reset_scroll_region)
            )
            had_uncleaned_bar = was_active_bar or self._pending_dormant_teardown
            rendered_w = (
                _display_width(
                    _ANSI_STRIP_RE.sub(
                        "", self._last_rendered_frame.decode("utf-8", errors="replace")
                    )
                )
                if self._last_rendered_frame
                else 0
            )
            old_bar_w = max(1, old_c - 1, rendered_w)
            sweep_grow_band = overlay_owns_row_r or (
                self._modal_suspended and not self._modal_reset_scroll_region
            )

            self.rows = max(1, int(new_rows))
            self.cols = max(1, int(new_cols))
            self.sanitizer.update_dimensions(self.rows, self.cols)
            self._local_overlay_sanitizer.update_dimensions(self.rows, self.cols)
            self._hw_margin_bot = (
                self.rows if self._hw_margin_bot >= old_r else min(self._hw_margin_bot, self.rows)
            )
            self._normal_hw_margin_bot = (
                self.rows
                if self._normal_hw_margin_bot >= old_r
                else min(self._normal_hw_margin_bot, self.rows)
            )
            if pre_alt:
                if self.rows < old_r and self._normal_hw_margin_bot >= self.rows:
                    self.sanitizer.normal_screen_shrunk_in_alt = True
            else:
                if not self._dormant_small_tty and self.rows >= 2 and self._hw_margin_bot >= self.rows:
                    self._clamp_cursor_off_hud_row = True

            observer = self._resize_observer
            obs_r = self.rows
            obs_c = self.cols

            if had_uncleaned_bar:
                wrap_rows = max(1, (old_bar_w + self.cols - 1) // self.cols)
                wrap_start = max(1, self.rows - wrap_rows + 1)
                self._stale_hud_rows.update(range(wrap_start, self.rows))
                self._stale_hud_rows.add(self.rows)
                if self.rows > old_r:
                    grow_start = max(1, old_r)
                    if sweep_grow_band:
                        self._stale_hud_rows.update(range(grow_start, self.rows))
                    else:
                        self._stale_hud_rows.update(
                            range(grow_start, min(self.rows, grow_start + wrap_rows))
                        )

            emitted_frame = b""
            if self.rows < MIN_HUD_ROWS or self.cols < MIN_HUD_COLS:
                if not self._dormant_small_tty:
                    self._dormant_small_tty = True
                    self._cancel_decsc_timer_locked()
                    if self._entered and not self._left:
                        self._hud_dirty = True
                    if had_uncleaned_bar:
                        self._pending_dormant_teardown = True
                if not self._modal_suspended or overlay_owns_row_r:
                    if self._pending_dormant_teardown:
                        self._drain_pending_dormant_teardown_locked()
                    elif self._pending_sync_close:
                        self._flush_pending_sync_close_locked()
                ret = (self.rows, self.cols)
            elif self._dormant_small_tty:
                self._dormant_small_tty = False
                if not pre_alt and self.rows >= 2 and self._hw_margin_bot >= self.rows:
                    self._clamp_cursor_off_hud_row = True
                if self._entered and not self._left and (not self._modal_suspended or overlay_owns_row_r):
                    self._hud_dirty = True
                    if self._stale_hud_rows or self._pending_dormant_teardown:
                        pre_sync = (
                            False
                            if overlay_owns_row_r
                            else self.sanitizer.remote_sync_output_active
                        )
                        closing_sync = not pre_sync
                        repaint_block, hud_bytes = self._prepare_repaint_block_locked(
                            force_clear_row_r=True
                        )
                        emitted_frame = (
                            (b"\x1b[?2026h" if not pre_sync else b"")
                            + repaint_block
                            + (b"\x1b[?2026l" if closing_sync else b"")
                        )
                        try:
                            self._write_all_locked(emitted_frame)
                        except HudWriteStalledError:
                            pass
                        else:
                            self._commit_repaint_locked(hud_bytes)
                            if closing_sync:
                                self._pending_sync_close = False
                    else:
                        self._emit_enter_locked()
                else:
                    self._pending_dormant_teardown = False
                    self._hud_dirty = True
                ret = (self.rows - 1, self.cols)
            elif (self._modal_suspended and not overlay_owns_row_r) or not self._entered or self._left:
                self._hud_dirty = True
                ret = (self.rows - 1, self.cols)
            elif not overlay_owns_row_r and self._is_decsc_blocking(now):
                self._hud_dirty = True
                if self._decsc_defer_since is None:
                    self._decsc_defer_since = now
                self._arm_decsc_timer_locked(self._decsc_remaining_delay_locked(now))
                if self._pending_sync_close:
                    self._flush_pending_sync_close_locked()
                ret = (self.rows - 1, self.cols)
            else:
                self._hud_dirty = True
                pre_sync = (
                    False if overlay_owns_row_r else self.sanitizer.remote_sync_output_active
                )
                closing_sync = not pre_sync
                repaint_block, hud_bytes = self._prepare_repaint_block_locked(
                    force_clear_row_r=True
                )
                emitted_frame = (
                    (b"\x1b[?2026h" if not pre_sync else b"")
                    + repaint_block
                    + (b"\x1b[?2026l" if closing_sync else b"")
                )
                try:
                    self._write_all_locked(emitted_frame)
                except HudWriteStalledError:
                    pass
                else:
                    self._commit_repaint_locked(hud_bytes)
                    if closing_sync:
                        self._pending_sync_close = False
                ret = (self.rows - 1, self.cols)

            if self._trace_sink is not None:
                self._trace_event_locked(
                    "resize",
                    old_rows=old_r,
                    old_cols=old_c,
                    new_rows=self.rows,
                    new_cols=self.cols,
                    hw_margin_bot=self._hw_margin_bot,
                    clamp_pending=self._clamp_cursor_off_hud_row,
                    frame=_HudTraceSink.preview_bytes(
                        emitted_frame, redact=bool(self.tracker.is_sensitive_or_echo_off)
                    ),
                )

        if observer is not None:
            with contextlib.suppress(Exception):
                observer(obs_r, obs_c)
        return ret

    def suspend_for_modal(self, *, reset_scroll_region: bool = False) -> None:
        """Pause HUD rendering and buffer incoming remote output up to 256 KiB."""
        with self._lock:
            if self._modal_suspended:
                return
            self._modal_suspended = True
            self._modal_reset_scroll_region = bool(reset_scroll_region)
            self._modal_pre_alt_screen = self.sanitizer.alt_screen_active
            self._modal_pre_remote_sync = self.sanitizer.remote_sync_output_active
            self._post_drop_alt_screen = self.sanitizer.alt_screen_active
            self._modal_output_backlog.clear()
            self._modal_backlog_truncated = False
            self._cancel_decsc_timer_locked()
            self._cancel_sync_timer_locked()
            if (
                reset_scroll_region
                and self._entered
                and not self._left
                and (
                    not self._dormant_small_tty
                    or self._pending_dormant_teardown
                    or bool(self._stale_hud_rows)
                )
            ):
                rows_to_clear = sorted(
                    {r for r in self._stale_hud_rows if 1 <= r <= self.rows}
                    | ({self.rows} if not self._dormant_small_tty else set())
                )
                pre_sync = self.sanitizer.remote_sync_output_active
                frame = bytearray()
                if not pre_sync:
                    frame.extend(b"\x1b[?2026h")
                frame.extend(b"\x1b7\x1b[0m\x1b[r\x1b[?6l")
                for r in rows_to_clear:
                    frame.extend(f"\x1b[{r};1H\x1b[2K".encode("ascii"))
                frame.extend(b"\x1b8")
                frame.extend(b"\x1b[?2026l")
                try:
                    self._write_all_locked(bytes(frame))
                except HudWriteStalledError:
                    if not self._dormant_small_tty:
                        self._stale_hud_rows.add(self.rows)
                    self._modal_reset_scroll_region = False
                else:
                    self._last_rendered_frame = b""
                    self._stale_hud_rows.clear()
                    self._pending_dormant_teardown = False
                    self.sanitizer.remote_sync_output_active = False
                    self.sanitizer.remote_sync_output_since = None
                    self._pending_sync_close = False
                    self._hw_margin_bot = self.rows
                    if not self.sanitizer.alt_screen_active:
                        self._normal_hw_margin_bot = self.rows
                        if self.rows >= 2:
                            self._clamp_cursor_off_hud_row = True

    def resume_from_modal(self) -> None:
        """Reconcile dropped-prefix state, flush <= 256 KiB backlog, restore margins, and repaint."""
        with self._lock:
            if not self._modal_suspended:
                return
            backlog = bytes(self._modal_output_backlog)
            truncated = self._modal_backlog_truncated
            pre_alt = self._modal_pre_alt_screen
            pre_sync = self._modal_pre_remote_sync
            post_drop_alt = self._post_drop_alt_screen
            self._modal_output_backlog.clear()
            self._modal_backlog_truncated = False
            self._modal_suspended = False

            if not self._entered or self._left:
                if backlog:
                    with contextlib.suppress(HudWriteStalledError):
                        self._write_all_locked(backlog)
                return

            if self._dormant_small_tty:
                frame = bytearray()
                drained_dormant = False
                if self._pending_dormant_teardown or self._stale_hud_rows:
                    drained_dormant = True
                    rows_to_clear = sorted(r for r in self._stale_hud_rows if 1 <= r <= self.rows)
                    if not pre_sync:
                        frame.extend(b"\x1b[?2026h")
                    frame.extend(b"\x1b7\x1b[0m\x1b[r\x1b[?6l")
                    for r in rows_to_clear:
                        frame.extend(f"\x1b[{r};1H\x1b[2K".encode("ascii"))
                    frame.extend(b"\x1b8")
                    if not pre_sync:
                        frame.extend(b"\x1b[?2026l")
                if truncated:
                    frame.extend(_TRUNCATION_MARKER)
                now_dorm = self._clock()
                if backlog:
                    res_dorm = self.sanitizer.advance_state_only(backlog, now=now_dorm)
                    if self._ingest_osc133_positions_locked(res_dorm.osc133_b_positions):
                        self._hud_dirty = True
                    frame.extend(backlog)
                self._expire_stale_sync_locked(self._clock())
                closing_sync_dorm = False
                if self.sanitizer.remote_sync_output_active:
                    self._arm_sync_timer_locked()
                elif pre_sync or self._pending_sync_close:
                    if not frame.endswith(b"\x1b[?2026l"):
                        frame.extend(b"\x1b[?2026l")
                    closing_sync_dorm = True
                if frame:
                    frame_bytes = bytes(frame)
                    try:
                        self._write_all_locked(frame_bytes)
                    except HudWriteStalledError:
                        pass
                    else:
                        if drained_dormant:
                            self._last_rendered_frame = b""
                            self._stale_hud_rows.clear()
                            self._pending_dormant_teardown = False
                            self._hw_margin_bot = self.rows
                            if not self.sanitizer.alt_screen_active:
                                self._normal_hw_margin_bot = self.rows
                        if closing_sync_dorm:
                            self._pending_sync_close = False
                    if self._trace_sink is not None:
                        self._trace_event_locked(
                            "modal_resume",
                            dormant=True,
                            truncated=truncated,
                            backlog=_HudTraceSink.preview_bytes(
                                backlog, redact=bool(self.tracker.is_sensitive_or_echo_off)
                            ),
                            frame=_HudTraceSink.preview_bytes(
                                frame_bytes, redact=bool(self.tracker.is_sensitive_or_echo_off)
                            ),
                        )
                return

            # Reconcile dropped-prefix baseline before capturing pre-sanitize DECSC/margins
            if truncated:
                self.sanitizer.alt_screen_active = post_drop_alt
                self.sanitizer.active_margin_top = 1
                self.sanitizer.active_margin_bot = max(1, self.rows - 1)
                self.sanitizer.reset_tail()
            now = self._clock()
            pre_decsc_blocking = self._is_decsc_blocking(now)
            pre_eff_top, pre_eff_bot = self._effective_margins_locked()
            cur_alt_before = self.sanitizer.alt_screen_active

            frame = bytearray()
            if not pre_sync:
                frame.extend(b"\x1b[?2026h")

            if truncated and post_drop_alt != pre_alt:
                frame.extend(b"\x1b[?1049h" if post_drop_alt else b"\x1b[?1049l")

            res = self.sanitizer.sanitize(backlog, now=now) if backlog else None
            backlog_margins_repinned = res.margins_repinned if res is not None else False
            if res is not None:
                if res.alt_screen_changed:
                    self._decsc_defer_since = None
                if cur_alt_before != self.sanitizer.alt_screen_active:
                    if self.sanitizer.alt_screen_active:
                        self._normal_hw_margin_bot = self._hw_margin_bot
                    else:
                        self._hw_margin_bot = self._normal_hw_margin_bot
                if self._ingest_osc133_positions_locked(res.osc133_b_positions):
                    self._hud_dirty = True

            stale_prefix = b""
            clamp_in_prefix = False
            normal_repin_in_prefix = False

            if truncated:
                margin_end = max(1, self.rows - 1)
                if not pre_decsc_blocking and self._stale_hud_rows:
                    stale_prefix = self._build_stale_clear_prefix_locked(apply_cursor_clamp=True)
                    if stale_prefix:
                        frame.extend(stale_prefix)
                if (
                    not stale_prefix
                    and self.rows >= 2
                    and (
                        self._clamp_cursor_off_hud_row
                        or self._hw_margin_bot >= self.rows
                        or post_drop_alt != pre_alt
                    )
                ):
                    frame.extend(b"\x1bD\x1b[A")
                frame.extend(b"\x1b[0m" + f"\x1b[1;{margin_end}r".encode("ascii"))
                frame.extend(_TRUNCATION_MARKER)
                clamp_in_prefix = True
                normal_repin_in_prefix = not cur_alt_before
                if res is not None:
                    frame.extend(res.data)
            elif not pre_decsc_blocking:
                if self._stale_hud_rows:
                    stale_prefix = self._build_stale_clear_prefix_locked(apply_cursor_clamp=True)
                    if stale_prefix:
                        frame.extend(stale_prefix)
                        clamp_in_prefix = True
                if (
                    not stale_prefix
                    and self.rows >= 2
                    and (self._hw_margin_bot >= self.rows or self._clamp_cursor_off_hud_row)
                ):
                    clamp_b = (
                        b"\x1bD\x1b[A"
                        if (self._clamp_cursor_off_hud_row or self._hw_margin_bot >= self.rows)
                        else b""
                    )
                    frame.extend(
                        clamp_b
                        + f"\x1b7\x1b[{pre_eff_top};{pre_eff_bot}r\x1b[?6l\x1b8".encode("ascii")
                    )
                    clamp_in_prefix = True
                if clamp_in_prefix and not cur_alt_before:
                    normal_repin_in_prefix = True
                if res is not None:
                    frame.extend(res.data)
            elif res is not None:
                if res.decsc_released and res.decsc_release_pos is not None:
                    pos = res.decsc_release_pos
                    if self._stale_hud_rows:
                        apply_c = not res.margins_repinned_before_decsc_release
                        stale_prefix = self._build_stale_clear_prefix_locked(
                            apply_cursor_clamp=apply_c
                        )
                        frame.extend(res.data[:pos])
                        if stale_prefix:
                            frame.extend(stale_prefix)
                        frame.extend(res.data[pos:])
                        clamp_in_prefix = bool(stale_prefix) and apply_c
                    elif (
                        not res.margins_repinned_before_decsc_release
                        and self.rows >= 2
                        and (self._hw_margin_bot >= self.rows or self._clamp_cursor_off_hud_row)
                    ):
                        repin_splice = (
                            b"\x1bD\x1b[A"
                            + f"\x1b7\x1b[{pre_eff_top};{pre_eff_bot}r\x1b[?6l\x1b8".encode("ascii")
                        )
                        frame.extend(res.data[:pos])
                        frame.extend(repin_splice)
                        frame.extend(res.data[pos:])
                        clamp_in_prefix = True
                    else:
                        frame.extend(res.data)
                    if clamp_in_prefix and not cur_alt_before:
                        normal_repin_in_prefix = True
                else:
                    frame.extend(res.data)

            decsc_blocking = self._is_decsc_blocking(now)
            self._expire_stale_sync_locked(now)
            if self.sanitizer.remote_sync_output_active:
                self._arm_sync_timer_locked()
            else:
                self._cancel_sync_timer_locked()

            committed_hud_bytes: bytes | None = None
            if not decsc_blocking:
                self._cancel_decsc_timer_locked()
                self._hud_dirty = True
                repaint_block, committed_hud_bytes = self._prepare_repaint_block_locked(
                    include_stale_clears=not bool(stale_prefix),
                    apply_cursor_clamp=not (clamp_in_prefix or backlog_margins_repinned),
                )
                frame.extend(repaint_block)
            closing_sync = not self.sanitizer.remote_sync_output_active
            if closing_sync:
                frame.extend(b"\x1b[?2026l")

            frame_bytes = bytes(frame)
            try:
                self._write_all_locked(frame_bytes)
            except HudWriteStalledError:
                if decsc_blocking:
                    self._hud_dirty = True
                    if self._decsc_defer_since is None:
                        self._decsc_defer_since = now
                    self._arm_decsc_timer_locked(self._decsc_remaining_delay_locked(now))
            else:
                if committed_hud_bytes is not None:
                    self._commit_repaint_locked(committed_hud_bytes)
                    if normal_repin_in_prefix and self.sanitizer.alt_screen_active:
                        self._normal_hw_margin_bot = pre_eff_bot
                else:
                    if clamp_in_prefix or backlog_margins_repinned:
                        self._hw_margin_bot = self._effective_margins_locked()[1]
                        if not self.sanitizer.alt_screen_active:
                            self._normal_hw_margin_bot = self._hw_margin_bot
                        elif normal_repin_in_prefix:
                            self._normal_hw_margin_bot = pre_eff_bot
                        self._clamp_cursor_off_hud_row = False
                        if stale_prefix:
                            self._stale_hud_rows.clear()
                    self._hud_dirty = True
                    if self._decsc_defer_since is None:
                        self._decsc_defer_since = now
                    self._arm_decsc_timer_locked(self._decsc_remaining_delay_locked(now))
                if closing_sync:
                    self._pending_sync_close = False
            if self._trace_sink is not None:
                self._trace_event_locked(
                    "modal_resume",
                    dormant=False,
                    truncated=truncated,
                    backlog=_HudTraceSink.preview_bytes(
                        backlog, redact=bool(self.tracker.is_sensitive_or_echo_off)
                    ),
                    frame=_HudTraceSink.preview_bytes(
                        frame_bytes, redact=bool(self.tracker.is_sensitive_or_echo_off)
                    ),
                )
