import re
from typing import Any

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

TRAILING_INCOMPLETE_ALT_RE = re.compile(rb"\x1b(?:\[(?:\?[0-9;]{0,64})?)?\Z")
ALT_SCREEN_CSI_RE = re.compile(rb"\x1b\[\?([0-9;]{1,64})([hl])|\x1bc")
VERTICAL_CURSOR_UP_RE = re.compile(r"\x1b\[[0-9;]{0,32}[AHf]|\x1bM")
TRAILING_SPACE_BEFORE_ANSI_RE = re.compile(
    r"[ \t](?:\x1b\[[0-?]{0,64}[ -/]*[@-~]|\x1b[ -/]+[0-~]|\x1b\][^\x07\x1b]{0,256}(?:\x07|\x1b\\)|\x1b[0-Z\\^_\x60a-~])*\Z"
)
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
_CISCO_SCROLL_RE = re.compile(
    r"(\x08{5,}[ \t]*\$|\$\r|\x1b\[(?:[5-9]|\d{2,})D[ \t]*\$|\x1b\[\d*G[ \t]*\$)"
)
_SH_COL1_REDRAW_RE = re.compile(r"\x1b\[1?G[ \t]*\$")
_OSC_STRIP_RE = re.compile(r"\x1b\][^\x07\x1b]*(?:\x07|\x1b\\)")
MAX_LOG_LINE_COLS = 4096
_CSI_ESC_STRIP_RE = re.compile(
    r"\x1b\[[0-?]*[ -/]*[@-~]|\x1b[ -/]+[0-~]|\x1b[0-Z\\^_\x60a-~]|\x1b\[[0-?]*[ -/]*\Z|\x1b[ -/]*\Z"
)


def _parse_csi_param(param_str: str, default: int = 1, max_val: int = MAX_LOG_LINE_COLS + 1) -> int:
    if param_str and param_str.isascii() and param_str.isdigit():
        nz = param_str.lstrip("0")
        if not nz:
            return 0
        if len(nz) > 12:
            return max_val
        return min(int(nz), max_val)
    return default


def log_cleaner(data: str) -> str:
    """
    Stateless utility to remove ANSI sequences and process cursor movements.
    """
    if not data:
        return ""
            
    # Remove OSC (Operating System Command) sequences (e.g., set window title \x1b]0;...\x07)
    data = re.sub(r'\x1b\][^\x07\x1b]*(?:\x07|\x1b\\)', '', data)

    lines = data.split('\n')
    cleaned_lines = []
    
    # Regex to capture: ANSI sequences (CSI, nF, Fp/Fe/Fs, truncated tail), control characters, and plain text
    token_re = re.compile(
        r'(\x1B(?:\[[0-?]*[ -/]*[@-~]|[ -/]+[0-~]|[0-Z\\^_\x60a-~]|\[[0-?]*[ -/]*\Z|[ -/]*\Z)|\r|\b|\x7f|[\x00-\x1F]|[^\x1B\r\b\x7f\x00-\x1F]+)'
    )
    
    for line in lines:
        buffer = []
        cursor = 0
        insert_mode = False
        max_line_cols = max(MAX_LOG_LINE_COLS, len(line))
        
        for token in token_re.findall(line):
            if token == '\r':
                cursor = 0
            elif token == '\x1bc':
                buffer = []
                cursor = 0
                insert_mode = False
            elif token in ('\b', '\x7f'):
                if cursor > 0:
                    cursor -= 1
            elif token.startswith('\x1B[') and len(token) >= 3 and 0x40 <= ord(token[-1]) <= 0x7E:
                # Parse CSI: \x1B[ <params> <final_char>
                final = token[-1]
                param_str = token[2:-1]
                n = _parse_csi_param(param_str, default=1, max_val=max_line_cols + 1)

                if final == 'D':   # CUB – Cursor Back
                    cursor = max(0, cursor - n)
                elif final == 'C': # CUF – Cursor Forward
                    cursor = min(len(buffer), cursor + n)
                elif final == 'K': # EL  – Erase in Line
                    if n == 0 or param_str == '':      # Clear to end
                        buffer = buffer[:cursor]
                    elif n == 1:                         # Clear to start
                        buffer[:cursor] = [' '] * cursor
                    elif n == 2:                         # Clear entire line
                        buffer = []
                        cursor = 0
                        insert_mode = False
                elif final == 'G': # CHA – Cursor Horizontal Absolute (1-indexed)
                    cursor = min(max_line_cols, max(0, n - 1))
                    # Pad buffer if cursor is beyond current length (bounded by max_line_cols)
                    if cursor > len(buffer):
                        buffer.extend([' '] * (cursor - len(buffer)))
                elif final == 'P': # DCH – Delete Characters
                    del buffer[cursor:cursor + min(n, len(buffer))]
                elif final == '@': # ICH – Insert Characters (bounded by max_line_cols)
                    ins_n = min(n, max(0, max_line_cols - len(buffer)))
                    if ins_n > 0:
                        buffer[cursor:cursor] = [' '] * ins_n
                elif final == 'h' and param_str == '4': # IRM – Insert Mode On
                    insert_mode = True
                elif final == 'l' and param_str == '4': # IRM – Insert Mode Off
                    insert_mode = False
                # All other CSI sequences are silently discarded
            elif token.startswith('\x1B'):
                continue
            elif len(token) == 1 and ord(token) < 32:
                continue
            else:
                for char in token:
                    if insert_mode:
                        if cursor > len(buffer):
                            pad_len = min(cursor - len(buffer), max(0, max_line_cols - len(buffer)))
                            if pad_len > 0:
                                buffer.extend([' '] * pad_len)
                            cursor = min(cursor, len(buffer))
                        if len(buffer) < max_line_cols:
                            buffer.insert(cursor, char)
                            cursor += 1
                        elif cursor < len(buffer):
                            buffer[cursor] = char
                            cursor += 1
                    elif cursor == len(buffer):
                        if len(buffer) < max_line_cols:
                            buffer.append(char)
                            cursor += 1
                    else:
                        buffer[cursor] = char
                        cursor += 1
        cleaned_lines.append("".join(buffer))
        
    return "\n".join(cleaned_lines).replace('\n\n', '\n').strip()


def _is_posix_sh_col1_redraw_line(line: str) -> bool:
    """Return True if every scroll match in line is a /bin/sh col-1 '$ ' prompt redraw."""
    matches = list(_CISCO_SCROLL_RE.finditer(line))
    if not matches:
        return False
    for m in matches:
        if not _SH_COL1_REDRAW_RE.fullmatch(m.group(0)):
            return False
        if m.end() >= len(line) or line[m.end()] not in (" ", "\t"):
            return False
        prefix_clean = _CSI_ESC_STRIP_RE.sub("", _OSC_STRIP_RE.sub("", line[: m.start()]))
        if not prefix_clean.rsplit("\r", 1)[-1].lstrip().startswith("$ "):
            return False
    return True


def clean_cisco_scrolling(text: str) -> str:
    """Resolve horizontal scrolling artifacts (backspaces, CR, ANSI) by merging overlapping segments."""
    if not text:
        return ""

    if not _CISCO_SCROLL_RE.search(text):
        return log_cleaner(text)

    if all(
        _is_posix_sh_col1_redraw_line(line)
        for line in text.split("\n")
        if _CISCO_SCROLL_RE.search(line)
    ):
        return log_cleaner(text)

    def _merge_overlapping(s1: str, s2: str) -> str:
        s2_clean = s2.lstrip(" $")
        max_overlap = min(len(s1), len(s2_clean))
        for i in range(max_overlap, 0, -1):
            if s1[-i:] == s2_clean[:i]:
                return s1 + s2_clean[i:]
        return s1 + s2_clean

    parts = _CISCO_SCROLL_RE.split(text)
    merged = ""
    for part in parts:
        if _CISCO_SCROLL_RE.match(part):
            continue
        cleaned = log_cleaner(part)
        if not merged:
            merged = cleaned
        else:
            merged_lines = merged.split("\n")
            cleaned_lines = cleaned.split("\n")
            merged_lines[-1] = _merge_overlapping(merged_lines[-1], cleaned_lines[0])
            merged_lines.extend(cleaned_lines[1:])
            merged = "\n".join(merged_lines)
    return merged
