import re

TRAILING_INCOMPLETE_ALT_RE = re.compile(rb"\x1b(?:\[(?:\?[0-9;]{0,64})?)?\Z")
ALT_SCREEN_CSI_RE = re.compile(rb"\x1b\[\?([0-9;]{1,64})([hl])|\x1bc")
VERTICAL_CURSOR_UP_RE = re.compile(r"\x1b\[[0-9;]{0,32}[AHf]|\x1bM")
TRAILING_SPACE_BEFORE_ANSI_RE = re.compile(
    r"[ \t](?:\x1b\[[0-9;?]{0,64}[ -/]*[@-~]|\x1b\([0-9A-Za-z]|\x1b\][^\x07\x1b]{0,256}(?:\x07|\x1b\\))*\Z"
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
_CISCO_SCROLL_RE = re.compile(r"(\x08{5,}\s*\$?|\$\r|\x1b\[\d+[GD]\s*\$?)")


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
    
    # Regex to capture: ANSI sequences, control characters (\r, \b, etc), and plain text chunks
    token_re = re.compile(r'(\x1B(?:[\x30-\x5A\x5C-\x7E]|\[[0-?]*[ -/ ]*[@-~])|\r|\b|\x7f|[\x00-\x1F]|[^\x1B\r\b\x7f\x00-\x1F]+)')
    
    for line in lines:
        buffer = []
        cursor = 0
        
        for token in token_re.findall(line):
            if token == '\r':
                cursor = 0
            elif token in ('\b', '\x7f'):
                if cursor > 0:
                    cursor -= 1
            elif token.startswith('\x1B[') and len(token) >= 3:
                # Parse CSI: \x1B[ <params> <final_char>
                final = token[-1]
                param_str = token[2:-1]
                n = int(param_str) if param_str.isdigit() else 1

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
                elif final == 'G': # CHA – Cursor Horizontal Absolute (1-indexed)
                    cursor = max(0, n - 1)
                    # Pad buffer if cursor is beyond current length
                    if cursor > len(buffer):
                        buffer.extend([' '] * (cursor - len(buffer)))
                elif final == 'P': # DCH – Delete Characters
                    del buffer[cursor:cursor + n]
                elif final == '@': # ICH – Insert Characters
                    buffer[cursor:cursor] = [' '] * n
                # All other CSI sequences are silently discarded
            elif token.startswith('\x1B'):
                continue
            elif len(token) == 1 and ord(token) < 32:
                continue
            else:
                for char in token:
                    if cursor == len(buffer):
                        buffer.append(char)
                    else:
                        buffer[cursor] = char
                    cursor += 1
        cleaned_lines.append("".join(buffer))
        
    return "\n".join(cleaned_lines).replace('\n\n', '\n').strip()


def clean_cisco_scrolling(text: str) -> str:
    """Resolve horizontal scrolling artifacts (backspaces, CR, ANSI) by merging overlapping segments."""
    if not text:
        return ""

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
