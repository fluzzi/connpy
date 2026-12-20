import contextlib
import json
import re
import sys
import threading

_local = threading.local()
_redirect_lock = threading.Lock()
_stdout_write_lock = threading.Lock()
_global_stderr_redirect_count: int = 0
_redirect_epoch: int = 0


class ThreadLocalStream:
    def __init__(self, original, *, is_stdout: bool = False):
        self._original = original
        self._is_stdout = is_stdout

    @property
    def buffer(self):
        return self._original.buffer

    def fileno(self):
        return self._original.fileno()

    @property
    def encoding(self):
        return getattr(self._original, "encoding", "utf-8")

    def _get_stream(self):
        s = getattr(_local, "stream", None)
        if s is not None and s is not self:
            return s
        if self._is_stdout and _global_stderr_redirect_count > 0:
            return get_original_stderr()
        return self._original

    def write(self, data):
        stream = self._get_stream()
        if stream:
            import time

            retries = 0
            while True:
                try:
                    stream.write(data)
                    break
                except BlockingIOError:
                    if retries > 50:
                        raise
                    time.sleep(0.01)
                    retries += 1

    def writelines(self, lines):
        for line in lines:
            self.write(line)

    def flush(self):
        stream = self._get_stream()
        if stream:
            stream.flush()

    def isatty(self):
        stream = self._get_stream()
        return stream.isatty() if stream else False

    def __getattr__(self, name):
        # Avoid recursion during initialization or if _original is not yet set
        if name in ("_original", "_get_stream", "_is_stdout"):
            raise AttributeError(name)
        stream = self._get_stream()
        if stream:
            return getattr(stream, name)
        raise AttributeError(f"'NoneType' object has no attribute '{name}'")


# Patch stdout/stderr only once at module level
if not isinstance(sys.stdout, ThreadLocalStream):
    sys.stdout = ThreadLocalStream(sys.stdout, is_stdout=True)
if not isinstance(sys.stderr, ThreadLocalStream):
    sys.stderr = ThreadLocalStream(sys.stderr, is_stdout=False)


def _get_local():
    if not hasattr(_local, "console"):
        _local.console = None
    if not hasattr(_local, "err_console"):
        _local.err_console = None
    if not hasattr(_local, "theme") or _local.theme is None:
        from rich.theme import Theme

        _local.theme = Theme(_global_active_styles)
    return _local


def set_thread_stream(stream):
    if stream is None:
        if hasattr(_local, "stream"):
            del _local.stream
    else:
        _local.stream = stream


def get_original_stdout():
    if isinstance(sys.stdout, ThreadLocalStream):
        return sys.stdout._original
    return sys.stdout


def get_original_stderr():
    if isinstance(sys.stderr, ThreadLocalStream):
        return sys.stderr._original
    return sys.stderr


@contextlib.contextmanager
def redirect_stdout_to_stderr():
    """Reentrant thread-safe redirection of text stdout/Rich output to original stderr."""
    global _global_stderr_redirect_count, _redirect_epoch
    with _redirect_lock:
        _global_stderr_redirect_count += 1
        _redirect_epoch += 1
    try:
        yield
    finally:
        with _redirect_lock:
            _global_stderr_redirect_count = max(0, _global_stderr_redirect_count - 1)
            _redirect_epoch += 1


def write_json_stdout(payload) -> None:
    """Serialize payload as single-line UTF-8 JSON directly to the original stdout."""
    text_utf8 = json.dumps(payload, ensure_ascii=False) + "\n"
    with _stdout_write_lock:
        orig_out = get_original_stdout()
        orig_out.flush()
        buf = getattr(orig_out, "buffer", None)
        if buf is not None:
            buf.write(text_utf8.encode("utf-8"))
            buf.flush()
        else:
            try:
                orig_out.write(text_utf8)
            except UnicodeEncodeError:
                orig_out.write(json.dumps(payload, ensure_ascii=True) + "\n")
            orig_out.flush()

# Centralized design system
STYLES = {
    "info": "#00ffff",        # Cyan
    "warning": "#ffff00",     # Yellow
    "error": "#ff0000",       # Red
    "success": "#00ff00",     # Green
    "debug": "#888888",
    "header": "bold #00ffff",
    "key": "bold #00ffff",
    "border": "#00ffff",
    "pass": "bold #00ff00",
    "fail": "bold #ff0000",
    "engineer": "#5fafff",    # Sky Blue (lighter than pure blue)
    "architect": "#9370db",   # Medium Purple
    "ai_status": "bold #00ff00",
    "user_prompt": "bold #00afd7", # Deep Sky Blue / Soft Cyan
    "unavailable": "#d78700",
    "contrast": "#bbbbbb",
    "hud_bg": "#262626",
    "hud_fg": "#e4e4e4",
}

LIGHT_THEME = {
    "info": "#00008b",        # Navy Blue
    "warning": "#d78700",     # Orange
    "error": "#cd0000",       # Dark Red
    "success": "#006400",     # Dark Green
    "debug": "#777777",
    "header": "bold #00008b",
    "key": "bold #00008b",
    "border": "#00008b",
    "pass": "bold #006400",
    "fail": "bold #cd0000",
    "engineer": "#00008b",
    "architect": "#8b008b",   # Dark Magenta
    "ai_status": "bold #006400",
    "user_prompt": "bold #00008b",
    "unavailable": "#666666",
    "contrast": "#777777",
    "hud_bg": "#e4e4e4",
    "hud_fg": "#1c1c1c",
}

LUMINANCE_SAMPLE_KEYS = (
    "info",
    "user_prompt",
    "engineer",
    "architect",
    "header",
    "success",
)

_STYLE_MODIFIERS = frozenset({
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

_NAMED_COLOR_RGB = {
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
_ANSI_16_RGB = (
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
_CUBE_LEVELS = (0, 95, 135, 175, 215, 255)


def _xterm256_to_rgb(idx: int) -> tuple[int, int, int]:
    if idx < 16:
        return _ANSI_16_RGB[idx]
    if idx < 232:
        n = idx - 16
        r = _CUBE_LEVELS[n // 36]
        g = _CUBE_LEVELS[(n // 6) % 6]
        b = _CUBE_LEVELS[n % 6]
        return (r, g, b)
    v = 8 + 10 * (idx - 232)
    return (v, v, v)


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


def compute_theme_styles(user_styles=None) -> dict[str, str]:
    """Compute complete theme style dict with luminance-based HUD surface auto-derivation."""
    if (
        user_styles is None
        or user_styles == ""
        or user_styles == {}
        or (isinstance(user_styles, str) and user_styles.strip().lower() == "dark")
    ):
        return STYLES.copy()
    if isinstance(user_styles, str) and user_styles.strip().lower() == "light":
        return LIGHT_THEME.copy()
    if not isinstance(user_styles, dict):
        return STYLES.copy()

    # Seed without premature hud_bg/hud_fg defaults so omitted hud_bg triggers derivation.
    active = {k: v for k, v in STYLES.items() if k not in ("hud_bg", "hud_fg")}
    for key, value in user_styles.items():
        if key in STYLES and isinstance(value, str) and value.strip():
            active[key] = value.strip()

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
        bg_rgb = _parse_style_rgb(active["hud_bg"], mode="bg")
        active["hud_fg"] = (
            "#1c1c1c"
            if (bg_rgb is not None and _relative_luminance(bg_rgb) >= 0.50)
            else "#e4e4e4"
        )
    return active


def get_active_styles(config=None) -> dict[str, str]:
    """Resolve active theme styles from config['theme'] or _global_active_styles."""
    cfg_dict = config if isinstance(config, dict) else getattr(config, "config", None)
    if isinstance(cfg_dict, dict):
        raw_theme = cfg_dict.get("theme")
        if (isinstance(raw_theme, dict) and bool(raw_theme)) or (
            isinstance(raw_theme, str) and raw_theme.strip().lower() in ("light", "dark")
        ):
            return compute_theme_styles(raw_theme)
    if "hud_bg" in _global_active_styles and "hud_fg" in _global_active_styles:
        return _global_active_styles.copy()
    return compute_theme_styles(_global_active_styles)


_global_active_styles = STYLES.copy()

def _get_console():
    local = _get_local()

    # Self-healing patch: if sys.stdout was replaced (e.g. by pytest), re-wrap it.
    if not isinstance(sys.stdout, ThreadLocalStream):
        sys.stdout = ThreadLocalStream(sys.stdout, is_stdout=True)

    current_out = sys.stdout
    cur_epoch = _redirect_epoch

    # Detect if we need to recreate the console (stream changed, redirect epoch changed, or closed)
    needs_recreate = (
        local.console is None
        or getattr(local, "_last_stdout", None) is not current_out
        or getattr(local, "_redirect_epoch", -1) != cur_epoch
    )

    # Extra check for closed files in test environments
    if not needs_recreate and local.console is not None:
        try:
            if hasattr(local.console.file, "closed") and local.console.file.closed:
                needs_recreate = True
        except Exception:
            pass

    if needs_recreate:
        from rich.console import Console
        from rich.theme import Theme

        if local.theme is None:
            local.theme = Theme(STYLES)
        local.console = Console(theme=local.theme, file=current_out)
        local._last_stdout = current_out
        local._redirect_epoch = cur_epoch

    return local.console


def _get_err_console():
    local = _get_local()

    # Self-healing patch for stderr
    if not isinstance(sys.stderr, ThreadLocalStream):
        sys.stderr = ThreadLocalStream(sys.stderr, is_stdout=False)

    current_err = sys.stderr
    cur_epoch = _redirect_epoch

    needs_recreate = (
        local.err_console is None
        or getattr(local, "_last_stderr", None) is not current_err
        or getattr(local, "_err_redirect_epoch", -1) != cur_epoch
    )

    if not needs_recreate and local.err_console is not None:
        try:
            if hasattr(local.err_console.file, "closed") and local.err_console.file.closed:
                needs_recreate = True
        except Exception:
            pass

    if needs_recreate:
        from rich.console import Console
        from rich.theme import Theme

        if local.theme is None:
            local.theme = Theme(STYLES)
        local.err_console = Console(stderr=True, theme=local.theme, file=current_err)
        local._last_stderr = current_err
        local._err_redirect_epoch = cur_epoch

    return local.err_console


def set_thread_console(console):
    _get_local().console = console


def set_thread_err_console(console):
    _get_local().err_console = console


def clear_thread_state():
    """Removes all thread-local printer state. Useful for gRPC thread reuse."""
    for attr in [
        "stream",
        "console",
        "err_console",
        "theme",
        "_last_stdout",
        "_last_stderr",
        "_redirect_epoch",
        "_err_redirect_epoch",
    ]:
        if hasattr(_local, attr):
            delattr(_local, attr)

@property
def console():
    return _get_console()

@property
def err_console():
    return _get_err_console()

@property
def connpy_theme():
    local = _get_local()
    if local.theme is None:
        from rich.theme import Theme
        local.theme = Theme(_global_active_styles)
    return local.theme

def apply_theme(user_styles=None):
    """
    Updates the global console themes with user-defined styles.
    Supports dicts, 'dark', 'light', None, or invalid values safely.
    """
    global _global_active_styles
    local = _get_local()
    from rich.theme import Theme

    active_styles = compute_theme_styles(user_styles)
    _global_active_styles = active_styles
    local.theme = Theme(active_styles)
    if local.console:
        local.console.push_theme(local.theme)
    if local.err_console:
        local.err_console.push_theme(local.theme)
    return active_styles


def _format_multiline(tag, message, style=None):
    message = str(message)
    lines = message.splitlines()
    if not lines:
        if style:
            return f"[{style}]\\[{tag}][/{style}]"
        return f"\\[{tag}]"
    
    # Apply style to the tag if provided
    styled_tag = f"[{style}]\\[{tag}][/{style}]" if style else f"\\[{tag}]"
    if style:
        # Include brackets in the styling
        styled_tag = f"[{style}]\\[{tag}][/{style}]"
    formatted = [f"{styled_tag} {lines[0]}"]
    
    # Indent subsequent lines
    indent = " " * (len(tag) + 3)
    for line in lines[1:]:
        formatted.append(f"{indent}{line}")
    return "\n".join(formatted)

def info(message):
    _get_console().print(_format_multiline("i", message, style="info"))

def success(message):
    _get_console().print(_format_multiline("✓", message, style="success"))

def start(message):
    _get_console().print(_format_multiline("+", message, style="success"))

def warning(message):
    _get_console().print(_format_multiline("!", message, style="warning"))

def error(message):
    _get_err_console().print(_format_multiline("✗", message, style="error"))

def debug(message):
    _get_console().print(_format_multiline("d", message, style="debug"))

def custom(tag, message):
    _get_console().print(_format_multiline(tag, message, style="header"))

def table(title, columns, rows, header_style="header", box=None):
    from rich.table import Table
    t = Table(title=title, header_style=header_style, box=box)
    for col in columns:
        t.add_column(col)
    for row in rows:
        t.add_row(*[str(item) for item in row])
    _get_console().print(t)

def data(title, content, language="yaml"):
    """Display structured data with syntax highlighting inside a panel."""
    from rich.syntax import Syntax
    from rich.panel import Panel
    syntax = Syntax(content, language, theme="ansi_dark", word_wrap=True, background_color="default")
    panel = Panel(syntax, title=f"[header]{title}[/header]", border_style="border", expand=False)
    _get_console().print(panel)

def node_panel(unique, output, status, title_prefix=""):
    """Display node execution result in a styled panel."""
    from rich.panel import Panel
    from rich.text import Text
    from rich.console import Group
    import os
    
    try:
        cols, _ = os.get_terminal_size()
    except OSError:
        cols = 80

    if status == 0:
        status_str = "[pass]✓ PASS[/pass]"
        border = "pass"
    else:
        status_str = f"[fail]✗ FAIL({status})[/fail]"
        border = "fail"
        
    title_line = f"{title_prefix}[bold]{unique}[/bold] — {status_str}"
    stripped = output.strip() if output else ""
    code_block = Text(stripped + "\n") if stripped else Text()
    
    _get_console().print(Panel(Group(Text(), code_block), title=title_line, width=cols, border_style=border))

def test_panel(unique, output, status, result):
    """Display test execution result in a styled panel."""
    from rich.panel import Panel
    from rich.text import Text
    from rich.console import Group
    import os
    
    try:
        cols, _ = os.get_terminal_size()
    except OSError:
        cols = 80

    is_pass = (status == 0 and result and all(result.values()))
    
    if is_pass:
        status_str = "[pass]✓ PASS[/pass]"
        border = "pass"
    else:
        status_str = f"[fail]✗ FAIL[/fail]"
        border = "fail"
        
    title_line = f"[bold]{unique}[/bold] — {status_str}"
    
    stripped = output.strip() if output else ""
    code_block = Text(stripped + "\n") if stripped else Text()
    
    test_results = Text()
    test_results.append("\nTEST RESULTS:\n", style="header")
    if result:
        max_key_len = max(len(k) for k in result.keys())
        for k, v in result.items():
            mark = "✓" if v else "✗"
            style = "success" if v else "error"
            test_results.append(f"  {k.ljust(max_key_len)}  {mark}\n", style=style)
    else:
        test_results.append("  No results (execution failed)\n", style="error")
            
    _get_console().print(Panel(Group(Text(), code_block, test_results), title=title_line, width=cols, border_style=border))

def test_summary(results):
    """Print an aggregate summary of multiple test results in a single panel."""
    from rich.panel import Panel
    from rich.text import Text
    from rich.console import Group
    import os
    
    try:
        cols, _ = os.get_terminal_size()
    except OSError:
        cols = 80

    summary_content = Text()
    total_passed = 0
    total_failed = 0
    total_partial = 0

    if not results:
        summary_content.append("  No test results found.\n", style="error")
    else:
        for node, test_result in results.items():
            summary_content.append(f"• ", style="border")
            summary_content.append(f"{node.ljust(40)}", style="bold")
            
            if test_result:
                passed_count = sum(1 for v in test_result.values() if v)
                total_count = len(test_result)
                
                if passed_count == total_count:
                    total_passed += 1
                    node_style = "success"
                    mark = "✓ PASS"
                elif passed_count > 0:
                    total_partial += 1
                    node_style = "warning"
                    mark = f"⚠ PARTIAL ({passed_count}/{total_count})"
                else:
                    total_failed += 1
                    node_style = "error"
                    mark = "✗ FAIL"
                
                summary_content.append(f" {mark}\n", style=node_style)
                for k, v in test_result.items():
                    res_mark = "✓" if v else "✗"
                    res_style = "success" if v else "error"
                    summary_content.append(f"    {k.ljust(38)} {res_mark}\n", style=res_style)
            else:
                total_failed += 1
                summary_content.append(" ✗ FAIL\n", style="error")
                summary_content.append("    No results (execution failed)\n", style="error")

    status_parts = []
    if total_passed: status_parts.append(f"[pass]{total_passed} PASSED[/pass]")
    if total_partial: status_parts.append(f"[warning]{total_partial} PARTIAL[/warning]")
    if total_failed: status_parts.append(f"[fail]{total_failed} FAILED[/fail]")
    
    status_str = " | ".join(status_parts) if status_parts else "[error]NO RESULTS[/error]"
    title_line = f"AGGREGATE TEST SUMMARY — {status_str}"
    
    _get_console().print(Panel(Group(Text(), summary_content), title=title_line, width=cols, border_style="border"))

def run_summary(results):
    """Print an aggregate summary of multiple execution results in a single panel."""
    from rich.panel import Panel
    from rich.text import Text
    from rich.console import Group
    import os
    
    try:
        cols, _ = os.get_terminal_size()
    except OSError:
        cols = 80

    summary_content = Text()
    total_ok = 0
    total_err = 0

    if not results:
        summary_content.append("  No execution results found.\n", style="error")
    else:
        for node, data in results.items():
            summary_content.append(f"• ", style="border")
            summary_content.append(f"{node.ljust(40)}", style="bold")
            
            # Check if we have a status dict or just output (for backward compatibility)
            status = data.get("status", 0) if isinstance(data, dict) else 0
            
            if status == 0:
                total_ok += 1
                summary_content.append(f" ✓ DONE\n", style="success")
            else:
                total_err += 1
                summary_content.append(f" ✗ FAIL({status})\n", style="error")

    status_parts = []
    if total_ok: status_parts.append(f"[success]{total_ok} DONE[/success]")
    if total_err: status_parts.append(f"[error]{total_err} FAILED[/error]")
    
    status_str = " | ".join(status_parts) if status_parts else "[error]NO RESULTS[/error]"
    title_line = f"AGGREGATE EXECUTION SUMMARY — {status_str}"
    
    _get_console().print(Panel(Group(Text(), summary_content), title=title_line, width=cols, border_style="border"))

def header(text):
    """Print a section header."""
    from rich.rule import Rule
    _get_console().print(Rule(text, style="header"))

def kv(key, value):
    """Print an inline key-value pair."""
    _get_console().print(f"[key]{key}[/key]: {value}")

def confirm_action(item, action):
    """Print a confirmation pre-action message."""
    _get_console().print(f"\\[i] [bold]{action}[/bold]: {item}", style="info")

# Compatibility proxies
class _ConsoleProxy:
    def __getattr__(self, name):
        return getattr(_get_console(), name)
    def __call__(self, *args, **kwargs):
        return _get_console()(*args, **kwargs)
    def __enter__(self):
        return _get_console().__enter__()
    def __exit__(self, exc_type, exc_val, exc_tb):
        return _get_console().__exit__(exc_type, exc_val, exc_tb)

class _ErrConsoleProxy:
    def __getattr__(self, name):
        return getattr(_get_err_console(), name)
    def __call__(self, *args, **kwargs):
        return _get_err_console()(*args, **kwargs)
    def __enter__(self):
        return _get_err_console().__enter__()
    def __exit__(self, exc_type, exc_val, exc_tb):
        return _get_err_console().__exit__(exc_type, exc_val, exc_tb)

console = _ConsoleProxy()
err_console = _ErrConsoleProxy()

# theme also needs to be lazy
class _ThemeProxy:
    def __getattr__(self, name):
        local = _get_local()
        if local.theme is None:
            from rich.theme import Theme
            local.theme = Theme(_global_active_styles)
        return getattr(local.theme, name)

connpy_theme = _ThemeProxy()

class BlockMarkdownRenderer:
    """
    Block-buffered streaming markdown renderer.
    Accumulates text until block boundaries are detected,
    then renders complete blocks using Rich's Markdown.
    """
    def __init__(self, console=None):
        from rich.console import Console as RichConsole
        from .printer import connpy_theme, get_original_stdout
        self._console = console or RichConsole(
            theme=connpy_theme, file=get_original_stdout()
        )
        self._line_buf = ""        # chars waiting for \n
        self._block_lines = []     # complete lines for current block
        self._in_code_block = False

    def feed(self, text):
        self._line_buf += text
        while '\n' in self._line_buf:
            idx = self._line_buf.index('\n')
            line = self._line_buf[:idx + 1]
            self._line_buf = self._line_buf[idx + 1:]
            self._process_line(line)

    def flush(self):
        if self._line_buf:
            self._block_lines.append(self._line_buf)
            self._line_buf = ""
        self._flush_block()

    def _process_line(self, line):
        stripped = line.strip()
        
        if stripped.startswith('```'):
            if not self._in_code_block:
                # Flush accumulated text before code block
                self._flush_block()
                self._in_code_block = True
                self._block_lines.append(line)
            else:
                # Include closing fence and flush code block
                self._block_lines.append(line)
                self._in_code_block = False
                self._flush_block()
            return

        if self._in_code_block:
            self._block_lines.append(line)
            return

        # Blank line = paragraph break
        if stripped == '':
            self._block_lines.append(line)
            self._flush_block()
            return

        self._block_lines.append(line)

    def _flush_block(self):
        if not self._block_lines:
            return
        block_text = ''.join(self._block_lines).strip()
        self._block_lines = []
        if not block_text:
            return
        from rich.markdown import Markdown
        self._console.print(Markdown(block_text, code_theme="ansi_dark"))

# Alias for backward compatibility
IncrementalMarkdownParser = BlockMarkdownRenderer
