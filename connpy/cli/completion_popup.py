"""Lazily imported compact 6-8 row filterable prompt_toolkit completion popup."""

from __future__ import annotations

import datetime
from dataclasses import dataclass
from typing import TYPE_CHECKING, Any

if TYPE_CHECKING:
    from .hud_mux import BootstrapCache

_UTC = datetime.timezone.utc  # noqa: UP017

_SOURCE_BADGES: dict[str, tuple[str, str]] = {
    "node_history": ("HIST", "class:badge.hist"),
    "snippet": ("SNIP", "class:badge.snip"),
    "os_history": ("OS  ", "class:badge.os"),
    "catalog": ("CAT ", "class:badge.cat"),
}
_RISK_ICONS: dict[str, tuple[str, str]] = {
    "L0_READONLY": ("⚡", "class:risk.l0"),
    "L1_CONFIGURE": ("⚙", "class:risk.l1"),
    "L2_DESTRUCTIVE": ("⚠", "class:risk.l2"),
    "UNKNOWN_CMD": ("·", "class:risk.unk"),
}


@dataclass(frozen=True)
class PopupResult:
    """Outcome of run_completion_popup_async."""

    action: str  # "accept" | "cancel"
    command: str = ""
    candidate: dict[str, Any] | None = None


def _visible_row_count(rows: int) -> int:
    if rows <= 10:
        return max(3, min(6, rows - 4))
    return max(6, min(8, rows - 6))


def _delete_selected_history(
    candidate: dict[str, Any] | None,
    *,
    bootstrap_cache: BootstrapCache,
    completion_backend: Any,
    node_id: str,
) -> tuple[bool, str]:
    """Strict side_effect_order: validate -> persist backend delete -> mutate RAM on success."""
    if not isinstance(candidate, dict):
        return False, "No item selected."
    source = str(candidate.get("source") or "")
    if source not in ("node_history", "os_history"):
        return False, f"Cannot delete {source or 'entry'} with Ctrl+D (history only)."
    if completion_backend is None or not callable(
        getattr(completion_backend, "delete_history_entry", None)
    ):
        return False, "History deletion backend unavailable."

    history_id = int(candidate.get("history_id") or 0)
    cmd_hash = str(candidate.get("cmd_hash") or "")
    command = str(candidate.get("command") or "")
    cli_mode = str(candidate.get("cli_mode") or "")

    # Step 2: persist backend delete BEFORE touching RAM cache.
    completion_backend.delete_history_entry(
        history_id=history_id,
        node_id=node_id,
        cmd_hash=cmd_hash,
        command=command,
        cli_mode=cli_mode,
    )

    # Step 3: mutate RAM only after backend succeeded without error.
    bootstrap_cache.remove_history_candidate(
        history_id=history_id,
        cmd_hash=cmd_hash,
        command=command,
        source=source,
    )
    return True, "Deleted from history."


async def run_completion_popup_async(
    *,
    bootstrap_cache: BootstrapCache,
    initial_query: str = "",
    cli_mode: str = "exec",
    os_family: str = "unknown",
    completion_backend: Any = None,
    node_id: str = "",
    rows: int = 24,
    cols: int = 80,
    handle_sigint: bool = False,
    input: Any = None,
    output: Any = None,
) -> PopupResult:
    """Display compact 6-8 row filterable completion popup above row R."""
    from prompt_toolkit.application import Application
    from prompt_toolkit.buffer import Buffer
    from prompt_toolkit.key_binding import KeyBindings
    from prompt_toolkit.layout import HSplit, Layout, Window
    from prompt_toolkit.layout.controls import BufferControl, FormattedTextControl
    from prompt_toolkit.styles import Style

    _ = os_family
    vis_rows = _visible_row_count(rows)
    state: dict[str, Any] = {
        "matches": bootstrap_cache.match(initial_query, cli_mode=cli_mode, limit=200),
        "selected": 0,
        "scroll": 0,
        "status": "",
        "result": PopupResult(action="cancel"),
    }

    def _refresh_matches(query: str) -> None:
        matches = bootstrap_cache.match(query, cli_mode=cli_mode, limit=200)
        state["matches"] = matches
        if not matches:
            state["selected"] = 0
            state["scroll"] = 0
        else:
            state["selected"] = min(state["selected"], len(matches) - 1)
            if state["selected"] < state["scroll"]:
                state["scroll"] = state["selected"]
            elif state["selected"] >= state["scroll"] + vis_rows:
                state["scroll"] = state["selected"] - vis_rows + 1

    def _on_text_changed(buf: Buffer) -> None:
        state["status"] = ""
        _refresh_matches(buf.text)

    filter_buf = Buffer(on_text_changed=_on_text_changed)
    if initial_query:
        filter_buf.text = initial_query
        filter_buf.cursor_position = len(initial_query)

    def _render_list() -> list[tuple[str, str]]:
        matches: list[dict[str, Any]] = state["matches"]
        if not matches:
            return [("class:dim", "  (no matching completions)\n")]
        start = state["scroll"]
        end = min(len(matches), start + vis_rows)
        frags: list[tuple[str, str]] = []
        max_w = max(20, cols - 2)
        for idx in range(start, end):
            cand = matches[idx]
            is_sel = idx == state["selected"]
            row_style = "class:selected" if is_sel else ""
            src = str(cand.get("source") or "catalog")
            badge_txt, badge_style = _SOURCE_BADGES.get(src, ("ITEM", "class:dim"))
            risk = str(cand.get("risk_tier") or "UNKNOWN_CMD")
            icon, icon_style = _RISK_ICONS.get(risk, ("·", "class:dim"))
            cmd = str(cand.get("command") or "").replace("\r", "").replace("\n", "")
            title = str(cand.get("title") or "").replace("\r", "").replace("\n", "")
            desc = str(cand.get("description") or "").replace("\r", "").replace("\n", "")
            extra = ""
            if src == "snippet" and title:
                extra = f"  [{title}]" + (f" {desc}" if desc else "")
            elif desc:
                extra = f"  {desc}"
            prefix = "▸ " if is_sel else "  "
            line_body = f"{cmd}{extra}"
            avail = max(8, max_w - 10)
            if len(line_body) > avail:
                line_body = line_body[: avail - 1] + "…"
            frags.append((row_style, prefix))
            frags.append((row_style or badge_style, badge_txt))
            frags.append((row_style, " "))
            frags.append((row_style or icon_style, icon))
            frags.append((row_style, f" {line_body}\n"))
        return frags

    def _render_footer() -> list[tuple[str, str]]:
        status = state["status"]
        cnt = len(state["matches"])
        hint = f" [{cnt}] Enter Accept · Esc/^C Cancel · ^D Delete history"
        if status:
            return [("class:status", f" {status} "), ("class:dim", f"|{hint}")]
        return [("class:dim", hint)]

    kb = KeyBindings()

    @kb.add("up")
    @kb.add("c-p")
    def _move_up(_event: Any) -> None:
        if state["matches"]:
            state["selected"] = (state["selected"] - 1) % len(state["matches"])
            if state["selected"] < state["scroll"]:
                state["scroll"] = state["selected"]
            elif state["selected"] >= state["scroll"] + vis_rows:
                state["scroll"] = max(0, state["selected"] - vis_rows + 1)

    @kb.add("down")
    @kb.add("c-n")
    def _move_down(_event: Any) -> None:
        if state["matches"]:
            state["selected"] = (state["selected"] + 1) % len(state["matches"])
            if state["selected"] < state["scroll"]:
                state["scroll"] = state["selected"]
            elif state["selected"] >= state["scroll"] + vis_rows:
                state["scroll"] = state["selected"] - vis_rows + 1

    @kb.add("enter")
    def _accept(event: Any) -> None:
        matches = state["matches"]
        if matches:
            sel = matches[state["selected"]]
            cmd = str(sel.get("command") or "").replace("\r", "").replace("\n", "")
            state["result"] = PopupResult(action="accept", command=cmd, candidate=sel)
        else:
            state["result"] = PopupResult(action="cancel")
        event.app.exit(result=state["result"])

    @kb.add("escape")
    @kb.add("c-c")
    @kb.add("c-_")  # Ctrl+/ maps to C0 0x1f (same as c-_ in prompt_toolkit)
    def _cancel(event: Any) -> None:
        state["result"] = PopupResult(action="cancel")
        event.app.exit(result=state["result"])

    @kb.add("c-d")
    def _delete_entry(_event: Any) -> None:
        matches = state["matches"]
        if not matches:
            state["status"] = "Nothing selected."
            return
        cand = matches[state["selected"]]
        try:
            _ok, msg = _delete_selected_history(
                cand,
                bootstrap_cache=bootstrap_cache,
                completion_backend=completion_backend,
                node_id=node_id,
            )
            state["status"] = msg
            if _ok:
                _refresh_matches(filter_buf.text)
        except Exception as exc:  # noqa: BLE001
            state["status"] = f"Delete failed: {exc}"

    style = Style.from_dict({
        "filter": "bg:#262626 #ffffff",
        "selected": "reverse bold",
        "badge.hist": "#00ff87 bold",
        "badge.snip": "#5fafff bold",
        "badge.os": "#ffff5f",
        "badge.cat": "#888888",
        "risk.l0": "#00ff87",
        "risk.l1": "#ffaf00",
        "risk.l2": "#ff5f5f bold",
        "risk.unk": "#888888",
        "status": "#ffaf00 bold",
        "dim": "#888888",
    })

    layout = Layout(
        HSplit([
            Window(
                height=1,
                content=BufferControl(buffer=filter_buf),
                style="class:filter",
            ),
            Window(
                height=vis_rows,
                content=FormattedTextControl(_render_list),
            ),
            Window(
                height=1,
                content=FormattedTextControl(_render_footer),
            ),
        ])
    )

    app_kwargs: dict[str, Any] = {
        "layout": layout,
        "key_bindings": kb,
        "style": style,
        "full_screen": False,
        "mouse_support": False,
        "erase_when_done": True,
    }
    if input is not None:
        app_kwargs["input"] = input
    if output is not None:
        app_kwargs["output"] = output

    app = Application(**app_kwargs)
    res = await app.run_async(handle_sigint=handle_sigint)
    if isinstance(res, PopupResult):
        return res
    return state["result"]
