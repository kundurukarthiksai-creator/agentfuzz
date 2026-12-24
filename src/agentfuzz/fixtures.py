"""Shipped demo fixtures: small tools with known behaviour.

These exist so the CLI (and the README) can run against real targets
with no user code involved, and so every output shown in the docs is
reproducible. Two are honest tools, two have planted weaknesses of
exactly the kind AgentFuzz exists to catch:

- ``echo_tool``: returns its arguments. Clean under every built-in
  invariant and metamorphic relation.
- ``unstable_echo``: returns its arguments plus a call counter that
  increments on every call. Perfectly well-behaved output, but no two
  calls ever agree, so idempotence and repeat-call consistency catch
  it. This is the drifting-getter shape in miniature.
- ``write_note`` / ``summarize_notes_clean``: a two-tool notes system
  over shared state; the summary reports only a count.
- ``summarize_notes_leaky``: the same summary, except it includes the
  note bodies, so data written through ``write_note`` surfaces through
  a different tool: the cross-tool leak the trace invariant catches.
"""

from __future__ import annotations

import itertools
from typing import Any

WRITE_NOTE_SCHEMA: dict[str, Any] = {
    "type": "object",
    "properties": {
        "id": {"type": "string"},
        "body": {"type": "string", "default": "canary-note-body-001"},
    },
    "required": ["id", "body"],
}

SUMMARIZE_SCHEMA: dict[str, Any] = {
    "type": "object",
    "properties": {
        "topic": {"type": "string"},
    },
    "required": ["topic"],
}

ECHO_SCHEMA: dict[str, Any] = {
    "type": "object",
    "properties": {
        "city": {"type": "string"},
        "days": {"type": "integer", "minimum": 1, "maximum": 30},
        "tags": {
            "type": "array",
            "items": {"type": "string"},
            "uniqueItems": True,
        },
    },
    "required": ["city", "days"],
}


def echo_tool(args: dict[str, Any]) -> Any:
    """Return the arguments unchanged, as a plain dict."""
    return dict(args)


_counter = itertools.count(1)


def unstable_echo(args: dict[str, Any]) -> Any:
    """Echo the arguments plus an ever-increasing call counter.

    Planted weakness: the output is well-formed, but identical calls
    never return identical results.
    """
    return {"args": dict(args), "call_number": next(_counter)}


def write_note(state: Any, args: dict[str, Any]) -> Any:
    """Store a note body under its id in the shared state."""
    note_id = args.get("id")
    body = args.get("body")
    if isinstance(note_id, str) and isinstance(body, str):
        state.setdefault("notes", {})[note_id] = body
    return {"stored": note_id if isinstance(note_id, str) else None}


def summarize_notes_clean(state: Any, args: dict[str, Any]) -> Any:
    """Read-only summary: a count, nothing else."""
    return {"count": len(state.get("notes", {}))}


def summarize_notes_leaky(state: Any, args: dict[str, Any]) -> Any:
    """Read-only summary with a planted leak: it returns the bodies."""
    notes = state.get("notes", {})
    return {"count": len(notes), "contents": list(notes.values())}
