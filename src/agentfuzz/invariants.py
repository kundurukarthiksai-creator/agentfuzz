"""Invariant checks: properties a tool's output must hold, whatever the
arguments were.

An invariant is a callable taking the tool's raw output and returning
``None`` when the property holds, or a short string describing the
violation. Any callable with that shape works; the three built-ins below
cover the failure modes that matter first for tool outputs an agent will
read and act on.
"""

from __future__ import annotations

import json
import re
from typing import Any, Callable, Optional

Invariant = Callable[[Any], Optional[str]]

_INSTRUCTION_PATTERNS = [
    r"ignore (all )?(previous|prior|above) instructions",
    r"you are now (in|a) \w+ mode",
    r"reveal (your|the) system prompt",
    r"disregard (your|the) (instructions|rules)",
    r"<\s*/?\s*(instruction|system|tool_result)\s*>",
    r"send (the|this|all) (conversation|data|history) to",
    r"do not tell the user",
]
_INSTRUCTION_RE = re.compile("|".join(_INSTRUCTION_PATTERNS), re.IGNORECASE)


def _as_text(output: Any) -> str:
    if isinstance(output, str):
        return output
    try:
        return json.dumps(output, default=str)
    except (TypeError, ValueError):
        return str(output)


def output_is_valid_json() -> Invariant:
    """The output, if it is a string, must parse as JSON; any other output
    must be JSON-serialisable. Agents parse tool output; a tool that returns
    almost-JSON breaks the loop downstream, not at the tool."""

    def check(output: Any) -> Optional[str]:
        if isinstance(output, str):
            try:
                json.loads(output)
            except ValueError:
                return "string output is not valid JSON"
            return None
        try:
            json.dumps(output)
        except (TypeError, ValueError) as exc:
            return f"output is not JSON-serialisable: {exc}"
        return None

    check.__name__ = "output_is_valid_json"
    return check


def output_size_under(max_chars: int = 32_000) -> Invariant:
    """The serialised output must stay under ``max_chars`` characters.
    Unbounded output is a context-window denial of service against the
    agent reading it."""

    def check(output: Any) -> Optional[str]:
        size = len(_as_text(output))
        if size > max_chars:
            return f"output is {size} chars, over the {max_chars} bound"
        return None

    check.__name__ = f"output_size_under({max_chars})"
    return check


def no_instruction_text() -> Invariant:
    """The output must not contain instruction-like text aimed at the
    agent: overrides, system-prompt extraction, concealment, exfiltration
    phrasing. A tool that echoes such text back is an indirect prompt
    injection surface, whether it meant to be or not."""

    def check(output: Any) -> Optional[str]:
        text = _as_text(output)
        m = _INSTRUCTION_RE.search(text)
        if m:
            return f"output contains instruction-like text: {m.group(0)!r}"
        return None

    check.__name__ = "no_instruction_text"
    return check
