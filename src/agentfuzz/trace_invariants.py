"""Trace invariants: properties of a whole multi-call trace.

A trace invariant receives the full list of ``TraceEntry`` records for
a session (inputs, outputs, errors, and the state before and after
every call) and returns ``None`` when the property holds, a violation
string, or a list of violation strings. Any callable with that shape
works with ``run_session_fuzz``.

Two ship in the box, aimed at the cross-call failures single-call
fuzzing cannot see:

- ``read_only_calls_do_not_change_state``: a tool that declares itself
  read-only must leave observable state identical across its call. A
  "getter" that increments a counter, refreshes a cache timestamp, or
  worse, mutates the record it read, is lying about its contract, and
  agents plan around that contract.
- ``no_undeclared_cross_tool_flow``: data written through one tool
  must not surface in a *different* tool's output unless that flow is
  declared. This is the confused-deputy / cross-tool exfiltration
  shape: a private note stored through tool A should never come back
  out of tool B. Flows that are legitimate are declared as
  ``(writer, reader)`` pairs and are then exempt.
"""

from __future__ import annotations

import json
from typing import Any, Iterable, Optional, Union

from .session import TraceEntry

TraceInvariantResult = Union[None, str, list[str]]


def read_only_calls_do_not_change_state(
    read_only_tools: Iterable[str] | None = None,
) -> Any:
    """Read-only calls must leave observable state unchanged.

    Uses each entry's declared ``read_only`` flag, or, when
    ``read_only_tools`` is given, exactly that set of tool names.
    Calls that raised are skipped: their state handling is a separate
    finding, reported by the runner as ``tool_did_not_raise``.
    """
    declared = set(read_only_tools) if read_only_tools is not None else None

    def check(trace: list[TraceEntry]) -> TraceInvariantResult:
        problems: list[str] = []
        for entry in trace:
            is_read_only = (
                entry.tool in declared if declared is not None else entry.read_only
            )
            if not is_read_only or entry.error is not None:
                continue
            if entry.state_before != entry.state_after:
                problems.append(
                    f"call {entry.index}: read-only tool {entry.tool!r} "
                    f"changed observable state"
                )
        return problems or None

    check.__name__ = "read_only_calls_do_not_change_state"
    return check


def _string_leaves(value: Any) -> list[str]:
    """Every string appearing anywhere inside a JSON-shaped value."""
    if isinstance(value, str):
        return [value]
    if isinstance(value, dict):
        out: list[str] = []
        for v in value.values():
            out.extend(_string_leaves(v))
        return out
    if isinstance(value, (list, tuple)):
        out = []
        for v in value:
            out.extend(_string_leaves(v))
        return out
    return []


def _as_text(output: Any) -> str:
    if isinstance(output, str):
        return output
    try:
        return json.dumps(output, default=str)
    except (TypeError, ValueError):
        return str(output)


def no_undeclared_cross_tool_flow(
    declared_flows: Iterable[tuple[str, str]] = (),
    min_token_length: int = 8,
) -> Any:
    """Data supplied to one tool must not surface in another's output.

    For every call, the string values in its arguments are treated as
    data that entered through that tool. If any such string of at
    least ``min_token_length`` characters later appears verbatim in
    the output of a call to a *different* tool, and the
    ``(writer, reader)`` pair is not in ``declared_flows``, that is a
    violation. Short strings are ignored: they collide by chance and
    would drown the signal. Distinctive values (ids, note bodies,
    tokens, canaries) are what this check exists to follow.
    """
    declared = set(declared_flows)

    def check(trace: list[TraceEntry]) -> TraceInvariantResult:
        problems: list[str] = []
        # token -> (first writer tool, first call index)
        written: dict[str, tuple[str, int]] = {}
        for entry in trace:
            if entry.error is None and entry.output is not None:
                out_text = _as_text(entry.output)
                for token, (writer, at) in written.items():
                    if writer == entry.tool or (writer, entry.tool) in declared:
                        continue
                    if token in out_text:
                        problems.append(
                            f"call {entry.index}: data written via {writer!r} "
                            f"(call {at}) surfaced in output of {entry.tool!r} "
                            f"without a declared flow"
                        )
            for token in _string_leaves(entry.args):
                if len(token) >= min_token_length and token not in written:
                    written[token] = (entry.tool, entry.index)
        return problems or None

    check.__name__ = "no_undeclared_cross_tool_flow"
    return check
