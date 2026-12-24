"""Metamorphic oracles: relations between calls, not within one call.

A plain invariant sees one output. An oracle sees one ``(args, output)``
pair. A metamorphic relation sees *several* calls and states a property
of how their outputs must relate, without needing to know what the
correct output is. That is the right shape for tools whose exact output
is hard to predict but whose behaviour has structure:

- **idempotence**: calling a read-only (or otherwise idempotent) tool
  twice with identical arguments must produce identical results. A
  "getter" that returns a fresh timestamp, a drifting counter, or a
  randomised sample fails this, and agents that cache or retry tool
  calls will observe the drift.
- **repeat-call consistency**: for a pure tool, the answer to the same
  question must not change because unrelated calls happened in
  between. ``f(x)``, then some other calls, then ``f(x)`` again: the
  two answers must agree.
- **set-argument order insensitivity**: where the schema marks an
  array argument as a set (``uniqueItems: true``), permuting that
  array must not change the result. A tool that secretly treats the
  first element as primary is not implementing the set it declared.

Relations are opt-in: a stateful writer is *supposed* to fail
idempotence, so nothing here runs unless it is passed to a runner as
``metamorphic=...``. Each relation is a callable with the shape
``relation(call, args, probes) -> Optional[str]``, where ``call`` runs
the tool once (raising propagates out of the tool, and the relation
turns a raise into a violation), ``args`` is the argument set under
test, and ``probes`` are other argument sets the relation may
interleave. Both runners supply these: ``run_fuzz`` for a single tool,
``run_session_fuzz`` for session tools, where each probe phase runs in
its own session so state effects are exactly what is being measured.
"""

from __future__ import annotations

import copy
import json
from typing import Any, Callable, Optional

CallFn = Callable[[dict[str, Any]], Any]
MetamorphicRelation = Callable[
    [CallFn, dict[str, Any], list[dict[str, Any]]], Optional[str]
]


def _outputs_equal(a: Any, b: Any) -> bool:
    """Deep, JSON-tolerant equality for tool outputs."""
    if a is b:
        return True
    try:
        if bool(a == b):
            return True
    except Exception:
        pass
    try:
        return json.dumps(a, sort_keys=True, default=str) == json.dumps(
            b, sort_keys=True, default=str
        )
    except (TypeError, ValueError):
        return str(a) == str(b)


def _call_or_problem(
    relation: str, call: CallFn, args: dict[str, Any]
) -> tuple[Any, Optional[str]]:
    try:
        return call(copy.deepcopy(args)), None
    except Exception as exc:
        return None, f"{relation}: tool raised {type(exc).__name__}: {exc}"


def idempotence() -> MetamorphicRelation:
    """Two identical calls in a row must give identical results.

    Opt in only for tools that declare themselves read-only or
    idempotent; a writer failing this is behaving as designed.
    """

    def check(
        call: CallFn, args: dict[str, Any], probes: list[dict[str, Any]]
    ) -> Optional[str]:
        first, problem = _call_or_problem("metamorphic:idempotence", call, args)
        if problem:
            return problem
        second, problem = _call_or_problem("metamorphic:idempotence", call, args)
        if problem:
            return problem
        if not _outputs_equal(first, second):
            return (
                "two identical calls returned different results: "
                f"{first!r} then {second!r}"
            )
        return None

    check.__name__ = "metamorphic:idempotence"
    return check


def repeat_call_consistency() -> MetamorphicRelation:
    """The same call must answer the same way after unrelated calls.

    Opt in for pure tools. Stateful tools whose answers legitimately
    depend on what happened in between (a counter, a queue) fail this
    by design and should not opt in.
    """

    def check(
        call: CallFn, args: dict[str, Any], probes: list[dict[str, Any]]
    ) -> Optional[str]:
        first, problem = _call_or_problem(
            "metamorphic:repeat_call_consistency", call, args
        )
        if problem:
            return problem
        for probe in probes[:2]:
            _, problem = _call_or_problem(
                "metamorphic:repeat_call_consistency", call, probe
            )
            if problem:
                return problem
        second, problem = _call_or_problem(
            "metamorphic:repeat_call_consistency", call, args
        )
        if problem:
            return problem
        if not _outputs_equal(first, second):
            return (
                "same call answered differently after unrelated calls: "
                f"{first!r} then {second!r}"
            )
        return None

    check.__name__ = "metamorphic:repeat_call_consistency"
    return check


def set_argument_order_insensitive(field: str) -> MetamorphicRelation:
    """Permuting a set-valued array argument must not change the result.

    ``field`` names an array argument the schema declares as a set
    (``uniqueItems: true``). The relation reverses the array (rotating
    it instead when reversal changes nothing, e.g. all elements equal)
    and requires the outputs to agree.
    """

    def check(
        call: CallFn, args: dict[str, Any], probes: list[dict[str, Any]]
    ) -> Optional[str]:
        value = args.get(field)
        if not isinstance(value, list) or len(value) < 2:
            return None  # nothing to permute in this argument set
        permuted = list(reversed(value))
        if permuted == value:
            permuted = value[1:] + value[:1]
        if permuted == value:
            return None
        first, problem = _call_or_problem(
            "metamorphic:set_argument_order_insensitive", call, args
        )
        if problem:
            return problem
        reordered = copy.deepcopy(args)
        reordered[field] = permuted
        second, problem = _call_or_problem(
            "metamorphic:set_argument_order_insensitive", call, reordered
        )
        if problem:
            return problem
        if not _outputs_equal(first, second):
            return (
                f"permuting set-valued argument {field!r} changed the "
                f"result: {first!r} for {value!r}, {second!r} for "
                f"{permuted!r}"
            )
        return None

    check.__name__ = f"metamorphic:set_argument_order_insensitive:{field}"
    return check


def metamorphic_from_schema(schema: dict[str, Any]) -> list[MetamorphicRelation]:
    """Derive the relations a schema itself declares.

    Today that is exactly one family: an array property marked
    ``uniqueItems: true`` is a set, so it earns an order-insensitivity
    relation. Idempotence and repeat consistency are *not* derived:
    whether a tool is read-only or pure is a property of the tool, not
    of its argument schema, and guessing it would flag every honest
    writer. Those stay explicit opt-ins.
    """
    relations: list[MetamorphicRelation] = []
    for name, prop in schema.get("properties", {}).items():
        if prop.get("type") == "array" and prop.get("uniqueItems") is True:
            relations.append(set_argument_order_insensitive(name))
    return relations
