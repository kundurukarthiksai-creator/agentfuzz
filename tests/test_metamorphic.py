"""Metamorphic oracles: relations between calls.

Fixtures: an echo tool (pure, passes everything), a counting tool
whose every call returns a larger number (violates idempotence and
repeat-call consistency, and must be caught), and a tool that treats
the first element of a set-valued array as primary (violates order
insensitivity). Also covers the session runner's probe phase, where a
read-only summary that counts its own views drifts between identical
calls.
"""

from agentfuzz import (
    SessionTool,
    idempotence,
    metamorphic_from_schema,
    repeat_call_consistency,
    run_fuzz,
    run_session_fuzz,
    set_argument_order_insensitive,
)
from agentfuzz.fixtures import (
    SUMMARIZE_SCHEMA,
    WRITE_NOTE_SCHEMA,
    echo_tool,
    summarize_notes_clean,
    unstable_echo,
    write_note,
)

SCHEMA = {
    "type": "object",
    "properties": {
        "city": {"type": "string"},
        "days": {"type": "integer"},
        "tags": {
            "type": "array",
            "items": {"type": "string"},
            "uniqueItems": True,
        },
    },
    "required": ["city", "days"],
}

BASE = {"city": "Lisbon", "days": 3, "tags": ["a", "b", "c"]}
PROBES = [{"city": "Oslo", "days": 1}, {"city": "Cairo", "days": 9}]


def test_idempotence_passes_for_pure_tool():
    assert idempotence()(echo_tool, BASE, PROBES) is None


def test_idempotence_catches_unstable_tool():
    problem = idempotence()(unstable_echo, BASE, PROBES)
    assert problem and "different results" in problem


def test_repeat_consistency_passes_for_pure_tool():
    assert repeat_call_consistency()(echo_tool, BASE, PROBES) is None


def test_repeat_consistency_catches_unstable_tool():
    problem = repeat_call_consistency()(unstable_echo, BASE, PROBES)
    assert problem and "after unrelated calls" in problem


def _set_semantics_tool(args):
    # Treats `tags` as the set the schema declares: order cannot
    # influence the result. Defensive about mutated inputs, the way a
    # real tool must be: anything that is not a list of strings is
    # treated as the empty set rather than crashing.
    tags = args.get("tags")
    if not isinstance(tags, list) or not all(
        isinstance(t, str) for t in tags
    ):
        tags = []
    return {"tags": sorted(set(tags)), "count": len(set(tags))}


def test_set_order_insensitive_passes_for_set_semantics_tool():
    relation = set_argument_order_insensitive("tags")
    assert relation(_set_semantics_tool, BASE, PROBES) is None


def test_set_order_insensitive_catches_echo():
    # Echoing the array verbatim is not set semantics: the output
    # order follows the input order, so the relation must fire.
    problem = set_argument_order_insensitive("tags")(echo_tool, BASE, PROBES)
    assert problem and "tags" in problem


def test_set_order_insensitive_catches_first_element_bias():
    def first_is_primary(args):
        tags = args.get("tags") or []
        return {"primary": tags[0] if tags else None}

    problem = set_argument_order_insensitive("tags")(
        first_is_primary, BASE, PROBES
    )
    assert problem and "tags" in problem


def test_set_order_relation_skips_short_arrays():
    relation = set_argument_order_insensitive("tags")
    assert relation(echo_tool, {"city": "x", "days": 1}, PROBES) is None


def test_metamorphic_from_schema_derives_only_set_relations():
    relations = metamorphic_from_schema(SCHEMA)
    assert [r.__name__ for r in relations] == [
        "metamorphic:set_argument_order_insensitive:tags"
    ]
    plain = {"type": "object", "properties": {"x": {"type": "string"}}}
    assert metamorphic_from_schema(plain) == []


def test_relation_turns_tool_raise_into_violation():
    def boom(args):
        raise RuntimeError("kaboom")

    problem = idempotence()(boom, BASE, PROBES)
    assert problem and "raised" in problem


def test_run_fuzz_with_metamorphic_clean():
    report = run_fuzz(
        echo_tool,
        SCHEMA,
        [],
        seed=3,
        metamorphic=[idempotence(), repeat_call_consistency()],
    )
    assert report.ok, report.render_text()
    report = run_fuzz(
        _set_semantics_tool,
        SCHEMA,
        [],
        seed=3,
        metamorphic=metamorphic_from_schema(SCHEMA),
    )
    assert report.ok, report.render_text()


def test_run_fuzz_metamorphic_catches_unstable_tool():
    report = run_fuzz(
        unstable_echo,
        SCHEMA,
        [],
        seed=3,
        metamorphic=[idempotence(), repeat_call_consistency()],
    )
    assert not report.ok
    kinds = {v.invariant for v in report.violations}
    assert "metamorphic:idempotence" in kinds
    assert "metamorphic:repeat_call_consistency" in kinds
    assert all(
        v.category == "metamorphic"
        for v in report.violations
        if v.invariant.startswith("metamorphic:")
    )


def _counting_summary(state, args):
    # A "read-only" summary that counts its own views: identical calls
    # drift, which the probe phase must catch.
    state["views"] = state.get("views", 0) + 1
    return {"count": len(state.get("notes", {})), "views": state["views"]}


def _session_tools(summary_fn):
    return [
        SessionTool("write_note", write_note, WRITE_NOTE_SCHEMA),
        SessionTool(
            "summarize_notes", summary_fn, SUMMARIZE_SCHEMA, read_only=True
        ),
    ]


def test_session_probe_phase_clean_tools_pass():
    report = run_session_fuzz(
        _session_tools(summarize_notes_clean),
        lambda: {"notes": {}},
        metamorphic=[idempotence(), repeat_call_consistency()],
        seed=5,
        num_sequences=2,
        sequence_length=6,
    )
    assert report.ok, report.render_text()


def test_session_probe_phase_catches_drifting_read():
    report = run_session_fuzz(
        _session_tools(_counting_summary),
        lambda: {"notes": {}},
        metamorphic=[idempotence()],
        seed=5,
        num_sequences=2,
        sequence_length=6,
    )
    assert not report.ok
    kinds = {v.invariant for v in report.violations}
    assert "metamorphic:idempotence" in kinds
    offenders = {
        v.tool for v in report.violations
        if v.invariant == "metamorphic:idempotence"
    }
    assert offenders == {"summarize_notes"}
