"""Schema-derived property oracles: generated from the schema's own
constraints, run as args-aware invariants in the single-call runner.
"""

from agentfuzz import oracles_from_schema, run_fuzz

SCHEMA = {
    "type": "object",
    "properties": {
        "title": {"type": "string"},
        "priority": {"type": "integer", "minimum": 1, "maximum": 5},
        "status": {"type": "string", "enum": ["open", "closed"]},
    },
    "required": ["title", "priority", "status"],
}


def good_tool(args):
    """Respects its contract: echoes the title, clamps priority into
    the declared range, only ever reports a declared status."""
    priority = args.get("priority")
    if not isinstance(priority, int) or isinstance(priority, bool):
        priority = 1
    return {
        "title": args.get("title"),
        "priority": max(1, min(5, priority)),
        "status": "open",
    }


def bad_tool(args):
    """Breaks its contract three ways: rewrites the title, echoes the
    raw (possibly out-of-range) priority, invents a status."""
    return {
        "title": str(args.get("title", "")).upper(),
        "priority": args.get("priority"),
        "status": "pending",
    }


def test_oracles_generated_for_each_constraint_kind():
    names = {o.__name__ for o in oracles_from_schema(SCHEMA)}
    assert "oracle:echo:title" in names
    assert "oracle:bounds:priority" in names
    assert "oracle:enum:status" in names


def test_good_tool_satisfies_its_oracles():
    report = run_fuzz(good_tool, SCHEMA, [], seed=3,
                      oracles=oracles_from_schema(SCHEMA))
    assert report.ok, report.render_text()


def test_bad_tool_trips_all_three_oracle_kinds():
    report = run_fuzz(bad_tool, SCHEMA, [], seed=3,
                      oracles=oracles_from_schema(SCHEMA))
    kinds = {v.invariant for v in report.violations}
    assert "oracle:echo:title" in kinds
    assert "oracle:bounds:priority" in kinds
    assert "oracle:enum:status" in kinds


def test_oracle_ignores_output_that_omits_the_field():
    oracles = {o.__name__: o for o in oracles_from_schema(SCHEMA)}
    args = {"title": "x", "priority": 3, "status": "open"}
    for oracle in oracles.values():
        assert oracle(args, {"unrelated": True}) is None
