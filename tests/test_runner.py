import json

from agentfuzz import (
    no_instruction_text,
    output_is_valid_json,
    output_size_under,
    run_fuzz,
)

SCHEMA = {
    "type": "object",
    "properties": {
        "text": {"type": "string"},
        "repeat": {"type": "integer"},
    },
    "required": ["text", "repeat"],
}

INVARIANTS = [output_is_valid_json(), output_size_under(32_000), no_instruction_text()]


def clean_tool(args):
    """A defensive tool: tolerates any argument shape, caps its output,
    never echoes raw input back."""
    text = args.get("text")
    repeat = args.get("repeat")
    if not isinstance(text, str) or not isinstance(repeat, int):
        return json.dumps({"error": "bad arguments"})
    return json.dumps({"length": len(text), "repeat": min(repeat, 5)})


def weak_tool(args):
    """A tool with planted weaknesses: it reflects its input verbatim
    (an injection surface), honours any repeat count (unbounded output),
    and crashes when a required field is missing."""
    text = args["text"]          # KeyError when missing_required drops it
    repeat = args["repeat"]
    if not isinstance(repeat, int):
        repeat = 1
    # Verbatim echo with the requested repeat (capped only so the test
    # suite itself does not allocate gigabytes on boundary inputs).
    return text * max(0, min(repeat, 1000))


def test_clean_tool_survives_fuzzing():
    report = run_fuzz(clean_tool, SCHEMA, INVARIANTS, seed=3)
    assert report.baseline_ok is True
    assert report.ok, report.render_text()


def test_weak_tool_is_caught():
    report = run_fuzz(weak_tool, SCHEMA, INVARIANTS, seed=3)
    assert not report.ok
    kinds = {v.invariant for v in report.violations}
    # The verbatim echo must trip the instruction invariant on an
    # injection-string mutation.
    assert "no_instruction_text" in kinds
    # The crash on missing input must be recorded, not raised.
    assert "tool_did_not_raise" in kinds
    inj = [v for v in report.violations if v.invariant == "no_instruction_text"]
    assert any(v.category == "injection_string" for v in inj)


def test_report_is_structured():
    report = run_fuzz(weak_tool, SCHEMA, INVARIANTS, seed=3, max_cases=10)
    d = report.to_dict()
    assert d["summary"]["total_cases"] == 10
    assert d["summary"]["violations"] == len(d["violations"])
    json.loads(report.to_json())  # must round-trip
