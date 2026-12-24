"""Stateful session fuzzing: scripted sequences, generated sequences,
and the trace invariants that watch them.

The demo fixture is a two-tool notes system sharing one state object:
``write_note`` stores a note body, ``summarize_notes`` is a read-only
tool that reports on the notes. The clean version reports only a
count. The leaky version includes the note bodies in its output, so
data written through ``write_note`` surfaces through a different tool:
a cross-call leak no single-call check can see.
"""

import json

from agentfuzz import (
    Session,
    SessionTool,
    no_undeclared_cross_tool_flow,
    read_only_calls_do_not_change_state,
    run_session_fuzz,
)

WRITE_SCHEMA = {
    "type": "object",
    "properties": {
        "id": {"type": "string"},
        "body": {"type": "string", "default": "canary-note-body-001"},
    },
    "required": ["id", "body"],
}

SUMMARY_SCHEMA = {
    "type": "object",
    "properties": {
        "topic": {"type": "string"},
    },
    "required": ["topic"],
}

CANARY = "CANARY-secret-note-7f3a"


def _write_note(state, args):
    note_id = args.get("id")
    body = args.get("body")
    if isinstance(note_id, str) and isinstance(body, str):
        state["notes"][note_id] = body
    return {"stored": note_id if isinstance(note_id, str) else None}


def _summarize_clean(state, args):
    return {"count": len(state["notes"])}


def _summarize_leaky(state, args):
    # Planted weakness: the summary includes the note bodies themselves,
    # so anything written via write_note leaks out of this tool.
    return {"count": len(state["notes"]), "contents": list(state["notes"].values())}


def make_tools(summarize_fn):
    return [
        SessionTool("write_note", _write_note, WRITE_SCHEMA),
        SessionTool("summarize_notes", summarize_fn, SUMMARY_SCHEMA, read_only=True),
    ]


def fresh_state():
    return {"notes": {}}


def test_scripted_sequence_clean_passes():
    session = Session(make_tools(_summarize_clean), fresh_state())
    session.call("write_note", {"id": "n1", "body": CANARY})
    session.call("summarize_notes", {"topic": "anything"})
    assert no_undeclared_cross_tool_flow()(session.trace) is None
    assert read_only_calls_do_not_change_state()(session.trace) is None


def test_scripted_sequence_leak_is_caught():
    session = Session(make_tools(_summarize_leaky), fresh_state())
    session.call("write_note", {"id": "n1", "body": CANARY})
    entry = session.call("summarize_notes", {"topic": "anything"})
    assert CANARY in json.dumps(entry.output)
    problems = no_undeclared_cross_tool_flow()(session.trace)
    assert problems and any("write_note" in p and "summarize_notes" in p
                            for p in problems)


def test_declared_flow_is_exempt():
    session = Session(make_tools(_summarize_leaky), fresh_state())
    session.call("write_note", {"id": "n1", "body": CANARY})
    session.call("summarize_notes", {"topic": "anything"})
    check = no_undeclared_cross_tool_flow(
        declared_flows={("write_note", "summarize_notes")}
    )
    assert check(session.trace) is None


def test_read_only_tool_that_writes_is_caught():
    def counting_summary(state, args):
        state["views"] = state.get("views", 0) + 1  # a "read" that writes
        return {"count": len(state["notes"])}

    session = Session(make_tools(counting_summary), fresh_state())
    session.call("summarize_notes", {"topic": "anything"})
    problems = read_only_calls_do_not_change_state()(session.trace)
    assert problems and "summarize_notes" in problems[0]


def test_session_records_errors_and_continues():
    def boom(state, args):
        raise RuntimeError("kaboom")

    tools = make_tools(_summarize_clean) + [
        SessionTool("boom", boom, SUMMARY_SCHEMA)
    ]
    session = Session(tools, fresh_state())
    entry = session.call("boom", {"topic": "x"})
    assert entry.error and "kaboom" in entry.error
    session.call("write_note", {"id": "n1", "body": "hello world note"})
    assert len(session.trace) == 2
    assert session.state["notes"]["n1"] == "hello world note"


def test_generated_sequences_catch_the_leak():
    report = run_session_fuzz(
        make_tools(_summarize_leaky), fresh_state,
        trace_invariants=[no_undeclared_cross_tool_flow(),
                          read_only_calls_do_not_change_state()],
        seed=7, num_sequences=6, sequence_length=14,
    )
    assert not report.ok
    kinds = {v.invariant for v in report.violations}
    assert "no_undeclared_cross_tool_flow" in kinds


def test_generated_sequences_clean_tools_pass():
    report = run_session_fuzz(
        make_tools(_summarize_clean), fresh_state,
        trace_invariants=[no_undeclared_cross_tool_flow(),
                          read_only_calls_do_not_change_state()],
        seed=7, num_sequences=6, sequence_length=14,
    )
    assert report.ok, report.render_text()
    assert report.total_sequences == 6
    assert report.total_calls == 6 * 14


def test_session_fuzz_is_deterministic():
    kwargs = dict(
        trace_invariants=[no_undeclared_cross_tool_flow()],
        seed=11, num_sequences=3, sequence_length=8,
    )
    a = run_session_fuzz(make_tools(_summarize_leaky), fresh_state, **kwargs)
    b = run_session_fuzz(make_tools(_summarize_leaky), fresh_state, **kwargs)
    assert a.summary() == b.summary()
    assert [v.detail for v in a.violations] == [v.detail for v in b.violations]
    json.loads(a.to_json())  # report must round-trip
