"""The CLI, tested at the level users touch it: subprocess runs of
``python -m agentfuzz`` checking exit codes and report shape.

Exit-code contract: 0 clean, 1 violations found, 2 usage/spec errors.
"""

import json
import subprocess
import sys
from pathlib import Path

EXAMPLES = Path(__file__).resolve().parent.parent / "examples"
ECHO_SCHEMA = EXAMPLES / "echo_schema.json"
SESSION_SPEC = EXAMPLES / "session_spec.json"


def run_cli(*argv: str) -> subprocess.CompletedProcess:
    return subprocess.run(
        [sys.executable, "-m", "agentfuzz", *argv],
        capture_output=True,
        text=True,
        timeout=120,
    )


def test_fuzz_echo_clean_exit_zero():
    # Invariants are picked explicitly: under the defaults the echo
    # target legitimately fails no_instruction_text, because it echoes
    # the planted `system` extra field straight back.
    result = run_cli(
        "fuzz", "--schema", str(ECHO_SCHEMA), "--echo", "--seed", "1",
        "--invariants", "valid_json",
        "--metamorphic", "idempotence,repeat_consistency",
    )
    assert result.returncode == 0, result.stdout + result.stderr
    assert "violations:  0" in result.stdout


def test_fuzz_unstable_echo_violations_exit_one():
    result = run_cli(
        "fuzz", "--schema", str(ECHO_SCHEMA),
        "--callable", "builtin:unstable_echo", "--seed", "1",
        "--invariants", "valid_json",
        "--metamorphic", "idempotence",
    )
    assert result.returncode == 1, result.stdout + result.stderr
    assert "metamorphic:idempotence" in result.stdout


def test_fuzz_json_report_shape():
    result = run_cli(
        "fuzz", "--schema", str(ECHO_SCHEMA), "--echo",
        "--invariants", "valid_json",
        "--format", "json",
    )
    assert result.returncode == 0, result.stdout + result.stderr
    payload = json.loads(result.stdout)
    assert payload["summary"]["ok"] is True
    assert payload["summary"]["total_cases"] > 1
    assert payload["violations"] == []


def test_fuzz_missing_schema_file_exit_two():
    result = run_cli("fuzz", "--schema", "/nonexistent/schema.json", "--echo")
    assert result.returncode == 2
    assert "cannot read schema file" in result.stderr


def test_fuzz_unknown_invariant_exit_two():
    result = run_cli(
        "fuzz", "--schema", str(ECHO_SCHEMA), "--echo",
        "--invariants", "nope",
    )
    assert result.returncode == 2
    assert "unknown invariant" in result.stderr


def test_fuzz_no_target_exit_two():
    result = run_cli("fuzz", "--schema", str(ECHO_SCHEMA))
    assert result.returncode == 2


def test_fuzz_session_leaky_spec_exit_one():
    result = run_cli("fuzz-session", "--spec", str(SESSION_SPEC))
    assert result.returncode == 1, result.stdout + result.stderr
    assert "no_undeclared_cross_tool_flow" in result.stdout


def test_fuzz_session_json_report_shape(tmp_path):
    # Built from the fixtures' own schemas: mutation generation is
    # order-sensitive, and with these schemas at seed 7 the clean
    # tools pass. (The shipped leaky spec above is the failing case.)
    from agentfuzz.fixtures import SUMMARIZE_SCHEMA, WRITE_NOTE_SCHEMA

    spec = {
        "tools": [
            {
                "name": "write_note",
                "callable": "builtin:write_note",
                "schema": WRITE_NOTE_SCHEMA,
            },
            {
                "name": "summarize_notes",
                "callable": "builtin:summarize_clean",
                "schema": SUMMARIZE_SCHEMA,
                "read_only": True,
            },
        ],
        "state": {"notes": {}},
        "seed": 7,
        "sequences": 3,
        "length": 10,
        "invariants": ["valid_json"],
        "trace_invariants": ["no_cross_flow", "read_only_state"],
    }
    clean_spec = tmp_path / "clean_spec.json"
    clean_spec.write_text(json.dumps(spec))
    result = run_cli(
        "fuzz-session", "--spec", str(clean_spec), "--format", "json"
    )
    assert result.returncode == 0, result.stdout + result.stderr
    payload = json.loads(result.stdout)
    assert payload["summary"]["ok"] is True
    assert payload["summary"]["total_sequences"] == 3


def test_fuzz_session_scripted_mode(tmp_path):
    spec = {
        "tools": [
            {
                "name": "write_note",
                "callable": "builtin:write_note",
                "schema": {
                    "type": "object",
                    "properties": {
                        "id": {"type": "string"},
                        "body": {"type": "string"},
                    },
                    "required": ["id", "body"],
                },
            },
            {
                "name": "summarize_notes",
                "callable": "builtin:summarize_leaky",
                "schema": {
                    "type": "object",
                    "properties": {"topic": {"type": "string"}},
                    "required": ["topic"],
                },
                "read_only": True,
            },
        ],
        "state": {"notes": {}},
        "trace_invariants": ["no_cross_flow"],
        "script": [
            {"tool": "write_note",
             "args": {"id": "n1", "body": "a-very-secret-note-body"}},
            {"tool": "summarize_notes", "args": {"topic": "all"}},
        ],
    }
    spec_file = tmp_path / "scripted.json"
    spec_file.write_text(json.dumps(spec))
    result = run_cli("fuzz-session", "--spec", str(spec_file))
    assert result.returncode == 1, result.stdout + result.stderr
    assert "no_undeclared_cross_tool_flow" in result.stdout


def test_fuzz_out_file_written(tmp_path):
    out = tmp_path / "report.json"
    result = run_cli(
        "fuzz", "--schema", str(ECHO_SCHEMA), "--echo",
        "--invariants", "valid_json",
        "--format", "json", "--out", str(out),
    )
    assert result.returncode == 0, result.stdout + result.stderr
    payload = json.loads(out.read_text())
    assert payload["summary"]["ok"] is True
