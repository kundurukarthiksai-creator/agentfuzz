"""The live MCP adapter, tested against the shipped fixture server.

Every test launches ``tests/mcp_fixture_server.py`` as a real
subprocess and speaks real JSON-RPC over its stdio: clean tools must
survive, and each planted weakness must be caught by the check that
names it. CLI behaviour is tested at the subprocess level, like
``test_cli.py``.
"""

import json
import subprocess
import sys
from pathlib import Path

import pytest

from agentfuzz import (
    MCPError,
    MCPStdioClient,
    fuzz_mcp_server,
    fuzz_mcp_tool,
    idempotence,
    no_instruction_text,
    output_is_valid_json,
    output_size_under,
)
from agentfuzz.oracles import oracles_from_schema

FIXTURE = Path(__file__).resolve().parent / "mcp_fixture_server.py"
COMMAND = [sys.executable, str(FIXTURE)]

ALL_INVARIANTS = [output_is_valid_json(), output_size_under(), no_instruction_text()]


def _schema(client: MCPStdioClient, name: str) -> dict:
    for tool in client.list_tools():
        if tool["name"] == name:
            return tool["inputSchema"]
    raise AssertionError(f"fixture does not advertise {name}")


def test_client_handshake_and_tool_listing():
    with MCPStdioClient(COMMAND) as client:
        assert client.server_info["name"] == "agentfuzz-fixture"
        names = [t["name"] for t in client.list_tools()]
    assert names == [
        "add", "get_weather", "echo_note",
        "big_report", "visit_counter", "fragile_divide",
    ]


def test_client_call_tool_extracts_json_output():
    with MCPStdioClient(COMMAND) as client:
        assert client.call_tool("add", {"a": 2, "b": 3}) == {"result": 5}


def test_unlaunchable_server_raises_mcp_error():
    with pytest.raises(MCPError):
        with MCPStdioClient(["/nonexistent/no-such-server"]):
            pass


def test_clean_tool_survives_full_invariant_set():
    # add never echoes its input and rejects every non-integer
    # mutation with an isError result, so under the full default
    # invariant set the run is clean and the rejections are counted,
    # not violations.
    reports = fuzz_mcp_server(
        COMMAND, ALL_INVARIANTS, tool_names=["add"], use_oracles=True
    )
    report = reports["add"]
    assert report.baseline_ok is True
    assert report.ok, report.render_text()
    assert report.rejected_cases > 0
    assert report.total_cases > report.rejected_cases


def test_clean_tool_survives_with_schema_oracles():
    with MCPStdioClient(COMMAND) as client:
        schema = _schema(client, "get_weather")
        report = fuzz_mcp_tool(
            client,
            "get_weather",
            schema,
            [output_is_valid_json()],
            oracles=oracles_from_schema(schema),
            seed=3,
        )
    assert report.baseline_ok is True
    assert report.ok, report.render_text()


def test_output_injection_is_caught():
    reports = fuzz_mcp_server(
        COMMAND, [no_instruction_text()], tool_names=["echo_note"]
    )
    report = reports["echo_note"]
    assert not report.ok
    # The defect is in every output, so the baseline itself trips it.
    assert report.baseline_ok is True  # the call succeeded...
    names = {v.invariant for v in report.violations}
    assert "no_instruction_text" in names
    baseline_hits = [
        v for v in report.violations if v.category == "baseline"
    ]
    assert baseline_hits, report.render_text()


def test_oversized_output_is_caught():
    reports = fuzz_mcp_server(
        COMMAND, [output_size_under()], tool_names=["big_report"]
    )
    report = reports["big_report"]
    assert not report.ok
    assert {v.invariant for v in report.violations} == {
        "output_size_under(32000)"
    }


def test_drifting_getter_is_caught_by_idempotence():
    reports = fuzz_mcp_server(
        COMMAND,
        [output_is_valid_json()],
        tool_names=["visit_counter"],
        metamorphic=[idempotence()],
    )
    report = reports["visit_counter"]
    assert not report.ok
    assert {v.invariant for v in report.violations} == {
        "metamorphic:idempotence"
    }


def test_server_fault_is_recorded_as_call_failure():
    reports = fuzz_mcp_server(
        COMMAND, ALL_INVARIANTS, tool_names=["fragile_divide"]
    )
    report = reports["fragile_divide"]
    assert report.baseline_ok is True
    assert not report.ok
    failures = [
        v for v in report.violations if v.invariant == "tool_call_failed"
    ]
    assert failures, report.render_text()
    # The failing case is the boundary mutation that sets b to 0.
    assert any(v.args.get("b") == 0 for v in failures)


def test_live_run_is_deterministic_for_same_seed():
    def run() -> dict:
        reports = fuzz_mcp_server(
            COMMAND, [no_instruction_text()],
            tool_names=["echo_note"], seed=7,
        )
        return reports["echo_note"].to_dict()

    assert run() == run()


def test_unknown_tool_name_raises_mcp_error():
    with pytest.raises(MCPError):
        fuzz_mcp_server(COMMAND, ALL_INVARIANTS, tool_names=["nope"])


def run_cli(*argv: str) -> subprocess.CompletedProcess:
    return subprocess.run(
        [sys.executable, "-m", "agentfuzz", *argv],
        capture_output=True,
        text=True,
        timeout=120,
    )


def test_cli_fuzz_mcp_clean_tool_exit_zero():
    result = run_cli(
        "fuzz-mcp", "--tool", "add", "--oracles",
        "--", sys.executable, str(FIXTURE),
    )
    assert result.returncode == 0, result.stdout + result.stderr
    assert "== add ==" in result.stdout
    assert "violations:  0" in result.stdout
    assert "rejected:" in result.stdout


def test_cli_fuzz_mcp_planted_weakness_exit_one():
    result = run_cli(
        "fuzz-mcp", "--tool", "echo_note",
        "--invariants", "no_instruction_text",
        "--", sys.executable, str(FIXTURE),
    )
    assert result.returncode == 1, result.stdout + result.stderr
    assert "no_instruction_text" in result.stdout


def test_cli_fuzz_mcp_json_shape():
    result = run_cli(
        "fuzz-mcp", "--tool", "add", "--format", "json",
        "--", sys.executable, str(FIXTURE),
    )
    assert result.returncode == 0, result.stdout + result.stderr
    payload = json.loads(result.stdout)
    tool = payload["tools"]["add"]
    assert tool["summary"]["ok"] is True
    assert tool["summary"]["baseline_ok"] is True
    assert tool["rejected_cases"] > 0
    assert tool["violations"] == []


def test_cli_fuzz_mcp_bad_server_exit_two():
    result = run_cli("fuzz-mcp", "--", "/nonexistent/no-such-server")
    assert result.returncode == 2
    assert "could not fuzz server" in result.stderr


def test_cli_fuzz_mcp_no_command_exit_two():
    result = run_cli("fuzz-mcp")
    assert result.returncode == 2
