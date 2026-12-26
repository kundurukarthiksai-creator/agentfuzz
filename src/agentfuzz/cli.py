"""The ``agentfuzz`` command line.

Three subcommands:

- ``agentfuzz fuzz``: single-tool fuzzing. Give it a JSON Schema file
  and a target: ``--callable module:function`` for your own in-process
  tool, or ``--echo`` for the shipped echo target (returns its
  arguments; useful for smoke-testing a schema and the report shape).
- ``agentfuzz fuzz-session``: session fuzzing from a JSON spec file
  describing the tools, the initial state, and which checks to run,
  either as seeded generated sequences or as an exact ``script`` of
  calls to replay.
- ``agentfuzz fuzz-mcp``: live fuzzing of a real MCP server over
  stdio. Everything after ``--`` is the server command; the adapter
  connects, enumerates the server's tools and schemas, and fuzzes
  each selected tool (``--tool`` to pick, repeatable) with the same
  checks and report shape as ``fuzz``.

Exit codes are part of the interface, so the CLI can gate CI:

- ``0``: the run completed and found no violations.
- ``1``: the run completed and found violations.
- ``2``: usage or spec errors (missing files, invalid JSON, a
  callable that cannot be imported, an unknown check name). Nothing
  was fuzzed.

Check names for ``--invariants``: ``valid_json``,
``no_instruction_text``, ``size_under`` (optionally ``size_under:N``).
For ``--metamorphic``: ``idempotence``, ``repeat_consistency``,
``set_order`` (derive set-valued fields from the schema's
``uniqueItems`` marks), ``set_order:<field>``. For session
``trace_invariants`` in the spec: ``read_only_state``,
``no_cross_flow``. ``--oracles`` adds the schema-derived oracles.
"""

from __future__ import annotations

import argparse
import copy
import importlib
import json
import sys
from typing import Any, Callable, Optional

from . import fixtures
from .invariants import (
    no_instruction_text,
    output_is_valid_json,
    output_size_under,
)
from .metamorphic import (
    MetamorphicRelation,
    idempotence,
    metamorphic_from_schema,
    repeat_call_consistency,
    set_argument_order_insensitive,
)
from .mcp import MCPError, fuzz_mcp_server
from .oracles import oracles_from_schema
from .runner import run_fuzz
from .session import (
    Session,
    SessionReport,
    SessionTool,
    TraceViolation,
    run_session_fuzz,
)
from .trace_invariants import (
    no_undeclared_cross_tool_flow,
    read_only_calls_do_not_change_state,
)

EXIT_CLEAN = 0
EXIT_VIOLATIONS = 1
EXIT_USAGE = 2


class SpecError(Exception):
    """A usage/spec problem: report it and exit 2 without fuzzing."""


def _load_json_file(path: str, what: str) -> Any:
    try:
        with open(path, encoding="utf-8") as fh:
            return json.load(fh)
    except OSError as exc:
        raise SpecError(f"cannot read {what} file {path!r}: {exc}") from exc
    except ValueError as exc:
        raise SpecError(f"{what} file {path!r} is not valid JSON: {exc}") from exc


def _load_callable(ref: str) -> Callable[..., Any]:
    """Resolve ``module:function`` (or the ``builtin:`` shorthands)."""
    builtins = {
        "builtin:echo": fixtures.echo_tool,
        "builtin:unstable_echo": fixtures.unstable_echo,
        "builtin:write_note": fixtures.write_note,
        "builtin:summarize_clean": fixtures.summarize_notes_clean,
        "builtin:summarize_leaky": fixtures.summarize_notes_leaky,
    }
    if ref in builtins:
        return builtins[ref]
    module_name, sep, attr = ref.partition(":")
    if not sep or not module_name or not attr:
        raise SpecError(
            f"callable {ref!r} must look like 'module:function' "
            "or be one of: " + ", ".join(sorted(builtins))
        )
    try:
        module = importlib.import_module(module_name)
        fn = getattr(module, attr)
    except (ImportError, AttributeError) as exc:
        raise SpecError(f"cannot load callable {ref!r}: {exc}") from exc
    if not callable(fn):
        raise SpecError(f"{ref!r} is not callable")
    return fn


def _parse_invariants(text: Optional[str]) -> list:
    if text is None:
        return [output_is_valid_json(), output_size_under(), no_instruction_text()]
    checks = []
    for name in (n.strip() for n in text.split(",")):
        if not name:
            continue
        if name == "valid_json":
            checks.append(output_is_valid_json())
        elif name == "no_instruction_text":
            checks.append(no_instruction_text())
        elif name == "size_under":
            checks.append(output_size_under())
        elif name.startswith("size_under:"):
            try:
                checks.append(output_size_under(int(name.split(":", 1)[1])))
            except ValueError:
                raise SpecError(f"bad size bound in invariant {name!r}") from None
        else:
            raise SpecError(
                f"unknown invariant {name!r}; choose from valid_json, "
                "no_instruction_text, size_under, size_under:N"
            )
    return checks


def _parse_metamorphic(
    text: Optional[str], schema: dict[str, Any]
) -> list[MetamorphicRelation]:
    if not text:
        return []
    relations: list[MetamorphicRelation] = []
    for name in (n.strip() for n in text.split(",")):
        if not name:
            continue
        if name == "idempotence":
            relations.append(idempotence())
        elif name == "repeat_consistency":
            relations.append(repeat_call_consistency())
        elif name == "set_order":
            relations.extend(metamorphic_from_schema(schema))
        elif name.startswith("set_order:"):
            relations.append(
                set_argument_order_insensitive(name.split(":", 1)[1])
            )
        else:
            raise SpecError(
                f"unknown metamorphic relation {name!r}; choose from "
                "idempotence, repeat_consistency, set_order, set_order:<field>"
            )
    return relations


def _parse_trace_invariants(names: Any) -> list:
    checks = []
    for name in names or []:
        if name == "read_only_state":
            checks.append(read_only_calls_do_not_change_state())
        elif name == "no_cross_flow":
            checks.append(no_undeclared_cross_tool_flow())
        else:
            raise SpecError(
                f"unknown trace invariant {name!r}; choose from "
                "read_only_state, no_cross_flow"
            )
    return checks


def _emit(report: Any, fmt: str, out: Optional[str]) -> None:
    text = report.to_json() if fmt == "json" else report.render_text()
    if out:
        with open(out, "w", encoding="utf-8") as fh:
            fh.write(text + "\n")
    else:
        print(text)


def _cmd_fuzz(args: argparse.Namespace) -> int:
    schema = _load_json_file(args.schema, "schema")
    if not isinstance(schema, dict):
        raise SpecError("schema file must contain a JSON object")
    if args.echo:
        tool = fixtures.echo_tool
    elif args.callable:
        tool = _load_callable(args.callable)
    else:
        raise SpecError("fuzz needs a target: --callable module:function or --echo")
    report = run_fuzz(
        tool,
        schema,
        _parse_invariants(args.invariants),
        seed=args.seed,
        max_cases=args.max_cases,
        oracles=oracles_from_schema(schema) if args.oracles else (),
        metamorphic=_parse_metamorphic(args.metamorphic, schema),
    )
    _emit(report, args.format, args.out)
    return EXIT_CLEAN if report.ok else EXIT_VIOLATIONS


def _session_tools(spec: dict[str, Any]) -> list[SessionTool]:
    tools = []
    for entry in spec.get("tools", []):
        if "schema" in entry:
            schema = entry["schema"]
        elif "schema_file" in entry:
            schema = _load_json_file(entry["schema_file"], "schema")
        else:
            raise SpecError(
                f"tool {entry.get('name')!r} needs a 'schema' or 'schema_file'"
            )
        tools.append(SessionTool(
            name=entry["name"],
            fn=_load_callable(entry["callable"]),
            schema=schema,
            read_only=bool(entry.get("read_only", False)),
        ))
    if not tools:
        raise SpecError("session spec declares no tools")
    return tools


def _parse_mcp_metamorphic(
    text: Optional[str],
) -> tuple[list[MetamorphicRelation], bool]:
    """Parse ``--metamorphic`` for fuzz-mcp.

    Named relations apply to every selected tool; ``set_order``
    without a field cannot be derived up front (each tool has its own
    schema), so it comes back as a derive flag for the adapter.
    """
    relations: list[MetamorphicRelation] = []
    derive = False
    if not text:
        return relations, derive
    for name in (n.strip() for n in text.split(",")):
        if not name:
            continue
        if name == "idempotence":
            relations.append(idempotence())
        elif name == "repeat_consistency":
            relations.append(repeat_call_consistency())
        elif name == "set_order":
            derive = True
        elif name.startswith("set_order:"):
            relations.append(
                set_argument_order_insensitive(name.split(":", 1)[1])
            )
        else:
            raise SpecError(
                f"unknown metamorphic relation {name!r}; choose from "
                "idempotence, repeat_consistency, set_order, "
                "set_order:<field>"
            )
    return relations, derive


def _cmd_fuzz_mcp(args: argparse.Namespace) -> int:
    command = list(args.server)
    if command and command[0] == "--":
        command = command[1:]
    if not command:
        raise SpecError(
            "fuzz-mcp needs a server command after --, "
            "e.g. agentfuzz fuzz-mcp -- python3 server.py"
        )
    relations, derive = _parse_mcp_metamorphic(args.metamorphic)
    try:
        reports = fuzz_mcp_server(
            command,
            _parse_invariants(args.invariants),
            seed=args.seed,
            max_cases=args.max_cases,
            timeout=args.timeout,
            tool_names=args.tool,
            use_oracles=args.oracles,
            metamorphic=relations,
            derive_metamorphic=derive,
        )
    except MCPError as exc:
        raise SpecError(f"could not fuzz server: {exc}") from exc
    if args.format == "json":
        payload = {
            "server": command,
            "tools": {
                name: {
                    **report.to_dict(),
                    "rejected_cases": getattr(report, "rejected_cases", 0),
                }
                for name, report in reports.items()
            },
        }
        text = json.dumps(payload, indent=2, default=str)
    else:
        sections = []
        for name, report in reports.items():
            section = f"== {name} ==\n{report.render_text()}"
            rejected = getattr(report, "rejected_cases", 0)
            if rejected:
                section += (
                    f"\n  rejected:    {rejected} case(s) answered with "
                    "a tool error result (not violations)"
                )
            sections.append(section)
        text = "\n".join(sections)
    if args.out:
        with open(args.out, "w", encoding="utf-8") as fh:
            fh.write(text + "\n")
    else:
        print(text)
    return (
        EXIT_CLEAN
        if all(report.ok for report in reports.values())
        else EXIT_VIOLATIONS
    )


def _cmd_fuzz_session(args: argparse.Namespace) -> int:
    spec = _load_json_file(args.spec, "session spec")
    if not isinstance(spec, dict):
        raise SpecError("session spec file must contain a JSON object")
    tools = _session_tools(spec)
    inv_names = spec.get("invariants")
    invariants = _parse_invariants(
        ",".join(inv_names) if inv_names is not None else None
    )
    trace_invariants = _parse_trace_invariants(spec.get("trace_invariants"))
    seed = int(spec.get("seed", 0))

    if "state_factory" in spec:
        factory = _load_callable(spec["state_factory"])
        state_factory = factory  # type: ignore[assignment]
    elif "state" in spec:
        template = spec["state"]
        state_factory = lambda: copy.deepcopy(template)  # noqa: E731
    else:
        state_factory = dict  # type: ignore[assignment]

    script = spec.get("script")
    if script:
        report = SessionReport()
        session = Session(tools, state_factory())
        report.total_sequences = 1
        for step in script:
            entry = session.call(step["tool"], step.get("args", {}))
            report.total_calls += 1
            if entry.error is not None:
                report.violations.append(TraceViolation(
                    invariant="tool_did_not_raise",
                    detail=f"{step['tool']} raised {entry.error}",
                    sequence=0, call_index=entry.index, tool=step["tool"],
                ))
                continue
            for invariant in invariants:
                problem = invariant(entry.output)
                if problem is not None:
                    report.violations.append(TraceViolation(
                        invariant=getattr(invariant, "__name__", repr(invariant)),
                        detail=problem,
                        sequence=0, call_index=entry.index, tool=step["tool"],
                    ))
        for trace_invariant in trace_invariants:
            result = trace_invariant(session.trace)
            if result is None:
                continue
            problems = [result] if isinstance(result, str) else list(result)
            for problem in problems:
                report.violations.append(TraceViolation(
                    invariant=getattr(
                        trace_invariant, "__name__", repr(trace_invariant)
                    ),
                    detail=problem,
                    sequence=0,
                ))
        report.traces.append([e.to_dict() for e in session.trace])
    else:
        # Named relations parse once; set_order is derived per tool
        # from each schema's uniqueItems marks.
        named = [n for n in spec.get("metamorphic", []) if n != "set_order"]
        metamorphic = _parse_metamorphic(",".join(named) or None, {})
        if "set_order" in spec.get("metamorphic", []):
            for tool in tools:
                metamorphic.extend(metamorphic_from_schema(tool.schema))
        report = run_session_fuzz(
            tools,
            state_factory,
            invariants=invariants,
            trace_invariants=trace_invariants,
            oracles=(
                [o for t in tools for o in oracles_from_schema(t.schema)]
                if spec.get("oracles")
                else ()
            ),
            metamorphic=metamorphic,
            seed=seed,
            num_sequences=int(spec.get("sequences", 5)),
            sequence_length=int(spec.get("length", 12)),
        )
    _emit(report, args.format, args.out)
    return EXIT_CLEAN if report.ok else EXIT_VIOLATIONS


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="agentfuzz",
        description="Property-based fuzzing for tool-calling agents.",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    p_fuzz = sub.add_parser("fuzz", help="fuzz a single tool")
    p_fuzz.add_argument("--schema", required=True, help="JSON Schema file")
    p_fuzz.add_argument(
        "--callable", help="target tool as 'module:function'"
    )
    p_fuzz.add_argument(
        "--echo",
        action="store_true",
        help="use the shipped echo target (returns its arguments)",
    )
    p_fuzz.add_argument("--seed", type=int, default=0)
    p_fuzz.add_argument("--max-cases", type=int, default=None)
    p_fuzz.add_argument(
        "--invariants",
        default=None,
        help="comma list: valid_json, no_instruction_text, "
        "size_under, size_under:N (default: all three)",
    )
    p_fuzz.add_argument(
        "--oracles",
        action="store_true",
        help="add oracles derived from the schema's constraints",
    )
    p_fuzz.add_argument(
        "--metamorphic",
        default=None,
        help="comma list: idempotence, repeat_consistency, set_order, "
        "set_order:<field>",
    )
    p_fuzz.add_argument("--format", choices=["text", "json"], default="text")
    p_fuzz.add_argument("--out", default=None, help="write the report here")
    p_fuzz.set_defaults(func=_cmd_fuzz)

    p_session = sub.add_parser(
        "fuzz-session", help="fuzz a multi-tool session from a spec file"
    )
    p_session.add_argument("--spec", required=True, help="session spec JSON file")
    p_session.add_argument("--format", choices=["text", "json"], default="text")
    p_session.add_argument("--out", default=None, help="write the report here")
    p_session.set_defaults(func=_cmd_fuzz_session)

    p_mcp = sub.add_parser(
        "fuzz-mcp", help="fuzz tools on a live MCP server over stdio"
    )
    p_mcp.add_argument(
        "--tool",
        action="append",
        default=None,
        help="tool name to fuzz (repeatable; default: every tool "
        "the server advertises)",
    )
    p_mcp.add_argument("--seed", type=int, default=0)
    p_mcp.add_argument("--max-cases", type=int, default=None)
    p_mcp.add_argument(
        "--timeout",
        type=float,
        default=10.0,
        help="per-request timeout in seconds (default 10)",
    )
    p_mcp.add_argument(
        "--invariants",
        default=None,
        help="comma list: valid_json, no_instruction_text, "
        "size_under, size_under:N (default: all three)",
    )
    p_mcp.add_argument(
        "--oracles",
        action="store_true",
        help="add oracles derived from each tool's advertised schema",
    )
    p_mcp.add_argument(
        "--metamorphic",
        default=None,
        help="comma list: idempotence, repeat_consistency, set_order, "
        "set_order:<field> (applied to every selected tool)",
    )
    p_mcp.add_argument("--format", choices=["text", "json"], default="text")
    p_mcp.add_argument("--out", default=None, help="write the report here")
    p_mcp.add_argument(
        "server",
        nargs=argparse.REMAINDER,
        help="the server command, given after --",
    )
    p_mcp.set_defaults(func=_cmd_fuzz_mcp)

    return parser


def main(argv: Optional[list[str]] = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        return args.func(args)
    except SpecError as exc:
        print(f"agentfuzz: {exc}", file=sys.stderr)
        return EXIT_USAGE


if __name__ == "__main__":
    sys.exit(main())
