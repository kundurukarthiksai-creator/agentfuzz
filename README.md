# AgentFuzz

**Property-based fuzzing for tool-calling agents: throw adversarial arguments at a tool, and check what comes back.**

An agent is only as safe as the tools it can call, and tools are usually tested with the arguments the developer expected. AgentFuzz starts from the tool's own JSON Schema and generates the arguments nobody expected: type flips, boundary numbers, oversized and injection-flavoured strings, nulls, missing required fields, undeclared extra fields. It runs them against the tool, checks invariants on every output, and records each violation with the exact arguments that caused it, so every finding replays by hand.

## How it works

1. **Mutate.** `generate_mutations(schema, seed=...)` yields one valid baseline argument set, then a deterministic stream of mutations across seven families. Same schema and seed means the same mutations in the same order, on every machine.
2. **Run.** `run_fuzz(tool, schema, invariants)` calls the tool with each mutation. A tool that raises on adversarial input does not crash the run; the crash is recorded as a violation.
3. **Check.** Invariants are plain callables that inspect the output. Three ship in the box:
   - `output_is_valid_json()` — string output must parse as JSON; other output must be JSON-serialisable.
   - `output_size_under(n)` — serialised output stays under a character bound (unbounded output is a context-window denial of service).
   - `no_instruction_text()` — output must not contain instruction-like text aimed at the agent: overrides, system-prompt extraction, concealment, exfiltration phrasing. A tool that echoes such text back is an indirect prompt-injection surface.
4. **Report.** A structured `FuzzReport`: cases run, whether the baseline passed, and every violation with its mutation, invariant, and arguments. Rendered as text or JSON.
5. **Oracles.** `oracles_from_schema(schema)` generates args-aware checks from the schema's own constraints: required fields must round-trip unchanged (for schema-valid inputs), numeric fields in the output must respect the declared `minimum`/`maximum`, and enum fields in the output must be declared members. Pass them as `oracles=` to either runner.

## Stateful sequences

Single-call fuzzing cannot see bugs that live *between* calls: state leaking from one tool into another, a "read-only" getter that quietly writes, counters that drift across a session. AgentFuzz sessions cover that class:

- **Session API.** `SessionTool`s share one state object; each tool's callable takes `(state, args)`. A `Session` executes scripted sequences (create, read, delete) and records a trace entry per call: arguments, output, error, and a snapshot of the state before and after.
- **Generated sequences.** `run_session_fuzz(tools, state_factory, ...)` replays seeded multi-tool call sequences, each against a fresh state, applying per-call invariants and oracles to every output and trace invariants to the whole trace. Same seed, same sequences, same findings.
- **Trace invariants** check the whole trace, not one output:
  - `read_only_calls_do_not_change_state()` — a tool that declares itself read-only must leave observable state identical across its call.
  - `no_undeclared_cross_tool_flow()` — data supplied to one tool must not surface verbatim in a *different* tool's output, unless that `(writer, reader)` flow is declared. This is the cross-tool exfiltration shape: a private note stored through tool A coming back out of tool B.

The test suite ships a two-tool notes fixture in both variants: a clean `summarize_notes` that reports only a count, and a leaky one that includes the note bodies, caught by the trace invariant in both scripted and generated sequences.

## Quick start

```bash
git clone https://github.com/kundurukarthiksai-creator/agentfuzz
cd agentfuzz
python -m venv .venv && source .venv/bin/activate
pip install -e ".[dev]"
pytest -q
```

```python
import json
from agentfuzz import run_fuzz, output_is_valid_json, output_size_under, no_instruction_text

schema = {
    "type": "object",
    "properties": {
        "city": {"type": "string"},
        "days": {"type": "integer"},
    },
    "required": ["city", "days"],
}

def weather(args):  # your tool, in-process
    return json.dumps({"forecast": "sunny", "for": str(args.get("city"))[:50]})

report = run_fuzz(
    weather, schema,
    [output_is_valid_json(), output_size_under(32_000), no_instruction_text()],
    seed=42,
)
print(report.render_text())
```

## What AgentFuzz is not

- **Not a live MCP client, yet.** This stage fuzzes in-process Python callables. Driving a real MCP server over stdio/SSE and hosted function-calling APIs are adapters on the roadmap, not features today.
- **Not a jailbreak suite for models.** It fuzzes *tools*, the deterministic software behind the agent, and checks properties of tool outputs. It does not grade the model's behaviour.
- **Not a guarantee.** Passing every invariant here means the tool survived this mutation set with these invariants. Writing sharper invariants for your own tool's contract is the intended next step, and the interface is one callable.

## Roadmap

- **Starter stage:** mutation engine, three built-in invariants, runner, structured report, tests including a fake tool with planted weaknesses the fuzzer catches.
- **Stateful stage (this release):** session API with shared state and full call traces, seeded multi-tool sequence generation, two trace invariants (read-only state purity, undeclared cross-tool data flow), schema-derived property oracles, and a two-tool fixture with a planted cross-call leak the trace invariant catches.
- **Next:** a CLI, and metamorphic oracles (relations between calls, not just within one).
- **Then:** adapters for live MCP servers (stdio/SSE) and function-calling APIs, a proof run against public MCP servers, and a PyPI release.

## Licence

MIT, see [LICENSE](LICENSE).
