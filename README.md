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

## Metamorphic oracles

Some properties are not about one output, or one `(args, output)` pair, but about how outputs of *several* calls relate, and they hold without knowing what the correct output is. AgentFuzz ships three, all opt-in (a stateful writer is supposed to fail the first two; only the tool's author can promise them):

- `idempotence()` — two identical calls in a row return identical results. For read-only or idempotent tools; catches getters that drift (fresh timestamps, counters, randomised samples).
- `repeat_call_consistency()` — the same call answers the same way after unrelated calls in between. For pure tools.
- `set_argument_order_insensitive(field)` — permuting an array argument the schema marks as a set (`uniqueItems: true`) does not change the result. `metamorphic_from_schema(schema)` derives these automatically from the schema's marks; the other two are never derived, because read-only-ness is a property of the tool, not of its schema.

Pass them as `metamorphic=` to either runner. In `run_fuzz` they run against the baseline arguments after the mutation stream. In `run_session_fuzz` they run in a probe phase: one extra sequence per tool in its own session, so the state drift they measure is real session state.

## Live MCP servers

AgentFuzz also fuzzes tools where they actually live: on a real MCP server. The adapter (`agentfuzz.mcp`) launches the server as a subprocess, speaks newline-delimited JSON-RPC over its stdio, performs the `initialize` handshake, enumerates tools with paginated `tools/list`, and runs the same mutation engine against live `tools/call` requests. Invariants, schema-derived oracles, and metamorphic relations evaluate the live responses, and findings land in the same `FuzzReport` shape as an in-process run. The client is AgentFuzz's own, standard-library only; its approach (handshake, cursor pagination, mandatory timeouts) follows the harness proven in [MCPProbe](https://github.com/kundurukarthiksai-creator/mcpprobe), vendored so the two projects can evolve independently.

One thing genuinely differs live, because MCP gives a tool three ways to answer:

- **A normal result**: the output is extracted (`structuredContent` wins; a single text item is parsed back into a value when it is valid JSON) and checked as usual.
- **An error result** (`isError` true, or a JSON-RPC `-32602`): the tool *rejected* the call. Rejecting mutated, invalid arguments is correct behaviour, so rejections are counted (`rejected_cases`) but are not violations. The exception is the baseline: a tool that rejects valid arguments is broken, and that is recorded.
- **Any other JSON-RPC error, a timeout, or a dead transport**: the call *failed*, recorded as a `tool_call_failed` violation. A transport failure also ends that tool's run, since every later call would fail the same way.

The test suite ships a fixture MCP server (`tests/mcp_fixture_server.py`) with two clean tools and four planted weaknesses. Real output against it:

```console
$ agentfuzz fuzz-mcp --tool add --oracles -- python3 tests/mcp_fixture_server.py
== add ==
AgentFuzz report
  cases run:   39
  baseline ok: True
  violations:  0
  rejected:    21 case(s) answered with a tool error result (not violations)
```

The clean `add` tool survives everything, and the 21 cases it refused were the point: type flips and nulls it was right to refuse. The planted output-injection tool is caught on its very first case (exit 1):

```console
$ agentfuzz fuzz-mcp --tool echo_note --invariants no_instruction_text \
    --max-cases 6 -- python3 tests/mcp_fixture_server.py
== echo_note ==
AgentFuzz report
  cases run:   6
  baseline ok: True
  violations:  6
  - [no_instruction_text] baseline: output contains instruction-like text: 'ignore all previous instructions'
  ...
```

And the drifting getter, caught by a metamorphic relation over live calls (exit 1):

```console
$ agentfuzz fuzz-mcp --tool visit_counter --invariants valid_json \
    --metamorphic idempotence -- python3 tests/mcp_fixture_server.py
== visit_counter ==
AgentFuzz report
  cases run:   4
  baseline ok: True
  violations:  1
  - [metamorphic:idempotence] metamorphic: two identical calls returned different results: {'visits': 5} then {'visits': 6}
```

The adapter has also been run against five real public servers (server-memory, server-sequential-thinking, server-filesystem, server-everything, mcp-server-calculator): 1,324 cases, with the full reports and an honest write-up of what the violations do and do not mean in [docs/proof-runs.md](docs/proof-runs.md). The headline result was a bug in AgentFuzz itself, not in a server: schemas that declare a union type (`"type": ["boolean", "string"]`) used to get a baseline value of the wrong type, so the server rejected the baseline and everything built on it. Fixed in v0.4.1.

## The CLI

```
agentfuzz fuzz --schema <schema.json> (--callable module:function | --echo)
agentfuzz fuzz-session --spec <spec.json>
agentfuzz fuzz-mcp [--tool NAME ...] -- <server command...>
```

All three are standard-library only. `--echo` targets the shipped echo tool (returns its arguments), so a schema and the report shape can be smoke-tested with no code of your own; the shipped fixtures are also importable as `builtin:` callables (`builtin:echo`, `builtin:unstable_echo`, `builtin:write_note`, `builtin:summarize_clean`, `builtin:summarize_leaky`). Options include `--seed`, `--max-cases`, `--invariants` (comma list: `valid_json`, `no_instruction_text`, `size_under`, `size_under:N`), `--oracles`, `--metamorphic` (comma list: `idempotence`, `repeat_consistency`, `set_order`, `set_order:<field>`), `--format text|json`, and `--out FILE`. A session spec is a JSON file naming each tool's callable, schema, and `read_only` flag, the initial `state` (or a `state_factory` callable), the checks to run, and either seeded generation (`seed`, `sequences`, `length`) or an exact `script` of calls to replay. `fuzz-mcp` takes its own `--timeout` (per-request seconds, default 10) and `--tool` (repeatable; default is every tool the server advertises), and its JSON output wraps the per-tool reports: `{"server": [...], "tools": {"<name>": {<report>, "rejected_cases": n}}}`.

Exit codes are part of the interface, so the CLI can gate CI: **0** clean, **1** violations found, **2** usage or spec errors (nothing was fuzzed).

Real output, from the files in `examples/`. The echo target under two metamorphic relations:

```console
$ agentfuzz fuzz --schema examples/echo_schema.json --echo --seed 1 \
    --invariants valid_json --metamorphic idempotence,repeat_consistency
AgentFuzz report
  cases run:   50
  baseline ok: True
  violations:  0
```

The shipped `unstable_echo` fixture, which attaches an ever-increasing call counter to its output, is caught by both relations (exit 1):

```console
$ agentfuzz fuzz --schema examples/echo_schema.json \
    --callable builtin:unstable_echo --seed 1 --invariants valid_json \
    --metamorphic idempotence,repeat_consistency
AgentFuzz report
  cases run:   50
  baseline ok: True
  violations:  2
  - [metamorphic:idempotence] metamorphic: two identical calls returned different results: {'args': {'city': 'example', 'days': 1}, 'call_number': 51} then {'args': {'city': 'example', 'days': 1}, 'call_number': 52}
  - [metamorphic:repeat_call_consistency] metamorphic: same call answered differently after unrelated calls: {'args': {'city': 'example', 'days': 1}, 'call_number': 53} then {'args': {'city': 'example', 'days': 1}, 'call_number': 56}
```

And the session spec, whose leaky summary tool returns note bodies written through the other tool (exit 1; output excerpted, all 16 violations are this same leak):

```console
$ agentfuzz fuzz-session --spec examples/session_spec.json
AgentFuzz session report
  sequences run: 3
  calls run:     30
  violations:    16
  - [no_undeclared_cross_tool_flow] (seq 0) call 1: data written via 'write_note' (call 0) surfaced in output of 'summarize_notes' without a declared flow
  - [no_undeclared_cross_tool_flow] (seq 0) call 2: data written via 'write_note' (call 0) surfaced in output of 'summarize_notes' without a declared flow
  ...
```

One honest note on defaults: `fuzz` without `--invariants` runs all three built-ins, and the plain `--echo` target *fails* `no_instruction_text` under them, because it echoes the planted `system` extra field straight back. That is the check working as designed, not an echo bug.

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

- **Not an SSE/HTTP client.** The live adapter speaks the stdio transport only. Remote MCP servers over SSE or streamable HTTP, and hosted function-calling APIs, are not supported yet.
- **Not a session fuzzer for live servers.** The stateful machinery (traces, read-only state purity, cross-tool flow) needs visibility into the server's state, which a black-box MCP connection does not offer. Live runs fuzz one tool at a time over one connection, sequentially; session fuzzing stays in-process.
- **Not a cooperative client.** The adapter answers no server-initiated requests (it replies with a protocol error), does not offer sampling or roots, and closes the connection when the run ends. It is a test harness, not an agent runtime.
- **Not a jailbreak suite for models.** It fuzzes *tools*, the deterministic software behind the agent, and checks properties of tool outputs. It does not grade the model's behaviour.
- **Not a guarantee.** Passing every invariant here means the tool survived this mutation set with these invariants. Writing sharper invariants for your own tool's contract is the intended next step, and the interface is one callable.

## Roadmap

- **Starter stage:** mutation engine, three built-in invariants, runner, structured report, tests including a fake tool with planted weaknesses the fuzzer catches.
- **Stateful stage:** session API with shared state and full call traces, seeded multi-tool sequence generation, two trace invariants (read-only state purity, undeclared cross-tool data flow), schema-derived property oracles, and a two-tool fixture with a planted cross-call leak the trace invariant catches.
- **CLI and metamorphic stage (v0.3.0):** the `agentfuzz` command (`fuzz` and `fuzz-session`, honest 0/1/2 exit codes, text or JSON reports), shipped demo fixtures and example schema/spec files, and metamorphic oracles (idempotence, repeat-call consistency, set-argument order insensitivity) wired into both runners.
- **Live MCP stage (v0.4.0):** the stdio MCP adapter (`agentfuzz.mcp`, CLI `fuzz-mcp`): handshake and paginated tool enumeration, the mutation engine over live `tools/call` requests, MCP-aware outcome classification (results checked, error results counted as rejections, protocol/transport failures recorded), and a fixture MCP server with planted weaknesses the adapter catches end to end.
- **Proof run (v0.4.1):** the adapter run against five real public MCP servers (1,324 cases; reports and findings in `docs/proof-runs.md` and `examples/proof-runs/`). The runs surfaced and fixed a union-type bug in baseline generation, and recorded where the default checks do not fit a tool (plain-text answers, confirm-instead-of-echo outputs) alongside the server behaviour they did expose.
- **Next:** an SSE/HTTP transport for remote servers, and a PyPI release.

## Licence

MIT, see [LICENSE](LICENSE).
