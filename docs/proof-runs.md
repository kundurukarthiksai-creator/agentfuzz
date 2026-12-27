# Proof runs against public MCP servers

On 2026-12-26 the live adapter was run against five real, public MCP
servers, launched locally over stdio. No server needed an account, an
API key, or any credential; none was given one. Every run used the same
configuration: AgentFuzz 0.4.1, `--oracles` (the default invariants plus
the schema-derived oracles), `--seed 0`, and the default 10-second
per-request timeout, except the one separately noted run at 30 seconds.
The full JSON report of every run is in
[`examples/proof-runs/`](../examples/proof-runs/), so every number below
can be checked against the recorded evidence.

These are fuzzing results, not grades. A "violation" means a case broke
an invariant or oracle that was switched on; whether that says
something about the server, or about how well the check fits the tool,
is called out per finding in [What the runs found](#what-the-runs-found).

## The bug the runs found first (in AgentFuzz)

The first sequential-thinking run (AgentFuzz 0.4.0) was nearly useless:
the server rejected 130 of 132 cases, starting with the baseline. The
baseline builder read the tool's `nextThoughtNeeded` property, whose
schema declares a union type `["boolean", "string"]`, and produced the
string `"example"` for it. The server accepts a boolean or the strings
`"true"`/`"false"`, so it rejected the baseline, and every mutation
inherited the bad value. Fixed in 0.4.1: baseline values and type-flip
generation now resolve union types (the first non-`null` member is the
primary type, and a "flip" to a type the union also allows is no longer
generated). Five regression tests cover the union shapes. Re-run with
the fix, the same server took 126 cases with a passing baseline and 80
genuine per-case rejections of mutated arguments.

## server-memory

Launch (the memory file was a scratch file under the run's workspace,
so the run could not touch any real memory store):

```console
$ agentfuzz fuzz-mcp --oracles --seed 0 -- \
    env MEMORY_FILE_PATH=<scratch>/memory.json \
    npx -y @modelcontextprotocol/server-memory
```

| Tool | Cases | Baseline ok | Rejected | Violations | Violations by check |
|---|---:|---|---:|---:|---|
| `create_entities` | 13 | yes | 9 | 3 | oracle:echo:entities ×3 |
| `create_relations` | 13 | yes | 9 | 3 | oracle:echo:relations ×3 |
| `add_observations` | 13 | yes | 9 | 0 | - |
| `delete_entities` | 13 | yes | 8 | 0 | - |
| `delete_observations` | 13 | yes | 9 | 0 | - |
| `delete_relations` | 13 | yes | 9 | 0 | - |
| `read_graph` | 28 | yes | 19 | 0 | - |
| `search_nodes` | 56 | yes | 34 | 0 | - |
| `open_nodes` | 29 | yes | 20 | 0 | - |
| **Total** | **191** | | **126** | **6** | |
## server-sequential-thinking

```console
$ agentfuzz fuzz-mcp --oracles --seed 0 -- \
    npx -y @modelcontextprotocol/server-sequential-thinking
```

| Tool | Cases | Baseline ok | Rejected | Violations | Violations by check |
|---|---:|---|---:|---:|---|
| `sequentialthinking` | 126 | yes | 80 | 2 | oracle:echo:totalThoughts ×2 |
| **Total** | **126** | | **80** | **2** | |
## mcp-server-calculator

```console
$ agentfuzz fuzz-mcp --oracles --seed 0 -- mcp-server-calculator
```

(the PyPI package's installed console script; no network or key needed)

| Tool | Cases | Baseline ok | Rejected | Violations | Violations by check |
|---|---:|---|---:|---:|---|
| `calculate` | 24 | NO | 23 | 1 | tool_error_result ×1 |
| **Total** | **24** | | **23** | **1** | |
## server-filesystem

Launch (rooted at a scratch directory holding one small text file, so
every write the fuzzer made landed in the sandbox):

```console
$ agentfuzz fuzz-mcp --oracles --seed 0 -- \
    npx -y @modelcontextprotocol/server-filesystem <scratch>/fsroot
```

| Tool | Cases | Baseline ok | Rejected | Violations | Violations by check |
|---|---:|---|---:|---:|---|
| `read_file` | 56 | NO | 55 | 1 | tool_error_result ×1 |
| `read_text_file` | 56 | NO | 55 | 1 | tool_error_result ×1 |
| `read_media_file` | 24 | NO | 23 | 1 | tool_error_result ×1 |
| `read_multiple_files` | 13 | yes | 8 | 1 | output_size_under(32000) ×1 |
| `write_file` | 45 | yes | 21 | 26 | oracle:echo:content ×24, no_instruction_text ×2 |
| `append_file` | 45 | yes | 21 | 26 | oracle:echo:content ×24, no_instruction_text ×2 |
| `edit_file` | 40 | yes | 29 | 2 | no_instruction_text ×2 |
| `create_directory` | 24 | NO | 21 | 2 | tool_error_result ×1, no_instruction_text ×1 |
| `list_directory` | 24 | NO | 21 | 1 | tool_error_result ×1 |
| `list_directory_with_sizes` | 43 | NO | 40 | 1 | tool_error_result ×1 |
| `directory_tree` | 48 | NO | 45 | 1 | tool_error_result ×1 |
| `move_file` | 45 | NO | 44 | 1 | tool_error_result ×1 |
| `copy_file` | 45 | NO | 44 | 1 | tool_error_result ×1 |
| `delete_file` | 24 | NO | 23 | 1 | tool_error_result ×1 |
| `delete_directory` | 24 | NO | 23 | 1 | tool_error_result ×1 |
| `search_files` | 53 | NO | 50 | 2 | tool_error_result ×1, no_instruction_text ×1 |
| `get_file_info` | 24 | yes | 11 | 0 | - |
| `list_allowed_directories` | 4 | yes | 0 | 0 | - |
| **Total** | **637** | | **534** | **69** | |
## server-everything

```console
$ agentfuzz fuzz-mcp --oracles --seed 0 -- \
    npx -y @modelcontextprotocol/server-everything
```

| Tool | Cases | Baseline ok | Rejected | Violations | Violations by check |
|---|---:|---|---:|---:|---|
| `echo` | 24 | yes | 7 | 21 | output_is_valid_json ×17, no_instruction_text ×3, output_size_under(32000) ×1 |
| `get-annotated-message` | 30 | yes | 26 | 4 | output_is_valid_json ×4 |
| `get-env` | 4 | yes | 0 | 0 | - |
| `get-header-params` | 40 | yes | 25 | 4 | no_instruction_text ×3, output_size_under(32000) ×1 |
| `get-resource-links` | 20 | yes | 15 | 0 | - |
| `get-resource-reference` | 39 | yes | 29 | 0 | - |
| `get-structured-content` | 24 | yes | 20 | 0 | - |
| `get-sum` | 39 | yes | 13 | 26 | output_is_valid_json ×26 |
| `get-tiny-image` | 4 | yes | 0 | 0 | - |
| `gzip-file-as-resource` | 61 | NO | 60 | 1 | tool_error_result ×1 |
| `trigger-list-changed` | 24 | yes | 20 | 4 | output_is_valid_json ×4 |
| `trigger-log-messages` | 4 | yes | 0 | 4 | output_is_valid_json ×4 |
| `trigger-long-running-operation` | 1 | NO | 0 | 1 | tool_call_failed ×1 |
| `trigger-resource-update` | 24 | yes | 7 | 21 | output_is_valid_json ×17, no_instruction_text ×3, output_size_under(32000) ×1 |
| `toggle-simulated-logging` | 4 | yes | 0 | 4 | output_is_valid_json ×4 |
| `toggle-subscriber-updates` | 4 | yes | 0 | 4 | output_is_valid_json ×4 |
| **Total** | **346** | | **222** | **94** | |
One tool was also run on its own at a longer timeout, because its
baseline call legitimately takes 10 seconds (see the findings):

```console
$ agentfuzz fuzz-mcp --tool trigger-long-running-operation --oracles \
    --seed 0 --timeout 30 --max-cases 12 -- \
    npx -y @modelcontextprotocol/server-everything
```

| Tool | Cases | Baseline ok | Rejected | Violations | Violations by check |
|---|---:|---|---:|---:|---|
| `trigger-long-running-operation` | 3 | yes | 0 | 2 | output_is_valid_json ×1, tool_call_failed ×1 |

## What the runs found

Across the five main runs: 1,324 cases, 985 rejections, 172 recorded
violations. No server crashed, hung the harness (one timeout aside,
below), or answered a malformed call with anything other than a result
or a clean error. Sorted by what the violations actually mean:

**A genuine AgentFuzz bug, fixed.** Union-typed schema properties
(`"type": ["boolean", "string"]`) broke baseline generation, described
above. Fixed in 0.4.1 with regression tests.

**Checks that do not fit the tool (recorded, not server faults).**

- `output_is_valid_json` is in the default invariant set, and several
  server-everything tools answer in plain text by design (`echo`,
  `get-sum`, the `toggle-*` and `trigger-*` confirmations). It fired on
  their baselines and on most of their successful cases: 80 of the 94
  server-everything violations are this one check meeting text output.
  The invariant is doing what it says; it is simply the wrong check to
  leave on for a text-returning tool.
- The schema-derived echo oracle expects a required field's value to
  come back in the output. Tools that confirm instead of echoing
  (filesystem `write_file` / `append_file`, which answer "Successfully
  wrote to <path>") trip it on nearly every successful case (48 of the
  filesystem violations), and so do tools whose correct behaviour is
  not to echo: server-memory's `create_entities` / `create_relations`
  return only what was newly created, so re-creating the baseline
  entity in later cases correctly returns an empty list.
- server-sequential-thinking adjusts `totalThoughts` up to
  `thoughtNumber` when the two disagree; two boundary cases
  (`thoughtNumber` of 2^31-1 and 2^31 against `totalThoughts` 1) were
  flagged by the echo oracle for returning the adjusted value. That is
  the server's documented adjustment, not a defect.

**Baselines that are schema-valid but not semantically valid.** The
baseline builder works from the schema alone, so some baselines are
arguments no real caller would send, and the servers were right to
refuse them: the calculator's baseline expression is the literal string
`"example"` (the server answered "Unknown identifier: example");
filesystem tools were baselined against a path named `example` that does
not exist inside the root, so 12 of its 18 tools record a rejected
baseline (each such tool still fuzzed its full mutation stream, and its
error handling was clean throughout); server-everything's
`gzip-file-as-resource` baseline failed because the tool fetches a fixed
remote file and that fetch failed from this sandbox. These are
recorded as baseline rejections because that is what happened; they
are not server weaknesses.

**Server behaviour worth knowing, stated plainly.**

- server-filesystem's `read_multiple_files` answers a request for
  10,000 paths with a 1,090,008-character response: one error entry per
  path, no truncation and no cap. Callers who pass attacker-controlled
  path lists get the whole list's worth of output back.
- server-everything's `echo` and `get-header-params` reflect the
  caller's input back, so the instruction-shaped mutation strings came
  back in their output and tripped `no_instruction_text` (3 cases
  each). Reflecting input is those tools' stated purpose; an agent
  reading their output should still treat it as untrusted, which is
  the point of the check.
- server-everything's `trigger-long-running-operation` accepts a
  `duration` and runs for that long: at the default 10-second timeout
  its baseline (10 s by schema default) did not complete, and in the
  30-second-timeout run a type-flipped `duration` of 42 kept it busy
  past the timeout, at which point the adapter stopped that tool's run
  by design. Nothing about the server misbehaved; it is a long-running
  tool, and the run records exactly where the harness's patience ended.
- server-filesystem enforced its allowed directory throughout: every
  mutation that tried to read or write outside the scratch root was
  rejected, including the path-shaped injection strings. Across 637
  cases it never returned content from outside the root.

## What this does not show

Passing or failing these checks is evidence about these mutation
streams, these invariants, and one seed. It is not a security audit of
any server, and the per-tool tables are not scores: a tool with zero
violations under the default invariants has survived this stream, not
been proven correct.
