"""AgentFuzz: property-based fuzzing for tool-calling agents.

Given a JSON Schema for a tool's arguments, AgentFuzz generates adversarial
mutated argument sets, runs them against the tool, and checks invariants on
what the tool returns. Violations are recorded in a structured report.

Second stage: stateful sessions. Tools that share a state object can be
fuzzed across seeded multi-call sequences, with trace invariants checking
properties of the whole call trace (read-only tools that secretly write,
data leaking from one tool's inputs into another tool's outputs) and
property oracles generated from the schema's own constraints.

Third stage: a CLI (``agentfuzz fuzz`` / ``agentfuzz fuzz-session``)
and metamorphic oracles: relations between calls (idempotence,
repeat-call consistency, set-argument order insensitivity) that hold
without knowing what the correct output is.

Fourth stage: the live MCP adapter (``agentfuzz.mcp``, CLI
``agentfuzz fuzz-mcp``). It launches a real MCP server over stdio,
enumerates its tools and schemas, and runs the same mutation engine,
invariants, oracles, and metamorphic relations against live tool
calls, producing the same ``FuzzReport`` shape. Hosted
function-calling APIs remain on the roadmap.
"""

from .invariants import (
    Invariant,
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
from .mcp import (
    MCPError,
    MCPStdioClient,
    ToolCallFailed,
    ToolRejected,
    fuzz_mcp_server,
    fuzz_mcp_tool,
)
from .mutations import Mutation, generate_mutations
from .oracles import Oracle, oracles_from_schema
from .runner import FuzzReport, Violation, run_fuzz
from .session import (
    Session,
    SessionReport,
    SessionTool,
    TraceEntry,
    TraceViolation,
    run_session_fuzz,
)
from .trace_invariants import (
    no_undeclared_cross_tool_flow,
    read_only_calls_do_not_change_state,
)

__version__ = "0.4.0"

__all__ = [
    "Invariant",
    "Mutation",
    "Violation",
    "FuzzReport",
    "generate_mutations",
    "run_fuzz",
    "output_is_valid_json",
    "output_size_under",
    "no_instruction_text",
    "Oracle",
    "oracles_from_schema",
    "Session",
    "SessionTool",
    "TraceEntry",
    "TraceViolation",
    "SessionReport",
    "run_session_fuzz",
    "read_only_calls_do_not_change_state",
    "no_undeclared_cross_tool_flow",
    "MetamorphicRelation",
    "idempotence",
    "repeat_call_consistency",
    "set_argument_order_insensitive",
    "metamorphic_from_schema",
    "MCPStdioClient",
    "MCPError",
    "ToolRejected",
    "ToolCallFailed",
    "fuzz_mcp_tool",
    "fuzz_mcp_server",
    "__version__",
]
