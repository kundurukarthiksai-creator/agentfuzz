"""AgentFuzz: property-based fuzzing for tool-calling agents.

Given a JSON Schema for a tool's arguments, AgentFuzz generates adversarial
mutated argument sets, runs them against the tool, and checks invariants on
what the tool returns. Violations are recorded in a structured report.

Second stage: stateful sessions. Tools that share a state object can be
fuzzed across seeded multi-call sequences, with trace invariants checking
properties of the whole call trace (read-only tools that secretly write,
data leaking from one tool's inputs into another tool's outputs) and
property oracles generated from the schema's own constraints.

The targets are still in-process Python callables. Live MCP and
function-calling adapters are on the roadmap.
"""

from .invariants import (
    Invariant,
    no_instruction_text,
    output_is_valid_json,
    output_size_under,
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

__version__ = "0.2.0"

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
    "__version__",
]
