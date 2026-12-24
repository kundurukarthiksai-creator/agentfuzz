"""AgentFuzz: property-based fuzzing for tool-calling agents.

Given a JSON Schema for a tool's arguments, AgentFuzz generates adversarial
mutated argument sets, runs them against the tool, and checks invariants on
what the tool returns. Violations are recorded in a structured report.

Starter stage: the target is an in-process Python callable. Live MCP and
function-calling adapters are on the roadmap.
"""

from .invariants import (
    Invariant,
    no_instruction_text,
    output_is_valid_json,
    output_size_under,
)
from .mutations import Mutation, generate_mutations
from .runner import FuzzReport, Violation, run_fuzz

__version__ = "0.1.0"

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
    "__version__",
]
