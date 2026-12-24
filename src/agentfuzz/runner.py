"""The fuzz runner.

Applies generated mutations to a tool callable and checks invariants on
every output. A tool callable takes the argument dict and returns anything;
raising is recorded, never propagated: a crash on adversarial input is a
finding, not a runner failure.

The report is the artefact: which mutation, which invariant, what the tool
did. Every violation carries the exact argument set, so any finding can be
replayed by hand.
"""

from __future__ import annotations

import copy
import json
from dataclasses import asdict, dataclass, field
from typing import Any, Callable, Iterable, Optional

from .invariants import Invariant
from .metamorphic import MetamorphicRelation
from .mutations import baseline_args, generate_mutations
from .oracles import Oracle

ToolFn = Callable[[dict[str, Any]], Any]


@dataclass
class Violation:
    mutation: str
    category: str
    invariant: str
    detail: str
    args: dict[str, Any]


@dataclass
class FuzzReport:
    total_cases: int = 0
    baseline_ok: Optional[bool] = None
    violations: list[Violation] = field(default_factory=list)

    @property
    def ok(self) -> bool:
        return not self.violations

    def summary(self) -> dict[str, Any]:
        by_invariant: dict[str, int] = {}
        for v in self.violations:
            by_invariant[v.invariant] = by_invariant.get(v.invariant, 0) + 1
        return {
            "total_cases": self.total_cases,
            "baseline_ok": self.baseline_ok,
            "violations": len(self.violations),
            "by_invariant": by_invariant,
            "ok": self.ok,
        }

    def to_dict(self) -> dict[str, Any]:
        return {
            "summary": self.summary(),
            "violations": [asdict(v) for v in self.violations],
        }

    def to_json(self, indent: int = 2) -> str:
        return json.dumps(self.to_dict(), indent=indent, default=str)

    def render_text(self) -> str:
        s = self.summary()
        lines = [
            "AgentFuzz report",
            f"  cases run:   {s['total_cases']}",
            f"  baseline ok: {s['baseline_ok']}",
            f"  violations:  {s['violations']}",
        ]
        for v in self.violations:
            lines.append(f"  - [{v.invariant}] {v.mutation}: {v.detail}")
        return "\n".join(lines)


def run_fuzz(
    tool: ToolFn,
    schema: dict[str, Any],
    invariants: Iterable[Invariant],
    seed: int = 0,
    max_cases: int | None = None,
    oracles: Iterable[Oracle] = (),
    metamorphic: Iterable[MetamorphicRelation] = (),
) -> FuzzReport:
    """Fuzz ``tool`` with mutations generated from ``schema``.

    The baseline case runs first; if the tool fails on valid input the
    report says so (``baseline_ok`` False) and the run continues, because a
    tool that is broken on valid input is exactly what fuzzing exists to
    surface.

    ``oracles`` are args-aware checks (see ``agentfuzz.oracles``): each
    receives the exact argument dict and the output, for contract
    properties a plain output-only invariant cannot express.

    ``metamorphic`` relations (see ``agentfuzz.metamorphic``) run after
    the mutation stream, against the baseline argument set, with a few
    mutated argument sets as interleaving probes. They are opt-in
    because they state properties of the tool (read-only, pure,
    set-valued arguments) that only the tool's author can promise.
    Their extra calls are not counted in ``total_cases``; a failed
    relation is recorded as a violation with category ``metamorphic``.
    """
    invariant_list = list(invariants)
    oracle_list = list(oracles)
    metamorphic_list = list(metamorphic)
    report = FuzzReport()

    for mutation in generate_mutations(schema, seed=seed):
        if max_cases is not None and report.total_cases >= max_cases:
            break
        report.total_cases += 1
        try:
            output = tool(mutation.args)
        except Exception as exc:  # a crash on adversarial input is a finding
            if mutation.category == "baseline":
                report.baseline_ok = False
            report.violations.append(Violation(
                mutation=mutation.name, category=mutation.category,
                invariant="tool_did_not_raise",
                detail=f"tool raised {type(exc).__name__}: {exc}",
                args=mutation.args,
            ))
            continue
        if mutation.category == "baseline":
            report.baseline_ok = True
        for invariant in invariant_list:
            problem = invariant(output)
            if problem is not None:
                report.violations.append(Violation(
                    mutation=mutation.name, category=mutation.category,
                    invariant=getattr(invariant, "__name__", repr(invariant)),
                    detail=problem,
                    args=mutation.args,
                ))
        for oracle in oracle_list:
            problem = oracle(mutation.args, output)
            if problem is not None:
                report.violations.append(Violation(
                    mutation=mutation.name, category=mutation.category,
                    invariant=getattr(oracle, "__name__", repr(oracle)),
                    detail=problem,
                    args=mutation.args,
                ))

    if metamorphic_list:
        base = baseline_args(schema)
        probes = [
            m.args
            for m in generate_mutations(schema, seed=seed)
            if m.category != "baseline"
        ][:3]

        def call(args: dict[str, Any]) -> Any:
            return tool(copy.deepcopy(args))

        for relation in metamorphic_list:
            problem = relation(call, copy.deepcopy(base), probes)
            if problem is not None:
                report.violations.append(Violation(
                    mutation="metamorphic",
                    category="metamorphic",
                    invariant=getattr(relation, "__name__", repr(relation)),
                    detail=problem,
                    args=base,
                ))
    return report
