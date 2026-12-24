"""Stateful sessions: fuzzing across calls, not just inside one call.

Single-call fuzzing cannot see a whole class of tool bugs: state that
leaks between calls. A counter that drifts, a read that quietly writes,
data written through one tool surfacing in another tool's output. Those
bugs live in the *trace*: the ordered record of calls, outputs, errors,
and the state before and after each call.

This module provides:

- ``SessionTool``: a named tool whose callable takes ``(state, args)``
  and shares one state object with the other tools in the session.
  Tools declare ``read_only`` so trace invariants can hold them to it.
- ``Session``: executes calls against the shared state and records a
  ``TraceEntry`` per call, with deep-copied state snapshots on both
  sides of the call. Scripted sequences (create, read, delete) are just
  successive ``session.call(...)`` invocations.
- ``run_session_fuzz``: generates seeded multi-tool call sequences,
  replays each against a fresh state, applies per-call invariants and
  oracles to every output, and trace invariants to the whole trace.
  Findings are recorded in a ``SessionReport`` with the full trace, so
  any finding replays by hand.
"""

from __future__ import annotations

import copy
import json
import random
from dataclasses import asdict, dataclass, field
from typing import Any, Callable, Iterable, Optional

from .invariants import Invariant
from .metamorphic import MetamorphicRelation
from .mutations import Mutation, baseline_args, generate_mutations
from .oracles import Oracle

StatefulToolFn = Callable[[Any, dict[str, Any]], Any]
TraceInvariant = Callable[[list["TraceEntry"]], Any]


@dataclass
class SessionTool:
    """One tool in a session.

    ``fn`` receives the shared state object and the argument dict, and
    returns anything. ``read_only`` is a promise the trace invariants
    can check: a read-only tool must leave observable state unchanged.
    """

    name: str
    fn: StatefulToolFn
    schema: dict[str, Any]
    read_only: bool = False


@dataclass
class TraceEntry:
    """One executed call, with the state on both sides of it."""

    index: int
    tool: str
    read_only: bool
    args: dict[str, Any]
    output: Any = None
    error: Optional[str] = None
    state_before: Any = None
    state_after: Any = None

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


class Session:
    """A shared state plus the trace of calls made against it."""

    def __init__(self, tools: Iterable[SessionTool], state: Any):
        self.tools: dict[str, SessionTool] = {t.name: t for t in tools}
        self.state = state
        self.trace: list[TraceEntry] = []

    def call(self, tool_name: str, args: dict[str, Any]) -> TraceEntry:
        """Execute one call, recording it whatever happens.

        A tool that raises does not break the session: the error is
        recorded on the entry and the (possibly partially mutated)
        state is snapshotted, because error-path state corruption is
        exactly what trace invariants exist to catch.
        """
        tool = self.tools[tool_name]
        entry = TraceEntry(
            index=len(self.trace),
            tool=tool_name,
            read_only=tool.read_only,
            args=copy.deepcopy(args),
            state_before=copy.deepcopy(self.state),
        )
        try:
            entry.output = tool.fn(self.state, copy.deepcopy(args))
        except Exception as exc:  # recorded, never propagated
            entry.error = f"{type(exc).__name__}: {exc}"
        entry.state_after = copy.deepcopy(self.state)
        self.trace.append(entry)
        return entry


@dataclass
class TraceViolation:
    invariant: str
    detail: str
    sequence: int
    call_index: Optional[int] = None
    tool: Optional[str] = None


@dataclass
class SessionReport:
    total_sequences: int = 0
    total_calls: int = 0
    violations: list[TraceViolation] = field(default_factory=list)
    traces: list[list[dict[str, Any]]] = field(default_factory=list)

    @property
    def ok(self) -> bool:
        return not self.violations

    def summary(self) -> dict[str, Any]:
        by_invariant: dict[str, int] = {}
        for v in self.violations:
            by_invariant[v.invariant] = by_invariant.get(v.invariant, 0) + 1
        return {
            "total_sequences": self.total_sequences,
            "total_calls": self.total_calls,
            "violations": len(self.violations),
            "by_invariant": by_invariant,
            "ok": self.ok,
        }

    def to_dict(self) -> dict[str, Any]:
        return {
            "summary": self.summary(),
            "violations": [asdict(v) for v in self.violations],
            "traces": self.traces,
        }

    def to_json(self, indent: int = 2) -> str:
        return json.dumps(self.to_dict(), indent=indent, default=str)

    def render_text(self) -> str:
        s = self.summary()
        lines = [
            "AgentFuzz session report",
            f"  sequences run: {s['total_sequences']}",
            f"  calls run:     {s['total_calls']}",
            f"  violations:    {s['violations']}",
        ]
        for v in self.violations:
            where = f"seq {v.sequence}"
            if v.call_index is not None:
                where += f", call {v.call_index}"
            lines.append(f"  - [{v.invariant}] ({where}) {v.detail}")
        return "\n".join(lines)


def _generate_sequence(
    tools: list[SessionTool],
    mutation_bank: dict[str, list[Mutation]],
    rng: random.Random,
    length: int,
) -> list[tuple[str, Mutation]]:
    steps: list[tuple[str, Mutation]] = []
    for _ in range(length):
        tool = rng.choice(tools)
        mutation = rng.choice(mutation_bank[tool.name])
        steps.append((tool.name, mutation))
    return steps


def run_session_fuzz(
    tools: Iterable[SessionTool],
    state_factory: Callable[[], Any],
    invariants: Iterable[Invariant] = (),
    trace_invariants: Iterable[TraceInvariant] = (),
    oracles: Iterable[Oracle] = (),
    metamorphic: Iterable[MetamorphicRelation] = (),
    seed: int = 0,
    num_sequences: int = 5,
    sequence_length: int = 12,
) -> SessionReport:
    """Fuzz multi-tool sessions and check invariants over whole traces.

    Each sequence runs against a fresh state from ``state_factory``.
    Calls are drawn deterministically from each tool's mutation stream
    (seeded by ``seed``), so a reported sequence replays exactly. A tool
    raising mid-sequence is recorded as a violation and the sequence
    continues; the trace still goes to the trace invariants, because a
    crash that also corrupts state is two findings, not zero.

    ``metamorphic`` relations (see ``agentfuzz.metamorphic``) run in a
    probe phase after the generated sequences: one extra sequence per
    tool, in its own fresh session, where the relations call that tool
    with its baseline arguments (interleaving its own mutations as
    probes). Sharing one session across a relation's calls is the
    point: state drift between identical calls is what the relations
    exist to catch. Probe sequences are appended to the report's
    traces and counted in ``total_sequences``.
    """
    tool_list = list(tools)
    invariant_list = list(invariants)
    trace_invariant_list = list(trace_invariants)
    oracle_list = list(oracles)
    metamorphic_list = list(metamorphic)
    mutation_bank = {
        t.name: list(generate_mutations(t.schema, seed=seed)) for t in tool_list
    }
    report = SessionReport()

    for seq_idx in range(num_sequences):
        rng = random.Random(seed * 100003 + seq_idx)
        session = Session(tool_list, state_factory())
        steps = _generate_sequence(tool_list, mutation_bank, rng, sequence_length)
        report.total_sequences += 1

        for tool_name, mutation in steps:
            entry = session.call(tool_name, mutation.args)
            report.total_calls += 1
            if entry.error is not None:
                report.violations.append(TraceViolation(
                    invariant="tool_did_not_raise",
                    detail=f"{tool_name} raised {entry.error} on {mutation.name}",
                    sequence=seq_idx, call_index=entry.index, tool=tool_name,
                ))
                continue
            for invariant in invariant_list:
                problem = invariant(entry.output)
                if problem is not None:
                    report.violations.append(TraceViolation(
                        invariant=getattr(invariant, "__name__", repr(invariant)),
                        detail=f"{mutation.name}: {problem}",
                        sequence=seq_idx, call_index=entry.index, tool=tool_name,
                    ))
            for oracle in oracle_list:
                problem = oracle(entry.args, entry.output)
                if problem is not None:
                    report.violations.append(TraceViolation(
                        invariant=getattr(oracle, "__name__", repr(oracle)),
                        detail=f"{mutation.name}: {problem}",
                        sequence=seq_idx, call_index=entry.index, tool=tool_name,
                    ))

        for trace_invariant in trace_invariant_list:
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
                    sequence=seq_idx,
                ))

        report.traces.append([e.to_dict() for e in session.trace])

    for tool in tool_list:
        if not metamorphic_list:
            break
        probe_session = Session(tool_list, state_factory())
        seq_idx = report.total_sequences
        report.total_sequences += 1
        base = baseline_args(tool.schema)
        probes = [
            m.args for m in mutation_bank[tool.name]
            if m.category != "baseline"
        ][:3]

        def make_call(session: Session, tool_name: str) -> Any:
            def call(args: dict[str, Any]) -> Any:
                entry = session.call(tool_name, args)
                if entry.error is not None:
                    raise RuntimeError(entry.error)
                return entry.output

            return call

        call = make_call(probe_session, tool.name)
        calls_before = len(probe_session.trace)
        for relation in metamorphic_list:
            problem = relation(call, copy.deepcopy(base), probes)
            if problem is not None:
                report.violations.append(TraceViolation(
                    invariant=getattr(relation, "__name__", repr(relation)),
                    detail=f"{tool.name}: {problem}",
                    sequence=seq_idx, tool=tool.name,
                ))
        report.total_calls += len(probe_session.trace) - calls_before
        report.traces.append([e.to_dict() for e in probe_session.trace])

    return report
