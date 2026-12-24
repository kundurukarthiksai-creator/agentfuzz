"""Property oracles derived from the schema itself.

A plain invariant sees only a tool's output. An oracle sees the
``(args, output)`` pair, which is what a contract check usually needs:
the schema already states part of the contract, so part of the checking
can be generated instead of hand-written.

``oracles_from_schema`` derives three families, one per constraint kind
the schema can express:

- **echo oracles** (required fields): when the output is a mapping that
  carries a required field under its own name, the value must be the
  value that was passed in. A tool that silently rewrites the caller's
  identifier or title is breaking the round-trip. The round-trip is
  only demanded for inputs that are themselves valid under the schema:
  a tool that normalises an out-of-enum or out-of-bounds input instead
  of echoing it is behaving correctly, so those cases are skipped.
- **bounds oracles** (``minimum`` / ``maximum``): when the output carries
  a numeric field under its schema name, the value must sit inside the
  schema's bounds. This checks the output side of the contract: a tool
  that echoes or clamps must still respect the range it declared.
- **enum oracles** (``enum``): when the output carries the field, the
  value must be one of the declared members.

Oracles only fire when the output actually carries the field; a tool
whose output shape omits the field is not penalised for a contract it
never claimed. Oracles run anywhere plain invariants do: pass them to
``run_fuzz(..., oracles=...)`` or to the session runner.
"""

from __future__ import annotations

from typing import Any, Callable, Optional

Oracle = Callable[[dict[str, Any], Any], Optional[str]]


def _output_field(output: Any, name: str) -> tuple[bool, Any]:
    if isinstance(output, dict) and name in output:
        return True, output[name]
    return False, None


def oracles_from_schema(schema: dict[str, Any]) -> list[Oracle]:
    """Generate oracles from a tool argument schema's constraints."""
    props: dict[str, Any] = schema.get("properties", {})
    required: list[str] = list(schema.get("required", []))
    oracles: list[Oracle] = []

    for name in required:
        prop = props.get(name, {})

        def make_echo(field: str, prop: dict[str, Any]) -> Oracle:
            def _input_valid(value: Any) -> bool:
                if "enum" in prop and value not in prop["enum"]:
                    return False
                if prop.get("type") in ("integer", "number"):
                    if isinstance(value, bool) or not isinstance(value, (int, float)):
                        return False
                    if prop.get("type") == "integer" and isinstance(value, float) \
                            and not value.is_integer():
                        return False
                    if "minimum" in prop and value < prop["minimum"]:
                        return False
                    if "maximum" in prop and value > prop["maximum"]:
                        return False
                return True

            def check(args: dict[str, Any], output: Any) -> Optional[str]:
                present, value = _output_field(output, field)
                if (
                    present
                    and field in args
                    and _input_valid(args[field])
                    and value != args[field]
                ):
                    return (
                        f"required field {field!r} echoed as {value!r}, "
                        f"not the supplied {args[field]!r}"
                    )
                return None

            check.__name__ = f"oracle:echo:{field}"
            return check

        oracles.append(make_echo(name, prop))

    for name, prop in props.items():
        if prop.get("type") in ("integer", "number") and (
            "minimum" in prop or "maximum" in prop
        ):
            lo = prop.get("minimum")
            hi = prop.get("maximum")

            def make_bounds(field: str, lo: Any, hi: Any) -> Oracle:
                def check(args: dict[str, Any], output: Any) -> Optional[str]:
                    present, value = _output_field(output, field)
                    if not present:
                        return None
                    if isinstance(value, bool) or not isinstance(value, (int, float)):
                        return f"field {field!r} in output is not numeric: {value!r}"
                    if lo is not None and value < lo:
                        return f"field {field!r} in output is {value}, below minimum {lo}"
                    if hi is not None and value > hi:
                        return f"field {field!r} in output is {value}, above maximum {hi}"
                    return None

                check.__name__ = f"oracle:bounds:{field}"
                return check

            oracles.append(make_bounds(name, lo, hi))

        if "enum" in prop and prop["enum"]:
            members = list(prop["enum"])

            def make_enum(field: str, members: list[Any]) -> Oracle:
                def check(args: dict[str, Any], output: Any) -> Optional[str]:
                    present, value = _output_field(output, field)
                    if present and value not in members:
                        return (
                            f"field {field!r} in output is {value!r}, "
                            f"not one of {members!r}"
                        )
                    return None

                check.__name__ = f"oracle:enum:{field}"
                return check

            oracles.append(make_enum(name, members))

    return oracles
