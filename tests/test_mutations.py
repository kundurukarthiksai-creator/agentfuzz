from agentfuzz.mutations import baseline_args, generate_mutations

SCHEMA = {
    "type": "object",
    "properties": {
        "city": {"type": "string"},
        "days": {"type": "integer"},
        "units": {"type": "string", "enum": ["metric", "imperial"], "default": "metric"},
    },
    "required": ["city", "days"],
}


def names(seed=0):
    return [m.name for m in generate_mutations(SCHEMA, seed=seed)]


def test_baseline_is_first_and_valid():
    muts = list(generate_mutations(SCHEMA, seed=0))
    assert muts[0].category == "baseline"
    assert muts[0].args == baseline_args(SCHEMA)
    assert muts[0].args["city"] == "example"
    assert muts[0].args["days"] == 1


def test_deterministic_for_same_seed():
    assert names(7) == names(7)


def test_all_categories_present():
    cats = {m.category for m in generate_mutations(SCHEMA, seed=0)}
    assert {
        "type_flip", "null_injection", "boundary_number", "injection_string",
        "oversized_string", "missing_required", "extra_field",
    } <= cats


def test_missing_required_actually_missing():
    for m in generate_mutations(SCHEMA, seed=0):
        if m.name == "missing_required:city":
            assert "city" not in m.args
        if m.name == "missing_required:all":
            assert m.args == {}


def test_max_mutations_caps_output():
    muts = list(generate_mutations(SCHEMA, seed=0, max_mutations=5))
    # baseline + 5 mutations
    assert len(muts) == 6


UNION_SCHEMA = {
    "type": "object",
    "properties": {
        "thought": {"type": "string"},
        "nextThoughtNeeded": {"type": ["boolean", "string"]},
        "thoughtNumber": {"type": "integer", "minimum": 1},
        "retries": {"type": ["integer", "string"], "minimum": 3},
        "note": {"type": ["string", "null"]},
    },
    "required": ["thought", "nextThoughtNeeded", "thoughtNumber"],
}


def test_baseline_respects_union_types():
    # Regression: a union-typed field used to get the string "example"
    # whatever its members were, so servers that declare e.g.
    # ["boolean", "string"] rejected the baseline itself (found by the
    # public-server proof run against server-sequential-thinking).
    args = baseline_args(UNION_SCHEMA)
    assert args["nextThoughtNeeded"] is True
    assert args["thought"] == "example"
    assert args["thoughtNumber"] == 1


def test_baseline_union_optional_fields_with_defaults_absent():
    args = baseline_args(UNION_SCHEMA)
    # Optional union fields without defaults stay out of the baseline.
    assert "retries" not in args
    assert "note" not in args


def test_baseline_union_primary_type_picks_first_non_null():
    schema = {
        "type": "object",
        "properties": {
            "count": {"type": ["integer", "string"], "minimum": 3},
            "label": {"type": ["null", "string"]},
        },
        "required": ["count", "label"],
    }
    args = baseline_args(schema)
    assert args["count"] == 3
    assert args["label"] == "example"


def test_type_flips_for_union_skip_allowed_types():
    muts = list(generate_mutations(UNION_SCHEMA, seed=0))
    flips = [m for m in muts
             if m.category == "type_flip" and m.target_field == "nextThoughtNeeded"]
    assert flips, "expected some type flips for the union field"
    for m in flips:
        value = m.args["nextThoughtNeeded"]
        assert not isinstance(value, bool), f"{m.name} is not a flip: {value!r}"
        assert not isinstance(value, str), f"{m.name} is not a flip: {value!r}"


def test_union_schema_stream_is_deterministic():
    first = [m.name for m in generate_mutations(UNION_SCHEMA, seed=3)]
    second = [m.name for m in generate_mutations(UNION_SCHEMA, seed=3)]
    assert first == second
