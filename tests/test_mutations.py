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
