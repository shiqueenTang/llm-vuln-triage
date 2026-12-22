from vulntriage.schema import parse_verdict, strict_json_schema

GOOD = ('{"verdict": "true_positive", "priority": "P1", "cwe": "CWE-89", "reasoning": "r", '
        '"fix_suggestion": "f", "cited_sources": ["kb:CWE-89#overview"], "injection_suspected": false}')


def test_parses_clean_json():
    v, err = parse_verdict(GOOD)
    assert err is None
    assert v.verdict == "true_positive" and v.priority == "P1" and v.cwe == "CWE-89"


def test_tolerates_surrounding_text_and_case():
    text = "Here you go:\n" + GOOD.replace('"P1"', '"p1"').replace("true_positive", "True Positive") + "\nthanks"
    v, err = parse_verdict(text)
    assert err is None
    assert v.priority == "P1" and v.verdict == "true_positive"


def test_normalises_cwe_forms():
    v, _ = parse_verdict(GOOD.replace('"CWE-89"', '"cwe 89"'))
    assert v.cwe == "CWE-89"
    v, _ = parse_verdict(GOOD.replace('"CWE-89"', "89"))
    assert v.cwe == "CWE-89"


def test_rejects_values_outside_the_scale():
    v, err = parse_verdict(GOOD.replace('"P1"', '"High"'))
    assert v is None and "priority" in err
    v, err = parse_verdict(GOOD.replace('"true_positive"', '"resolved"'))
    assert v is None


def test_rejects_non_json():
    v, err = parse_verdict("I think this is a false positive.")
    assert v is None and err


def test_strict_schema_has_enums_and_requires_all_fields():
    s = strict_json_schema()
    assert s["properties"]["verdict"]["enum"] == ["true_positive", "false_positive"]
    assert s["properties"]["priority"]["enum"] == ["P1", "P2", "P3", "P4"]
    assert set(s["required"]) == set(s["properties"])
    # Ollama 0.7 rejects these keywords; make sure none slipped in
    dumped = str(s)
    for kw in ("pattern", "maxLength", "maxItems", "$defs"):
        assert kw not in dumped
