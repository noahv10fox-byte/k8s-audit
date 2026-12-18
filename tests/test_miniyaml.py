from typing import Any

from k8s_audit.miniyaml import YamlError, _Parser, parse_documents


def docs(text: str) -> tuple[list[tuple[int, Any]], list[tuple[int, str]]]:
    return parse_documents(text)


def test_comments_quotes_and_document_markers() -> None:
    parsed, errors = docs(
        'a: "x\\"#not-comment" # trailing\n'
        "b: 'single''quote' # tail\n"
        'c: "escaped \\q"\n'
        "...\n"
        "---\n"
        "d: 1\n"
        "e: 2\n"
        "...\n"
    )
    assert errors == []
    first = parsed[0][1]
    assert first["a"] == 'x"#not-comment'
    assert first["b"] == "single'quote"
    assert first["c"] == "escaped \\q"
    assert parsed[1][1] == {"d": 1, "e": 2}
    only_comments, only_errors = docs("# comment\n   \n---\n# another\n")
    assert only_comments == [] and only_errors == []
    assert _Parser([]).parse() is None


def test_keys_and_inline_values() -> None:
    parsed, errors = docs(
        '"quoted:key": value\n'
        "'other': 1\n"
        'flow_map: { "a": 1, "b": [2, 3] }\n'
        'flow_list: [a, "b,c", [1, 2], { "k": "v" }]\n'
        "empty_list: []\n"
        "tilde: ~\n"
        "bool: False\n"
        "neg: -7\n"
        "flt: .5\n"
        "block: >-\n"
        "  one\n"
        "  two\n"
    )
    assert errors == []
    value = parsed[0][1]
    assert value["quoted:key"] == "value"
    assert value["other"] == 1
    assert value["flow_map"] == {"a": 1, "b": [2, 3]}
    assert value["flow_list"] == ["a", "b,c", [1, 2], {"k": "v"}]
    assert value["empty_list"] == []
    assert value["tilde"] is None
    assert value["bool"] is False
    assert value["neg"] == -7
    assert value["flt"] == 0.5
    assert value["block"] == "one two"
    assert docs("bad: {not json}\n")[1]
    assert docs("[not valid json]\n")[1]
    assert docs(": value\n")[1]
    assert docs("a:\nb: 2\n")[0][0][1] == {"a": None, "b": 2}


def test_sequence_forms_and_errors() -> None:
    parsed, errors = docs(
        "items:\n"
        "  -\n"
        "    a: 1\n"
        "  - key:\n"
        "    sub: 2\n"
        "  - key:\n"
        "  - name: |\n"
        "      literal\n"
        "      text\n"
        "  - |\n"
        "    line one\n"
        "    line two\n"
        "  -\n"
        "  - 'scalar: with colon'\n"
        "  - scalar\n"
    )
    assert errors == []
    items = parsed[0][1]["items"]
    assert items[0] == {"a": 1}
    assert items[1] == {"key": {"sub": 2}}
    assert items[2] == {"key": None}
    assert items[3] == {"name": "literal\ntext"}
    assert items[4] == "line one\nline two"
    assert items[5] is None
    assert items[6] == "scalar: with colon"
    assert items[7] == "scalar"

    assert docs("- a: 1\n  b: 2\n")[0][0][1] == [{"a": 1, "b": 2}]
    assert docs("a: 1\n  b: 2\n")[1]
    assert docs("a: 1\n- b\n")[1]
    assert docs("- a\n  b: 1\n")[1]
    assert docs("- a: 1\n   b: 2\n")[1]
    assert docs("a: 1\n\tb: 2\n")[1]
    assert docs("- a: [1, 2]\n")[0][0][1] == [{"a": [1, 2]}]
    assert docs("a:\n  - b\nc: 1\n")[0][0][1] == {"a": ["b"], "c": 1}
    assert YamlError(3, "x").line == 3
