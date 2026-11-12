"""valkyrie_ir.jsonread: strict values, documents and JSON Lines with line numbers, sizes bounded, nothing skipped
quietly. Fixtures: synthetic text written by the tests."""

import pytest

from valkyrie_ir import jsonread as j


@pytest.mark.parametrize("text, kind", [
    ('{"a": 1, "a": 2}', "duplicate_key"), ("[NaN]", "non_finite_number"), ('{"x": -Infinity}', "non_finite_number"),
    ("1 2", "trailing_text"), ("[" * 250 + "]" * 250, "too_deep"), ('{"a":', "syntax"), ("", "syntax"),
])
def test_a_value_that_does_not_fit_is_an_error_of_its_kind(text, kind):
    with pytest.raises(j.JsonError) as e:
        j.parse_value(text)
    assert e.value.kind == kind and e.value.kind in j.ERROR_KINDS


def test_a_deep_value_inside_the_limit_parses_and_one_past_it_does_not():
    assert j.parse_value("[" * j.MAX_DEPTH + "]" * j.MAX_DEPTH) is not None
    with pytest.raises(j.JsonError):
        j.parse_value("[" * (j.MAX_DEPTH + 1) + "]" * (j.MAX_DEPTH + 1))


def test_an_array_gives_its_elements_with_their_lines():
    r = j.read_document('[\n {"a": 1},\n\n {"b": [1,\n 2]}, 3\n]\n')
    assert r.layout == "array" and [(x.line, x.index, x.value) for x in r.records] == [
        (2, 1, {"a": 1}), (4, 2, {"b": [1, 2]}), (5, 3, 3)]
    assert j.read_document("[]").records == [] and j.read_document(' {"v": 1} ').layout == "value"


@pytest.mark.parametrize("text, words", [
    ('[{"a": 1}, {bad}]', "element 2 of the array"), ('[{"a": 1} {"b": 2}]', "the array is not closed"),
    ("[1] x", "text after the array"), ("  ", "holds no JSON value"), ('{"a": 1, "a": 2}', "one key twice"),
])
def test_a_damaged_document_is_refused_whole(text, words):
    with pytest.raises(j.DocumentError) as e:
        j.read_document(text)
    assert words in str(e.value)


def test_too_many_records_stop_the_read_instead_of_cutting_it():
    with pytest.raises(j.DocumentError, match="more than 2 elements"):
        j.read_document("[1, 2, 3]", max_records=2)
    with pytest.raises(j.DocumentError, match="more than 2 records"):
        j.read_lines(["1\n", "2\n", "3\n"], max_records=2)


def test_json_lines_count_every_line_that_does_not_parse():
    r = j.read_lines(['{"a": 1}\n', "\n", "{bad\n", '{"a": 1, "a": 2}\n', "[1]\r\n", "  \n"])
    assert [(x.line, x.index) for x in r.records] == [(1, 1), (5, 4)]
    assert [(x.line, x.kind) for x in r.rejects] == [(3, "syntax"), (4, "duplicate_key")]
    assert r.blank_lines == 2 and "jo@" not in " ".join(x.message for x in r.rejects)


def test_a_message_never_shows_the_text():
    with pytest.raises(j.JsonError) as e:
        j.parse_value('{"secret": "jo@contoso.example" x}')
    assert "jo@" not in str(e.value)


def test_an_unpaired_surrogate_escape_is_an_error_of_its_own_kind():
    bs = chr(0x5C)
    for text in ('{"a": "x' + bs + 'ud83d"}', '{"x' + bs + 'udc00": 1}', '["' + bs + 'ud83d"]'):
        with pytest.raises(j.JsonError) as e:
            j.parse_value(text)
        assert e.value.kind == "unpaired_surrogate"
    # a pair is one character, and an escaped NUL is a character too
    assert j.parse_value('"' + bs + 'ud83d' + bs + 'ude00"') == chr(0x1F600)
    assert j.parse_value('"a' + bs + 'u0000b"') == "a" + chr(0) + "b"
    with pytest.raises(j.DocumentError, match="unpaired surrogate"):
        j.read_document('[1, "' + bs + 'ud83d"]')
