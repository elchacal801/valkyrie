"""valkyrie_ir.textio: encodings, byte order marks, UTF-16 and refusals with their reasons. Fixtures: synthetic bytes
written by the tests."""

import codecs

import pytest

from valkyrie_ir import textio as t


@pytest.mark.parametrize("data, enc, want", [
    (codecs.BOM_UTF8 + b"a,b\r\nc\n", None, ("utf-8", "utf-8", "byte_order_mark")),
    ("a,b\r\nc\n".encode("utf-16"), None, (None, None, "byte_order_mark")),
    (codecs.BOM_UTF16_BE + "a,b\r\nc\n".encode("utf-16-be"), "utf-16", ("utf-16-be", "utf-16-be", "byte_order_mark")),
    ("a,b\r\nc\n".encode("utf-16-le"), "utf-16", ("utf-16-le", None, "first_character")),
    ("a,b\r\nc\n".encode("utf-16-be"), "utf-16", ("utf-16-be", None, "first_character")),
    ("a,\u00e9\r\nc\n".encode("cp1252"), "cp1252", ("cp1252", None, "stated")),
    (b"a,b\r\nc\n", None, ("utf-8", None, "default")),
])
def test_the_encoding_is_decided_and_recorded(data, enc, want):
    text, d = t.decode(data, enc)
    assert text.replace("\u00e9", "b") == "a,b\r\nc\n"
    if want[0]:
        assert d.encoding == want[0] and d.bom == want[1]
    assert d.basis == want[2] and d.bytes_read == len(data) and d.lines == 2


def test_lines_keep_their_line_ends_and_a_carriage_return_inside_a_line():
    assert list(t.decode_lines([b"a\r\nb\rc\n", b"d"])) == ["a\r\n", "b\rc\n", "d"]
    # a character split over two chunks is decoded whole
    data = "x\u00e9y\n".encode("utf-8")
    assert list(t.decode_lines([data[:2], data[2:]])) == ["x\u00e9y\n"]


@pytest.mark.parametrize("data, enc, words", [
    (b"a\nb\x81c\n", None, "line 2: the bytes near offset 3 are not valid UTF-8 (for a file re-saved by Excel"),
    (b"ab\x00", None, "NUL characters (a UTF-16 file read as UTF-8"),
    (codecs.BOM_UTF32_LE + b"a\x00\x00\x00", None, "UTF-32 is not read"),
    (codecs.BOM_UTF16_LE + b"a\x00", "cp1252", "--encoding cp1252 was given, but the file starts with a UTF-16-LE"),
    (b"ab", "utf-16", "its first character does not show the byte order"),
    ("abc".encode("utf-16-le")[:-1], "utf-16", "ends inside a character"),
    (b"\x81", "cp1252", "not valid CP1252"),
    (b"x", "utf-32", "is not one of"),
])
def test_a_file_that_does_not_decode_is_refused_with_its_reason(data, enc, words):
    with pytest.raises(t.TextError) as e:
        t.decode(data, enc)
    assert words in str(e.value)


def test_a_file_over_the_byte_limit_is_refused():
    with pytest.raises(t.TextError, match="larger than 10 bytes"):
        t.decode(b"x" * 11, max_bytes=10)


def test_a_message_never_shows_the_text():
    secret = "jo@contoso.example\u202e"
    with pytest.raises(t.TextError) as e:
        t.decode(secret.encode("utf-8") + b"\x81")
    assert "jo@" not in str(e.value) and "\u202e" not in str(e.value)
