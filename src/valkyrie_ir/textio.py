"""Text decoding for the evidence readers of the Microsoft 365 packs: encodings, byte order marks and UTF-16, read
from a stream of byte chunks, with a refusal that says why and where.

decode_lines(chunks, encoding=None) yields the lines of a file (each with its line feed, a carriage return kept
where the file has one) and fills a Decoding with what was decided:

- **Byte order marks.** A UTF-8 mark (EF BB BF) reads the file as UTF-8, a UTF-16 mark (FF FE, FE FF) as UTF-16 of
  that byte order; the mark is not part of the text, and ``bom`` records it. A UTF-32 mark (FF FE 00 00,
  00 00 FE FF) refuses the file: UTF-32 is not read.
- **Encodings.** ENCODINGS: ``utf-8`` (the default), ``utf-16`` (by its mark, else by the first character: a file
  whose first two bytes are one NUL and one other byte gives the order; any other is refused), ``cp1252`` and
  ``latin-1``. A stated encoding that a byte order mark contradicts is refused.
- **Refusals** (TextError) name the line and the byte offset where decoding stopped and the reason: bytes that are
  not valid in the encoding (with the advice to state ``--encoding cp1252`` for a file re-saved by Excel), NUL
  characters in the text (a UTF-16 file read as UTF-8 shows them), an odd number of bytes in UTF-16, or more bytes
  than ``max_bytes``. A message never shows the file's text.

Nothing is skipped or replaced: a file decodes whole or is refused. Pure Python, standard library only.
"""

import codecs
from dataclasses import dataclass

ENCODINGS = ("utf-8", "utf-16", "cp1252", "latin-1")
BOMS = ((codecs.BOM_UTF32_LE, "utf-32-le"), (codecs.BOM_UTF32_BE, "utf-32-be"), (codecs.BOM_UTF8, "utf-8"),
        (codecs.BOM_UTF16_LE, "utf-16-le"), (codecs.BOM_UTF16_BE, "utf-16-be"))
MAX_BYTES = 64 * 1024 ** 3      # the most bytes one file may decode from, by default


class TextError(ValueError):
    """A file that does not decode; the message names where and why, never the text."""


@dataclass
class Decoding:
    encoding: str = "utf-8"       # the codec used: utf-8, utf-16-le, utf-16-be, cp1252 or latin-1
    bom: str | None = None        # the byte order mark read, by its encoding name
    basis: str = "default"        # default | stated (--encoding) | byte_order_mark | first_character
    bytes_read: int = 0
    lines: int = 0

    def as_entry(self) -> dict:
        return {"encoding": self.encoding, "byte_order_mark": self.bom, "encoding_basis": self.basis}


def detect(head: bytes, stated: str | None, d: Decoding) -> int:
    """Decide the codec from the first bytes and the stated encoding; return the length of the mark to skip."""
    for mark, name in BOMS:
        if head.startswith(mark):
            if name.startswith("utf-32"):
                raise TextError("line 1: the file starts with a UTF-32 byte order mark; UTF-32 is not read "
                                "(convert a copy to UTF-8 and intake the copy)")
            family = "utf-16" if name.startswith("utf-16") else "utf-8"
            if stated is not None and stated != family:
                raise TextError(f"line 1: --encoding {stated} was given, but the file starts with a {name.upper()} "
                                f"byte order mark")
            d.encoding, d.bom, d.basis = name, name, "byte_order_mark"
            return len(mark)
    if stated is None:
        d.encoding, d.basis = "utf-8", "default"
    elif stated == "utf-16":
        if len(head) >= 2 and head[0] != 0 and head[1] == 0:
            d.encoding = "utf-16-le"
        elif len(head) >= 2 and head[0] == 0 and head[1] != 0:
            d.encoding = "utf-16-be"
        else:
            raise TextError("line 1: --encoding utf-16 was given, but the file has no byte order mark and its first "
                            "character does not show the byte order")
        d.basis = "first_character"
    else:
        d.encoding, d.basis = stated, "stated"
    return 0


def decode_lines(chunks, encoding: str | None = None, *, decoding: Decoding | None = None, max_bytes: int = MAX_BYTES):
    """The lines of the text the byte chunks decode to (module docstring). ``encoding`` is the stated encoding
    (``--encoding``), or None. ``decoding`` receives what was decided and counted."""
    if encoding is not None and encoding not in ENCODINGS:
        raise TextError(f"--encoding {encoding!r} is not one of {', '.join(ENCODINGS)}")
    d = decoding if decoding is not None else Decoding()
    it = iter(chunks)
    head = b""
    for chunk in it:   # enough bytes to read a byte order mark
        head += chunk
        if len(head) >= 4:
            break
    skip = detect(head, encoding, d)
    decoder = codecs.getincrementaldecoder(d.encoding)(errors="strict")
    line_no, pending, offset = 1, "", 0

    def pieces():
        yield head[skip:], skip
        for c in it:
            yield c, 0

    for chunk, lead in pieces():
        d.bytes_read += len(chunk) + lead
        if d.bytes_read > max_bytes:
            raise TextError(f"the file is larger than {max_bytes:,} bytes, the most this reader takes")
        try:
            text = decoder.decode(chunk)
        except UnicodeDecodeError as e:
            # e.object is the bytes the decoder held back from the previous chunk (a character cut between two
            # chunks) followed by this chunk, so e.start counts from the first held-back byte
            held = len(e.object) - len(chunk)
            at = offset + lead - held + e.start
            here = line_no + pending.count("\n") + e.object[:e.start].decode(d.encoding, "replace").count("\n")
            raise TextError(_bad_bytes(d, here, at)) from None
        offset += len(chunk) + lead
        if "\x00" in text:
            n = line_no + pending.count("\n") + text[:text.index("\x00")].count("\n")
            raise TextError(f"line {n}: the text holds NUL characters"
                            + (" (a UTF-16 file read as UTF-8 shows them: give --encoding utf-16)"
                               if d.encoding == "utf-8" else ""))
        pending += text
        parts = pending.split("\n")
        pending = parts.pop()
        for p in parts:
            d.lines += 1
            line_no += 1
            yield p + "\n"
    try:
        tail = decoder.decode(b"", final=True)
    except UnicodeDecodeError:
        raise TextError(_bad_bytes(d, line_no + pending.count("\n"), offset) + " (the file ends inside a "
                        "character)") from None
    pending += tail
    if pending:
        d.lines += 1
        yield pending


def _bad_bytes(d: Decoding, line: int, at: int) -> str:
    msg = f"line {line}: the bytes near offset {at:,} are not valid {d.encoding.upper()}"
    if d.encoding == "utf-8":
        msg += " (for a file re-saved by Excel on Windows, give --encoding cp1252)"
    return msg


def decode(data: bytes, encoding: str | None = None, *, max_bytes: int = MAX_BYTES) -> tuple[str, Decoding]:
    """The whole text of ``data`` and its Decoding (decode_lines on one chunk)."""
    d = Decoding()
    text = "".join(decode_lines([data], encoding, decoding=d, max_bytes=max_bytes))
    return text, d
