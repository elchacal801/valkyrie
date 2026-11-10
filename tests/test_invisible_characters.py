"""No literal invisible or bidirectional control character in the repository's text files.

The check reads every tracked file (``git ls-files``) that decodes as UTF-8 and fails, as ``file:line: U+XXXX``, for
each character in INVISIBLE: the bidirectional controls, the zero-width characters, and other characters that show
nothing or reorder what is shown. Such a character is written as an escape instead (``\\u202e`` in a Python string,
the text ``U+202E`` in prose), so that what a reader sees is what the file holds. A file that is not valid UTF-8
(a binary file, a UTF-16 fixture) is not read. EXCEPTIONS is empty: no tracked file needs one.
"""

import fnmatch
import subprocess
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent

INVISIBLE = {
    # bidirectional controls
    0x061C: "ARABIC LETTER MARK", 0x200E: "LEFT-TO-RIGHT MARK", 0x200F: "RIGHT-TO-LEFT MARK",
    0x202A: "LEFT-TO-RIGHT EMBEDDING", 0x202B: "RIGHT-TO-LEFT EMBEDDING", 0x202C: "POP DIRECTIONAL FORMATTING",
    0x202D: "LEFT-TO-RIGHT OVERRIDE", 0x202E: "RIGHT-TO-LEFT OVERRIDE", 0x2066: "LEFT-TO-RIGHT ISOLATE",
    0x2067: "RIGHT-TO-LEFT ISOLATE", 0x2068: "FIRST STRONG ISOLATE", 0x2069: "POP DIRECTIONAL ISOLATE",
    # zero-width characters
    0x200B: "ZERO WIDTH SPACE", 0x200C: "ZERO WIDTH NON-JOINER", 0x200D: "ZERO WIDTH JOINER",
    0x2060: "WORD JOINER", 0xFEFF: "ZERO WIDTH NO-BREAK SPACE", 0x180E: "MONGOLIAN VOWEL SEPARATOR",
    0x2061: "FUNCTION APPLICATION", 0x2062: "INVISIBLE TIMES", 0x2063: "INVISIBLE SEPARATOR",
    0x2064: "INVISIBLE PLUS",
    # other characters that show nothing, or break a line where the source shows none
    0x00AD: "SOFT HYPHEN", 0x034F: "COMBINING GRAPHEME JOINER", 0x2028: "LINE SEPARATOR",
    0x2029: "PARAGRAPH SEPARATOR", 0x115F: "HANGUL CHOSEONG FILLER", 0x1160: "HANGUL JUNGSEONG FILLER",
    0x3164: "HANGUL FILLER", 0xFFA0: "HALFWIDTH HANGUL FILLER", 0x2800: "BRAILLE PATTERN BLANK",
}
# File globs that may hold such a character, each with its reason. None is needed.
EXCEPTIONS: dict[str, str] = {}


def _tracked() -> list[str]:
    out = subprocess.run(["git", "ls-files", "-z"], cwd=ROOT, capture_output=True, check=True).stdout
    return [p for p in out.decode("utf-8").split("\0") if p]


def find(text: str) -> list[tuple[int, int]]:
    """(line, code point) of every INVISIBLE character in ``text``; lines are counted at line feeds only."""
    hits = []
    for n, line in enumerate(text.split("\n"), 1):
        hits += [(n, ord(ch)) for ch in line if ord(ch) in INVISIBLE]
    return hits


def test_the_check_finds_each_character_and_counts_lines_at_line_feeds():
    for cp in INVISIBLE:
        assert find("a\nb" + chr(cp) + "c\n") == [(2, cp)], hex(cp)
    assert find("plain text, café, 日本語, á\n") == []
    assert find("x\u2028y\nz\u202e") == [(1, 0x2028), (2, 0x202E)]


def test_no_tracked_text_file_holds_a_literal_invisible_or_bidirectional_character():
    hits = []
    for rel in _tracked():
        if any(fnmatch.fnmatch(rel, g) for g in EXCEPTIONS):
            continue
        path = ROOT / rel
        if not path.is_file():
            continue
        try:
            text = path.read_bytes().decode("utf-8")
        except UnicodeDecodeError:
            continue
        hits += [f"{rel}:{n}: U+{cp:04X} {INVISIBLE[cp]}" for n, cp in find(text)]
    assert not hits, "write these as escapes:\n" + "\n".join(hits)
