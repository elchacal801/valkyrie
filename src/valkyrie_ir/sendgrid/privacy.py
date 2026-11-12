"""Recipient privacy for the shareable SendGrid outputs: one normalization, one recipient name set per case, masking
by lookup, and a gate that checks every shareable output before it is recorded, every question row before it is
sent to a model, and every model or analyst answer before it is written or imported. The name set is built from the
column mapped to the recipient field; evidence without one (missing_recipient_column) refuses the shareable outputs
unless the analyst gives --no-recipient-column, and then every From local part is shown as <masked>.

Normalization (used for every comparison and every grouping key): Unicode NFC; invisible and format characters
removed (category Cf, which holds the zero-width characters, the bidi controls and the soft hyphen, plus the
variation selectors, the combining grapheme joiner, the Hangul filler characters and the blank Braille pattern); then
NFKC and case folding. Addresses and domains are read on that form (accents kept, so 'bücher.example' is
xn--bcher-kva.example). Names are compared on a folded form: accents and enclosing marks also stripped ('José'
matches jose), a short table of look-alike letters read as the Latin letter they imitate (Cyrillic 'а', Greek 'ο',
small capitals such as 'ʙ', and Cyrillic and Greek capitals that look like a Latin capital, such as 'Т' and 'Ν'),
Unicode hyphens and dashes read as '-', and white space read as one space. Text is shown as written (NFC, invisible
characters removed) with the masks applied at the positions found on the folded form.

Addresses (find_addresses): '@' written as '@', as 'at' or '@' in brackets ('(at)', '[@]', '{at}', '<at>', '<@>'),
as an HTML character reference ('&#64;', '&#x40;', '&commat;'), or as '%40', '%2540' or '=40', and '.' written as
'.', as '.', 'dot', 'punto', 'punkt' or 'point' in brackets ('[.]', '(.)', '<.>', '<dot>', '(punto)'), as ' dot ', as
an HTML character reference ('&#46;', '&#x2e;', '&period;'), or as '%2e', '%252e' or '=2e', make an e-mail-like
address whatever the address; with spaces around '@' or '.', or 'at' as a word ('jo at harbourline dot example',
'first dot last at domain dot tld'), only an address that reads as a recipient address of the case counts. A
recipient address is also found where it ends a longer local part after '%', '=', '/', '?', '~' or '#', or after a
percent-encoded or quoted-printable byte ('fe80::4%jo@harbourline.example', 'u%3djo@harbourline.example'). In a
From domain or link host (Names.mask_host), a label, or a run of up to ENCODED_LABELS labels, that holds an
e-mail-like address in hex or base64 (any letter case, encoded_address) becomes <email>. Other forms are not read.

Recipient name set, built once per case from the recipient addresses (normalized as above), each local part also in
its German spellings ('jürgen', 'juergen', 'jurgen'), each part in each of its spellings ('Juergen Schäfer' is a
spelling of jürgen.schäfer):
- mailbox names: every local part, and the local part without its '+tag';
- joined names: a local part split by '.', '_', '-' or '+' gives its parts joined with a space and without
  separators ('first.last': 'first last' and 'firstlast'), and for two parts the reverse without separators
  ('lastfirst');
- full names: the mailbox name of a local part of two or more parts, and its joined names without separators, when
  its parts are not all common words (knowledge.common_words);
- name pairs: two neighboring parts of a local part, in either order, with any one separator ('.', '_', '-', '+',
  '/', a space, ', ' or '. '), one initial ('First M. Last') or one word of two or more letters that is not a
  function word ('First Middle Last') between them ('first_last', 'Last, First', 'last/first'); for a part of one
  letter between two longer parts, the parts around it and the part before it with the letter joined to the part
  after it ('anna.o-brien': 'Anna Brien', 'Anna O'Brien', 'Anna O-Brien', 'Anna OBrien'); and for two parts the first
  letter of the first part before the second, after '.', ' ', '-' or '_' ('F. Last', 'F-Last'), or after it ('Last
  F.');
- pieces (only for a local part with separators): its parts, and the runs of two or more letters in a part that
  holds digits ('garcia' in maria.garcia5). Pieces are kept apart: they are used only in the owning recipient's own
  records, in text that names the owning recipient's domain, and in text sent to few organizations that include the
  owner's (a lure naming a colleague).

Masking by lookup. Text is split into tokens (runs of letters, runs of digits, and every other character on its
own); every run of tokens is looked up, and so is a run of single letters written with spaces ('j s m i t h'). For
the names of the record's own recipient and of colleagues, a run of letters is also split where a lower-case letter
is followed by a capital ('VoicemailFromJsmith' is also read as 'voicemail', 'from', 'jsmith'). In subjects, bounce
and deferral reasons, From display names and From local parts:
- a mailbox name or joined name of 3 or more characters, and a name pair, is masked wherever it appears, whatever
  it is; a full name joined without separators of JOINED_MIN or more characters also inside a longer word
  ('noreplytinaturner');
- the names of each record's own recipient (mailbox name, joined names, pieces) are masked whatever their length,
  and its mailbox and joined names of 5 or more characters also inside a longer word ('noreplyjsmith');
- a mailbox name or joined name of 3 or more characters of a recipient at an organization domain the text was sent
  to is also masked where it stands in a word written in camel case ('VoicemailFromJsmith', 'JsmithDocs');
- in text sent to at most COLLEAGUE_ORGS organization domains (a lure naming a colleague): the pieces of 2 or more
  letters (not function words) of recipients at those domains ('Tina shared a file'), and their mailbox and joined
  names of 5 or more characters that are not common words, also inside a longer word ('jsmithceo');
- a mailbox name of 1 or 2 characters is also masked in subjects sent to a colleague at the same organization domain
  (not at a consumer mailbox domain); one that is also a function word of a language the guesser knows ('a', 'is',
  'on') only when the text was sent to at most three organization domains (a lure naming a colleague, not a text
  sent to many organizations). For subjects this is decided per subject with its numbers read as one ('Invoice 100
  from jo' and 'Invoice 200 from jo' take the same masks);
- every name of a recipient whose domain the text names (Unicode or xn--, with '.' in any form above, or a
  subdomain of it) is masked; a recipient domain the text names is itself left as it is;
- a name before a Japanese, Chinese or Korean honorific ('山田太郎様', '김민수님') becomes <rcpt-name>.
In domains (From domains, link hosts) only the labels in front of the public suffix are looked up, and an 'xn--'
label is looked up in its Unicode form; only full names, name pairs (not of two common words) and the names (and in
link hosts the domains, as <rcpt-domain>) of the own recipients are masked, the latter only when the domain holds
them for every recipient whose records hold it (a domain made per recipient); a piece that holds no letter (the '2'
of anna-2, the '1985' of tom.1985) is not looked up in a domain. So a label that equals some other
recipient's mailbox name leaves an indicator domain readable. A mailbox name becomes <rcpt-mailbox>; a piece, joined
name or name pair becomes <rcpt-name> (one per part, separators kept). The masks of a text are decided once over all
records that hold it and applied to every row that shows it. An e-mail-like address becomes <email>, and so does a
recipient address written in any other form (see Addresses).

The gate (``Gate``) scans finished outputs: (a) any recipient address in any form refuses the output; (b) any token
run in the recipient name set of 4 or more characters, with a letter, any name pair, and any full name joined without
separators of JOINED_MIN or more characters inside a longer word that is not a word the tool writes, outside a mask
is masked in place. Words the tool writes itself (column names, fixed report text, vocabularies), the domains of
recipients and their organizations, the registrable domains of senders that hold no recipient name, MX hosts, and
the From domains, their registrable domains and the link hosts as the analysis shows them are not counted under (b).

Answers (``Gate.answer``): a value that holds a recipient address in any form is refused; in the others e-mail-like
addresses and recipient addresses written in other forms become <email> and names are masked as under (b). Model
replies kept in a transcript (``Gate.clean_reply``) are treated the same way, also with their JSON string escapes
decoded, and a value that still holds a recipient address is withheld.
"""

import ast
import bisect
import csv
import json
import os
import re
import unicodedata
from pathlib import Path

from valkyrie_ir.case import CaseError

MBOX = "<rcpt-mailbox>"
NAME = "<rcpt-name>"
EMAIL = "<email>"
RDOM = "<rcpt-domain>"
LOCAL_MASKED = "<masked>"   # every From local part, when some evidence has no recipient column
NO_RECIPIENT_COLUMN = "--no-recipient-column"
GLOBAL_MIN = 3          # a mailbox or joined name this long is masked wherever it appears
SUBSTRING_MIN = 5       # own and colleagues' mailbox and joined names this long are masked inside longer words too
SUBSTRING_MAX = 64      # longest name looked for inside a longer word
JOINED_MIN = 8          # a full name joined without separators this long is masked inside longer words anywhere
GATE_MIN = 4            # the gate masks names of this length (with a letter) that are left outside a mask
COLLEAGUE_ORGS = 3      # a text sent to at most this many organization domains is read as sent to colleagues
PAIR_MIN = 5            # letters a name pair needs (both parts together)
_BIG = 1 << 30          # priority of an <email> mask over name masks

# Placeholders the tool writes (never read as names).
# A SendGrid API key value ('SG.', the key ID, '.', the secret) on folded text: shown as <api key> wherever text
# is masked. The pattern starts where a token starts and its parts are runs of one character class.
API_KEY = "<api key>"
SENDGRID_KEY = re.compile(r"(?<![a-z0-9_.\-])sg\.[a-z0-9_\-]{16,}\.[a-z0-9_\-]{16,}")
PLACEHOLDER = re.compile(r"<(?:rcpt-[a-z-]+|email|recipient address|various from addresses|several domains"
                         r"|withheld: same address as the recipient|withheld: holds a recipient address|api key"
                         r"|masked)>", re.I)
ATOM = re.compile(r"[^\W\d_]+|\d+|\S")
LETTERS = re.compile(r"[^\W\d_]+")
# '@' percent-encoded once or more ('%40', '%2540').
_PCT_AT = r"%(?:25)*40"
# An e-mail-like token on normalized text (NFKC turns '＠' and '﹫' into '@'). It starts where a token starts, so a
# long token without '@' is read once.
EMAIL_TOKEN = re.compile(r"(?<![^\s<>()\[\]\"',;:])[^\s<>()\[\]\"',;:]*(?:@|" + _PCT_AT + r")[^\s<>()\[\]\"',;:]+")
_LABEL = r"(?:[^\W_]|-)+"
_HS = r"[^\S\n]"   # white space other than a line break (line numbers stay right)
_BO, _BC = r"[\(\[\{<]", r"[\)\]\}>]"
# HTML character references for '@' and '.' ('&#64;', '&#x40;', '&commat;'; '&#46;', '&#x2e;', '&period;'; a numeric
# one also without its ';'), and '.' percent-encoded ('%2e', '%252e') or quoted-printable ('=2e').
_AT_REF = r"&#0*64(?:;|(?!\d))|&#x0*40(?:;|(?![0-9a-f]))|&commat;"
_DOT_REF = r"&#0*46(?:;|(?!\d))|&#x0*2e(?:;|(?![0-9a-f]))|&period;|%(?:25)*2e|=2e"
# '@' and '.' as an address is written out to get past filters. Tight forms read as an address whatever the address
# ('@', '[@]', '(at)', '{at}', '<at>', '<@>', the references above, '%40', '%2540', '=40'; '.', '[.]', '(.)', '<.>',
# '(dot)', '<dot>', '(punto)', ' dot ', the references above); loose forms ('name @ domain', 'name at domain',
# 'domain . tld') only when the address is a recipient address of the case, since 'at' is also a word and a period
# also ends a sentence.
_AT_T = (r"@|" + _AT_REF + "|" + _PCT_AT + r"|=40|" + _HS + "*" + _BO + _HS + r"*(?:at|@)" + _HS + "*" + _BC + _HS
         + "*")
_DOT_B = (_HS + "*" + _BO + _HS + r"*(?:dot|\.|punto|punkt|point)" + _HS + "*" + _BC + _HS + r"*|" + _HS + r"+dot"
          + _HS + r"+|" + _DOT_REF)
_AT_TIGHT = r"(?:" + _AT_T + r")"
_AT_ANY = r"(?:" + _AT_T + r"|" + _HS + r"*@" + _HS + r"*|" + _HS + r"+at" + _HS + r"+)"
_DOT_TIGHT = r"(?:[.。]|" + _DOT_B + r")"
# The longest separator first, so that a split reads '. ' as one separator.
_DOT_ANY = r"(?:" + _HS + r"*[.。]" + _HS + r"*|" + _DOT_B + r")"
_AT_TIGHT_RE = re.compile(_AT_TIGHT)
_DOT_TIGHT_RE = re.compile(_DOT_TIGHT)
_DOT_ANY_RE = re.compile(_DOT_ANY)
_SEG = r"(?:[\w+\-]|%(?!(?:25)*(?:40|2e)))+"
# An address in any of those forms, on normalized text: a local part of up to eight parts, '@' in any form, a domain
# of two to ten labels (the repeats are bounded so that a long run of dots is read in linear time).
ADDRESS = re.compile(r"(?<![\w.%+\-])(?P<l>" + _SEG + r"(?:" + _DOT_ANY + _SEG + r"){0,7})(?P<a>" + _AT_ANY
                     + r")(?P<d>" + _LABEL + r"(?:" + _DOT_ANY + _LABEL + r"){1,9})")
_PCT_AT_RE = re.compile(_PCT_AT)
# A quoted local part with the '@' (in a tight form) and the domain token after it ('"first last"@domain'): the quotes
# and what they hold belong to the address. The quoted text is bounded, so a long run of quotes is read in linear time.
_QUOTED_LOCAL = r'"(?:[^"\\\n]|\\[^\n]){1,64}"'
QUOTED_ADDRESS = re.compile(_QUOTED_LOCAL + _AT_TIGHT + r"[^\s<>()\[\]\"',;:]+")
_ADDRESS_HINT = re.compile(r"@|" + _PCT_AT + r"|=40|&#|&commat;|" + _BO + _HS + r"*at\b|\sat\s")
_AT = r"(?:[\(\[\{<]\s*(?:at|@)\s*[\)\]\}>]|" + _AT_REF + ")"
AT_FORMS = re.compile(r"\s*" + _AT + r"\s*")
# A domain as written in a text: labels separated by '.', '。', '[.]', '(.)', '<.>', '(dot)', '<dot>', '(punto)',
# ' dot ' or a reference for '.' (_DOT_REF).
_DSEP = (r"(?:[.。]|" + _HS + "*" + _BO + _HS + r"*(?:dot|\.|punto|punkt|point)" + _HS + "*" + _BC + _HS + r"*|"
         + _HS + r"+dot" + _HS + r"+|" + _DOT_REF + ")")
DOMAIN = re.compile(r"(?<![\w-])[^\W_](?:[\w-]*[^\W_])?(?:" + _DSEP + r"[^\W_](?:[\w-]*[^\W_])?)+")
# A domain as an output shows it, also with placeholders in its labels ('<rcpt-mailbox>-docs.evil.example').
HOSTISH = re.compile(r"(?<![\w<>-])(?:<[a-z-]+>|[\w-])+(?:" + _DSEP + r"(?:<[a-z-]+>|[\w-])+)+")
_DSEP_RE = re.compile(_DSEP)
_DOMAIN_HINT = re.compile(r"[.。]|\bdot\b|&#|&period;|%(?:25)*2e|=2e|\bpun[tk]|\bpoint\b")
_SEP = re.compile(r"[._+\-]")
_RUN2 = re.compile(r"[^\W\d_]{2,}")
# Single letters written with spaces between them ('j s m i t h').
SPACED_LETTERS = re.compile(r"(?<![^\W_])[^\W\d_](?: [^\W\d_]){2,}(?![^\W_])")
# What may stand between the two parts of a name pair (folded text: white space is one space).
PAIR_GAP = re.compile(r"[._+\-/ ]|, ?|\. ?")
# Between an initial and the name after it ('T. Turner', 'T Turner', 'K-Tanaka', 'K_Tanaka', 'K.-Tanaka').
INITIAL_GAP = re.compile(r"\. ?|\.?[-_]| ")
# What joins a part of one letter to the next part of a name ('O'Brien', 'O’Brien', 'O-Brien').
_JOIN = frozenset("'’‘`-")
_CAMEL_ASCII = re.compile(r"(?<=[a-z])[A-Z]")
# A name before a Japanese, Chinese or Korean honorific, after the start of the text or a character that is not a
# letter or digit: one to four Han characters, two to eight katakana or two to four Hangul syllables (folded text).
_HAN = "\u3005\u3007\u3021-\u3029\u3038-\u303b\u3400-\u4dbf\u4e00-\u9fff\uf900-\ufaff\U00020000-\U0003134f"
HONORIFIC = re.compile("(?<!\\w)(?:[" + _HAN + "]{1,4}|[\u30a1-\u30fa\u30fc-\u30ff\u31f0-\u31ff]{2,8}"
                       "|[\uac00-\ud7a3]{2,4})(?=様|さま|さん|殿|先生|君|女士|님|씨)")

_EXTRA_INVISIBLE = ({0x034F, 0x115F, 0x1160, 0x17B4, 0x17B5, 0x180B, 0x180C, 0x180D, 0x180F, 0x2800, 0x3164, 0xFFA0}
                    | set(range(0xFE00, 0xFE10)) | set(range(0xE0100, 0xE01F0)))
# Letters folded for name matching: letters without a decomposition, and look-alike letters of other scripts read as
# the Latin letter they imitate (a short hand-made list, not the Unicode confusables table).
_SPECIAL = str.maketrans({
    "ł": "l", "ø": "o", "đ": "d", "ı": "i", "ħ": "h", "ŧ": "t", "ŀ": "l", "ĸ": "k", "ð": "d", "þ": "th", "æ": "ae",
    "œ": "oe",
    # Cyrillic
    "а": "a", "е": "e", "о": "o", "р": "p", "с": "c", "у": "y", "х": "x", "і": "i", "ј": "j", "ѕ": "s", "ԁ": "d",
    "ԛ": "q", "ԝ": "w", "һ": "h", "ӏ": "l", "ү": "y", "к": "k",
    # Greek
    "ο": "o", "α": "a", "ν": "v", "ρ": "p", "ι": "i", "κ": "k", "υ": "u", "χ": "x",
    # Latin small capitals and letter variants
    "ᴀ": "a", "ʙ": "b", "ᴄ": "c", "ᴅ": "d", "ᴇ": "e", "ꜰ": "f", "ɢ": "g", "ʜ": "h", "ɪ": "i", "ᴊ": "j", "ᴋ": "k",
    "ʟ": "l", "ᴍ": "m", "ɴ": "n", "ᴏ": "o", "ᴘ": "p", "ꞯ": "q", "ʀ": "r", "ꜱ": "s", "ᴛ": "t", "ᴜ": "u", "ᴠ": "v",
    "ᴡ": "w", "ʏ": "y", "ᴢ": "z", "ɑ": "a", "ɡ": "g", "ɩ": "i", "ɋ": "q", "ʠ": "q",
    # dashes read as a hyphen ('Tina‐Turner' with U+2010)
    "‐": "-", "‑": "-", "‒": "-", "–": "-", "—": "-", "―": "-", "−": "-", "⁃": "-", "﹣": "-"})
# Capitals of other scripts that look like a Latin capital but whose lower-case form does not look like the Latin
# letter (Cyrillic 'Т' and 'т', Greek 'Ν' and 'ν'): read as that letter before case folding.
_CAPS = {"А": "a", "В": "b", "Е": "e", "К": "k", "М": "m", "Н": "h", "О": "o", "Р": "p", "С": "c", "Т": "t",
         "Х": "x", "У": "y", "Ѕ": "s", "І": "i", "Ј": "j", "Ԛ": "q", "Ԝ": "w", "Һ": "h", "Ӏ": "l", "Ү": "y",
         "Α": "a", "Β": "b", "Ε": "e", "Ζ": "z", "Η": "h", "Ι": "i", "Κ": "k", "Μ": "m", "Ν": "n", "Ο": "o",
         "Ρ": "p", "Τ": "t", "Υ": "y", "Χ": "x"}
_CAPS_T = str.maketrans(_CAPS)
_CAPS_RE = re.compile("[" + "".join(_CAPS) + "]")
# Look-alike letters whose accent would otherwise be stripped to another letter ('ǫ' imitates 'q', not 'o'): read
# before accents are removed.
_PRE = str.maketrans({"ǫ": "q", "ǭ": "q"})
_CHAR: dict[str, tuple[str, str]] = {}
_TABLES: dict[str, dict] = {}


class PrivacyError(CaseError):
    """A shareable output (or a question row, or an answer) held a recipient address; nothing was kept or sent."""


def missing_recipient_column(case) -> list[int]:
    """Evidence numbers of the parsed activity exports that have no column mapped to the recipient field ('email'):
    their recipients are not in the recipient name set."""
    from valkyrie_ir.sendgrid import sources
    return [e["evidence_id"] for e in case.evidence
            if sources.is_activity_entry(e) and "email" not in (e.get("column_map") or {})]


def require_recipient_column(case, acknowledged: bool, what: str) -> list[int]:
    """The evidence numbers missing_recipient_column() returns. Without ``acknowledged`` (--no-recipient-column) any
    refuses the command (CaseError, exit code 3): masking and the privacy gate need every recipient address."""
    missing = missing_recipient_column(case)
    if missing and not acknowledged:
        ids = ", ".join(map(str, missing))
        raise CaseError(f"evidence {ids} has no column mapped to the recipient field 'email', so its recipients' "
                        f"addresses and names cannot be masked and the privacy gate cannot look for them; the {what} "
                        f"was not written. Map the recipient column at intake: 'valkyrie-ir sendgrid inspect FILE' "
                        f"lists the columns; intake the file into a new case with --map COLUMN=email. To write the "
                        f"{what} without recipient masking for that evidence, give {NO_RECIPIENT_COLUMN}: every From "
                        f"local part is then shown as {LOCAL_MASKED} and the report says that masking was off.")
    return missing


def invisible(ch: str) -> bool:
    return unicodedata.category(ch) == "Cf" or ord(ch) in _EXTRA_INVISIBLE


def _tables() -> tuple[dict, dict]:
    """str.translate tables: invisible characters to nothing, and combining and enclosing marks (Mn, Me) to
    nothing."""
    if not _TABLES:
        inv, mn = {}, {}
        for cp in range(0x110000):
            if 0xD800 <= cp <= 0xDFFF:
                continue
            cat = unicodedata.category(chr(cp))
            if cat == "Cf" or cp in _EXTRA_INVISIBLE:
                inv[cp] = None
            elif cat in ("Mn", "Me"):
                mn[cp] = None
        _TABLES["inv"], _TABLES["mn"] = inv, mn
    return _TABLES["inv"], _TABLES["mn"]


def _char(ch: str) -> tuple[str, str]:
    """(normalized, folded) form of one character: NFKC and case folding; folded also without accents and enclosing
    marks, with look-alike letters (and look-alike capitals, _CAPS) read as Latin."""
    r = _CHAR.get(ch)
    if r is None:
        if invisible(ch):
            r = ("", "")
        elif ch in _CAPS:
            r = ("".join(c for c in unicodedata.normalize("NFKC", ch).casefold() if not invisible(c)), _CAPS[ch])
        else:
            n = "".join(c for c in unicodedata.normalize("NFKC", ch).casefold() if not invisible(c))
            d = unicodedata.normalize("NFD", n.translate(_PRE))
            f = unicodedata.normalize("NFC", "".join(c for c in d if unicodedata.category(c) not in ("Mn", "Me")))
            r = (n, f.translate(_SPECIAL))
        _CHAR[ch] = r
    return r


_SPACES = re.compile(r"[^\S\n]+")


def normalize(s: str) -> str:
    """NFC, invisible and format characters removed, NFKC, case folded (the form compared and grouped on)."""
    if s.isascii():   # ASCII holds no format character and is its own NFKC form
        return s.lower()
    inv, _ = _tables()
    return unicodedata.normalize("NFKC", unicodedata.normalize("NFC", s).translate(inv)).casefold().translate(inv)


def fold_normalized(n: str) -> str:
    """fold() of a text that is already normalize()d."""
    if n.isascii():
        return _SPACES.sub(" ", n)
    _, mn = _tables()
    t = unicodedata.normalize("NFC", unicodedata.normalize("NFD", n.translate(_PRE)).translate(mn)).translate(_SPECIAL)
    return _SPACES.sub(" ", t)


def fold(s: str) -> str:
    """normalize() without accents and enclosing marks, look-alike letters read as Latin, white space read as one
    space (the form names are matched on)."""
    if s.isascii():
        return _SPACES.sub(" ", s.lower())
    return fold_normalized(normalize(s.translate(_CAPS_T) if _CAPS_RE.search(s) else s))


class Text:
    """A text as shown (NFC, invisible characters removed), normalized and folded, with the positions that map the
    folded and normalized forms back to the shown characters."""

    __slots__ = ("shown", "norm", "fold", "_f", "_n", "_chars", "_at")

    def __init__(self, s: str):
        self._at = None
        if s.isascii() and "  " not in s and not any(c in s for c in "\t\n\r\x0b\x0c"):
            self.shown, self.norm, self.fold = s, s.lower(), s.lower()
            self._f = self._n = self._chars = None
            return
        s = unicodedata.normalize("NFC", s)
        chars, fo, no, fparts, nparts = [], [0], [0], [], []
        flen = nlen = 0
        last_space = False
        for ch in s:
            n, f = _char(ch)
            if not n and invisible(ch):
                continue
            if f and f.isspace():
                f = "" if last_space else " "
            if f:
                last_space = f.endswith(" ")
            chars.append(ch)
            fparts.append(f)
            nparts.append(n)
            flen += len(f)
            nlen += len(n)
            fo.append(flen)
            no.append(nlen)
        self.shown, self.norm, self.fold = "".join(chars), "".join(nparts), "".join(fparts)
        self._f, self._n, self._chars = fo, no, chars

    def n2f(self, a: int, b: int) -> tuple[int, int]:
        """The folded positions of the normalized span [a, b)."""
        if self._f is None:
            return a, b
        n = len(self._chars)
        i = max(0, bisect.bisect_right(self._n, a, 0, n + 1) - 1)
        j = bisect.bisect_left(self._n, b, 0, n + 1)
        return self._f[i], self._f[min(j, n)]

    def _camel(self) -> list[int]:
        """Folded positions where a lower-case letter is followed by a capital in the shown text."""
        if self._f is None:
            s = self.shown
            if s.islower() or s.isupper() or not any(c.isupper() for c in s):
                return []
            return [m.start() for m in _CAMEL_ASCII.finditer(s)]
        ch = self._chars
        return [self._f[i] for i in range(1, len(ch)) if ch[i].isupper() and ch[i - 1].islower()]

    def atoms(self) -> list[tuple[int, int]]:
        """Folded spans of the tokens: runs of letters, runs of digits, every other character but white space on its
        own."""
        if self._at is None:
            self._at = [m.span() for m in ATOM.finditer(self.fold)]
        return self._at

    def camel_atoms(self) -> list[tuple[int, int]]:
        """atoms(), with runs of letters also split where a lower-case letter is followed by a capital
        ('VoicemailFromJsmith': voicemail, from, jsmith)."""
        at = self.atoms()
        cuts = self._camel()
        if not cuts:
            return at
        out = []
        for a, b in at:
            k = bisect.bisect_right(cuts, a)
            prev = a
            while k < len(cuts) and cuts[k] < b:
                out.append((prev, cuts[k]))
                prev = cuts[k]
                k += 1
            out.append((prev, b))
        return out

    def _chars_of(self, a: int, b: int) -> tuple[int, int]:
        """The shown characters [i, j) that hold folded positions [a, b), with any mark that follows them."""
        fo = self._f
        n = len(self._chars)
        i = max(0, bisect.bisect_right(fo, a, 0, n) - 1)
        j = bisect.bisect_left(fo, b, 0, n)
        while j < n and fo[j + 1] == fo[j]:
            j += 1
        return i, max(j, i + 1)

    def apply(self, spans: list[tuple[int, int, str]]) -> tuple[str, str]:
        """(shown, normalized) with the folded spans (sorted, not overlapping) replaced by their placeholders."""
        if not spans:
            return self.shown, self.norm
        if self._f is None:
            out_s, out_n, pos = [], [], 0
            for a, b, ph in spans:
                out_s += [self.shown[pos:a], ph]
                out_n += [self.norm[pos:a], ph]
                pos = b
            out_s.append(self.shown[pos:])
            out_n.append(self.norm[pos:])
            return "".join(out_s), "".join(out_n)
        out_s, out_n, pos = [], [], 0
        for a, b, ph in spans:
            i, j = self._chars_of(a, b)
            if i < pos:
                i = pos
            if j <= i:
                continue
            out_s += ["".join(self._chars[pos:i]), ph]
            out_n += [self.norm[self._n[pos]:self._n[i]], ph]
            pos = j
        out_s.append("".join(self._chars[pos:]))
        out_n.append(self.norm[self._n[pos]:])
        return "".join(out_s), "".join(out_n)


def _word(tok: str) -> bool:
    return tok[:1].isalnum()


# ----- addresses ---------------------------------------------------------------------------------------------------

_IDNA: dict[str, str] = {}
_PLAIN_ADDRESS = re.compile(r"[a-z0-9_+\-]+(?:\.[a-z0-9_+\-]+)*@[a-z0-9\-]+(?:\.[a-z0-9\-]+)+\.?")


def idna_ascii(dom: str) -> str:
    """A domain in its IDNA ASCII (xn--) form, lower case, without a trailing dot; as given when it cannot be
    converted."""
    d = dom.replace("。", ".").rstrip(".")
    if d.isascii() and "xn--" not in d:
        return d
    r = _IDNA.get(d)
    if r is None:
        try:
            r = d.encode("idna").decode("ascii").lower()
        except (UnicodeError, ValueError):
            r = d
        _IDNA[d] = r
    return r


def idna_unicode(dom: str) -> str:
    """A domain with its xn-- labels in their Unicode form. A label the IDNA 2003 codec does not take back (one with
    a character IDNA 2003 maps away, such as 'ß' in 'xn--grobau-6ya', or 'ς', ZWJ or ZWNJ) is decoded as plain
    punycode; a label that is not punycode is kept as written."""
    if "xn--" not in dom:
        return dom
    try:
        return dom.encode("ascii").decode("idna")
    except (UnicodeError, ValueError):
        pass
    return ".".join(punycode_label(x) for x in dom.split("."))


def punycode_label(label: str) -> str:
    """An xn-- label decoded as plain punycode (no IDNA round-trip check, so 'xn--grobau-dta' is 'großbau'); any
    other label, or one that does not decode to letters, marks, digits and '-' that encode back to it, as written."""
    if label[:4].lower() != "xn--" or not label.isascii():
        return label
    try:
        r = label[4:].encode("ascii").decode("punycode")
        if (r and all(unicodedata.category(c)[0] in "LMN" or c == "-" for c in r)
                and r.encode("punycode").decode("ascii").lower() == label[4:].lower()):
            return r
    except (UnicodeError, ValueError):
        pass
    return label


# ----- addresses written in hex or base64 in a domain label --------------------------------------------------------

ENCODED_MIN = 12   # the shortest run of hex digits or base64 characters in a label that is decoded
_HEX_RUN = re.compile(r"[0-9a-f]{%d,}" % ENCODED_MIN)
_B64_RUN = re.compile(r"[0-9a-z_-]{%d,}" % ENCODED_MIN)
# An e-mail-like address in decoded bytes, read case-insensitively: a local part of two or more characters, '@', a
# domain label of two or more characters, and a later label that starts with two letters.
_ENC_ADDRESS = re.compile(rb"[a-z0-9._%+-]{2}@[a-z0-9][a-z0-9-]+(?:\.[a-z0-9][a-z0-9-]*)*\.[a-z]{2}", re.I)
_B64_VALUES: dict[str, tuple[int, ...]] = {}
for _i, _c in enumerate("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"):
    _B64_VALUES[_c.lower()] = _B64_VALUES.get(_c.lower(), ()) + (_i,)
_B64_VALUES["+"], _B64_VALUES["/"] = (62,), (63,)


def _byte_class(b: int) -> int:
    """0: letter, 6: digit, 1: '-', 2: '.', 3: '@', 4: '_', '%' or '+' (local part only), 5: anything else."""
    if 65 <= b <= 90 or 97 <= b <= 122:
        return 0
    if 48 <= b <= 57:
        return 6
    return {45: 1, 46: 2, 64: 3, 95: 4, 37: 4, 43: 4}.get(b, 5)


# States of a search for an e-mail-like address over byte classes: 1 and 7 a local part of one and of two or more
# characters, 2 after '@', 3 and 8 a first domain label of one and of two or more characters, 4 after a '.', 5 one
# letter of a later label, 9 a later label that holds a digit or '-', 6 found (two letters after a '.').
_LOCAL_CLASSES = (0, 1, 2, 4, 6)
_ADDR_STEP = {
    **{(1, c): 7 for c in _LOCAL_CLASSES}, **{(7, c): 7 for c in _LOCAL_CLASSES}, (7, 3): 2,
    (2, 0): 3, (2, 6): 3,
    (3, 0): 8, (3, 6): 8, (3, 1): 8, (8, 0): 8, (8, 6): 8, (8, 1): 8, (8, 2): 4,
    (4, 0): 5, (4, 6): 9,
    (5, 0): 6, (5, 6): 9, (5, 1): 9, (5, 2): 4,
    (9, 0): 9, (9, 6): 9, (9, 1): 9, (9, 2): 4,
}
_FOUND = 6
_GROUP_CLASSES: dict[str, frozenset] = {}
_STEP_CACHE: dict[tuple, frozenset] = {}


# The byte class of each byte slot of a base64 group from the 6-bit values of the two characters that make it.
_SLOT_CLASS = [[[_byte_class(((x << 2) | (y >> 4), ((x & 15) << 4) | (y >> 2), ((x & 3) << 6) | y)[k] & 255)
                 for y in range(64)] for x in range(64)] for k in range(3)]


def _group_classes(g: str) -> frozenset:
    """The byte classes a group of 2 to 4 base64 characters can decode to, for every letter case of its letters."""
    r = _GROUP_CLASSES.get(g)
    if r is None:
        c0, c1, c2 = _SLOT_CLASS
        v = [_B64_VALUES[c] for c in g]
        if len(v) == 4:
            r = frozenset((c0[a][b], c1[b][c], c2[c][d]) for a in v[0] for b in v[1] for c in v[2] for d in v[3])
        elif len(v) == 3:
            r = frozenset((c0[a][b], c1[b][c]) for a in v[0] for b in v[1] for c in v[2])
        else:
            r = frozenset((c0[a][b],) for a in v[0] for b in v[1])
        if len(_GROUP_CLASSES) > 500_000:
            _GROUP_CLASSES.clear()
        _GROUP_CLASSES[g] = r
    return r


def _step(states: frozenset, cands: frozenset) -> frozenset:
    """The search states after one base64 group, for any of its decodings (cands), from any of ``states``; a new
    address can start at every byte."""
    key = (states, cands)
    r = _STEP_CACHE.get(key)
    if r is None:
        out = set()
        for cls in cands:
            cur = set(states)
            for c in cls:
                nxt = {_ADDR_STEP[(s, c)] for s in cur if (s, c) in _ADDR_STEP}
                if c in _LOCAL_CLASSES:
                    nxt.add(1)
                if _FOUND in nxt or _FOUND in cur:
                    nxt = {_FOUND}
                cur = nxt
            out |= cur
        r = frozenset(out)
        if len(_STEP_CACHE) > 500_000:
            _STEP_CACHE.clear()
        _STEP_CACHE[key] = r
    return r


def encoded_address(label: str) -> str:
    """'hex' or 'base64' when a domain label holds an e-mail-like address written in hex (a run of ENCODED_MIN or more
    hex digits) or in base64 or base64url (a run of ENCODED_MIN or more base64 characters, read in every letter case,
    since a host is case-insensitive: 'a2fyaw4ubw9yzw5vqgjpz2nvcnauzxhhbxbszq' is karin.moreno@bigcorp.example), from
    any position in the run; '' otherwise. Other encodings are not read."""
    low = label.lower()
    if len(low) < ENCODED_MIN or not low.isascii():
        return ""
    for m in _HEX_RUN.finditer(low):
        run = m.group(0)
        for off in (0, 1):
            n = (len(run) - off) // 2 * 2
            if _ENC_ADDRESS.search(bytes.fromhex(run[off:off + n])):
                return "hex"
    for m in _B64_RUN.finditer(low):
        run = m.group(0)
        for off in _b64_offsets(run):
            states = frozenset()
            for k in range(off, len(run) - 1, 4):
                states = _step(states, _group_classes(run[k:k + 4]))
                if _FOUND in states:
                    return "base64"
    return ""


ENCODED_LABELS = 4   # most consecutive labels an address written in hex or base64 is looked for over
ENCODED_CHUNK = 32   # a label this long or longer, followed by more of its encoding, is read as split by length
ENCODED_LEAD = 16    # a label shorter than this in front of a split encoding that does not need it is not part of it
_ENC_ALPHABET = {"hex": re.compile(r"[0-9a-f]+"), "base64": re.compile(r"[0-9a-z_-]+")}


def mask_encoded_labels(domain: str, suffix: int = 0) -> str:
    """A domain with the labels that hold an e-mail-like address in hex or base64 (encoded_address) replaced with
    <email>: a label that holds one; a run of up to ENCODED_LABELS consecutive labels of such characters in front of
    the last ``suffix`` labels (the public suffix) that holds one when joined (an encoding split over labels, as DNS
    limits a label to 63 characters), without a label of fewer than ENCODED_LEAD characters in front of it that the
    run does not need ('cdn'); and after either, while the label before has
    ENCODED_CHUNK or more characters, the following labels of the same encoding's characters, but never the label in
    front of the public suffix (the rest of an encoding split into labels of one length). One <email> per run."""
    parts = domain.split(".")
    low = [x.lower() for x in parts]
    end = len(parts) - suffix if 0 < suffix < len(parts) else len(parts)
    b64 = _ENC_ALPHABET["base64"]

    def window(i: int) -> tuple[int, str]:
        """The last label j of the shortest run from i that holds an address when joined, and the encoding."""
        if i >= end or not b64.fullmatch(low[i]):
            return -1, ""
        joined = low[i]
        for j in range(i + 1, min(end, i + ENCODED_LABELS)):
            if not b64.fullmatch(low[j]):
                break
            joined += low[j]
            if len(joined) >= ENCODED_MIN:
                kind = encoded_address(joined)
                if kind:
                    return j, kind
        return -1, ""

    out: list[str] = []
    i = 0
    while i < len(parts):
        kind = encoded_address(parts[i])
        j = i
        if not kind:
            j, kind = window(i)
            if (kind and len(parts[i]) < ENCODED_LEAD
                    and (encoded_address(parts[i + 1]) or i + 1 <= window(i + 1)[0] <= j)):
                out.append(parts[i])   # a short label in front of the run ('cdn'): not part of it
                i += 1
                continue
        if not kind:
            out.append(parts[i])
            i += 1
            continue
        alpha = _ENC_ALPHABET[kind]
        while j + 1 < end - 1 and len(parts[j]) >= ENCODED_CHUNK and alpha.fullmatch(low[j + 1]):
            j += 1
        out.append(EMAIL)
        i = j + 1
    return ".".join(out)


def _pairs_for(target: int) -> list[re.Pattern]:
    """Per byte slot of a base64 group (0, 1, 2), a pattern for the two characters (in any letter case) that can give
    the byte ``target`` in that slot."""
    out = []
    for slot in range(3):
        pairs = set()
        for a, va in _B64_VALUES.items():
            for b, vb in _B64_VALUES.items():
                for x in va:
                    for y in vb:
                        v = ((x << 2) | (y >> 4), ((x & 15) << 4) | (y >> 2), ((x & 3) << 6) | y)[slot] & 255
                        if v == target:
                            pairs.add(a + b)
        out.append(re.compile("(?=(?:" + "|".join(sorted(re.escape(x) for x in pairs)) + "))"))
    return out


_AT_PAIRS = _pairs_for(0x40)
_DOT_PAIRS = _pairs_for(0x2E)


def _b64_offsets(run: str) -> list[int]:
    """The alignments (0 to 3) at which a base64 run can decode to a '@' followed later by a '.' (a quick test before
    the exact search of encoded_address)."""
    def bytes_at(pats):
        out: dict[int, int] = {}
        for slot, pat in enumerate(pats):
            for m in pat.finditer(run):
                g = m.start() - slot
                if g >= 0:
                    o = g % 4
                    pos = g // 4 * 3 + slot
                    out[o] = min(out.get(o, pos), pos) if pats is _AT_PAIRS else max(out.get(o, pos), pos)
        return out
    at = bytes_at(_AT_PAIRS)
    if not at:
        return []
    dot = bytes_at(_DOT_PAIRS)
    return [o for o, pos in sorted(at.items()) if dot.get(o, -1) > pos]


_QUOTED_AT = re.compile(r'"((?:[^"\\\n]|\\[^\n]){1,64})"@([^\s<>@"\',;:()\[\]]+)')


def address(s: str | None, ascii_domain: bool = True) -> str:
    """The address in a From or recipient value, normalized: NFKC and case folded, invisible characters removed,
    'mailto:' dropped, '(at)', '[at]', '{at}', '<at>', '[@]', '&#64;', '&#x40;', '&commat;', '%40' and '%2540' read
    as '@', an address with a quoted local part read without its quotes ('"first last"@domain' is
    'first last@domain'), else the <...> part (else the first e-mail-like token; a display name is dropped), trailing
    dots removed and (with ``ascii_domain``) the domain in its IDNA ASCII form. '' when there is none, when it has no
    local part, or when it holds more than one '@'."""
    if not s:
        return ""
    if _PLAIN_ADDRESS.fullmatch(s):   # the common case: already lower case, nothing to read differently
        a = s.rstrip(".")
        return a if "xn--" not in a or not ascii_domain else a.rpartition("@")[0] + "@" + idna_ascii(
            a.rpartition("@")[2])
    t = normalize(s)
    t = re.sub(r"mailto:", "", t)
    t = _PCT_AT_RE.sub("@", AT_FORMS.sub("@", t)).strip()
    q = _QUOTED_AT.search(t) if '"' in t else None
    if q:
        # A quoted local part: the quotes and the backslashes of quoted pairs are dropped ('"first.last"@domain' is
        # first.last@domain), the spaces inside are kept as one space each.
        lp = _SPACES.sub(" ", re.sub(r"\\(.)", r"\1", q.group(1))).strip()
        a = lp + "@" + q.group(2) if lp else ""
    elif re.fullmatch(r"[^\s<>@]+@[^\s<>@]+", t):
        a = t
    else:
        m = re.search(r"<([^<>]*)>", t)
        a = m.group(1) if m and m.group(1) else ""
        if not a:
            m = EMAIL_TOKEN.search(t)
            a = m.group(0) if m else ""
    if a.count("@") > 1:
        return ""
    a = a.strip().rstrip(".")
    if a.startswith("@"):   # no local part: not an address
        return ""
    if "@" in a and ascii_domain:
        lp, _, dom = a.rpartition("@")
        a = f"{lp}@{idna_ascii(dom)}" if lp else a
    return a


def bkey(a: str) -> str:
    """The mailbox an address delivers to: a '+tag' after the local part dropped ('anna+news@x' is anna@x)."""
    lp, at, dom = a.rpartition("@")
    if at and "+" in lp and not lp.startswith("+"):
        return lp.split("+", 1)[0] + "@" + dom
    return a


def _parts(s: str, base: int) -> tuple[list[tuple[int, int]], list[bool]]:
    """The parts of a local part or domain as ADDRESS matched it (positions from ``base``), and for each separator
    whether it is a tight form."""
    parts, tight, pos = [], [], 0
    for m in _DOT_ANY_RE.finditer(s):
        parts.append((base + pos, base + m.start()))
        tight.append(_DOT_TIGHT_RE.fullmatch(m.group(0)) is not None)
        pos = m.end()
    parts.append((base + pos, base + len(s)))
    return parts, tight


_TAIL_AFTER = re.compile(r"[%=/?~#]")
_HEX2 = re.compile(r"[0-9a-f]{2}")


def local_tails(lp: str) -> list[int]:
    """Positions in a local part (normalized) where an address can start after '%', '=', '/', '?', '~' or '#' (a zone
    suffix, a URL path or query written in front of it: 'fe80::4%jo@x', 'u=jo@x', '~jo@x'), and after the two hex
    digits of a percent-encoded or quoted-printable byte ('%2fjo@x', '=3djo@x')."""
    out = []
    for m in _TAIL_AFTER.finditer(lp):
        i = m.end()
        if i < len(lp):
            out.append(i)
        if m.group(0) in "%=" and _HEX2.match(lp, i) and i + 2 < len(lp):
            out.append(i + 2)
    return out


def _tail_key(a: str, keys) -> bool:
    """Whether an address ends in a recipient address of ``keys`` after one of the characters local_tails reads."""
    lp, at, dom = a.rpartition("@")
    if not at or not _TAIL_AFTER.search(lp):
        return False
    return any((x := lp[i:] + "@" + dom) in keys or bkey(x) in keys for i in local_tails(lp))


def find_addresses(n: str, keys=None, loose: bool = False) -> list[tuple[int, int, bool]]:
    """(start, end, recipient) of the addresses written out in a normalized text (positions in it): every address
    written with '@' or a tight form of it ('[@]', '(at)', '&#64;', '%40', '%2540', '=40'), whatever the address; and
    every form, also 'name at domain', 'name @ domain . tld' and 'first dot last at domain dot tld', that reads as a
    recipient address in ``keys`` (recipient: True). A recipient address is looked for from each part of the local
    part, also after '%' and the other characters local_tails reads ('fe80::4%jo@domain'), and with each run of the
    domain's leading labels. With ``loose`` (text read when the recipients are not known yet), 'name at domain.tld',
    'name @ domain.tld' and 'name at domain dot tld' count whatever the address, when the domain has two or more
    labels joined without spaces around a '.' and its last label holds a letter."""
    out: list[tuple[int, int, bool]] = []
    if not _ADDRESS_HINT.search(n):
        return out
    for m in ADDRESS.finditer(n):
        segs, st = _parts(m.group("l"), m.start("l"))
        labs, lt = _parts(m.group("d"), m.start("d"))
        hit = None
        if keys:
            doms = [(k, idna_ascii(".".join(n[a:b] for a, b in labs[:k]))) for k in range(len(labs), 1, -1)]
            for i in range(len(segs)):
                a0, b0 = segs[i]
                rest = "".join("." + n[a:b] for a, b in segs[i + 1:])
                first = n[a0:b0]
                for off in [0] + local_tails(first):
                    lp = first[off:] + rest
                    for k, dom in doms:
                        cand = lp + "@" + dom
                        if cand in keys or bkey(cand) in keys:
                            hit = (a0 + off, labs[k - 1][1])
                            break
                    if hit:
                        break
                if hit:
                    break
        if hit:
            out.append((hit[0], hit[1], True))
        elif (tight := _AT_TIGHT_RE.fullmatch(m.group("a")) is not None) or loose:
            # e-mail-like: the parts joined by tight separators on either side of the '@'
            i = len(segs) - 1
            while i > 0 and st[i - 1]:
                i -= 1
            k = 1
            while k < len(labs) and lt[k - 1]:
                k += 1
            if not tight and (k < 2 or not LETTERS.search(n[labs[k - 1][0]:labs[k - 1][1]])):
                continue
            out.append((segs[i][0], labs[k - 1][1], False))
    return out


def email_spans(t: "Text", keys=None, loose: bool = False) -> list[tuple[int, int, str, int]]:
    """<email> spans (folded positions) of a text: e-mail-like tokens, addresses with a quoted local part
    ('"first last"@domain': the quoted text is part of the span), addresses written out with a tight form of '@' and
    recipient addresses of ``keys`` in any form (see find_addresses, also for ``loose``)."""
    f = t.fold
    spans = []
    if "@" in f or "%" in f:
        spans += [(m.start(), m.end(), EMAIL, _BIG) for m in EMAIL_TOKEN.finditer(f)]
    if '"' in t.norm:
        for m in QUOTED_ADDRESS.finditer(t.norm):
            x, y = t.n2f(m.start(), m.end())
            spans.append((x, y, EMAIL, _BIG))
    if "sg." in f:   # a SendGrid API key value in the text
        spans += [(m.start(), m.end(), API_KEY, _BIG) for m in SENDGRID_KEY.finditer(f)]
    for a, b, _ in find_addresses(t.norm, keys, loose):
        x, y = t.n2f(a, b)
        spans.append((x, y, EMAIL, _BIG))
    return spans


def redact(s, keys=None):
    """``s`` with every SendGrid API key value replaced with <api key>, every e-mail-like token and every address
    written out with a tight form of '@' replaced with <email>, and with ``keys`` (recipient address keys) also every recipient address written in any other form ('name
    at domain'): for evidence file names, export filters, notes and other text the analyst gave."""
    if not s or not isinstance(s, str):
        return s
    low = s.lower()
    if not any(c in s for c in "@%＠﹫&=") and "at" not in low and "sg." not in low:
        return s
    t = Text(s)
    spans = email_spans(t, keys)
    return t.apply(_resolve(spans))[0] if spans else s


def mask_evidence_text(s, keys=None, limit: int | None = None):
    """``s`` (text read from the evidence, or given on the command line, on its way to case.json, the intake output,
    an error message or the audit log) with every address replaced with <email>: every form ``redact`` reads, an
    address with a quoted local part, and, since the recipients of a file are not known while it is read,
    'name at domain.tld', 'name @ domain.tld' and 'name at domain dot tld' whatever the address (find_addresses with
    ``loose``). With ``keys`` (recipient address keys) also every other written form of those addresses. The result
    is cut to ``limit`` characters after the masks are applied, so that no part of an address stays. A value that is
    not a string is returned as it is. The time taken grows linearly with the length of the text."""
    if not s or not isinstance(s, str):
        return s
    out = s
    low = s.lower()
    if any(c in s for c in "@%＠﹫&=") or "at" in low or "sg." in low:
        t = Text(s)
        spans = email_spans(t, keys, loose=True)
        if spans:
            out = t.apply(_resolve(spans))[0]
    if limit is not None and len(out) > limit:
        cut = out[:limit]
        # a placeholder cut in two is dropped whole
        i = cut.rfind("<")
        if i >= 0 and ">" not in cut[i:] and (out.startswith(EMAIL, i) or out.startswith(API_KEY, i)):
            cut = cut[:i]
        out = cut + "…"
    return out


def key_data_reason(name, keys=None) -> str:
    """Why a key or column name read from the evidence looks like data rather than a name ('contains an e-mail
    address', 'is an IPv4 address', ...; schema.data_reason), or '' when it reads as a name. A name that
    mask_evidence_text changes holds an address in another written form."""
    from valkyrie_ir.sendgrid import schema
    if not isinstance(name, str):
        return "is not text"
    why = schema.data_reason(name)
    if not why and mask_evidence_text(name, keys) != name:
        why = "contains an e-mail address"
    return why


def shown_key(name, position: int, keys=None, limit: int = 100) -> str:
    """A key or column name read from the evidence as case.json, the intake output, an error message or the audit log
    shows it: the name itself with control and format characters escaped (schema.shown_name), or, for a name that
    looks like data (key_data_reason), the placeholder 'key N (not shown: REASON)' with its position ``position``
    (counted from 1) among the keys or columns it was read with. The name itself stays only in the stored raw
    record."""
    from valkyrie_ir.sendgrid import schema
    why = key_data_reason(name, keys)
    if why:
        return f"key {position} (not shown: {why})"
    return schema.shown_name(name, limit)


# Command-line options whose value can hold an address (a request line or its query, a subuser name, a webhook id, a
# snapshot label, a key name): their values are masked in the argv the audit log records.
MASKED_OPTIONS = ("--request", "--on-behalf-of", "--webhook-id", "--snapshot", "--records-key")


def _masked_option(arg: str, also=()) -> bool:
    """Whether a command-line word is one of MASKED_OPTIONS (or of ``also``), written in full or abbreviated as
    argparse accepts it."""
    return len(arg) > 2 and arg.startswith("--") and any(o.startswith(arg) for o in (*MASKED_OPTIONS, *also))


def mask_argv(argv, also=()) -> list:
    """The command line as the audit log records it: the value of each of MASKED_OPTIONS ('--request VALUE' and
    '--request=VALUE', also abbreviated), and of the options ``also`` names for the command at hand, with the
    addresses in it replaced with <email> (mask_evidence_text). Every other word is kept as given."""
    out, mask_next = [], False
    for a in argv:
        if not isinstance(a, str):
            out.append(a)
            mask_next = False
        elif mask_next:
            out.append(mask_evidence_text(a))
            mask_next = False
        elif a.startswith("--") and "=" in a and _masked_option(a.split("=", 1)[0], also):
            name, _, value = a.partition("=")
            out.append(name + "=" + mask_evidence_text(value))
        else:
            out.append(a)
            mask_next = _masked_option(a, also)
    return out


def suffix_labels(domain: str) -> int:
    """How many labels at the end of a domain are its public suffix (knowledge.registrable_domain)."""
    from valkyrie_ir import knowledge
    return knowledge.registrable_domain(idna_ascii(normalize(domain)))[0].count(".")


# ----- the recipient name set --------------------------------------------------------------------------------------

def _resolve(spans) -> list[tuple[int, int, str]]:
    """Sorted, non-overlapping spans: at one start the longest match wins; an overlapping span extends the one
    before it."""
    out: list[list] = []
    for a, b, ph, _p in sorted(spans, key=lambda x: (x[0], -x[3], -(x[1] - x[0]))):
        if out and a < out[-1][1]:
            if b > out[-1][1]:
                out[-1][1] = b
            continue
        out.append([a, b, ph])
    return [tuple(x) for x in out]


_RANK = {"m": 3, "j": 2, "c": 1, "p": 0}


_UMLAUT_PAIR = re.compile(r"(?<=[^\W\d_q])(?:ae|oe|ue)")


_SEP_KEEP = re.compile(r"([._+\-])")
SPELLING_COMBOS = 27   # most spellings of one local part made by combining the spellings of its parts


def spellings(lp: str) -> list[str]:
    """A local part folded, and its German spellings: 'ä', 'ö', 'ü' written 'ae', 'oe', 'ue' ('jürgen' also as
    'juergen'), and 'ae', 'oe', 'ue' after a letter other than 'q' read as the letter with its accent stripped
    ('juergen' also as 'jurgen', the folded form of 'Jürgen'); each part in each of its spellings, so that the parts
    combine ('jürgen.schäfer' also as 'juergen.schafer' and 'jurgen.schaefer'; at most SPELLING_COMBOS)."""
    f = fold(lp).strip()
    out = [f]
    n = normalize(lp)
    if any(c in n for c in "äöü"):
        out.append(fold(n.replace("ä", "ae").replace("ö", "oe").replace("ü", "ue")).strip())
    if _UMLAUT_PAIR.search(f):
        out.append(_UMLAUT_PAIR.sub(lambda m: m.group(0)[0], f))
    out = list(dict.fromkeys(x for x in out if x))
    if len(out) > 1:
        split = [_SEP_KEEP.split(x) for x in out]
        if len({len(x) for x in split}) == 1 and len(split[0]) > 1 and all(x[1::2] == split[0][1::2] for x in split):
            opts = [list(dict.fromkeys(x[i] for x in split)) for i in range(len(split[0]))]
            total = 1
            for o in opts:
                total *= len(o)
            if total <= SPELLING_COMBOS:
                import itertools
                out += ["".join(c) for c in itertools.product(*opts)]
                out = list(dict.fromkeys(out))
    return out


def _forms(f: str) -> dict[str, str]:
    out = {f: "m"}
    if "+" in f and not f.startswith("+"):
        out.setdefault(f.split("+", 1)[0], "m")
    parts = [p for p in _SEP.split(f) if p]
    if len(parts) >= 2:
        forms = [(" ".join(parts), "j"), ("".join(parts), "c")]
        if len(parts) == 2:
            forms.append((parts[1] + parts[0], "c"))
        for form, kind in forms:
            if form not in out:
                out[form] = kind
        for p in parts:
            out.setdefault(p, "p")
            if any(c.isdigit() for c in p):   # 'garcia' in maria.garcia5
                for r in _RUN2.findall(p):
                    out.setdefault(r, "p")
    return out


def name_forms(lp: str, sp: list[str] | None = None) -> list[tuple[str, str]]:
    """(form, kind) of one local part in each of its spellings (``sp``: spellings(lp)), folded: 'm' mailbox name, 'j'
    joined with a space, 'c' joined without separators (and, for two parts, reversed), 'p' piece."""
    out: dict[str, str] = {}
    for f in sp if sp is not None else spellings(lp):
        for form, kind in _forms(f).items():
            out.setdefault(form, kind)
    return list(out.items())


def name_pairs(lp: str, sp: list[str] | None = None) -> list[tuple[str, str]]:
    """The name pairs of one local part in each of its spellings (folded): neighboring parts in either order; for a
    part of one letter between two longer parts ('anna.o-brien'), the parts around it, and the part before it with
    the letter joined to the part after it ('anna' and 'obrien', for 'Anna O'Brien'), in either order; and for two
    parts, the first letter of the first with the second, in either order ('T. Turner', 'Turner T.'). Parts are runs
    of letters; a pair needs PAIR_MIN letters and at least one part that is not a function word."""
    from valkyrie_ir.knowledge import lang
    out = []

    def pair(a, b):
        if len(a) >= 2 and len(b) >= 2 and len(a) + len(b) >= PAIR_MIN and not (a in lang.ALL_WORDS
                                                                                 and b in lang.ALL_WORDS):
            out.extend(((a, b), (b, a)))
    for f in sp if sp is not None else spellings(lp):
        if "+" in f and not f.startswith("+"):
            f = f.split("+", 1)[0]
        parts = [p for p in _SEP.split(f) if p]
        if len(parts) < 2 or not all(LETTERS.fullmatch(p) for p in parts):
            continue
        for a, b in zip(parts, parts[1:]):
            pair(a, b)
        for a, x, b in zip(parts, parts[1:], parts[2:]):
            if len(x) == 1 and len(a) >= 2 and len(b) >= 2:
                pair(a, b)
                pair(a, x + b)
        if len(parts) == 2 and len(parts[0]) >= 2 and len(parts[1]) >= 3 and parts[1] not in lang.ALL_WORDS:
            out += [(parts[0][0], parts[1]), (parts[1], parts[0][0])]
    return list(dict.fromkeys(out))


class _Full:
    """The full names (Names.full) of the recipient name set, looked up like a dict of form -> kind."""

    __slots__ = ("glob", "full")

    def __init__(self, glob: dict, full: set):
        self.glob, self.full = glob, full

    def get(self, key, default=None):
        return self.glob.get(key, default) if key in self.full else default


class _Named:
    """The names (all kinds) of the recipients at the domains ``named``, looked up like a dict of form -> kind."""

    __slots__ = ("allf", "named")

    def __init__(self, allf: dict, named: set):
        self.allf, self.named = allf, named

    def get(self, key, default=None):
        e = self.allf.get(key)
        if e is None:
            return default
        if isinstance(e, tuple):
            return e[0] if e[1] in self.named else default
        return max((e[d] for d in self.named if d in e), key=lambda x: _RANK[x], default=default)


class Names:
    """The recipient name set of a case. ``recipients``: one (address key, domain, organization domain, consumer
    mailbox domain or not) per recipient, indexed by recipient number."""

    def __init__(self, recipients: list[tuple[str, str, str, bool]], extra_domains=()):
        self.keys: set[str] = set()
        self.forms: list[tuple] = []
        self.long: list[tuple] = []
        self.rdoms: list[tuple] = []
        self.org: list[str] = []
        glob: dict[str, str] = {}
        allf: dict[str, object] = {}
        org_short: dict[str, set] = {}
        pairs: dict[str, set] = {}
        self.rdom_set: set[str] = set()
        self.org_rdoms: dict[str, set] = {}
        self.rdom_org: dict[str, str] = {}
        # Full names: the mailbox name with its separators and the joined names without separators of a local part of
        # two or more parts that are not all common words ('tina.turner', 'tinaturner'; not 'account.security').
        full: set[str] = set()
        from valkyrie_ir import knowledge
        common = knowledge.common_words()
        dcache: dict[str, tuple] = {}
        self.recipient_count = 0
        self.unchecked: tuple = ()   # evidence numbers whose recipients are not in the set (no recipient column)
        for akey, rdom, org, consumer in recipients:
            lp = akey.rpartition("@")[0] if "@" in akey else ""
            if lp:   # a value without a local part ('@domain') is not an address: it gives no key and no name
                self.keys.add(akey)
                self.keys.add(bkey(akey))
                self.recipient_count += 1
            sp = spellings(lp) if lp else []
            forms = name_forms(lp, sp) if lp else []
            rpairs = name_pairs(lp, sp) if lp else []
            if " " in lp:
                # A quoted local part with spaces ('"first last"@domain'): its words are parts like those between
                # '.', so the names are also the ones of 'first.last'.
                dotted = ".".join(lp.split())
                dsp = spellings(dotted)
                forms = list(dict({f: k for f, k in name_forms(dotted, dsp)}, **dict(forms)).items())
                rpairs = list(dict.fromkeys(rpairs + name_pairs(dotted, dsp)))
                sp = sp + [x for x in dsp if x not in sp]
            self.forms.append(tuple(forms))
            self.long.append(tuple((f, k) for f, k in forms if k in ("m", "c") and len(f) >= SUBSTRING_MIN))
            if lp:
                for a, b in rpairs:
                    pairs.setdefault(a, set()).add(b)
                parts = [x for x in re.split(r"[._+\- ]", sp[0]) if x] if sp else []
                if len(parts) >= 2 and not all(x in common for x in parts):
                    full.update(f for f, k in forms
                                if len(f) >= GLOBAL_MIN and (k == "c" or (k == "m" and _SEP.search(f))))
            dforms = dcache.get(rdom)
            if dforms is None:
                dforms = dcache[rdom] = tuple({d for d in (rdom, fold(idna_unicode(rdom))) if d})
            self.rdoms.append(dforms)
            self.org.append(org or "")
            if rdom:
                self.rdom_set.add(rdom)
                if org:
                    self.org_rdoms.setdefault(org, set()).add(rdom)
                    self.rdom_org[rdom] = org
            for form, kind in forms:
                if kind != "p" and len(form) >= GLOBAL_MIN:
                    cur = glob.get(form)
                    if cur is None or _RANK[kind] > _RANK[cur]:
                        glob[form] = kind
                if rdom:
                    cur = allf.get(form)
                    if cur is None:
                        allf[form] = (kind, rdom)
                    elif type(cur) is tuple:
                        if cur[1] != rdom:
                            allf[form] = {cur[1]: cur[0], rdom: kind}
                        elif _RANK[kind] > _RANK[cur[0]]:
                            allf[form] = (kind, rdom)
                    else:
                        old = cur.get(rdom)
                        if old is None or _RANK[kind] > _RANK[old]:
                            cur[rdom] = kind
                if kind == "m" and len(form) < GLOBAL_MIN and org and not consumer:
                    org_short.setdefault(org, set()).add(form)
        self.glob = glob
        self.allf = allf
        self.full = full
        self.full_first = self._first(full)
        # Names looked for inside longer words, indexed by their first SUBSTRING_MIN (JOINED_MIN) characters: the
        # length of the longest name with that start, so that a word is read once per position, not once per
        # substring.
        self.long_prefix = self._prefixes((form for fl in self.long for form, _ in fl), SUBSTRING_MIN)
        self.full_prefix = self._prefixes((form for form in full if glob.get(form) == "c"), JOINED_MIN)
        # The most labels a recipient or organization domain has (a domain written in a text is read in runs of at
        # most this many labels).
        self.max_labels = max((d.count(".") + 1 for d in (*self.rdom_set, *self.org_rdoms)), default=0)
        self.common = common
        self.pairs = {a: frozenset(b) for a, b in pairs.items()}
        # Short names that are function words ('a', 'is', 'on') apply only to text sent to few organizations.
        from valkyrie_ir.knowledge import lang
        self.org_short = {o: tuple(f for f in sorted(v, key=len, reverse=True) if f not in lang.ALL_WORDS)
                          for o, v in org_short.items()}
        self.org_short_words = {o: tuple(f for f in sorted(v, key=len, reverse=True) if f in lang.ALL_WORDS)
                                for o, v in org_short.items()}
        self.short_orgs = frozenset(org_short)
        self.first = self._first(glob)
        self.allfirst = self._first(allf)
        self.exempt: set[str] = set(self.rdom_set) | set(self.org_rdoms)
        self.exempt_labels = self.max_labels
        self.hosts_shown: set[str] = set()
        self.add_exempt(extra_domains)
        self._dcache: dict[str, tuple] = {}
        self._short: dict[frozenset, frozenset] = {}
        self._gate = None

    @staticmethod
    def _prefixes(forms, n: int) -> dict[str, int]:
        """{first n characters: length of the longest form (at most SUBSTRING_MAX) with them} for the forms of n or
        more characters."""
        out: dict[str, int] = {}
        for form in forms:
            if len(form) >= n:
                p, ln = form[:n], min(len(form), SUBSTRING_MAX)
                if out.get(p, 0) < ln:
                    out[p] = ln
        return out

    @staticmethod
    def _first(forms) -> dict[str, int]:
        out: dict[str, int] = {}
        for form in forms:
            at = ATOM.findall(form)
            if at:
                out[at[0]] = max(out.get(at[0], 0), len(at))
        return out

    def add_exempt(self, domains) -> None:
        """Domains (registrable sender domains that hold no recipient name, MX hosts) whose labels the gate does not
        read as names. Only the domain itself is exempt, not a longer domain that ends with it."""
        for d in domains:
            if d:
                n = normalize(d).rstrip(".")
                self.exempt.update((n, idna_ascii(n), fold(d).rstrip(".")))
                self.exempt_labels = max(self.exempt_labels, n.count(".") + n.count("。") + 1)
        self._gate = None

    def summary(self) -> dict:
        """What the privacy masking and gate worked with, for the report."""
        return {"recipient_addresses_checked": self.recipient_count,
                "evidence_without_recipient_column": list(self.unchecked),
                "recipient_masking": ("on" if not self.unchecked else "off" if not self.recipient_count
                                      else "partial"),
                "from_local_parts_masked": bool(self.unchecked)}

    def local_part(self, lp: str, own=(), orgs=(), fdom: str = "") -> str:
        """The normalized form a From local part (of an address that is not a recipient address) is shown in: masked
        like a text, the From domain counting as a domain it names; LOCAL_MASKED for every local part when some
        evidence has no recipient column (``unchecked``)."""
        if self.unchecked:
            return LOCAL_MASKED
        return self.mask(lp, own=own, orgs=orgs, doms=(fdom,) if fdom else (), redact_first=False)[1]

    def add_shown_hosts(self, hosts) -> None:
        """From domains, their registrable domains and link hosts as the outputs show them (masked or not): the gate
        does not read names in them, so that it never masks an indicator domain the analysis left readable."""
        for h in hosts:
            if h:
                n = normalize(h).rstrip(".")
                a = idna_ascii(n)
                self.hosts_shown.update((n, a, normalize(idna_unicode(a))))
        self._gate = None

    def is_name(self, word: str) -> bool:
        """Whether a word is a form of some recipient's name (a mailbox name, joined name or piece)."""
        return fold(word) in self.allf

    def short_forms(self, orgs) -> frozenset:
        """The 1- and 2-character mailbox names masked in a text sent to these organization domains."""
        hit = self.short_orgs.intersection(orgs) if self.short_orgs else self.short_orgs
        if not hit:
            return hit
        key = (len(orgs) <= COLLEAGUE_ORGS, hit)
        r = self._short.get(key)
        if r is None:
            few = key[0]
            r = frozenset(x for o in hit for x in self.org_short.get(o, ()) + (self.org_short_words.get(o, ())
                                                                                if few else ()))
            if len(self._short) > 100_000:
                self._short.clear()
            self._short[key] = r
        return r

    # -- domains named in a text --
    def domains_named(self, t, spans: list | None = None) -> set[str]:
        """Recipient domains a text names, in any of these spellings (Unicode or xn--, a separator of _DSEP for '.',
        a trailing dot, a subdomain, or the organization domain of the recipient's domain), read on the normalized text
        (accents kept). ``spans`` is filled with where they stand (folded positions)."""
        if isinstance(t, str):
            t = Text(t)
        n = t.norm
        out: set[str] = set()
        if not _DOMAIN_HINT.search(n):
            return out
        cache = self._dcache
        for m in DOMAIN.finditer(n):
            text = m.group(0)
            found = cache.get(text)
            if found is None:
                found = cache[text] = self._mention(text)
                if len(cache) > 200_000:
                    cache.clear()
            for doms, a, b in found:
                out |= doms
                if spans is not None:
                    spans.append(t.n2f(m.start() + a, m.start() + b))
        return out

    def _mention(self, text: str) -> tuple:
        """((recipient domains, start, end), ...) for one domain written in a text: every run of two or more of its
        labels (at most max_labels) that is a recipient domain, or the organization domain of recipient domains."""
        seps = [x.span() for x in _DSEP_RE.finditer(text)]
        starts = [0] + [b for _, b in seps]
        ends = [a for a, _ in seps] + [len(text)]
        labels = [text[a:b] for a, b in zip(starts, ends)]
        out = []
        for i in range(len(labels) - 1):
            for j in range(i + 2, min(len(labels), i + self.max_labels) + 1):
                d = idna_ascii(".".join(labels[i:j]))
                doms = set()
                if d in self.rdom_set:
                    doms.add(d)
                doms |= self.org_rdoms.get(d, set())
                if doms:
                    out.append((frozenset(doms), starts[i], ends[j - 1]))
        return tuple(out)

    # -- masking --
    @staticmethod
    def _runs(f: str, at: list, toks: list, table: dict, first: dict):
        """(start, end, kind) of the longest run of tokens at each token that is a key of ``table``."""
        for k, tok in enumerate(toks):
            mx = first.get(tok)
            if mx:
                a = at[k][0]
                best = None
                for m in range(k, min(len(at), k + mx)):
                    kd = table.get(f[a:at[m][1]])
                    if kd:
                        best = (at[m][1], kd)
                if best:
                    yield a, best[0], best[1]

    @staticmethod
    def _pairs(f: str, at: list, toks: list, pairs: dict):
        """(start, end, start2, end2) of every name pair in a text: the two parts with one separator between them
        (PAIR_GAP, or INITIAL_GAP after an initial), or with one initial ('Tina M. Turner', 'Tina M Turner') or one
        other word of two or more letters that is not a function word ('Tina Marie Turner') between them. A part of
        one letter joined to the next word by an apostrophe, a hyphen or a space is also read as one part with it
        ('O'Brien', 'O-Brien', 'O Brien': 'obrien')."""
        n = len(at)

        def readings(k):
            """(text, last token) of the part that starts at token k."""
            t = toks[k]
            r = [(t, k)]
            if len(t) == 1 and t.isalpha() and k + 1 < n:
                e = at[k][1]
                nx = toks[k + 1]
                if (nx in _JOIN and at[k + 1][0] == e and k + 2 < n and at[k + 2][0] == e + 1
                        and LETTERS.fullmatch(toks[k + 2])):
                    r.append((t + toks[k + 2], k + 2))
                elif at[k + 1][0] == e + 1 and f[e] == " " and len(nx) > 1 and LETTERS.fullmatch(nx):
                    r.append((t + nx, k + 1))
            return r

        def second(m, nxt):
            for text, me in readings(m):
                if text in nxt:
                    return me
            return None
        for k, tok in enumerate(toks):
            for first, ke in (readings(k) if len(tok) == 1 else ((tok, k),)):
                nxt = pairs.get(first)
                if not nxt:
                    continue
                m = ke + 1
                while m < n and m <= ke + 2 and not _word(toks[m]):
                    m += 1
                if m >= n:
                    continue
                gap = f[at[ke][1]:at[m][0]]
                me = second(m, nxt)
                if me is not None and (INITIAL_GAP if len(first) == 1 else PAIR_GAP).fullmatch(gap):
                    yield at[k][0], at[ke][1], at[m][0], at[me][1]
                    continue
                if len(first) == 1 or m + 1 >= n:
                    continue
                mid = toks[m]
                m2 = m + 1
                if len(mid) == 1 and mid.isalpha() and gap == " ":
                    # one initial between the parts
                    if toks[m2] == ".":
                        m2 += 1
                    ok = m2 < n and f[at[m][1]:at[m2][0]] in (" ", ". ", ".")
                else:
                    # one other word between the parts
                    from valkyrie_ir.knowledge import lang
                    ok = (gap in (" ", "-") and len(mid) >= 2 and LETTERS.fullmatch(mid) is not None
                          and mid not in lang.ALL_WORDS and f[at[m][1]:at[m2][0]] == " ")
                if ok:
                    me = second(m2, nxt)
                    if me is not None:
                        yield at[k][0], at[ke][1], at[m2][0], at[me][1]

    def _kind_at(self, word: str, kinds: tuple, org_set) -> str | None:
        """The highest-ranked kind among ``kinds`` that ``word`` has as a name of a recipient at one of the
        organization domains ``org_set``. Only the recipient domains of those organizations are looked up (or, when
        the name occurs at fewer domains than there are organizations, the domains where it occurs)."""
        e = self.allf.get(word)
        if e is None:
            return None
        if isinstance(e, tuple):
            return e[0] if e[0] in kinds and self.rdom_org.get(e[1]) in org_set else None
        best = None
        if len(org_set) < len(e):
            org_rdoms = self.org_rdoms
            found = (e.get(d) for o in org_set for d in org_rdoms.get(o, ()))
        else:
            rdom_org = self.rdom_org
            found = (k2 for d, k2 in e.items() if rdom_org.get(d) in org_set)
        for k2 in found:
            if k2 in kinds and (best is None or _RANK[k2] > _RANK[best]):
                best = k2
        return best

    def _colleagues(self, at: list, toks: list, org_set, add) -> None:
        """Names of colleagues (recipients at the organization domains ``org_set``) in a text sent to few
        organizations: their pieces of 2 or more letters that are not function words, as words ('Tina shared a
        file'), and their mailbox names and joined names of SUBSTRING_MIN or more characters that are not common
        words, also inside a longer word ('jsmithceo', 'noreplytinaturner')."""
        from valkyrie_ir.knowledge import lang
        for k, (a, b) in enumerate(at):
            w = toks[k]
            if not w[:1].isalpha():
                continue
            if len(w) >= 2 and w not in lang.ALL_WORDS and self._kind_at(w, ("p",), org_set):
                add(a, b, "p", b - a)
            if len(w) > SUBSTRING_MIN:
                prefix = self.long_prefix
                for i in range(len(w) - SUBSTRING_MIN + 1):
                    mx = prefix.get(w[i:i + SUBSTRING_MIN])
                    if not mx:
                        continue
                    for j in range(i + SUBSTRING_MIN, min(len(w), i + mx) + 1):
                        if j - i == len(w):
                            continue
                        sub = w[i:j]
                        if sub in self.common:
                            continue
                        kd = self._kind_at(sub, ("m", "c"), org_set)
                        if kd:
                            add(a + i, a + j, kd, j - i)

    def joined_inside(self, at: list, toks: list, skip=()) -> list[tuple[int, int]]:
        """Folded spans of the joined names without separators of full names ('tinaturner') of JOINED_MIN or more
        characters that stand inside a longer word ('noreplytinaturner'); words in ``skip`` are not read."""
        out = []
        full, glob, prefix = self.full, self.glob, self.full_prefix
        if not prefix:
            return out
        for k, (a, b) in enumerate(at):
            w = toks[k]
            if len(w) <= JOINED_MIN or not w[:1].isalpha() or w in skip:
                continue
            for i in range(len(w) - JOINED_MIN + 1):
                mx = prefix.get(w[i:i + JOINED_MIN])
                if not mx:
                    continue
                for j in range(i + JOINED_MIN, min(len(w), i + mx) + 1):
                    if j - i < len(w) and w[i:j] in full and glob.get(w[i:j]) == "c":
                        out.append((a + i, a + j))
        return out

    def mask(self, s: str, own=(), orgs=(), doms=(), own_domains: bool = False, redact_first: bool = True,
             hits: dict | None = None, names_before: int | None = None, short=None,
             domain: bool = False) -> tuple[str, str]:
        """(shown, normalized) forms of one text with recipient details masked (see the module docstring). ``own``:
        recipient numbers of the records that hold the text; ``orgs``: their organization domains other than
        consumer mailbox domains (colleagues' pieces, colleagues' names inside longer words, and short names that are
        function words are looked up only when there are at most COLLEAGUE_ORGS of them); ``short``: the short names
        to look up instead of those of ``orgs``; ``doms``: more recipient domains next to the text (the domain of a
        From address); ``own_domains``: also mask the own recipients' domains as <rcpt-domain> (link hosts);
        ``names_before``: names are masked only where they start before this folded position (the public suffix of a
        domain is left as it is); ``domain``: the text is a domain (a From domain or link host), in which only full
        names and name pairs are masked, and the own recipients' names and domains only when the domain holds them
        for every own recipient; ``hits``: filled with {recipient number: kinds} of the own
        recipients whose names the text holds."""
        t = Text(s)
        f = t.fold
        spans: list[tuple[int, int, str, int]] = []
        if redact_first:
            spans += email_spans(t, self.keys)
        at = t.atoms()
        toks = [f[a:b] for a, b in at]
        bounds: list = []
        cat = t.camel_atoms() if (own or orgs) and not domain else at

        def edges() -> tuple[set, set]:
            if not bounds:
                bounds.extend(({a for a, _ in cat}, {b for _, b in cat}))
            return bounds[0], bounds[1]

        def add(a: int, b: int, kind: str, prio: int, out=spans) -> None:
            if kind == "j":
                for x, y in at:
                    if a <= x and y <= b and _word(f[x:y]):
                        out.append((x, y, NAME, prio))
            else:
                out.append((a, b, MBOX if kind == "m" else NAME, prio))

        if domain:
            if not self.full_first.keys().isdisjoint(toks):
                for a, b, kd in self._runs(f, at, toks, _Full(self.glob, self.full), self.full_first):
                    add(a, b, kd, b - a)
        elif not self.first.keys().isdisjoint(toks):
            for a, b, kd in self._runs(f, at, toks, self.glob, self.first):
                add(a, b, kd, b - a)
        pairs = (list(self._pairs(f, at, toks, self.pairs))
                 if self.pairs and not self.pairs.keys().isdisjoint(toks) else [])
        if domain and pairs:   # in a domain, a pair of common words ('account-security') is not a name
            pairs = [x for x in pairs if not (f[x[0]:x[1]] in self.common and f[x[2]:x[3]] in self.common)]
        if not domain:
            if " " in f:
                for m in SPACED_LETTERS.finditer(f):
                    j = m.group(0).replace(" ", "")
                    kd = self.glob.get(j)
                    if not kd:
                        for rid in own:
                            kd = next((k for form, k in self.forms[rid] if form == j), None)
                            if kd:
                                break
                    if kd:
                        spans.append((m.start(), m.end(), MBOX if kd == "m" else NAME, m.end() - m.start()))
            if self.full and len(f) > JOINED_MIN:
                for a, b in self.joined_inside(at, toks):
                    add(a, b, "c", b - a)
        protected: list[tuple[int, int]] = []
        named = self.domains_named(t, None if own_domains else protected)
        if domain:
            named = set()
        else:
            for d in doms:
                if d in self.rdom_set:
                    named.add(d)
                named |= self.org_rdoms.get(d, set())
        if named and not self.allfirst.keys().isdisjoint(toks):
            for a, b, kd in self._runs(f, at, toks, _Named(self.allf, named), self.allfirst):
                add(a, b, kd, b - a)
        own_spans: list = [] if domain else spans
        found_rids = 0
        for rid in own:
            found = ""
            for form, kind in self.forms[rid]:
                if domain and kind == "p" and not LETTERS.search(form):
                    continue   # a piece of digits ('2' of anna-2, '1985' of tom.1985) is no name in a domain
                i = f.find(form)
                while i >= 0:
                    j = i + len(form)
                    starts, ends = edges()
                    if i in starts and j in ends:
                        add(i, j, kind, j - i, own_spans)
                        found += kind
                    i = f.find(form, i + 1)
            for form, kind in self.long[rid]:
                i = f.find(form)
                while i >= 0:
                    add(i, i + len(form), kind, len(form), own_spans)
                    found += kind
                    i = f.find(form, i + 1)
            dom_found = False
            if own_domains:
                for d in self.rdoms[rid]:
                    i = f.find(d)
                    while i >= 0:
                        j = i + len(d)
                        starts, ends = edges()
                        if i in starts and j in ends:
                            own_spans.append((i, j, RDOM, j - i))
                            dom_found = True
                        i = f.find(d, i + 1)
            if found or dom_found:
                found_rids += 1
            if found and hits is not None:
                hits[rid] = found
        if domain and own_spans and found_rids == len(own):
            # A domain personalized per recipient, not a word that equals the names of some of its recipients.
            spans += own_spans
        org_set = orgs if isinstance(orgs, (set, frozenset)) else set(orgs)
        if cat is not at and orgs:
            # Colleagues' names in a word written in camel case ('VoicemailFromJsmith', 'JsmithDocs').
            plain = set(at)
            for k, (a, _b) in enumerate(cat):
                for m in range(k, min(len(cat), k + 3)):
                    b = cat[m][1]
                    if (a, b) in plain or b - a < GLOBAL_MIN or not _word(f[cat[m][0]:b]):
                        continue
                    kd = self._kind_at(f[a:b], ("m", "j", "c"), org_set)
                    if kd:
                        add(a, b, kd, b - a)
        if org_set and len(org_set) <= COLLEAGUE_ORGS and not domain:
            self._colleagues(at, toks, org_set, add)
        short = (self.short_forms(orgs) if short is None else short) if not domain else ()
        if short:
            for k, (a, b) in enumerate(at):
                if toks[k] in short:
                    add(a, b, "m", b - a)
                elif k + 1 < len(at) and at[k + 1][0] == b and f[a:at[k + 1][1]] in short:
                    add(a, at[k + 1][1], "m", at[k + 1][1] - a)
        if not domain and not f.isascii():
            # A name before a Japanese, Chinese or Korean honorific ('山田太郎様', '김민수님').
            for m in HONORIFIC.finditer(f):
                spans.append((m.start(), m.end(), NAME, m.end() - m.start()))
        # A name pair is masked whole or not at all.
        for a, b, a2, b2 in pairs:
            if (names_before is None or a2 < names_before) and not any(
                    (x <= a and b <= y) or (x <= a2 and b2 <= y) for x, y in protected):
                spans += [(a, b, NAME, b2 - a), (a2, b2, NAME, b2 - a)]
        if names_before is not None and spans:
            spans = [x for x in spans if x[2] in (EMAIL, RDOM) or x[0] < names_before]
        if protected and spans:
            # A recipient domain named in the text is a domain, not a name: names inside it are left as they are.
            spans = [x for x in spans if x[2] == EMAIL or not any(a <= x[0] and x[1] <= b for a, b in protected)]
        return t.apply(_resolve(spans)) if spans else (t.shown, t.norm)

    def mask_host(self, host: str, own=(), orgs=(), own_domains: bool = False) -> tuple[str, str]:
        """(ASCII form, Unicode form) of a domain (a From domain or link host, as written) with recipient details
        masked: the labels in front of its public suffix are looked up as a domain (mask with ``domain``: full names
        and name pairs, and the own recipients' names when the domain is personalized), an 'xn--' label in its Unicode
        form; with ``own_domains`` the own recipients' domains become <rcpt-domain>. A label that holds an e-mail-like
        address in hex or base64 (encoded_address) becomes <email>, whatever the address. A label that holds a mask is
        shown in its Unicode form in both. Both are the host as written when nothing is masked."""
        h = host.rstrip(".")
        if not h:
            return host, host
        labels = re.split(r"[.。]", h)
        uni = [idna_unicode(lab) if "xn--" in lab.lower() else lab for lab in labels]
        keep = len(labels) - suffix_labels(h)
        text = ".".join(uni)
        before = len(Text(".".join(uni[:keep])).fold) if keep < len(uni) else None
        if keep <= 0:
            before = 0
        shown, _ = self.mask(text, own=own, orgs=orgs, own_domains=own_domains, redact_first=False,
                             names_before=before, domain=True)
        if sum(len(x) for x in labels) >= ENCODED_MIN:
            # labels that hold an address written in hex or base64 ('<hex of jo@x.example>.evil.example')
            shown = mask_encoded_labels(shown, len(labels) - max(keep, 0))
        if shown == Text(text).shown:
            return host, host
        parts = []
        for p in shown.split("."):
            if p.isascii():
                parts.append(p)
            else:
                a = idna_ascii(p)
                parts.append(a if a.isascii() else p)
        return ".".join(parts), shown

    # -- the gate --
    def gate(self) -> "Gate":
        if self._gate is None:
            self._gate = Gate(self)
        return self._gate


# ----- the gate ----------------------------------------------------------------------------------------------------

_TOOL_WORDS: set[str] = set()


def tool_words() -> set[str]:
    """Words the tool writes itself, folded: the string constants of the SendGrid modules (docstrings left out:
    column names, fixed report text, the export README and the model prompt) and the vocabularies the reports show
    (sectors, intents, language, country and provider names, domain types)."""
    if not _TOOL_WORDS:
        from valkyrie_ir import knowledge
        from valkyrie_ir.knowledge import lang
        here = Path(__file__).resolve().parent
        texts: list[str] = []
        for p in sorted(here.glob("*.py")):
            tree = ast.parse(p.read_text(encoding="utf-8"))
            docs = set()
            for node in ast.walk(tree):
                if isinstance(node, (ast.Module, ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)) and node.body:
                    first = node.body[0]
                    if isinstance(first, ast.Expr) and isinstance(first.value, ast.Constant):
                        docs.add(id(first.value))
            texts += [n.value for n in ast.walk(tree)
                      if isinstance(n, ast.Constant) and isinstance(n.value, str) and id(n) not in docs]
        texts += list(knowledge.SECTORS) + list(knowledge.INTENTS) + list(lang.LANG_NAMES.values())
        texts += list(knowledge.COUNTRY_BY_CCTLD.values()) + [v[0] for v in knowledge.CONSUMER_DOMAINS.values()]
        texts += [x[1] for x in knowledge.MX_PROVIDERS] + [f"{x[1]} {x[2]}" for x in knowledge.SUFFIX_TYPES]
        for t in texts:
            _TOOL_WORDS.update(LETTERS.findall(fold(t)))
    return _TOOL_WORDS


_JSON_ESCAPE = re.compile(r'\\u([dD][89abAB][0-9a-fA-F]{2})\\u([dD][c-fC-F][0-9a-fA-F]{2})|\\u([0-9a-fA-F]{4})'
                          r'|\\(["\\/bfnrt])')
_SIMPLE_ESCAPES = {'"': '"', "\\": "\\", "/": "/", "b": "\b", "f": "\f", "n": "\n", "r": "\r", "t": "\t"}


def json_unescape(s: str) -> str:
    """``s`` with JSON string escapes decoded ('\\u0040' is '@', '\\"' is '"'), repeated up to three times for
    text escaped more than once; a lone surrogate becomes U+FFFD."""
    def one(m):
        if m.group(1):
            return chr(0x10000 + ((int(m.group(1), 16) - 0xD800) << 10) + (int(m.group(2), 16) - 0xDC00))
        if m.group(3):
            c = int(m.group(3), 16)
            return "\ufffd" if 0xD800 <= c <= 0xDFFF else chr(c)
        return _SIMPLE_ESCAPES[m.group(4)]
    for _ in range(3):
        t = _JSON_ESCAPE.sub(one, s)
        if t == s:
            break
        s = t
    return s


CHUNK = 4 * 1024 * 1024   # characters of a file checked at a time
_PLAIN_KEY = re.compile(r"[A-Za-z_][A-Za-z0-9_]{0,63}")


class Gate:
    """Checks finished outputs (see the module docstring): ``check`` for written files, ``screen_rows`` for question
    rows about to be sent to a model, ``answer`` for model and analyst answers, ``clean`` for model replies kept in a
    transcript."""

    def __init__(self, names: Names):
        self.names = names
        tw = tool_words()
        self.forms = {form: kind for form, kind in names.glob.items()
                      if len(form) >= GATE_MIN and LETTERS.search(form) and form not in tw}
        self.first = Names._first(self.forms)
        self.pairs = {}
        for a, bs in names.pairs.items():
            keep = frozenset(b for b in bs if len(a) + len(b) >= GATE_MIN and not (a in tw and b in tw))
            if keep:
                self.pairs[a] = keep
        # A file is read line by line only where one of these words (the longest letter run of each name, the first
        # part of each name pair) occurs, or a word that holds a full name joined without separators.
        self.key_words = {max(LETTERS.findall(form), key=len) for form in self.forms} | set(self.pairs)
        self.tw = tw
        self._joined: dict[str, bool] = {}
        self._hosts = sorted(names.hosts_shown)

    # (a) recipient addresses
    def address_lines(self, n: str) -> list[int]:
        """Line numbers (1-based) of a normalized text (normalize(): accents kept) where a recipient address stands,
        in any normalized form: written out, with '%40', '%2540', '=40', '(at)', '[@]', '&#64;', '[.]', '(.)',
        '(dot)' or ' dot ', with spaces around '@', '.' or 'at', with a Unicode or xn-- domain, or after '%', '=', '/',
        '?', '~' or '#' in a longer local part ('fe80::4%jo@domain'; see find_addresses and local_tails)."""
        keys = self.names.keys
        pos = []
        if "@" in n or "%" in n:
            pos += [m.start() for m in EMAIL_TOKEN.finditer(n)
                    if (a := address(m.group(0))) and (a in keys or bkey(a) in keys or _tail_key(a, keys))]
        if '"' in n:   # a recipient address written with a quoted local part
            pos += [m.start() for m in QUOTED_ADDRESS.finditer(n)
                    if (a := address(m.group(0))) and (a in keys or bkey(a) in keys)]
        pos += [a for a, _, rcpt in find_addresses(n, keys) if rcpt]
        return sorted(n.count("\n", 0, p) + 1 for p in pos)

    # (b) names outside a mask
    def _shown_host(self, text: str, truncated: bool) -> bool:
        """Whether a domain written in an output (separators read as '.') is a From domain or link host as the
        analysis shows it, or (``truncated``) the start of one."""
        d = _DSEP_RE.sub(".", text)
        if d in self.names.hosts_shown:
            return True
        if truncated and len(d) >= 20:
            i = bisect.bisect_left(self._hosts, d)
            return i < len(self._hosts) and self._hosts[i].startswith(d)
        return False

    def name_spans(self, t: Text) -> list[tuple[int, int, str]]:
        """Folded spans of a text that hold a recipient name of GATE_MIN or more characters (or a name pair, or a full
        name joined without separators inside a longer word that is not a word the tool writes) outside a
        placeholder and outside a recipient, organization, sender or MX domain, and outside a From domain or link
        host as the analysis shows it (whose masks the analysis decided)."""
        f = t.fold
        skip = [m.span() for m in PLACEHOLDER.finditer(f)]
        exempt = self.names.exempt
        n = t.norm
        if _DOMAIN_HINT.search(n):
            for m in HOSTISH.finditer(n):
                text = m.group(0)
                if self._shown_host(text, n.startswith(" …", m.end())):
                    skip.append(t.n2f(m.start(), m.end()))
                    continue
                seps = [x.span() for x in _DSEP_RE.finditer(text)]
                starts = [0] + [b for _, b in seps]
                labels = [text[a:(seps[i][0] if i < len(seps) else len(text))] for i, a in enumerate(starts)]
                # An exempt domain has at most exempt_labels labels: longer endings are not looked up.
                for i in range(max(0, len(labels) - self.names.exempt_labels), len(labels) - 1):
                    d = ".".join(labels[i:])
                    if d in exempt or idna_ascii(d) in exempt:
                        skip.append(t.n2f(m.start() + starts[i], m.end()))
                        break
        at = t.atoms()
        toks = [f[a:b] for a, b in at]
        out = []
        if not self.first.keys().isdisjoint(toks):
            for a, b, kd in Names._runs(f, at, toks, self.forms, self.first):
                out.append((a, b, MBOX if kd == "m" else NAME, b - a))
        if " " in f:
            for m in SPACED_LETTERS.finditer(f):
                kd = self.forms.get(m.group(0).replace(" ", ""))
                if kd:
                    out.append((m.start(), m.end(), MBOX if kd == "m" else NAME, m.end() - m.start()))
        if self.names.full:
            out += [(a, b, NAME, b - a) for a, b in self.names.joined_inside(at, toks, skip=self.tw)]
        out = [x for x in out if not any(s < x[1] and x[0] < e for s, e in skip)]
        if self.pairs and not self.pairs.keys().isdisjoint(toks):
            # A name pair is masked whole or not at all.
            for a, b, a2, b2 in Names._pairs(f, at, toks, self.pairs):
                if not any(s < b2 and a < e for s, e in skip):
                    out += [(a, b, NAME, b2 - a), (a2, b2, NAME, b2 - a)]
        return _resolve(out)

    def _holds_joined(self, w: str) -> bool:
        """Whether a word (not one the tool writes) holds a full name joined without separators inside it."""
        r = self._joined.get(w)
        if r is None:
            r = w not in self.tw and bool(self.names.joined_inside([(0, len(w))], [w]))
            if len(self._joined) > 1_000_000:
                self._joined.clear()
            self._joined[w] = r
        return r

    def _needs_scan(self, f: str) -> bool:
        words = LETTERS.findall(f)
        if self.key_words and not self.key_words.isdisjoint(words):
            return True
        if self.names.full and any(len(w) > JOINED_MIN and self._holds_joined(w) for w in set(words)):
            return True
        return " " in f and any(m.group(0).replace(" ", "") in self.forms for m in SPACED_LETTERS.finditer(f))

    def mask_value(self, s: str) -> tuple[str, bool]:
        """(``s`` with recipient names outside a mask masked, whether a recipient address is in it)."""
        if self.address_lines(normalize(s)):
            return s, True
        t = Text(s)
        if not self._needs_scan(t.fold):
            return s, False
        spans = self.name_spans(t)
        return (t.apply(spans)[0] if spans else s), False

    def clean(self, s: str) -> tuple[str, bool]:
        """A text a model wrote (a reply kept in a transcript) as it may be kept: e-mail-like addresses and recipient
        addresses written in any other form replaced with <email> (email_spans), then recipient names outside a mask
        masked as in ``mask_value``; and whether a recipient address is still in it (the text must then be
        withheld)."""
        if not s:
            return s, False
        t = Text(s)
        spans = email_spans(t, self.names.keys)
        r = t.apply(_resolve(spans))[0] if spans else s
        return self.mask_value(r)

    def clean_reply(self, s: str) -> tuple[str, bool]:
        """A model reply as kept in a transcript: ``clean`` applied, also to the reply with its JSON string escapes
        decoded ('\\u0040' for '@'; a reply holds its answers as JSON text). When the decoded reply holds a recipient
        address, that is returned (the reply must be withheld); when it holds something ``clean`` replaces, the
        decoded reply is kept cleaned; otherwise the reply as written, cleaned."""
        c, addr = self.clean(s)
        if addr or not s or "\\" not in s:
            return c, addr
        d = json_unescape(s)
        if d == s:
            return c, addr
        dc, daddr = self.clean(d)
        if daddr:
            return s, True
        return (dc, False) if dc != d else (c, addr)

    def answer(self, s: str) -> tuple[str, bool]:
        """An answer value (from a model or an analyst) as it is written and imported: ``clean`` applied; and whether
        the value as given holds a recipient address in any normalized or written-out form (it must then be refused,
        so the address is neither written nor imported)."""
        if not s:
            return s, False
        if self.address_lines(normalize(s)):
            return s, True
        return self.clean(s)

    def check_file(self, path: Path) -> tuple[int | None, int]:
        """Check one written output. Returns (line of the first recipient address or None, names masked in place).
        The file is rewritten only when names were masked and no address was found."""
        if path.suffix == ".json":
            return self._check_json(path)
        with open(path, encoding="utf-8", newline="") as fh:
            raw = fh.read()
        lines_done = 0
        todo: list[int] = []
        pos = 0
        while pos < len(raw):
            end = raw.find("\n", min(pos + CHUNK, len(raw)))
            end = len(raw) if end < 0 else end + 1
            chunk = raw[pos:end]
            n = normalize(chunk)
            hits = self.address_lines(n)
            if hits:
                return lines_done + hits[0], 0
            f = fold(chunk) if _CAPS_RE.search(chunk) else fold_normalized(n)
            if self._needs_scan(f):
                for i, line in enumerate(f.split("\n")):
                    if self._needs_scan(line):
                        todo.append(lines_done + i)
            lines_done += f.count("\n")
            pos = end
        if not todo:
            return None, 0
        lines = raw.split("\n")
        masked = 0
        for i in todo:
            t = Text(lines[i])
            spans = self.name_spans(t)
            if spans:
                lines[i] = t.apply(spans)[0]
                masked += len(spans)
        if masked:
            with open(path, "w", encoding="utf-8", newline="") as out:
                out.write("\n".join(lines))
        return None, masked

    def _check_json(self, path: Path) -> tuple[int | None, int]:
        obj = json.loads(path.read_text(encoding="utf-8"))
        hits = self.address_lines(normalize(json.dumps(obj, indent=2, ensure_ascii=False, default=str)))
        if hits:
            return hits[0], 0
        count = [0]

        def walk(v):
            if isinstance(v, str):
                if self._needs_scan(fold(v)):
                    t = Text(v)
                    spans = self.name_spans(t)
                    if spans:
                        count[0] += len(spans)
                        return t.apply(spans)[0]
                return v
            if isinstance(v, list):
                return [walk(x) for x in v]
            if isinstance(v, dict):
                return {k: walk(x) for k, x in v.items()}
            return v
        new = walk(obj)
        if count[0]:
            with open(path, "w", encoding="utf-8") as out:
                json.dump(new, out, indent=2, ensure_ascii=True, default=str)
                out.write("\n")
        return None, count[0]

    def check(self, case, paths, what: str) -> dict[str, int]:
        """Check every written output, before it is hashed and recorded. A recipient address refuses them all: the
        files are deleted and PrivacyError names the file and where in it (the JSON field, the CSV row and column, or
        the Markdown line and heading; never the value). Names outside a mask are
        masked in place. Returns {case-relative path: names masked}."""
        found = None
        masked: dict[str, int] = {}
        for p in map(Path, paths):
            if not p.is_file():
                continue
            line, n = self.check_file(p)
            if line is not None:
                found = (p, line)
                where = self._locate(p, line)
                break
            if n:
                masked[case.rel(p) if case is not None else str(p)] = n
        if found:
            for p in map(Path, paths):
                try:
                    if case is not None:
                        case.guard_output(p)
                    if p.is_file():
                        os.remove(p)
                except (OSError, CaseError):
                    pass
            p, line = found
            raise PrivacyError(f"privacy gate: {case.rel(p) if case is not None else p} ({where}) holds a recipient "
                               f"address, so the {what} was not kept (its files were deleted)")
        return masked

    def _locate(self, path: Path, line: int) -> str:
        """Where in a written output a recipient address stands, for the refusal (never the value): the JSON field,
        the CSV row and column, or the Markdown line and the heading above it."""
        try:
            if path.suffix == ".json":
                where = self._json_path(json.loads(path.read_text(encoding="utf-8")), "")
                if where:
                    return where
            elif path.suffix == ".csv":
                with open(path, encoding="utf-8", newline="") as fh:
                    rows = csv.reader(fh)
                    header = next(rows, [])
                    for i, row in enumerate(rows, 1):
                        for c, v in enumerate(row):
                            if v and self.address_lines(normalize(v)):
                                col = header[c] if c < len(header) else ""
                                col = repr(col[:80]) if col and not self.address_lines(normalize(col)) else c + 1
                                return f"data row {i:,}, column {col}"
            elif path.suffix == ".md":
                heading = ""
                with open(path, encoding="utf-8") as fh:
                    for i, text in enumerate(fh, 1):
                        if i >= line:
                            break
                        if text.startswith("#") and not self.address_lines(normalize(text)):
                            heading = text.strip("# \n")
                return f"line {line:,}" + (f", under the heading {heading[:80]!r}" if heading else "")
        except (OSError, ValueError, csv.Error):
            pass
        return f"line {line:,}"

    def _json_path(self, v, path: str) -> str | None:
        """The path of the first JSON value (or key) that holds a recipient address ('evidence[0].annotations[1]
        .changes.note.old'); a key that is not a plain name is shown as '?'."""
        if isinstance(v, str):
            return path if self.address_lines(normalize(v)) else None
        if isinstance(v, list):
            for i, x in enumerate(v):
                r = self._json_path(x, f"{path}[{i}]")
                if r:
                    return r
        elif isinstance(v, dict):
            for k, x in v.items():
                plain = isinstance(k, str) and _PLAIN_KEY.fullmatch(k)
                if not plain and isinstance(k, str) and self.address_lines(normalize(k)):
                    return f"a key in {path or 'the top level'}"
                r = self._json_path(x, f"{path}.{k if plain else '?'}" if path else (k if plain else "?"))
                if r:
                    return r
        return None

    def screen_rows(self, rows: list[dict], columns, source: str) -> tuple[list[dict], int]:
        """Question rows before they are sent to a model: a recipient address refuses them (PrivacyError naming the
        file and line, never the value); names outside a mask are masked in the copy sent. Returns (rows to send,
        values masked)."""
        out, masked = [], 0
        for n, r in enumerate(rows, 2):
            new = dict(r)
            for c in columns:
                v = r.get(c)
                if not isinstance(v, str) or not v:
                    continue
                m, addr = self.mask_value(v)
                if addr:
                    raise PrivacyError(f"privacy gate: {source} line {n:,} holds a recipient address, so nothing was "
                                       f"sent to the model")
                if m != v:
                    new[c] = m
                    masked += 1
            out.append(new)
        return out, masked
