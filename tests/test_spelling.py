"""American English spelling in the repository's own text.

The check reads every tracked text file (``git ls-files``) and looks for the British forms in BRITISH, matched as
whole words in any case, also inside identifiers: ``_normalise``, ``ORGANISATION`` and ``normaliseText`` are
read as the words normalise, organisation and normalise + text. Each hit fails the test as ``file:line``.
``tests/spelling_allowlist.txt`` lists the exceptions (a file glob, a word and the reason). Not checked: LICENSE
(the Apache License text), the files in ``tests/fixtures/`` (other than their README.md) and ``tests/sample_outputs/``
(third-party output), and this file and the allowlist, which name the British forms.

Some British forms are also American words and are not in BRITISH: 'analyses' (the plural of analysis), 'emphasis',
'dialogue' and 'towards'.
"""

import fnmatch
import re
import subprocess
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
ALLOWLIST = Path(__file__).resolve().parent / "spelling_allowlist.txt"
NOT_CHECKED = ("LICENSE", "tests/fixtures/*", "tests/sample_outputs/*", "tests/test_spelling.py",
               "tests/spelling_allowlist.txt")
CHECKED_ANYWAY = ("tests/fixtures/*README.md",)   # a fixture's description is the project's own text
BINARY = (".jpeg", ".jpg", ".png", ".gif", ".ico", ".pdf", ".zip", ".gz", ".duckdb")

# Stems whose -ise forms are British for -ize: organis + e, ed, ation ... -> organiz + e, ed, ation ...
IZE_STEMS = """
    organis normalis recognis summaris prioritis authoris minimis maximis optimis utilis initialis serialis sanitis
    neutralis categoris characteris emphasis visualis localis finalis standardis synchronis tokenis parametris
    parameteris customis memoris apologis criticis realis capitalis internationalis personalis virtualis specialis
    generalis centralis stabilis anonymis pseudonymis canonicalis randomis itemis legalis harmonis mobilis rationalis
    modernis globalis digitis monetis materialis trivialis contextualis conceptualis operationalis jeopardis
    scrutinis publicis familiaris patronis sympathis theoris hypothesis synthesis vandalis terroris sterilis
    italicis alphabetis equalis idealis immunis naturalis penalis polaris popularis subsidis symbolis verbalis
    vocalis fertilis democratis marginalis industrialis humanis commercialis containeris vectoris parallelis
    computeris formalis nationalis regularis socialis privatis systematis rasteris quantis linearis hospitalis
    plagiaris pressuris amortis mechanis dramatis lexicalis
""".split()
IZE_SUFFIXES = ("e", "ed", "es", "ing", "ation", "ations", "ational", "ationally", "er", "ers", "able")
IZE_PREFIXES = ("", "un", "re", "de", "dis", "non", "under")
# -yse verbs. No 'es' form: 'analyses', 'paralyses' and 'catalyses' are also the plurals of analysis, paralysis and
# catalysis.
YSE_STEMS = ("analys", "paralys", "catalys", "dialys", "electrolys")
YSE_SUFFIXES = ("e", "ed", "ing", "er", "ers")
# -our words: British stem + suffix -> stem with -or + suffix (behaviour -> behavior, favourite -> favorite).
OUR_STEMS = """
    behaviour colour favour honour labour neighbour rumour flavour harbour humour vapour vigour endeavour armour
    odour tumour rigour savour parlour saviour splendour candour clamour fervour valour ardour demeanour
""".split()
OUR_SUFFIXES = ("", "s", "ed", "ing", "er", "ers", "able", "ably", "ful", "fully", "less", "ite", "ites", "itism",
                "al", "ally", "hood", "hoods", "ly", "y", "ism")
OUR_PREFIXES = ("", "un", "dis", "mis")
OTHER = {
    # -re
    "centre": "center", "centres": "centers", "centred": "centered", "centring": "centering",
    "epicentre": "epicenter", "metre": "meter", "metres": "meters", "kilometre": "kilometer",
    "kilometres": "kilometers", "centimetre": "centimeter", "centimetres": "centimeters",
    "millimetre": "millimeter", "millimetres": "millimeters", "litre": "liter", "litres": "liters",
    "millilitre": "milliliter", "millilitres": "milliliters", "fibre": "fiber", "fibres": "fibers",
    "theatre": "theater", "theatres": "theaters", "calibre": "caliber", "sabre": "saber", "sombre": "somber",
    "spectre": "specter", "lustre": "luster", "meagre": "meager", "manoeuvre": "maneuver", "manoeuvres": "maneuvers",
    "manoeuvred": "maneuvered", "manoeuvring": "maneuvering", "manoeuvrable": "maneuverable",
    # -ce
    "defence": "defense", "defences": "defenses", "defenceless": "defenseless", "offence": "offense",
    "offences": "offenses", "pretence": "pretense", "pretences": "pretenses", "licence": "license",
    "licences": "licenses", "practise": "practice", "practised": "practiced", "practises": "practices",
    "practising": "practicing",
    # -ogue
    "catalogue": "catalog", "catalogues": "catalogs", "catalogued": "cataloged", "cataloguing": "cataloging",
    "analogue": "analog", "analogues": "analogs",
    # doubled l
    "labelled": "labeled", "labelling": "labeling", "labeller": "labeler", "labellers": "labelers",
    "relabelled": "relabeled", "relabelling": "relabeling", "unlabelled": "unlabeled", "mislabelled": "mislabeled",
    "mislabelling": "mislabeling", "modelled": "modeled", "modelling": "modeling", "modeller": "modeler",
    "modellers": "modelers", "remodelled": "remodeled", "remodelling": "remodeling", "travelled": "traveled",
    "travelling": "traveling", "traveller": "traveler", "travellers": "travelers", "cancelled": "canceled",
    "cancelling": "canceling", "uncancelled": "uncanceled", "signalled": "signaled", "signalling": "signaling",
    "totalled": "totaled", "totalling": "totaling", "fuelled": "fueled", "fuelling": "fueling",
    "refuelled": "refueled", "refuelling": "refueling", "levelled": "leveled", "levelling": "leveling",
    "channelled": "channeled", "channelling": "channeling", "tunnelled": "tunneled", "tunnelling": "tunneling",
    "funnelled": "funneled", "funnelling": "funneling", "counselled": "counseled", "counselling": "counseling",
    "counsellor": "counselor", "counsellors": "counselors", "dialled": "dialed", "dialling": "dialing",
    "marvelled": "marveled", "marvelling": "marveling", "marvellous": "marvelous", "quarrelled": "quarreled",
    "quarrelling": "quarreling", "rivalled": "rivaled", "rivalling": "rivaling", "equalled": "equaled",
    "equalling": "equaling", "jewellery": "jewelry", "jeweller": "jeweler", "jewellers": "jewelers",
    "woollen": "woolen", "libelled": "libeled", "libelling": "libeling", "panelled": "paneled",
    "panelling": "paneling", "unravelled": "unraveled", "unravelling": "unraveling", "pencilled": "penciled",
    "stencilled": "stenciled", "swivelled": "swiveled", "initialled": "initialed",
    # single l
    "enrol": "enroll", "enrols": "enrolls", "enrolment": "enrollment", "enrolments": "enrollments",
    "fulfil": "fulfill", "fulfils": "fulfills", "fulfilment": "fulfillment", "instalment": "installment",
    "instalments": "installments", "instil": "instill", "instils": "instills", "distil": "distill",
    "distils": "distills", "skilful": "skillful", "skilfully": "skillfully", "wilful": "willful",
    "wilfully": "willfully", "appal": "appall", "appals": "appalls", "enthral": "enthrall", "enthrals": "enthralls",
    # -ement
    "judgement": "judgment", "judgements": "judgments", "acknowledgement": "acknowledgment",
    "acknowledgements": "acknowledgments", "abridgement": "abridgment", "lodgement": "lodgment",
    # past tenses
    "learnt": "learned", "spelt": "spelled", "dreamt": "dreamed", "spoilt": "spoiled", "leant": "leaned",
    # single words
    "artefact": "artifact", "artefacts": "artifacts", "grey": "gray", "greys": "grays", "greyed": "grayed",
    "greying": "graying", "greyer": "grayer", "greyest": "grayest", "greyish": "grayish", "greyness": "grayness",
    "greyscale": "grayscale", "whilst": "while", "amongst": "among", "amidst": "amid", "ageing": "aging",
    "programme": "program", "programmes": "programs", "cheque": "check", "cheques": "checks",
    "chequebook": "checkbook", "sceptic": "skeptic", "sceptics": "skeptics", "sceptical": "skeptical",
    "sceptically": "skeptically", "scepticism": "skepticism", "storey": "story", "storeys": "stories",
    "tyre": "tire", "tyres": "tires", "kerb": "curb", "kerbs": "curbs", "aluminium": "aluminum", "plough": "plow",
    "ploughs": "plows", "ploughed": "plowed", "ploughing": "plowing", "draught": "draft", "draughty": "drafty",
    "mould": "mold", "moulds": "molds", "moulded": "molded", "moulding": "molding", "mouldy": "moldy",
    "smoulder": "smolder", "smouldering": "smoldering", "focussed": "focused", "focussing": "focusing",
    "focusses": "focuses", "unfocussed": "unfocused", "enquiry": "inquiry", "enquiries": "inquiries",
    "enquire": "inquire", "enquired": "inquired", "enquires": "inquires", "enquiring": "inquiring",
    "speciality": "specialty", "specialities": "specialties", "orientated": "oriented",
    "disorientated": "disoriented", "annexe": "annex", "sulphur": "sulfur", "sulphate": "sulfate",
    "sulphide": "sulfide", "cosy": "cozy", "pyjamas": "pajamas", "moustache": "mustache", "gaol": "jail",
    "aeroplane": "airplane", "aeroplanes": "airplanes", "colourise": "colorize", "colourised": "colorized",
    "colourisation": "colorization",
}
# Two-word British forms, matched across one run of whitespace.
PHRASES = {"per cent": "percent"}


def _british() -> dict[str, str]:
    out: dict[str, str] = {}
    for stem in IZE_STEMS:
        us = stem[:-1] + "z"
        for p in IZE_PREFIXES:
            for s in IZE_SUFFIXES:
                out[p + stem + s] = p + us + s
    for stem in YSE_STEMS:
        us = stem[:-1] + "z"
        for p in ("", "re"):
            for s in YSE_SUFFIXES:
                out[p + stem + s] = p + us + s
    for stem in OUR_STEMS:
        us = stem[:-3] + "or"
        for p in OUR_PREFIXES:
            for s in OUR_SUFFIXES:
                out[p + stem + s] = p + us + s
    out.update(OTHER)
    return out


BRITISH = _british()
_RUN = re.compile(r"[A-Za-z]+")
_PART = re.compile(r"[A-Z]?[a-z]+|[A-Z]+(?![a-z])")
_PHRASE = re.compile(r"\b(" + "|".join(p.replace(" ", r"\s+") for p in PHRASES) + r")\b", re.IGNORECASE)


def words(line: str):
    """The words of a line, lower-cased: letter runs, split at camelCase humps (normaliseText -> normalise, text);
    digits, underscores and punctuation separate words."""
    for run in _RUN.finditer(line):
        for part in _PART.finditer(run.group()):
            yield part.group().lower()


def british_forms(line: str) -> list[str]:
    """The British forms in a line, lower-cased, in order: words in BRITISH and phrases in PHRASES."""
    found = [w for w in words(line) if w in BRITISH]
    found += [" ".join(m.group().lower().split()) for m in _PHRASE.finditer(line)]
    return found


def read_allowlist(path: Path = ALLOWLIST) -> list[tuple[str, str, str, int]]:
    """[(file glob, word, reason, line number)]. An entry is 'GLOB WORD  # reason'; a line that is not an entry,
    a comment or empty fails, as does an entry without a reason or with a word the check does not look for."""
    out = []
    for n, raw in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        entry, _, reason = line.partition("#")
        parts = entry.split()
        if len(parts) != 2 or not reason.strip():
            raise AssertionError(f"{path.name}:{n}: expected 'FILE-GLOB WORD  # reason', got {raw!r}")
        glob, word = parts[0], parts[1].lower()
        if word not in BRITISH:
            raise AssertionError(f"{path.name}:{n}: {word!r} is not a British form the check looks for")
        out.append((glob, word, reason.strip(), n))
    return out


def tracked_text_files(root: Path = ROOT) -> list[str]:
    """Repository-relative paths of the tracked files the check reads."""
    try:
        proc = subprocess.run(["git", "-C", str(root), "ls-files", "-z"], capture_output=True, timeout=60)
    except (OSError, subprocess.SubprocessError) as e:
        pytest.skip(f"git is not available ({e}); the spelling check reads the tracked files")
    if proc.returncode != 0:
        pytest.skip(f"not a git checkout ({proc.stderr.decode(errors='replace').strip()}); the spelling check "
                    f"reads the tracked files")
    out = []
    for rel in proc.stdout.decode("utf-8").split("\0"):
        if not rel or rel.lower().endswith(BINARY):
            continue
        if any(fnmatch.fnmatch(rel, g) for g in NOT_CHECKED) and not any(fnmatch.fnmatch(rel, g)
                                                                         for g in CHECKED_ANYWAY):
            continue
        p = root / rel
        if p.is_symlink() or not p.is_file():
            continue
        out.append(rel)
    return out


def scan(root: Path, files, allowlist) -> tuple[list[str], set[int]]:
    """(hits as 'file:line: word -> American form', allowlist line numbers that matched something)."""
    hits, used = [], set()
    for rel in files:
        text = (root / rel).read_bytes().decode("utf-8")   # a tracked text file that is not UTF-8 fails the test
        for n, line in enumerate(text.splitlines(), 1):
            for w in british_forms(line):
                allowed = [num for glob, word, _, num in allowlist if word == w and fnmatch.fnmatch(rel, glob)]
                if allowed:
                    used.update(allowed)
                else:
                    hits.append(f"{rel}:{n}: {w} -> {BRITISH.get(w) or PHRASES[w]}")
    return hits, used


def test_tracked_text_files_use_american_spelling():
    files = tracked_text_files()
    assert len(files) > 50, f"only {len(files)} tracked text files found under {ROOT}"
    hits, _ = scan(ROOT, files, read_allowlist())
    assert not hits, (f"{len(hits)} British spelling(s); use the American form, or add a documented exception to "
                      f"{ALLOWLIST.relative_to(ROOT)}:\n" + "\n".join(hits[:300]))


def test_every_allowlist_entry_has_a_reason_and_still_matches():
    allowlist = read_allowlist()
    assert allowlist, f"{ALLOWLIST.name} has no entries"
    _, used = scan(ROOT, tracked_text_files(), allowlist)
    stale = [f"{ALLOWLIST.name}:{n}: {glob} {word}" for glob, word, _, n in allowlist if n not in used]
    assert not stale, "allowlist entries that match nothing (remove them):\n" + "\n".join(stale)


def test_the_check_reports_british_words_with_file_and_line(tmp_path):
    (tmp_path / "docs").mkdir()
    (tmp_path / "docs" / "sample.md").write_text(
        "The colour of the report.\n"
        "def _normalise(x): return ORGANISATION_NAME + normaliseText(x)  # 5 per\n"
        "cent are labelled Behaviour\n"
        "An analysis, two analyses, emphasis, towards a dialogue: all American as well.\n", encoding="utf-8")
    hits, _ = scan(tmp_path, ["docs/sample.md"], [])
    assert hits == ["docs/sample.md:1: colour -> color",
                    "docs/sample.md:2: normalise -> normalize",
                    "docs/sample.md:2: organisation -> organization",
                    "docs/sample.md:2: normalise -> normalize",
                    "docs/sample.md:3: labelled -> labeled",
                    "docs/sample.md:3: behaviour -> behavior"]
    # A phrase is found within a line; 'per cent' split across two lines is not.
    assert british_forms("growth of 5 per cent") == ["per cent"]
    # An allowlist entry exempts its word in the files its glob matches, and only there.
    allow = [("docs/*.md", "colour", "a quoted name", 1)]
    hits, used = scan(tmp_path, ["docs/sample.md"], allow)
    assert used == {1} and not any("colour" in h for h in hits) and len(hits) == 5
    hits, used = scan(tmp_path, ["docs/sample.md"], [("src/*.py", "colour", "elsewhere", 1)])
    assert not used and hits[0] == "docs/sample.md:1: colour -> color"


def test_the_allowlist_format_is_enforced(tmp_path):
    bad = tmp_path / "allow.txt"
    bad.write_text("docs/*.md colour\n", encoding="utf-8")
    with pytest.raises(AssertionError, match="expected 'FILE-GLOB WORD  # reason'"):
        read_allowlist(bad)
    bad.write_text("docs/*.md analyses  # the plural of analysis\n", encoding="utf-8")
    with pytest.raises(AssertionError, match="not a British form"):
        read_allowlist(bad)


def test_no_british_form_is_also_the_american_form():
    assert not set(BRITISH) & set(BRITISH.values())
    assert not {"analyses", "emphasis", "dialogue", "towards", "license", "analysis"} & set(BRITISH)
