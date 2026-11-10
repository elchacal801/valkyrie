"""Checked references to vendored reference records (vendor-documentation metadata).

A reference names one unit (an article) or one section of a dated edition of a pack:

    <pack_id>:<target>@<edition_id>        ms-learn-ir:ms-ir-token-theft.investigation-triggers@2026-11-10

``pack_id`` is ``[a-z0-9]+(-[a-z0-9]+)*``; ``target`` is a unit ID, or a unit ID, one dot and a section slug (each
``[a-z0-9_-]+``); ``edition_id`` is a calendar date, YYYY-MM-DD.

The records are the JSON files under ``knowledge/reference/<pack_id>/<edition_id>.json``. Each holds, per unit, its
URL, title and a hash of its introduction and, per section, an ID, a title and a SHA-256 content hash; no article
text. ``knowledge/reference/SOURCES.json`` records the SHA-256 and origin of every file. ``load_vendored`` re-hashes
each file against it and validates its schema. Nothing here opens a network connection.

``run_check`` resolves every reference of the catalog registry and compares it with every later edition of its pack.
``render_markdown`` and ``render_json`` turn references into the vendor-documentation block of a report. A reference
is context: it is never a finding and never evidence.
"""

from __future__ import annotations

import hashlib
import json
import re
from dataclasses import dataclass, field
from datetime import date
from pathlib import Path

from valkyrie_ir import catalog

REFERENCE_DIR = Path(__file__).resolve().parent / "knowledge" / "reference"
SOURCES_NAME = "SOURCES.json"
SCHEMA_VERSION = 1            # of a reference record, and of SOURCES.json
MAX_REFERENCE_LENGTH = 200
MAX_RECORD_BYTES = 64 * 1024 * 1024

_PACK = re.compile(r"[a-z0-9]+(?:-[a-z0-9]+)*")
_NAME = re.compile(r"[a-z0-9_-]+")
_EDITION = re.compile(r"[0-9]{4}-[0-9]{2}-[0-9]{2}")
_SHA256 = re.compile(r"[0-9a-f]{64}")
_PROVENANCE = ("source_repository", "source_tag", "source_commit", "source_path", "fetched")

MALFORMED, UNKNOWN_PACK, UNKNOWN_EDITION = "malformed", "unknown-pack", "unknown-edition"
UNKNOWN_UNIT, UNKNOWN_SECTION = "unknown-unit", "unknown-section"
VENDORED_RECORD, AGAINST_FILE = "vendored-record", "against-file"

BLOCK_TITLE = "Vendor documentation (context, not evidence)"
BLOCK_NOTE = ("These entries name the vendor documentation that explains what a log field or an activity means. "
              "They are context: none of them is a finding or evidence from this case.")


class ReferenceSyntaxError(ValueError):
    """A reference string that does not follow the grammar."""


class RecordError(ValueError):
    """A reference record, or SOURCES.json, that cannot be read, fails its hash or fails schema validation."""


class CorpusError(RecordError):
    """One or more problems with the vendored records; ``problems`` lists them all."""

    def __init__(self, problems: list[str]):
        super().__init__("; ".join(problems))
        self.problems = list(problems)


class ResolveError(LookupError):
    """A well-formed reference that names nothing in the vendored records. ``kind`` is one of UNKNOWN_PACK,
    UNKNOWN_EDITION, UNKNOWN_UNIT and UNKNOWN_SECTION."""

    def __init__(self, kind: str, detail: str):
        super().__init__(detail)
        self.kind, self.detail = kind, detail


# ----- grammar ----------------------------------------------------------------------------------------------------

@dataclass(frozen=True)
class ParsedReference:
    pack_id: str
    unit_id: str
    section_slug: str | None
    edition_id: str

    @property
    def section_id(self) -> str | None:
        return None if self.section_slug is None else f"{self.unit_id}.{self.section_slug}"

    def __str__(self) -> str:
        return f"{self.pack_id}:{self.section_id or self.unit_id}@{self.edition_id}"


def valid_edition(text) -> bool:
    """True for a calendar date written YYYY-MM-DD in ASCII digits."""
    if not isinstance(text, str) or not _EDITION.fullmatch(text):
        return False
    try:
        date.fromisoformat(text)
    except ValueError:
        return False
    return True


def parse_reference(text) -> ParsedReference:
    """Parse ``<pack_id>:<target>@<edition_id>`` strictly; raise ReferenceSyntaxError with the reason."""
    if not isinstance(text, str):
        raise ReferenceSyntaxError(f"a reference is a string, got {type(text).__name__}")
    if not text:
        raise ReferenceSyntaxError("the reference is empty")
    if len(text) > MAX_REFERENCE_LENGTH:
        raise ReferenceSyntaxError(f"the reference is {len(text)} characters long; the limit is "
                                   f"{MAX_REFERENCE_LENGTH}")
    if any(ch.isspace() for ch in text):
        raise ReferenceSyntaxError("the reference contains white space")
    if any(ch.isupper() for ch in text):
        raise ReferenceSyntaxError("the reference contains an upper-case letter; IDs are lower case")
    if text.count("@") != 1:
        raise ReferenceSyntaxError("expected exactly one '@', before the edition (<pack_id>:<target>@<edition_id>)")
    head, edition = text.split("@")
    if head.count(":") != 1:
        raise ReferenceSyntaxError("expected exactly one ':', between the pack ID and the target "
                                   "(<pack_id>:<target>@<edition_id>)")
    pack, target = head.split(":")
    if not _PACK.fullmatch(pack):
        raise ReferenceSyntaxError(f"the pack ID {pack!r} is not lower-case letters and digits in groups joined by "
                                   f"single hyphens")
    parts = target.split(".")
    if len(parts) > 2:
        raise ReferenceSyntaxError(f"the target {target!r} has more than one '.'; it is a unit ID, or a unit ID, "
                                   f"one '.' and a section slug")
    for part, what in zip(parts, ("unit ID", "section slug")):
        if not _NAME.fullmatch(part):
            raise ReferenceSyntaxError(f"the {what} {part!r} is empty or has a character outside a-z, 0-9, '_' "
                                       f"and '-'")
    if not _EDITION.fullmatch(edition):
        raise ReferenceSyntaxError(f"the edition {edition!r} is not a date written YYYY-MM-DD")
    if not valid_edition(edition):
        raise ReferenceSyntaxError(f"the edition {edition!r} is not a calendar date")
    return ParsedReference(pack, parts[0], parts[1] if len(parts) == 2 else None, edition)


# ----- records ----------------------------------------------------------------------------------------------------

@dataclass(frozen=True)
class Section:
    id: str
    title: str
    hash: str


@dataclass(frozen=True)
class Unit:
    unit_id: str
    title: str
    url: str
    intro_hash: str
    sections: dict   # section ID -> Section, in record order


@dataclass(frozen=True)
class Edition:
    pack_id: str
    edition_id: str
    units: dict            # unit ID -> Unit, in record order
    sha256: str
    file: str | None = None   # for a record given with --against, the path as given; None for a vendored record

    @property
    def section_count(self) -> int:
        return sum(len(u.sections) for u in self.units.values())

    def origin(self) -> dict:
        return {"edition_id": self.edition_id, "source": "file" if self.file else "vendored", "file": self.file}


@dataclass(frozen=True)
class Corpus:
    """The vendored records: pack ID -> edition ID -> Edition."""
    packs: dict

    def editions(self, pack_id: str) -> list[Edition]:
        """The editions of a pack, oldest first."""
        return [e for _, e in sorted(self.packs.get(pack_id, {}).items())]

    def all_editions(self) -> list[Edition]:
        return [e for pack in sorted(self.packs) for e in self.editions(pack)]


def _no_duplicate_keys(pairs):
    out = {}
    for k, v in pairs:
        if k in out:
            raise ValueError(f"duplicate key {k!r}")
        out[k] = v
    return out


def _load_json(raw: bytes, where: str):
    try:
        return json.loads(raw.decode("utf-8"), object_pairs_hook=_no_duplicate_keys)
    except (UnicodeDecodeError, ValueError, RecursionError) as e:
        raise RecordError(f"{where}: not valid UTF-8 JSON ({e})") from None


def _read_bytes(path: Path, where: str) -> bytes:
    try:
        with open(path, "rb") as f:
            raw = f.read(MAX_RECORD_BYTES + 1)
    except OSError as e:
        raise RecordError(f"{where}: cannot be read ({e.strerror or type(e).__name__})") from None
    if len(raw) > MAX_RECORD_BYTES:
        raise RecordError(f"{where}: larger than {MAX_RECORD_BYTES} bytes")
    return raw


def _require_schema_version(data, where: str) -> None:
    if not isinstance(data, dict):
        raise RecordError(f"{where}: the top level is not a JSON object")
    version = data.get("schema_version")
    if isinstance(version, bool) or version != SCHEMA_VERSION:
        raise RecordError(f"{where}: schema_version is {version!r}; this version of valkyrie-ir reads "
                          f"schema_version {SCHEMA_VERSION} only")


def _string(obj: dict, key: str, where: str, pattern: re.Pattern | None = None) -> str:
    value = obj.get(key)
    if not isinstance(value, str) or not value:
        raise RecordError(f"{where}: '{key}' is missing or not a non-empty string")
    if pattern is not None and not pattern.fullmatch(value):
        raise RecordError(f"{where}: '{key}' has an unexpected form: {value[:80]!r}")
    return value


def validate_record(data, where: str, sha256: str = "", file: str | None = None) -> Edition:
    """Check a parsed reference record against schema_version 1 and return it as an Edition. Raises RecordError
    naming the first problem. Only the fields the check and the rendering use are required."""
    _require_schema_version(data, where)
    pack_id = _string(data, "pack_id", where, _PACK)
    edition_id = _string(data, "edition_id", where)
    if not valid_edition(edition_id):
        raise RecordError(f"{where}: 'edition_id' is not a calendar date written YYYY-MM-DD: {edition_id[:80]!r}")
    raw_units = data.get("units")
    if not isinstance(raw_units, list):
        raise RecordError(f"{where}: 'units' is missing or not a list")
    units: dict[str, Unit] = {}
    for n, u in enumerate(raw_units):
        at = f"{where}: unit {n}"
        if not isinstance(u, dict):
            raise RecordError(f"{at} is not a JSON object")
        unit_id = _string(u, "unit_id", at, _NAME)
        at = f"{where}: unit {unit_id}"
        if unit_id in units:
            raise RecordError(f"{at} appears more than once")
        raw_sections = u.get("sections")
        if not isinstance(raw_sections, list):
            raise RecordError(f"{at}: 'sections' is missing or not a list")
        sections: dict[str, Section] = {}
        for m, s in enumerate(raw_sections):
            if not isinstance(s, dict):
                raise RecordError(f"{at}: section {m} is not a JSON object")
            sid = _string(s, "id", f"{at}: section {m}")
            prefix, _, slug = sid.partition(".")
            if prefix != unit_id or not _NAME.fullmatch(slug):
                raise RecordError(f"{at}: section ID {sid[:120]!r} is not '{unit_id}.<slug>'")
            if sid in sections:
                raise RecordError(f"{at}: section {sid} appears more than once")
            sections[sid] = Section(sid, _string(s, "title", f"{at}: section {sid}"),
                                    _string(s, "hash", f"{at}: section {sid}", _SHA256))
        units[unit_id] = Unit(unit_id, _string(u, "title", at), _string(u, "url", at),
                              _string(u, "intro_hash", at, _SHA256), sections)
    return Edition(pack_id, edition_id, units, sha256, file)


def read_record(path, expected_sha256: str | None = None, where: str | None = None,
                file: str | None = None) -> Edition:
    """Read and validate one reference record. With ``expected_sha256``, refuse a file whose SHA-256 differs."""
    where = where or str(path)
    raw = _read_bytes(Path(path), where)
    digest = hashlib.sha256(raw).hexdigest()
    if expected_sha256 is not None and digest != expected_sha256:
        raise RecordError(f"{where}: SHA-256 is {digest}, but {SOURCES_NAME} records {expected_sha256}")
    return validate_record(_load_json(raw, where), where, digest, file)


def read_sources(root=None) -> list[dict]:
    """The entries of SOURCES.json, validated: one per vendored record, with its path, SHA-256 and origin."""
    root = Path(root or REFERENCE_DIR)
    where = SOURCES_NAME
    data = _load_json(_read_bytes(root / SOURCES_NAME, where), where)
    _require_schema_version(data, where)
    files = data.get("files")
    if not isinstance(files, list):
        raise RecordError(f"{where}: 'files' is missing or not a list")
    seen = set()
    for n, entry in enumerate(files):
        at = f"{where}: entry {n}"
        if not isinstance(entry, dict):
            raise RecordError(f"{at} is not a JSON object")
        path = _string(entry, "path", at)
        pack, _, name = path.partition("/")
        if not _PACK.fullmatch(pack) or not name.endswith(".json") or not valid_edition(name[:-5]):
            raise RecordError(f"{at}: 'path' is not <pack_id>/<edition_id>.json: {path[:120]!r}")
        if path in seen:
            raise RecordError(f"{at}: {path} is listed more than once")
        seen.add(path)
        _string(entry, "sha256", f"{where}: {path}", _SHA256)
        for key in _PROVENANCE:
            _string(entry, key, f"{where}: {path}")
        if not valid_edition(entry["fetched"]):
            raise RecordError(f"{where}: {path}: 'fetched' is not a calendar date written YYYY-MM-DD")
    return files


def load_vendored(root=None) -> Corpus:
    """Load every vendored record under ``root`` (default: REFERENCE_DIR). Each file listed in SOURCES.json is
    re-hashed and validated, and its pack and edition must match its path. A listed file that is missing, and a
    JSON file that is not listed, are problems. Raises CorpusError listing every problem."""
    root = Path(root or REFERENCE_DIR)
    try:
        sources = read_sources(root)
    except RecordError as e:
        raise CorpusError([str(e)]) from None
    problems: list[str] = []
    packs: dict[str, dict[str, Edition]] = {}
    for entry in sources:
        rel = entry["path"]
        pack, _, name = rel.partition("/")
        try:
            edition = read_record(root / pack / name, entry["sha256"], where=rel)
        except RecordError as e:
            problems.append(str(e))
            continue
        if (edition.pack_id, edition.edition_id) != (pack, name[:-5]):
            problems.append(f"{rel}: the record is {edition.pack_id} {edition.edition_id}, which does not match "
                            f"its path")
            continue
        packs.setdefault(pack, {})[edition.edition_id] = edition
    listed = {e["path"] for e in sources}
    for p in sorted(root.rglob("*.json")):
        rel = p.relative_to(root).as_posix()
        if rel != SOURCES_NAME and rel not in listed:
            problems.append(f"{rel}: not listed in {SOURCES_NAME}, so its content is not verified")
    if problems:
        raise CorpusError(problems)
    return Corpus(packs)


# ----- resolve ----------------------------------------------------------------------------------------------------

@dataclass(frozen=True)
class Resolved:
    parsed: ParsedReference
    edition: Edition
    unit: Unit
    section: Section | None


def resolve(parsed: ParsedReference, corpus: Corpus) -> Resolved:
    """The unit, or unit and section, a parsed reference names; raise ResolveError with the reason."""
    editions = corpus.packs.get(parsed.pack_id)
    if not editions:
        raise ResolveError(UNKNOWN_PACK, f"no vendored record of pack {parsed.pack_id}; vendored packs: "
                                         f"{', '.join(sorted(corpus.packs)) or 'none'}")
    edition = editions.get(parsed.edition_id)
    if edition is None:
        raise ResolveError(UNKNOWN_EDITION, f"pack {parsed.pack_id} has no vendored edition {parsed.edition_id}; "
                                            f"vendored editions: {', '.join(sorted(editions))}")
    unit = edition.units.get(parsed.unit_id)
    if unit is None:
        raise ResolveError(UNKNOWN_UNIT, f"{parsed.pack_id} {parsed.edition_id} has no unit {parsed.unit_id}")
    if parsed.section_slug is None:
        return Resolved(parsed, edition, unit, None)
    section = unit.sections.get(parsed.section_id)
    if section is None:
        raise ResolveError(UNKNOWN_SECTION, f"unit {parsed.unit_id} of {parsed.pack_id} {parsed.edition_id} has no "
                                            f"section {parsed.section_slug}")
    return Resolved(parsed, edition, unit, section)


def resolve_reference(ref: str, corpus: Corpus) -> Resolved:
    """parse_reference, then resolve."""
    return resolve(parse_reference(ref), corpus)


# ----- check ------------------------------------------------------------------------------------------------------

@dataclass
class CheckResult:
    """What ``run_check`` found. ``errors`` make the check fail; ``drift`` (changed or gone) and ``information``
    (a URL or title that changed while the hashes did not) do not."""
    registered: int = 0
    vendored: list = field(default_factory=list)
    against: list = field(default_factory=list)
    errors: list = field(default_factory=list)
    drift: list = field(default_factory=list)
    information: list = field(default_factory=list)

    @property
    def status(self) -> str:
        return "error" if self.errors else "drift" if self.drift else "ok"

    def as_json(self) -> dict:
        return {"schema_version": 1, "status": self.status, "registered_references": self.registered,
                "vendored": self.vendored, "against": self.against, "errors": self.errors, "drift": self.drift,
                "information": self.information}


def _error(result: CheckResult, kind: str, detail: str, owner: catalog.Owner | None = None,
           ref: str | None = None, file: str | None = None) -> None:
    result.errors.append({"kind": kind, "detail": detail, "owner": owner.as_json() if owner else None,
                          "owner_label": owner.label if owner else None,
                          "ref": None if ref is None else str(ref)[:MAX_REFERENCE_LENGTH], "file": file})


def _current(unit: Unit, section: Section | None = None) -> dict:
    return {"unit_title": unit.title, "url": unit.url, "section_title": section.title if section else None}


def compare(resolved: Resolved, newer: Edition) -> tuple[dict | None, list[dict]]:
    """Compare a resolved reference with a later edition of its pack. Returns (drift, changes): ``drift`` is None
    when the hashes are the same, else a dict with status 'changed' or 'gone'; ``changes`` lists a URL or title
    that differs, and is filled only when there is no drift."""
    target = "section" if resolved.section else "unit"
    unit = newer.units.get(resolved.unit.unit_id)
    if unit is None:
        return {"status": "gone", "target": target, "unit_exists": False, "current": None, "what": None}, []
    if resolved.section is not None:
        section = unit.sections.get(resolved.section.id)
        if section is None:
            return {"status": "gone", "target": target, "unit_exists": True, "current": _current(unit),
                    "what": None}, []
        if section.hash != resolved.section.hash:
            return {"status": "changed", "target": target, "unit_exists": True,
                    "current": _current(unit, section), "what": None}, []
        pairs = [("section_title", resolved.section.title, section.title)]
    else:
        old, new = resolved.unit.sections, unit.sections
        what = {"intro_changed": unit.intro_hash != resolved.unit.intro_hash,
                "sections_changed": [s for s in old if s in new and old[s].hash != new[s].hash],
                "sections_added": [s for s in new if s not in old],
                "sections_removed": [s for s in old if s not in new]}
        if any(what.values()):
            return {"status": "changed", "target": target, "unit_exists": True, "current": _current(unit),
                    "what": what}, []
        pairs = [("section_title", old[s].title, new[s].title) for s in old]
    pairs = [("unit_title", resolved.unit.title, unit.title), ("url", resolved.unit.url, unit.url)] + pairs
    return None, [{"field": f, "from": a, "to": b} for f, a, b in pairs if a != b]


def run_check(registry: catalog.Registry | None = None, root=None, against=()) -> CheckResult:
    """Verify the vendored records, resolve every reference of ``registry`` (default: ``catalog.registry()``) and
    compare each with every later vendored edition of its pack and with each record file in ``against``."""
    registry = catalog.registry() if registry is None else registry
    result = CheckResult()
    try:
        corpus = load_vendored(root)
    except CorpusError as e:
        corpus = None
        for problem in e.problems:
            _error(result, VENDORED_RECORD, problem)
    else:
        result.vendored = [{"pack_id": e.pack_id, "edition_id": e.edition_id, "sha256": e.sha256,
                            "units": len(e.units), "sections": e.section_count} for e in corpus.all_editions()]

    parsed: list[tuple[catalog.Owner, catalog.Reference, ParsedReference]] = []
    for owner, reference in registry.walk():
        result.registered += 1
        try:
            parsed.append((owner, reference, parse_reference(reference.ref)))
        except ReferenceSyntaxError as e:
            _error(result, MALFORMED, str(e), owner, reference.ref)

    known_packs = {p.pack_id for _, _, p in parsed} | set(corpus.packs if corpus else ())
    extra: list[Edition] = []
    for path in against:
        name = str(path)
        try:
            edition = read_record(path, file=name)
        except RecordError as e:
            _error(result, AGAINST_FILE, str(e), file=name)
            continue
        if edition.pack_id not in known_packs:
            _error(result, AGAINST_FILE, f"{name}: the record is for pack {edition.pack_id}, which has no vendored "
                                         f"edition and no registered reference", file=name)
            continue
        result.against.append({"file": name, "pack_id": edition.pack_id, "edition_id": edition.edition_id,
                               "sha256": edition.sha256})
        extra.append(edition)
    if corpus is None:
        return result

    resolved: list[tuple[catalog.Owner, catalog.Reference, Resolved]] = []
    for owner, reference, p in parsed:
        try:
            resolved.append((owner, reference, resolve(p, corpus)))
        except ResolveError as e:
            _error(result, e.kind, e.detail, owner, reference.ref)

    for edition in extra:
        early = [(o, r) for o, r, res in resolved
                 if res.parsed.pack_id == edition.pack_id and edition.edition_id <= res.parsed.edition_id]
        if early:
            owner, reference = early[0]
            _error(result, AGAINST_FILE,
                   f"{edition.file}: edition {edition.edition_id} is not later than the edition of {len(early)} "
                   f"reference(s) to pack {edition.pack_id}; the first is {reference.ref} ({owner.label})",
                   file=edition.file)

    for owner, reference, res in resolved:
        newer = [e for e in corpus.editions(res.parsed.pack_id) + [x for x in extra
                                                                    if x.pack_id == res.parsed.pack_id]
                 if e.edition_id > res.parsed.edition_id]
        for edition in newer:
            drift, changes = compare(res, edition)
            base = {"owner": owner.as_json(), "owner_label": owner.label, "ref": reference.ref,
                    "against": edition.origin()}
            if drift:
                result.drift.append({**base, **drift})
            elif changes:
                result.information.append({**base, "changes": changes})
    return result


def unreferenced_older_editions(registry: catalog.Registry, corpus: Corpus) -> list[tuple[str, str]]:
    """(pack ID, edition ID) of each vendored edition that is not the newest of its pack and that no well-formed
    registered reference names."""
    named = set()
    for _, reference in registry.walk():
        try:
            p = parse_reference(reference.ref)
        except ReferenceSyntaxError:
            continue
        named.add((p.pack_id, p.edition_id))
    return [(e.pack_id, e.edition_id) for pack in sorted(corpus.packs) for e in corpus.editions(pack)[:-1]
            if (e.pack_id, e.edition_id) not in named]


# ----- output -----------------------------------------------------------------------------------------------------

def _clean(s, limit: int = 300) -> str:
    from valkyrie_ir.sendgrid.report import clean
    return clean(s, limit)


def _code(s, limit: int = 300) -> str:
    from valkyrie_ir.sendgrid.report import code
    return code(s, limit)


def _where(origin: dict) -> str:
    return f"edition {origin['edition_id']} (" + (_clean(origin["file"]) if origin["file"] else "vendored") + ")"


def _now(current: dict | None) -> str:
    if not current:
        return ""
    title = _clean(current["unit_title"])
    if current["section_title"]:
        title += f", section {_clean(current['section_title'])}"
    return f"; now: {title}, {_clean(current['url'])}"


def _what(what: dict) -> str:
    parts = ["the introduction changed"] if what["intro_changed"] else []
    for key, label in (("sections_changed", "changed"), ("sections_added", "added"), ("sections_removed", "removed")):
        if what[key]:
            parts.append(f"sections {label}: {', '.join(what[key])}")
    return "; ".join(parts)


def format_result(result: CheckResult) -> list[str]:
    """The lines ``valkyrie-ir references check`` prints."""
    lines = []
    if result.vendored:
        lines.append(f"vendored reference records: {len(result.vendored)} verified against {SOURCES_NAME}")
        lines += [f"  {v['pack_id']} {v['edition_id']}: {v['units']} units, {v['sections']} sections"
                  for v in result.vendored]
    for a in result.against:
        lines.append(f"--against {_clean(a['file'])}: {a['pack_id']} {a['edition_id']}")
    for e in result.errors:
        subject = f"{e['owner_label']}: {_clean(e['ref'])}: " if e["owner_label"] else ""
        lines.append(f"error ({e['kind']}): {subject}{_clean(e['detail'], 1000)}")
    for d in result.drift:
        head = f"{d['status']}: {d['owner_label']}: {d['ref']} in {_where(d['against'])}: "
        if d["status"] == "gone":
            if d["target"] == "unit":
                body = "the unit is gone"
            elif d["unit_exists"]:
                body = "the section is gone; its unit still exists"
            else:
                body = "the section is gone, and so is its unit"
        elif d["target"] == "unit":
            body = _what(d["what"])
        else:
            body = "the section hash changed"
        lines.append(head + body + _now(d["current"]))
    for i in result.information:
        changes = "; ".join(f"{c['field'].replace('_', ' ')} changed from {_clean(c['from'])} to {_clean(c['to'])}"
                            for c in i["changes"])
        lines.append(f"information: {i['owner_label']}: {i['ref']} in {_where(i['against'])}: the hashes are the "
                     f"same; {changes}")
    if result.registered == 0:
        if result.errors:
            lines.append("no references are registered: no detection or playbook declares one")
        else:
            lines.append("no references are registered: no detection or playbook declares one, so nothing was "
                         "resolved or compared")
    else:
        changed = sum(d["status"] == "changed" for d in result.drift)
        lines.append(f"{result.registered} registered reference(s): {len(result.errors)} error(s), {changed} "
                     f"changed, {len(result.drift) - changed} gone, {len(result.information)} with a changed URL "
                     f"or title only")
    return lines


def _entries(references, corpus: Corpus | None) -> list[dict]:
    corpus = load_vendored() if corpus is None else corpus
    out = []
    for reference in references:
        r = resolve_reference(reference.ref, corpus)
        out.append({"ref": reference.ref, "supports": reference.supports, "pack_id": r.parsed.pack_id,
                    "unit_id": r.unit.unit_id, "unit_title": r.unit.title,
                    "section_id": r.section.id if r.section else None,
                    "section_title": r.section.title if r.section else None,
                    "url": r.unit.url, "as_of": r.parsed.edition_id})
    return out


def render_json(references, corpus: Corpus | None = None) -> dict:
    """The vendor-documentation block of a report as JSON; control and format characters in titles and URLs are
    replaced. Raises ReferenceSyntaxError or ResolveError for a reference that does not resolve: none is dropped."""
    out = _entries(references, corpus)
    for entry in out:
        for key in ("unit_title", "section_title", "url"):
            if entry[key] is not None:
                entry[key] = _clean(entry[key])
    return {"kind": "vendor-documentation", "title": BLOCK_TITLE, "note": BLOCK_NOTE, "references": out}


def render_markdown(references, corpus: Corpus | None = None) -> str:
    """The vendor-documentation block of a report as Markdown: one line per reference with the reference string,
    the unit title (and the section title), the unit URL and the edition date. Titles and URLs are written as code
    spans with control characters, backticks and pipes replaced, as the SendGrid report writes external strings.
    Raises as render_json does."""
    entries = _entries(references, corpus)
    lines = [f"### {BLOCK_TITLE}", "", BLOCK_NOTE, ""]
    for r in entries:
        title = _code(r["unit_title"])
        if r["section_id"]:
            title += f", section {_code(r['section_title'])}"
        lines.append(f"- {_code(r['ref'])}: {title}, {_code(r['url'])}, as of {r['as_of']}")
    if not entries:
        lines.append("*(no references)*")
    return "\n".join(lines) + "\n"
