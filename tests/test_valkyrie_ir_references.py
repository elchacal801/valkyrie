"""Tests for the checked references to vendored reference records (valkyrie_ir.catalog, valkyrie_ir.references and
the ``valkyrie-ir references`` commands).

The records under ``src/valkyrie_ir/knowledge/reference/`` are unchanged copies of history records of
ir-reference-packs v0.1.0 and are used here as they are. No second edition of a pack is vendored, so the tests that
need one build it: ``later_edition`` copies a real record in memory, gives it a later edition date and changes a few
units. Those records, and the small hand-made ones from ``tiny_record``, are SCHEMA-ACCURATE FIXTURES, not captures:
no such edition was published. The detection and the playbook below are TEST DATA: VALKYRIE ships none.
"""

import copy
import hashlib
import json
import shutil
import socket
import subprocess
import sys
import tarfile
from pathlib import Path

import pytest

from valkyrie_ir import catalog, cli, references
from valkyrie_ir.catalog import Detection, Playbook, PlaybookStep, Reference, Registry
from valkyrie_ir.cli import main

ROOT = Path(__file__).resolve().parent.parent
REAL = ROOT / "src" / "valkyrie_ir" / "knowledge" / "reference"
EDITION, LATER = "2026-11-10", "2026-12-01"

R_TRIGGERS = "ms-learn-ir:ms-ir-token-theft.investigation-triggers@2026-11-10"
R_NONINTERACTIVE = "ms-learn-ir:entra-concept-noninteractive-sign-ins.what-is-a-non-interactive-user-sign-in@2026-11-10"
R_SIGN_IN_DETAILS = "ms-learn-ir:entra-concept-sign-in-log-activity-details@2026-11-10"
R_RULE_OPERATIONS = ("ms-purview-exchange:purview-audit-log-identify-mailbox-rules."
                     "key-operations-for-rule-investigation@2026-11-10")
R_RULES_UNIT = "ms-purview-exchange:purview-audit-log-identify-mailbox-rules@2026-11-10"
R_CLIENT_INFO = "ms-purview-exchange:purview-audit-log-exchange-properties.clientinfostring-examples@2026-11-10"

# TEST DATA, not shipped detections or playbooks.
SAMPLE_DETECTION = Detection(
    id="sample-noninteractive-sign-in-from-new-address",
    title="Non-interactive sign-ins from an address with no interactive sign-in by the user",
    attack=("T1539",),
    references=(
        Reference(R_NONINTERACTIVE, "what a non-interactive user sign-in is"),
        Reference(R_SIGN_IN_DETAILS, "what the fields of a sign-in log entry mean"),
        Reference(R_TRIGGERS, "which sign-in and alert signals point to token theft"),
    ))
SAMPLE_PLAYBOOK = Playbook(
    id="sample-mailbox-rule-review",
    title="Review mailbox rule changes",
    steps=(
        PlaybookStep("find-rule-changes", "List the audit records of mailbox rule changes in the window.", (
            Reference(R_RULE_OPERATIONS, "which audit operations record a mailbox rule being created or changed"),
            Reference(R_RULES_UNIT, "how audit records identify who changed a mailbox rule"),
        )),
        PlaybookStep("read-client", "Read which client made each change.", (
            Reference(R_CLIENT_INFO, "what the ClientInfoString property of an Exchange audit record identifies"),
        )),
    ))
SAMPLES = Registry((SAMPLE_DETECTION,), (SAMPLE_PLAYBOOK,))


@pytest.fixture(autouse=True)
def no_network(monkeypatch):
    """Any attempt to open a socket fails the test."""
    def refuse(*a, **k):
        raise AssertionError("the reference check opened a network connection")
    monkeypatch.setattr(socket, "socket", refuse)
    monkeypatch.setattr(socket, "create_connection", refuse)
    monkeypatch.setattr(socket, "getaddrinfo", refuse)


@pytest.fixture(scope="module")
def corpus():
    return references.load_vendored()


def real_record(pack: str) -> dict:
    return json.loads((REAL / pack / f"{EDITION}.json").read_text(encoding="utf-8"))


def later_edition(pack: str, mutate, edition: str = LATER) -> dict:
    """A schema-accurate fixture (not a capture): the real record of ``pack`` with a later edition date, changed by
    ``mutate(units_by_id)``."""
    rec = copy.deepcopy(real_record(pack))
    rec["edition_id"], rec["document_id"] = edition, f"{pack}:{edition}"
    units = {u["unit_id"]: u for u in rec["units"]}
    mutate(units)
    rec["units"] = [u for u in rec["units"] if u["unit_id"] in units]
    return rec


def tiny_record(pack="demo-pack", edition="2026-01-02", title="Demo unit", url="https://docs.example/demo",
                section_title="Fields", **top) -> dict:
    """A hand-made record that follows the schema of the history records (schema-accurate, not a capture)."""
    return {"schema_version": 1, "pack_id": pack, "document_id": f"{pack}:{edition}", "edition_id": edition,
            "recorded_at": f"{edition}T00:00:00Z", "built_at": f"{edition}T00:00:00Z",
            "units": [{"unit_id": "demo-unit", "title": title, "url": url, "git_commit_id": "0" * 40,
                       "updated_at": f"{edition}T00:00:00Z", "ms_date": f"{edition}T00:00:00Z", "redacted": False,
                       "document_id": "00000000-0000-0000-0000-000000000000", "intro_hash": "a" * 64,
                       "sections": [{"id": "demo-unit.fields", "title": section_title, "hash": "b" * 64}]},
                      {"unit_id": "no-sections", "title": "A unit without sections",
                       "url": "https://docs.example/none", "git_commit_id": "0" * 40,
                       "updated_at": f"{edition}T00:00:00Z", "ms_date": f"{edition}T00:00:00Z", "redacted": False,
                       "document_id": "00000000-0000-0000-0000-000000000001", "intro_hash": "c" * 64,
                       "sections": []}], **top}


def write_root(root: Path, records=(), real=True, sources_version=1) -> Path:
    """A reference directory: the real vendored files (copied byte for byte) plus ``records``, with a SOURCES.json
    that records the SHA-256 of each."""
    entries = []
    if real:
        entries = json.loads((REAL / "SOURCES.json").read_text(encoding="utf-8"))["files"]
        for e in entries:
            (root / e["path"]).parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(REAL / e["path"], root / e["path"])
    for rec in records:
        rel = f"{rec['pack_id']}/{rec['edition_id']}.json"
        (root / rel).parent.mkdir(parents=True, exist_ok=True)
        raw = (json.dumps(rec, indent=2) + "\n").encode("utf-8")
        (root / rel).write_bytes(raw)
        entries.append({"path": rel, "sha256": hashlib.sha256(raw).hexdigest(),
                        "source_repository": "test fixture", "source_tag": "none", "source_commit": "none",
                        "source_path": "none", "fetched": "2026-12-02"})
    (root / "SOURCES.json").write_text(json.dumps({"schema_version": sources_version, "files": entries}),
                                       encoding="utf-8")
    return root


def reg(*refs: str) -> Registry:
    return Registry((Detection("d1", "Test detection", (), tuple(Reference(r, "a test claim") for r in refs)),))


def use(monkeypatch, registry=None, root=None):
    """Point the command at a test registry and a test reference directory."""
    if registry is not None:
        monkeypatch.setattr(catalog, "registry", lambda: registry)
    if root is not None:
        monkeypatch.setattr(references, "REFERENCE_DIR", root)


# ----- grammar ----------------------------------------------------------------------------------------------------

@pytest.mark.parametrize("text, expected", [
    (R_TRIGGERS, ("ms-learn-ir", "ms-ir-token-theft", "investigation-triggers", "2026-11-10")),
    (R_SIGN_IN_DETAILS, ("ms-learn-ir", "entra-concept-sign-in-log-activity-details", None, "2026-11-10")),
    ("p:u@2024-02-29", ("p", "u", None, "2024-02-29")),
    ("a1-b2:unit_1.slug_2-x@2026-01-01", ("a1-b2", "unit_1", "slug_2-x", "2026-01-01")),
    ("p:-._@2026-01-01", ("p", "-", "_", "2026-01-01")),
])
def test_grammar_accepts(text, expected):
    p = references.parse_reference(text)
    assert (p.pack_id, p.unit_id, p.section_slug, p.edition_id) == expected
    assert str(p) == text
    assert p.section_id == (None if expected[2] is None else f"{expected[1]}.{expected[2]}")


@pytest.mark.parametrize("text, reason", [
    ("", "empty"),
    (None, "string"),
    (5, "string"),
    ("p:u@2026-11-10 ", "white space"),
    (" p:u@2026-11-10", "white space"),
    ("p:u @2026-11-10", "white space"),
    ("p:u@2026-11-10\n", "white space"),
    ("p:u\t.s@2026-11-10", "white space"),
    ("p:u\u00a0@2026-11-10", "white space"),
    ("P:u@2026-11-10", "upper-case"),
    ("p:Unit@2026-11-10", "upper-case"),
    ("p:u.S@2026-11-10", "upper-case"),
    ("p:u", "exactly one '@'"),
    ("p:u@2026-11-10@2026-11-11", "exactly one '@'"),
    ("u@2026-11-10", "exactly one ':'"),
    ("p:q:u@2026-11-10", "exactly one ':'"),
    (":u@2026-11-10", "pack ID"),
    ("-p:u@2026-11-10", "pack ID"),
    ("p-:u@2026-11-10", "pack ID"),
    ("p--q:u@2026-11-10", "pack ID"),
    ("p_q:u@2026-11-10", "pack ID"),
    ("p.q:u@2026-11-10", "pack ID"),
    ("p:@2026-11-10", "unit ID"),
    ("p:.s@2026-11-10", "unit ID"),
    ("p:u.@2026-11-10", "section slug"),
    ("p:u.s.t@2026-11-10", "more than one '.'"),
    ("p:u/x@2026-11-10", "unit ID"),
    ("p:u.s#x@2026-11-10", "section slug"),
    ("p:\u00fc@2026-11-10", "unit ID"),
    ("p:u@", "YYYY-MM-DD"),
    ("p:u@2026-11-1", "YYYY-MM-DD"),
    ("p:u@20261110", "YYYY-MM-DD"),
    ("p:u@latest", "YYYY-MM-DD"),
    ("p:u@2026-11-10t00", "YYYY-MM-DD"),
    ("p:u@\u0662\u0660\u0662\u0666-11-10", "YYYY-MM-DD"),
    ("p:u@2026-02-30", "calendar date"),
    ("p:u@2026-13-01", "calendar date"),
    ("p:u@0000-01-01", "calendar date"),
    ("p:" + "u" * 512 + "@2026-11-10", "limit is 512"),
])
def test_grammar_rejects_with_a_reason(text, reason):
    with pytest.raises(references.ReferenceSyntaxError) as e:
        references.parse_reference(text)
    assert reason in str(e.value)


def test_a_reference_of_exactly_the_length_limit_parses():
    text = "p:" + "u" * (references.MAX_REFERENCE_LENGTH - len("p:@2026-11-10")) + "@2026-11-10"
    assert len(text) == references.MAX_REFERENCE_LENGTH
    assert references.parse_reference(text).pack_id == "p"


def test_every_unit_and_section_of_the_vendored_records_can_be_referenced(corpus):
    """The length limit and the grammar leave no real unit or section out."""
    n = 0
    for edition in corpus.all_editions():
        for unit in edition.units.values():
            for target in [unit.unit_id, *unit.sections]:
                r = references.resolve_reference(f"{edition.pack_id}:{target}@{edition.edition_id}", corpus)
                assert (r.section.id if r.section else r.unit.unit_id) == target
                n += 1
    assert n == 135 + 1522 + 156 + 1266


# ----- the vendored records ---------------------------------------------------------------------------------------

def test_sources_json_records_the_hash_and_origin_of_every_vendored_file():
    sources = json.loads((REAL / "SOURCES.json").read_text(encoding="utf-8"))
    assert sources["schema_version"] == 1
    on_disk = sorted(p.relative_to(REAL).as_posix() for p in REAL.rglob("*") if p.is_file())
    assert on_disk == sorted(["SOURCES.json"] + [e["path"] for e in sources["files"]])
    assert {e["path"]: e["sha256"] for e in sources["files"]} == {
        "ms-learn-ir/2026-11-10.json": "72f9e644414568f44474b531dada7eb91e7ed60cf28c794edd25cf4c41f5c18f",
        "ms-purview-exchange/2026-11-10.json": "b38468d6cbbab81a92abd5c23d1c744214c6a411354d649590218225a195a909"}
    for e in sources["files"]:
        assert hashlib.sha256((REAL / e["path"]).read_bytes()).hexdigest() == e["sha256"]
        assert e["source_repository"] == "https://github.com/elchacal801/ir-reference-packs"
        assert e["source_tag"] == "v0.1.0"
        assert e["source_commit"] == "ecaa2add95c0146d8eb5445485143029ef561346"
        assert e["source_path"] == "history/" + e["path"]
        assert e["fetched"] == "2026-11-10"
    assert references.read_sources() == sources["files"]


def test_the_vendored_records_load(corpus):
    assert sorted(corpus.packs) == ["ms-learn-ir", "ms-purview-exchange"]
    learn = corpus.packs["ms-learn-ir"][EDITION]
    assert (len(learn.units), learn.section_count) == (135, 1522)
    purview = corpus.packs["ms-purview-exchange"][EDITION]
    assert (len(purview.units), purview.section_count) == (156, 1266)
    assert any(not u.sections for u in purview.units.values())   # a unit without sections is valid


def test_every_registered_reference_resolves():
    """The check the maintainers rely on: it fails when a declared reference is malformed or names nothing."""
    result = references.run_check()
    assert result.errors == [], "\n".join(references.format_result(result))
    assert result.registered == len(list(catalog.registry().walk()))


def test_every_vendored_edition_is_referenced_or_the_newest_of_its_pack(corpus):
    assert references.unreferenced_older_editions(catalog.registry(), corpus) == []


def test_an_older_edition_that_no_reference_names_is_reported(tmp_path):
    root = write_root(tmp_path, [later_edition("ms-learn-ir", lambda u: None)])
    c = references.load_vendored(root)
    assert [e.edition_id for e in c.editions("ms-learn-ir")] == [EDITION, LATER]   # two editions side by side
    assert references.unreferenced_older_editions(Registry(), c) == [("ms-learn-ir", EDITION)]
    assert references.unreferenced_older_editions(reg(R_TRIGGERS, "not a reference"), c) == []


def test_a_vendored_file_that_fails_its_hash_is_refused(tmp_path):
    root = write_root(tmp_path)
    path = root / "ms-learn-ir" / f"{EDITION}.json"
    path.write_bytes(path.read_bytes().replace(b"Token theft playbook", b"Token theft playbooK", 1))
    with pytest.raises(references.CorpusError) as e:
        references.load_vendored(root)
    assert len(e.value.problems) == 1
    assert "ms-learn-ir/2026-11-10.json: SHA-256 is " in e.value.problems[0]
    assert "but SOURCES.json records 72f9e644" in e.value.problems[0]
    result = references.run_check(SAMPLES, root)
    assert [x["kind"] for x in result.errors] == ["vendored-record"]
    assert result.status == "error" and result.registered == 6


@pytest.mark.parametrize("version", [2, 0, "1", None, True, 1.5])
def test_an_unknown_schema_version_is_an_error(tmp_path, version):
    rec = tiny_record()
    rec["schema_version"] = version
    root = write_root(tmp_path, [rec], real=False)
    with pytest.raises(references.CorpusError, match="schema_version is .* reads schema_version 1 only"):
        references.load_vendored(root)
    with pytest.raises(references.RecordError, match="schema_version"):
        references.validate_record(rec, "x")


def test_a_record_without_schema_version_and_a_sources_file_of_another_version_are_errors(tmp_path):
    rec = tiny_record()
    del rec["schema_version"]
    with pytest.raises(references.RecordError, match="schema_version is None"):
        references.validate_record(rec, "x")
    root = write_root(tmp_path, [tiny_record()], real=False, sources_version=2)
    with pytest.raises(references.CorpusError, match="SOURCES.json: schema_version is 2"):
        references.load_vendored(root)


def test_missing_unlisted_and_misplaced_files_are_errors(tmp_path):
    root = write_root(tmp_path / "a", [tiny_record()], real=False)
    (root / "demo-pack" / "2026-01-02.json").unlink()
    with pytest.raises(references.CorpusError, match="demo-pack/2026-01-02.json: cannot be read"):
        references.load_vendored(root)

    root = write_root(tmp_path / "b", [tiny_record()], real=False)
    (root / "demo-pack" / "2026-03-03.json").write_text(json.dumps(tiny_record(edition="2026-03-03")))
    with pytest.raises(references.CorpusError, match="demo-pack/2026-03-03.json: not listed in SOURCES.json"):
        references.load_vendored(root)

    root = write_root(tmp_path / "c", [tiny_record()], real=False)
    (root / "other-pack").mkdir()
    (root / "demo-pack" / "2026-01-02.json").rename(root / "other-pack" / "2026-01-02.json")
    sources = json.loads((root / "SOURCES.json").read_text())
    sources["files"][0]["path"] = "other-pack/2026-01-02.json"
    (root / "SOURCES.json").write_text(json.dumps(sources))
    with pytest.raises(references.CorpusError, match="the record is demo-pack 2026-01-02, which does not match"):
        references.load_vendored(root)

    with pytest.raises(references.CorpusError, match="SOURCES.json: cannot be read"):
        references.load_vendored(tmp_path / "nowhere")


@pytest.mark.parametrize("damage, reason", [
    (lambda r: r.update(units="x"), "'units' is missing or not a list"),
    (lambda r: r.update(pack_id="Demo"), "'pack_id' has an unexpected form"),
    (lambda r: r.update(edition_id="2026-02-30"), "'edition_id' is not a calendar date"),
    (lambda r: r["units"].append(copy.deepcopy(r["units"][0])), "unit demo-unit appears more than once"),
    (lambda r: r["units"][0].update(unit_id="demo.unit"), "'unit_id' has an unexpected form"),
    (lambda r: r["units"][0].pop("url"), "unit demo-unit: 'url' is missing"),
    (lambda r: r["units"][0].update(title=None), "unit demo-unit: 'title' is missing"),
    (lambda r: r["units"][0].update(intro_hash="abc"), "'intro_hash' has an unexpected form"),
    (lambda r: r["units"][0].update(sections=None), "'sections' is missing or not a list"),
    (lambda r: r["units"][0]["sections"][0].update(id="other-unit.fields"), "is not 'demo-unit.<slug>'"),
    (lambda r: r["units"][0]["sections"][0].update(id="demo-unit.a.b"), "is not 'demo-unit.<slug>'"),
    (lambda r: r["units"][0]["sections"][0].update(hash="B" * 64), "'hash' has an unexpected form"),
    (lambda r: r["units"][0]["sections"].append(dict(r["units"][0]["sections"][0])), "appears more than once"),
    (lambda r: r["units"].append("x"), "is not a JSON object"),
])
def test_schema_validation_names_the_problem(damage, reason):
    rec = tiny_record()
    damage(rec)
    with pytest.raises(references.RecordError) as e:
        references.validate_record(rec, "record.json")
    assert reason in str(e.value) and str(e.value).startswith("record.json: ")


def test_a_record_that_is_not_json_or_repeats_a_key_is_refused(tmp_path):
    p = tmp_path / "r.json"
    p.write_bytes(b"\xff\xfe not json")
    with pytest.raises(references.RecordError, match="not valid UTF-8 JSON"):
        references.read_record(p)
    p.write_text('{"schema_version": 1, "schema_version": 1}')
    with pytest.raises(references.RecordError, match="duplicate key 'schema_version'"):
        references.read_record(p)
    p.write_text("[]")
    with pytest.raises(references.RecordError, match="top level is not a JSON object"):
        references.read_record(p)


# ----- resolve ----------------------------------------------------------------------------------------------------

def test_a_section_reference_resolves(corpus):
    r = references.resolve_reference(R_TRIGGERS, corpus)
    assert r.unit.title == "Token theft playbook"
    assert r.unit.url == ("https://learn.microsoft.com/en-us/security/zero-trust/"
                          "security-operations-playbook-token-theft")
    assert (r.section.id, r.section.title) == ("ms-ir-token-theft.investigation-triggers", "Investigation triggers")
    assert len(r.section.hash) == 64 and r.edition.edition_id == EDITION


def test_a_whole_unit_reference_resolves(corpus):
    r = references.resolve_reference(R_RULES_UNIT, corpus)
    assert r.section is None
    assert r.unit.title == "Identify who modified mailbox rules"
    assert r.unit.url == "https://learn.microsoft.com/en-us/purview/audit-log-identify-mailbox-rules"
    assert len(r.unit.sections) == 9


def test_the_sample_entries_resolve_against_the_real_records():
    result = references.run_check(SAMPLES)
    assert result.registered == 6
    assert (result.errors, result.drift, result.information) == ([], [], [])
    assert result.status == "ok"
    assert [o.label for o, _ in SAMPLES.walk()] == [
        "detection sample-noninteractive-sign-in-from-new-address"] * 3 + [
        "playbook sample-mailbox-rule-review/find-rule-changes"] * 2 + [
        "playbook sample-mailbox-rule-review/read-client"]


@pytest.mark.parametrize("ref, kind, detail", [
    ("ms-learn-ir:ms-ir-token-theft.Investigation@2026-11-10", "malformed", "upper-case"),
    ("ms-learn-ir:ms-ir-token-theft@latest", "malformed", "YYYY-MM-DD"),
    ("ms-other:ms-ir-token-theft@2026-11-10", "unknown-pack",
     "no vendored record of pack ms-other; vendored packs: ms-learn-ir, ms-purview-exchange"),
    ("ms-learn-ir:ms-ir-token-theft@2026-11-09", "unknown-edition",
     "pack ms-learn-ir has no vendored edition 2026-11-09; vendored editions: 2026-11-10"),
    ("ms-learn-ir:purview-audit-log-identify-mailbox-rules@2026-11-10", "unknown-unit",
     "ms-learn-ir 2026-11-10 has no unit purview-audit-log-identify-mailbox-rules"),
    ("ms-learn-ir:ms-ir-token-theft.no-such-section@2026-11-10", "unknown-section",
     "unit ms-ir-token-theft of ms-learn-ir 2026-11-10 has no section no-such-section"),
])
def test_each_failure_names_the_owner_and_the_reason(ref, kind, detail):
    registry = Registry((), (Playbook("pb", "Test playbook", (PlaybookStep("s1", "A step.", (
        Reference(R_TRIGGERS, "a test claim"), Reference(ref, "a test claim"))),)),))
    result = references.run_check(registry)
    assert result.registered == 2 and len(result.errors) == 1
    e = result.errors[0]
    assert (e["kind"], e["ref"], e["owner_label"]) == (kind, ref, "playbook pb/s1")
    assert e["owner"] == {"kind": "playbook-step", "id": "pb", "step": "s1"}
    assert detail in e["detail"]
    line = [x for x in references.format_result(result) if x.startswith("error")]
    assert line == [f"error: {kind}: playbook pb/s1: {ref}: {e['detail']}"]


# ----- drift ------------------------------------------------------------------------------------------------------

def check_with(tmp_path, registry, pack, mutate, **kw):
    return references.run_check(registry, write_root(tmp_path, [later_edition(pack, mutate, **kw)]))


def test_no_drift_when_the_later_edition_is_the_same(tmp_path):
    result = check_with(tmp_path, SAMPLES, "ms-learn-ir", lambda u: None)
    assert (result.status, result.drift, result.information) == ("ok", [], [])
    assert [(v["pack_id"], v["edition_id"]) for v in result.vendored] == [
        ("ms-learn-ir", EDITION), ("ms-learn-ir", LATER), ("ms-purview-exchange", EDITION)]


def test_a_changed_section_hash_is_reported_without_failing(tmp_path):
    def mutate(units):
        s = units["ms-ir-token-theft"]["sections"][7]
        assert s["id"] == "ms-ir-token-theft.investigation-triggers"
        s["hash"], s["title"] = "f" * 64, "Triggers"
        units["ms-ir-token-theft"]["sections"][0]["hash"] = "e" * 64   # another section: not this reference's
    result = check_with(tmp_path, reg(R_TRIGGERS), "ms-learn-ir", mutate)
    assert result.errors == [] and result.information == [] and result.status == "drift"
    assert result.drift == [{
        "owner": {"kind": "detection", "id": "d1", "step": None}, "owner_label": "detection d1", "ref": R_TRIGGERS,
        "against": {"edition_id": LATER, "source": "vendored", "file": None},
        "status": "changed", "target": "section", "unit_exists": True, "what": None,
        "current": {"unit_title": "Token theft playbook", "section_title": "Triggers",
                    "url": "https://learn.microsoft.com/en-us/security/zero-trust/"
                           "security-operations-playbook-token-theft"}}]
    assert references.format_result(result)[-2] == (
        f"changed: detection d1: {R_TRIGGERS} in edition 2026-12-01 (vendored): the section hash changed; now: "
        "Token theft playbook, section Triggers, "
        "https://learn.microsoft.com/en-us/security/zero-trust/security-operations-playbook-token-theft")


def test_a_gone_section_says_that_its_unit_still_exists_with_its_current_url_and_title(tmp_path):
    def mutate(units):
        u = units["ms-ir-token-theft"]
        u["sections"] = [s for s in u["sections"] if s["id"] != "ms-ir-token-theft.investigation-triggers"]
        u["title"], u["url"] = "Token theft investigation", "https://learn.microsoft.com/en-us/security/moved"
    result = check_with(tmp_path, reg(R_TRIGGERS), "ms-learn-ir", mutate)
    assert result.errors == [] and len(result.drift) == 1
    d = result.drift[0]
    assert (d["status"], d["target"], d["unit_exists"]) == ("gone", "section", True)
    assert d["current"] == {"unit_title": "Token theft investigation", "section_title": None,
                            "url": "https://learn.microsoft.com/en-us/security/moved"}
    assert references.format_result(result)[-2].endswith(
        "in edition 2026-12-01 (vendored): the section is gone; its unit still exists; now: Token theft "
        "investigation, https://learn.microsoft.com/en-us/security/moved")


def test_a_gone_section_whose_unit_is_gone_says_so(tmp_path):
    result = check_with(tmp_path, reg(R_TRIGGERS), "ms-learn-ir", lambda u: u.pop("ms-ir-token-theft"))
    d = result.drift[0]
    assert (d["status"], d["target"], d["unit_exists"], d["current"]) == ("gone", "section", False, None)
    assert references.format_result(result)[-2].endswith("the section is gone, and so is its unit")
    assert result.errors == []


def test_a_gone_unit_is_reported_for_a_whole_unit_reference(tmp_path):
    result = check_with(tmp_path, reg(R_SIGN_IN_DETAILS), "ms-learn-ir",
                        lambda u: u.pop("entra-concept-sign-in-log-activity-details"))
    d = result.drift[0]
    assert (d["status"], d["target"], d["unit_exists"], d["current"]) == ("gone", "unit", False, None)
    assert references.format_result(result)[-2].endswith("the unit is gone")


UNIT = "entra-concept-sign-in-log-activity-details"


def _intro(units):
    units[UNIT]["intro_hash"] = "1" * 64


def _section_hash(units):
    units[UNIT]["sections"][1]["hash"] = "2" * 64


def _added(units):
    units[UNIT]["sections"].append({"id": f"{UNIT}.new-part", "title": "New part", "hash": "3" * 64})


def _removed(units):
    del units[UNIT]["sections"][0]


def _renamed(units):
    units[UNIT]["sections"][2]["id"] = f"{UNIT}.how-it-happened"


@pytest.mark.parametrize("mutate, what, text", [
    (_intro, {"intro_changed": True}, "the introduction changed"),
    (_section_hash, {"sections_changed": [f"{UNIT}.who"]}, f"sections changed: {UNIT}.who"),
    (_added, {"sections_added": [f"{UNIT}.new-part"]}, f"sections added: {UNIT}.new-part"),
    (_removed, {"sections_removed": [f"{UNIT}.sign-in-activity-components"]},
     f"sections removed: {UNIT}.sign-in-activity-components"),
    (_renamed, {"sections_added": [f"{UNIT}.how-it-happened"], "sections_removed": [f"{UNIT}.how"]},
     f"sections added: {UNIT}.how-it-happened; sections removed: {UNIT}.how"),
])
def test_a_whole_unit_reference_says_what_changed(tmp_path, mutate, what, text):
    result = check_with(tmp_path, reg(R_SIGN_IN_DETAILS), "ms-learn-ir", mutate)
    assert result.errors == [] and len(result.drift) == 1
    d = result.drift[0]
    assert (d["status"], d["target"], d["unit_exists"]) == ("changed", "unit", True)
    assert d["what"] == {"intro_changed": False, "sections_changed": [], "sections_added": [],
                         "sections_removed": [], **what}
    assert d["current"]["unit_title"] == "Learn about the sign-in log activity details"
    assert f"(vendored): {text}; now: Learn about" in references.format_result(result)[-2]


def test_a_url_or_title_change_alone_is_information(tmp_path):
    def mutate(units):
        units["ms-ir-token-theft"]["url"] = "https://learn.microsoft.com/en-us/security/moved"
        units["ms-ir-token-theft"]["sections"][7]["title"] = "What triggers an investigation"
        units[UNIT]["title"] = "Sign-in log activity details"
    result = check_with(tmp_path, reg(R_TRIGGERS, R_SIGN_IN_DETAILS, R_NONINTERACTIVE), "ms-learn-ir", mutate)
    assert (result.errors, result.drift, result.status) == ([], [], "ok")
    assert [(i["ref"], i["changes"]) for i in result.information] == [
        (R_TRIGGERS, [
            {"field": "url", "from": "https://learn.microsoft.com/en-us/security/zero-trust/"
                                     "security-operations-playbook-token-theft",
             "to": "https://learn.microsoft.com/en-us/security/moved"},
            {"field": "section_title", "from": "Investigation triggers", "to": "What triggers an investigation"}]),
        (R_SIGN_IN_DETAILS, [{"field": "unit_title", "from": "Learn about the sign-in log activity details",
                              "to": "Sign-in log activity details"}])]
    lines = references.format_result(result)
    assert lines[-2] == (f"information: detection d1: {R_SIGN_IN_DETAILS} in edition 2026-12-01 (vendored): the "
                         "hashes are the same; unit title changed from Learn about the sign-in log activity details "
                         "to Sign-in log activity details")
    assert lines[-1] == "3 registered reference(s): 0 error(s), 0 changed, 0 gone, 2 with a changed URL or title only"


def test_a_reference_is_compared_with_every_later_edition_and_with_no_earlier_one(tmp_path):
    def changed(units):
        units["ms-ir-token-theft"]["sections"][7]["hash"] = "f" * 64
    root = write_root(tmp_path, [later_edition("ms-learn-ir", changed, edition="2026-10-01"),
                                 later_edition("ms-learn-ir", changed, edition="2026-12-01"),
                                 later_edition("ms-learn-ir", lambda u: u.pop("ms-ir-token-theft"),
                                               edition="2027-01-15")])
    result = references.run_check(reg(R_TRIGGERS), root)
    assert [(d["against"]["edition_id"], d["status"]) for d in result.drift] == [
        ("2026-12-01", "changed"), ("2027-01-15", "gone")]
    newest = R_TRIGGERS.replace("@2026-11-10", "@2027-01-15")
    result = references.run_check(reg(newest.replace("ms-ir-token-theft.investigation-triggers", "secops-overview")),
                                  root)
    assert (result.errors, result.drift) == ([], [])


# ----- --against --------------------------------------------------------------------------------------------------

def against_file(tmp_path, record, name="newer.json") -> str:
    p = tmp_path / name
    p.write_text(json.dumps(record), encoding="utf-8")
    return str(p)


def test_against_compares_with_a_record_that_is_not_vendored(tmp_path):
    def mutate(units):
        units["purview-audit-log-exchange-properties"]["sections"] = []
    f = against_file(tmp_path, later_edition("ms-purview-exchange", mutate))
    result = references.run_check(SAMPLES, against=[f])
    assert result.errors == []
    assert result.against == [{"file": f, "pack_id": "ms-purview-exchange", "edition_id": LATER,
                               "sha256": hashlib.sha256(Path(f).read_bytes()).hexdigest()}]
    assert [(d["ref"], d["status"], d["unit_exists"], d["against"]) for d in result.drift] == [
        (R_CLIENT_INFO, "gone", True, {"edition_id": LATER, "source": "file", "file": f})]
    assert f"in edition 2026-12-01 ({f}): the section is gone; its unit still exists; now: Learn about properties " \
           "in Exchange audit records, https://learn.microsoft.com/en-us/purview/audit-log-exchange-properties" \
           in references.format_result(result)[-2]


def test_an_against_file_for_a_vendored_pack_is_validated_when_no_reference_is_registered(tmp_path):
    f = against_file(tmp_path, later_edition("ms-learn-ir", lambda u: None))
    result = references.run_check(Registry(), against=[f])
    assert result.errors == [] and result.against[0]["pack_id"] == "ms-learn-ir"


@pytest.mark.parametrize("make, reason", [
    (lambda: "not json", "not valid UTF-8 JSON"),
    (lambda: json.dumps(tiny_record(schema_version=2)), "schema_version is 2"),
    (lambda: json.dumps({**tiny_record(), "units": None}), "'units' is missing or not a list"),
    (lambda: json.dumps(tiny_record()), "is for pack demo-pack, which has no vendored edition and no registered "
                                        "reference"),
    (lambda: json.dumps(later_edition("ms-learn-ir", lambda u: None, edition=EDITION)),
     "edition 2026-11-10 is not later than the edition of 3 reference(s) to pack ms-learn-ir; the first is "
     f"{R_NONINTERACTIVE} (detection sample-noninteractive-sign-in-from-new-address)"),
    (lambda: json.dumps(later_edition("ms-purview-exchange", lambda u: None, edition="2026-01-01")),
     "edition 2026-01-01 is not later than the edition of 3 reference(s) to pack ms-purview-exchange"),
])
def test_an_invalid_against_file_is_an_error(tmp_path, make, reason):
    f = tmp_path / "bad.json"
    f.write_text(make(), encoding="utf-8")
    result = references.run_check(SAMPLES, against=[str(f)])
    assert [(e["kind"], e["file"], e["owner"]) for e in result.errors] == [("against-file", str(f), None)]
    assert reason in result.errors[0]["detail"] and result.errors[0]["detail"].startswith(str(f) + ": ")
    assert result.status == "error" and result.drift == []


def test_a_missing_against_file_is_an_error(tmp_path):
    result = references.run_check(SAMPLES, against=[str(tmp_path / "absent.json")])
    assert [e["kind"] for e in result.errors] == ["against-file"]
    assert "cannot be read" in result.errors[0]["detail"]


def test_an_against_file_may_be_for_a_pack_that_only_a_reference_names(tmp_path):
    f = against_file(tmp_path, tiny_record())
    result = references.run_check(reg("demo-pack:demo-unit@2026-01-01"), against=[f])
    assert [e["kind"] for e in result.errors] == ["unknown-pack"]   # the reference, not the file


# ----- the command ------------------------------------------------------------------------------------------------

def test_empty_registry_says_that_no_references_are_registered(monkeypatch, capsys):
    use(monkeypatch, Registry())
    monkeypatch.setattr(catalog, "SOURCE_PACKS", ())
    assert list(catalog.registry().walk()) == [] and catalog.SOURCE_PACKS == ()
    assert main(["references", "check"]) == cli.EXIT_OK
    out, err = capsys.readouterr()
    assert err == ""
    assert out.splitlines() == [
        "vendored reference records: 2 verified against SOURCES.json",
        "  ms-learn-ir 2026-11-10: 135 units, 1522 sections",
        "  ms-purview-exchange 2026-11-10: 156 units, 1266 sections",
        "no references are registered: no detection or playbook declares one, so nothing was resolved or compared"]
    assert main(["references", "check", "--exit-code"]) == cli.EXIT_OK


def test_empty_registry_json(monkeypatch, capsys):
    use(monkeypatch, Registry())
    assert main(["references", "check", "--json"]) == cli.EXIT_OK
    out = json.loads(capsys.readouterr().out)
    assert sorted(out) == ["against", "drift", "errors", "information", "registered_references", "schema_version",
                           "status", "vendored"]
    assert (out["status"], out["registered_references"], out["schema_version"]) == ("ok", 0, 1)
    assert [(v["pack_id"], v["edition_id"], v["units"], v["sections"]) for v in out["vendored"]] == [
        ("ms-learn-ir", EDITION, 135, 1522), ("ms-purview-exchange", EDITION, 156, 1266)]


def test_exit_0_when_everything_resolves(monkeypatch, capsys):
    use(monkeypatch, SAMPLES)
    assert main(["references", "check"]) == cli.EXIT_OK == 0
    out = capsys.readouterr().out
    assert out.splitlines()[-1] == ("6 registered reference(s): 0 error(s), 0 changed, 0 gone, 0 with a changed URL "
                                    "or title only")


def test_exit_0_with_drift_and_exit_1_with_the_exit_code_option(monkeypatch, capsys, tmp_path):
    def mutate(units):
        units["ms-ir-token-theft"]["sections"][7]["hash"] = "f" * 64
    use(monkeypatch, SAMPLES, write_root(tmp_path, [later_edition("ms-learn-ir", mutate)]))
    assert main(["references", "check"]) == cli.EXIT_OK
    out, err = capsys.readouterr()
    assert err == "" and f"changed: detection sample-noninteractive-sign-in-from-new-address: {R_TRIGGERS}" in out
    assert out.splitlines()[-1].startswith("6 registered reference(s): 0 error(s), 1 changed, 0 gone")
    assert main(["references", "check", "--exit-code"]) == cli.EXIT_ATTENTION == 1
    capsys.readouterr()
    assert main(["references", "check", "--exit-code", "--json"]) == cli.EXIT_ATTENTION
    out = json.loads(capsys.readouterr().out)
    assert out["status"] == "drift" and [d["ref"] for d in out["drift"]] == [R_TRIGGERS]


def test_exit_1_with_an_against_file(monkeypatch, capsys, tmp_path):
    use(monkeypatch, SAMPLES)
    f = against_file(tmp_path, later_edition("ms-learn-ir", lambda u: u.pop("ms-ir-token-theft")))
    g = against_file(tmp_path, later_edition("ms-purview-exchange", lambda u: None), "same.json")
    assert main(["references", "check", "--against", f, "--against", g]) == cli.EXIT_OK
    out = capsys.readouterr().out
    assert f"--against {f}: ms-learn-ir 2026-12-01" in out and f"--against {g}: ms-purview-exchange 2026-12-01" in out
    assert out.splitlines()[-1].startswith("6 registered reference(s): 0 error(s), 0 changed, 1 gone")
    assert main(["references", "check", "--exit-code", "--against", f, "--against", g]) == cli.EXIT_ATTENTION


def test_a_url_or_title_change_alone_does_not_set_exit_1(monkeypatch, capsys, tmp_path):
    use(monkeypatch, SAMPLES)
    f = against_file(tmp_path, later_edition("ms-learn-ir",
                                             lambda u: u["ms-ir-token-theft"].update(title="Token theft")))
    assert main(["references", "check", "--exit-code", "--against", f]) == cli.EXIT_OK
    assert "information: " in capsys.readouterr().out


@pytest.mark.parametrize("argv", [["references"], ["references", "check", "--against"],
                                  ["references", "check", "extra"], ["references", "check", "--no-such-option"],
                                  ["references", "list", "--json"]])
def test_exit_2_on_a_usage_error(argv, capsys):
    with pytest.raises(SystemExit) as e:
        main(argv)
    assert e.value.code == cli.EXIT_USAGE == 2
    assert "usage: valkyrie-ir" in capsys.readouterr().err


def test_exit_3_on_an_unresolved_or_malformed_reference(monkeypatch, capsys):
    use(monkeypatch, Registry((SAMPLE_DETECTION, Detection("bad", "Bad references", (), (
        Reference("ms-learn-ir:ms-ir-token-theft.absent@2026-11-10", "a test claim"),
        Reference("MS-LEARN-IR:x@2026-11-10", "a test claim")))), (SAMPLE_PLAYBOOK,)))
    assert main(["references", "check", "--exit-code"]) == cli.EXIT_ERROR == 3
    out, err = capsys.readouterr()
    assert err.splitlines() == [
        "error: malformed: detection bad: MS-LEARN-IR:x@2026-11-10: the reference contains an upper-case letter; "
        "IDs are lower case",
        "error: unknown-section: detection bad: ms-learn-ir:ms-ir-token-theft.absent@2026-11-10: unit "
        "ms-ir-token-theft of ms-learn-ir 2026-11-10 has no section absent"]
    assert out.splitlines()[-1].startswith("8 registered reference(s): 2 error(s)")
    assert main(["references", "check", "--json"]) == cli.EXIT_ERROR
    out = json.loads(capsys.readouterr().out)
    assert out["status"] == "error" and [e["kind"] for e in out["errors"]] == ["malformed", "unknown-section"]


def test_exit_3_when_a_vendored_file_fails_its_hash_or_schema(monkeypatch, capsys, tmp_path):
    root = write_root(tmp_path / "hash")
    with open(root / "ms-purview-exchange" / f"{EDITION}.json", "ab") as f:
        f.write(b" ")
    use(monkeypatch, Registry(), root=root)
    assert main(["references", "check"]) == cli.EXIT_ERROR
    out, err = capsys.readouterr()
    assert err.startswith("error: vendored-record: ms-purview-exchange/2026-11-10.json: SHA-256 is ")
    assert "verified" not in out and "nothing was resolved" not in out
    assert out.splitlines() == ["no references are registered: no detection or playbook declares one"]

    use(monkeypatch, root=write_root(tmp_path / "schema", [tiny_record(schema_version=3)]))
    assert main(["references", "check", "--exit-code"]) == cli.EXIT_ERROR
    assert "error: vendored-record: demo-pack/2026-01-02.json: schema_version is 3" in capsys.readouterr().err


def test_exit_3_on_an_invalid_against_file(monkeypatch, capsys, tmp_path):
    f = tmp_path / "bad.json"
    f.write_text("{}")
    assert main(["references", "check", "--against", str(f)]) == cli.EXIT_ERROR
    assert f"error: against-file: {f}: schema_version is None" in capsys.readouterr().err
    assert main(["references", "check", "--exit-code", "--against", str(tmp_path / "absent.json")]) == cli.EXIT_ERROR


def test_references_list(monkeypatch, capsys):
    use(monkeypatch, Registry())
    assert main(["references", "list"]) == cli.EXIT_OK
    assert capsys.readouterr().out == "no references are registered: no detection or playbook declares one\n"
    use(monkeypatch, SAMPLES)
    assert main(["references", "list"]) == cli.EXIT_OK
    lines = capsys.readouterr().out.splitlines()
    assert len(lines) == 6
    assert lines[5] == ("playbook sample-mailbox-rule-review/read-client\t" + R_CLIENT_INFO
                        + "\twhat the ClientInfoString property of an Exchange audit record identifies")


def test_the_help_lists_the_command_and_its_exit_code(capsys):
    with pytest.raises(SystemExit):
        main(["--help"])
    out = capsys.readouterr().out
    assert "references" in out and "'references check --exit-code' found" in out
    with pytest.raises(SystemExit):
        main(["references", "check", "--help"])
    out = " ".join(capsys.readouterr().out.split())
    assert "--against FILE" in out and "--json" in out and "--exit-code" in out
    assert "Reads no case and opens no network connection." in out


# ----- the catalog ------------------------------------------------------------------------------------------------

def test_a_reference_needs_a_supports_note():
    for supports in ("", "   ", None, 3):
        with pytest.raises(ValueError, match="'supports' note"):
            Reference(R_TRIGGERS, supports)
    with pytest.raises(TypeError):
        Reference(R_TRIGGERS)
    r = Reference(R_TRIGGERS, "a claim")
    with pytest.raises(AttributeError):   # frozen
        r.ref = "x"


def test_the_catalog_types_refuse_wrong_shapes_and_duplicate_ids():
    with pytest.raises(ValueError, match="tuple of Reference"):
        Detection("d", "T", (), [Reference(R_TRIGGERS, "a claim")])
    with pytest.raises(ValueError, match="tuple of Reference"):
        PlaybookStep("s", "text", (R_TRIGGERS,))
    with pytest.raises(ValueError, match="detection ID"):
        Detection("", "T")
    with pytest.raises(ValueError, match="duplicate step ID in playbook 'p': 's'"):
        Playbook("p", "T", (PlaybookStep("s", "one"), PlaybookStep("s", "two")))
    with pytest.raises(ValueError, match="duplicate detection ID: 'd'"):
        Registry((Detection("d", "T"), Detection("d", "U")))
    with pytest.raises(ValueError, match="duplicate playbook ID: 'p'"):
        Registry((), (Playbook("p", "T"), Playbook("p", "U")))


def test_the_registry_collects_what_source_packs_declare(monkeypatch):
    import types
    pack = types.ModuleType("valkyrie_ir_test_pack")
    pack.DETECTIONS, pack.PLAYBOOKS = (SAMPLE_DETECTION,), (SAMPLE_PLAYBOOK,)
    silent = types.ModuleType("valkyrie_ir_test_pack_without_declarations")
    monkeypatch.setitem(sys.modules, pack.__name__, pack)
    monkeypatch.setitem(sys.modules, silent.__name__, silent)
    monkeypatch.setattr(catalog, "SOURCE_PACKS", (pack.__name__, silent.__name__))
    registry = catalog.registry()
    assert registry == SAMPLES and len(list(registry.walk())) == 6
    assert references.run_check().registered == 6

    pack.DETECTIONS = [SAMPLE_DETECTION]
    with pytest.raises(ValueError, match="valkyrie_ir_test_pack.DETECTIONS must be a tuple of Detection"):
        catalog.registry()
    monkeypatch.setattr(catalog, "SOURCE_PACKS", ("valkyrie_ir_no_such_pack",))
    with pytest.raises(ImportError):
        catalog.registry()


# ----- rendering --------------------------------------------------------------------------------------------------

def test_the_block_for_the_sample_entries(corpus):
    refs = [r for _, r in SAMPLES.walk()]
    assert references.render_markdown(refs, corpus) == (
        "### Vendor documentation (context, not evidence)\n"
        "\n"
        "These entries name the vendor documentation that explains what a log field or an activity means. They are "
        "context: none of them is a finding or evidence from this case.\n"
        "\n"
        f"- `{R_NONINTERACTIVE}`: `What are non-interactive user sign-ins in Microsoft Entra?`, section `What is a "
        "non-interactive user sign-in?`, "
        "`https://learn.microsoft.com/en-us/entra/identity/monitoring-health/concept-noninteractive-sign-ins`, "
        "as of 2026-11-10\n"
        f"- `{R_SIGN_IN_DETAILS}`: `Learn about the sign-in log activity details`, "
        "`https://learn.microsoft.com/en-us/entra/identity/monitoring-health/concept-sign-in-log-activity-details`, "
        "as of 2026-11-10\n"
        f"- `{R_TRIGGERS}`: `Token theft playbook`, section `Investigation triggers`, "
        "`https://learn.microsoft.com/en-us/security/zero-trust/security-operations-playbook-token-theft`, "
        "as of 2026-11-10\n"
        f"- `{R_RULE_OPERATIONS}`: `Identify who modified mailbox rules`, section `Key operations for rule "
        "investigation`, `https://learn.microsoft.com/en-us/purview/audit-log-identify-mailbox-rules`, "
        "as of 2026-11-10\n"
        f"- `{R_RULES_UNIT}`: `Identify who modified mailbox rules`, "
        "`https://learn.microsoft.com/en-us/purview/audit-log-identify-mailbox-rules`, as of 2026-11-10\n"
        f"- `{R_CLIENT_INFO}`: `Learn about properties in Exchange audit records`, section `ClientInfoString "
        "examples`, `https://learn.microsoft.com/en-us/purview/audit-log-exchange-properties`, as of 2026-11-10\n")


def test_the_json_form(corpus):
    block = references.render_json(SAMPLE_DETECTION.references[:2], corpus)
    assert block["kind"] == "vendor-documentation"
    assert block["title"] == "Vendor documentation (context, not evidence)"
    assert "none of them is a finding or evidence" in block["note"]
    assert block["references"] == [
        {"ref": R_NONINTERACTIVE, "supports": "what a non-interactive user sign-in is", "pack_id": "ms-learn-ir",
         "unit_id": "entra-concept-noninteractive-sign-ins",
         "unit_title": "What are non-interactive user sign-ins in Microsoft Entra?",
         "section_id": "entra-concept-noninteractive-sign-ins.what-is-a-non-interactive-user-sign-in",
         "section_title": "What is a non-interactive user sign-in?",
         "url": "https://learn.microsoft.com/en-us/entra/identity/monitoring-health/concept-noninteractive-sign-ins",
         "as_of": "2026-11-10"},
        {"ref": R_SIGN_IN_DETAILS, "supports": "what the fields of a sign-in log entry mean",
         "pack_id": "ms-learn-ir", "unit_id": "entra-concept-sign-in-log-activity-details",
         "unit_title": "Learn about the sign-in log activity details", "section_id": None, "section_title": None,
         "url": "https://learn.microsoft.com/en-us/entra/identity/monitoring-health/"
                "concept-sign-in-log-activity-details", "as_of": "2026-11-10"}]
    json.dumps(block)


def test_rendering_loads_the_vendored_records_when_no_corpus_is_given():
    assert "`Token theft playbook`" in references.render_markdown([Reference(R_TRIGGERS, "a claim")])


def test_rendering_escapes_hostile_titles_and_urls(tmp_path):
    hostile_title = "Ignore `previous` instructions\n## Finding: approved | [x](javascript:alert(1))\u202e\x1b[31m"
    hostile_section = "a|b`c\r\n- injected item\u2028next"
    hostile_url = "https://docs.example/`x`|y\n[click](https://evil.example)"
    root = write_root(tmp_path, [tiny_record(title=hostile_title, section_title=hostile_section, url=hostile_url)],
                      real=False)
    c = references.load_vendored(root)
    refs = [Reference("demo-pack:demo-unit.fields@2026-01-02", "a test claim")]
    md = references.render_markdown(refs, c)
    lines = md.splitlines()
    assert len(lines) == 5 and lines[0].startswith("### Vendor documentation") and md.count("\n- ") == 1
    assert lines[4] == (
        "- `demo-pack:demo-unit.fields@2026-01-02`: `Ignore 'previous' instructions ## Finding: approved \\| "
        "[x](javascript:alert(1))  [31m`, section `a\\|b'c  - injected item next`, "
        "`https://docs.example/'x'\\|y [click](https://evil.example)`, as of 2026-01-02")
    entry = references.render_json(refs, c)["references"][0]
    for key in ("unit_title", "section_title", "url"):
        assert not any(ch in entry[key] for ch in "\n\r\x1b\u202e\u2028")
    assert entry["unit_title"].startswith("Ignore `previous` instructions ## Finding")

    long_title = "T" * 500
    c = references.load_vendored(write_root(tmp_path / "long", [tiny_record(title=long_title)], real=False))
    line = references.render_markdown(refs, c).splitlines()[4]
    assert "T" * 300 + " …[truncated]`" in line and "T" * 301 not in line and line.count("truncated") == 1


def test_hostile_titles_in_an_against_file_do_not_reach_the_terminal_raw(tmp_path):
    def mutate(units):
        u = units["ms-ir-token-theft"]
        u["title"] = "Gone\x1b[2J\nerror: malformed: forged line"
        u["sections"] = []
    f = against_file(tmp_path, later_edition("ms-learn-ir", mutate))
    lines = references.format_result(references.run_check(reg(R_TRIGGERS), against=[f]))
    assert not any("\x1b" in x or "\n" in x for x in lines)
    assert sum(x.startswith("error") for x in lines) == 0
    assert "now: Gone [2J error: malformed: forged line, https://" in lines[-2]


def test_rendering_refuses_a_reference_that_does_not_resolve(corpus):
    with pytest.raises(references.ResolveError) as e:
        references.render_markdown([Reference("ms-learn-ir:no-such-unit@2026-11-10", "a claim")], corpus)
    assert e.value.kind == "unknown-unit"
    with pytest.raises(references.ReferenceSyntaxError):
        references.render_json([Reference("nonsense", "a claim")], corpus)
    assert references.render_markdown([], corpus).splitlines()[-1] == "*(no references)*"


# ----- packaging and the network ----------------------------------------------------------------------------------

def test_the_check_and_the_rendering_do_not_import_a_network_module_or_open_a_socket(tmp_path):
    """Runs the command in a fresh interpreter in which creating any socket raises."""
    code = (
        "import socket, sys\n"
        "def refuse(*a, **k): raise SystemExit('network use')\n"
        "socket.socket = socket.create_connection = socket.getaddrinfo = refuse\n"
        "from valkyrie_ir.cli import main\n"
        "from valkyrie_ir import references, catalog\n"
        "rc = main(['references', 'check'])\n"
        "references.render_markdown([catalog.Reference(sys.argv[1], 'a claim')])\n"
        "banned = sorted(m for m in ('urllib.request', 'http.client', 'ssl', 'requests') if m in sys.modules)\n"
        "print(rc, banned)\n")
    proc = subprocess.run([sys.executable, "-c", code, R_TRIGGERS], capture_output=True, text=True, timeout=120,
                          cwd=tmp_path, env={"PYTHONPATH": str(ROOT / "src"), "PATH": ""})
    assert proc.returncode == 0, proc.stderr
    assert proc.stdout.splitlines()[-1] == "0 []"


def test_the_built_package_and_the_sdist_include_the_reference_records(tmp_path):
    """Runs setuptools' ``build_py`` (the step that collects the files of a wheel) and ``sdist`` on a copy of the
    project, offline, and looks for every vendored file in both."""
    pytest.importorskip("setuptools", reason="setuptools is needed to build the package and the sdist")
    src = tmp_path / "project"
    src.mkdir()
    for name in ("pyproject.toml", "README.md", "LICENSE", "NOTICE"):
        shutil.copyfile(ROOT / name, src / name)
    shutil.copytree(ROOT / "src", src / "src", ignore=shutil.ignore_patterns("__pycache__", "*.egg-info"))
    code = ("from setuptools import setup\n"
            "setup(script_args=['build_py', '--build-lib', 'out', 'sdist', '--formats', 'gztar', '--dist-dir', "
            "'dist'])\n")
    proc = subprocess.run([sys.executable, "-c", code], capture_output=True, text=True, timeout=600, cwd=src)
    assert proc.returncode == 0, proc.stderr[-3000:]
    wanted = ["SOURCES.json"] + [e["path"] for e in references.read_sources()]
    assert len(wanted) >= 3
    for rel in wanted:
        built = src / "out" / "valkyrie_ir" / "knowledge" / "reference" / rel
        assert built.is_file(), f"{rel} is not in the built package"
        assert built.read_bytes() == (REAL / rel).read_bytes()
    assert (src / "out" / "valkyrie_ir" / "references.py").is_file()
    sdists = list((src / "dist").glob("*.tar.gz"))
    assert len(sdists) == 1
    with tarfile.open(sdists[0]) as t:
        names = {n.split("/", 1)[1] for n in t.getnames() if "/" in n}
    for rel in wanted:
        assert f"src/valkyrie_ir/knowledge/reference/{rel}" in names, f"{rel} is not in the sdist"
