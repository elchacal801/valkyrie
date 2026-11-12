"""The reader check: a case that a later valkyrie-ir wrote, and a case.json that no valkyrie-ir wrote, are refused
with exit code 3 before the command creates, locks or records anything.

Fixtures: synthetic. The case is built by the commands under test from an activity CSV with the column names of
SendGrid's support article on the Email Activity CSV export and invented values (.example domains, RFC 5737
addresses). The manifests of a later version are that case's case.json with the stated change, written and
recorded in the audit log the way valkyrie-ir records case.json, with a copy under logs/manifests/, so that without
the reader check each command would go on. The case of every SendGrid source type (K2) is built by
tests/test_valkyrie_ir_v020_combined.py from its schema-derived fixtures; the Microsoft 365 pack and the entries of
K3 are synthetic stand-ins with the names and keys the v0.3.0 design gives them, and the IP intelligence pack is the
registered one.
"""

import csv
import hashlib
import json
import shutil
from pathlib import Path

import pytest

from valkyrie_ir import __version__, audit, case as case_mod
from valkyrie_ir.case import Case, CaseError
from valkyrie_ir.cli import main

OK = (0, 1)
WINDOW = ["--filter", "all", "--requested-start", "2026-10-06T00:00:00Z", "--requested-end", "2026-10-06T01:00:00Z"]


@pytest.fixture(scope="module")
def built(tmp_path_factory) -> Path:
    """A case with one activity export, a report, an enrichment export and a restricted folder."""
    root = tmp_path_factory.mktemp("built") / "case"
    assert main(["case", "init", str(root)]) == 0
    p = root / "evidence" / "a.csv"
    with open(p, "w", newline="", encoding="utf-8") as f:
        w = csv.writer(f)
        w.writerow(["processed", "message_id", "event", "api_key_id", "email", "originating_ip", "subject", "from"])
        for i in range(4):
            w.writerow([1791244800 + i, f"m{i}.filter0001.1.0", "processed", "KeyAbc123", f"user{i}@harbor.example",
                        "192.0.2.10", "Your order", "shop@sender.example"])
    p.chmod(0o444)
    assert main(["intake", str(root), str(p), "--source", "sendgrid-activity-csv", *WINDOW]) in OK
    assert main(["sendgrid", "report", str(root)]) in OK
    assert main(["sendgrid", "enrich-export", str(root)]) in OK
    assert main(["sendgrid", "recipients", str(root), "--include-personal-data"]) in OK
    return root


def _copy(built: Path, tmp_path: Path) -> Path:
    root = tmp_path / "case"
    shutil.copytree(built, root, symlinks=True)
    return root


def _restate(root: Path, change) -> None:
    """Write case.json as valkyrie-ir writes it and record it in the audit log, with its copy under logs/manifests/,
    after ``change`` has been applied to the manifest."""
    data = json.loads((root / "case.json").read_text(encoding="utf-8"))
    data = change(data) or data
    text = json.dumps(data, indent=2, sort_keys=True, ensure_ascii=True) + "\n"
    (root / "case.json").write_text(text, encoding="utf-8")
    sha = hashlib.sha256(text.encode("utf-8")).hexdigest()
    (root / "logs" / "manifests").mkdir(exist_ok=True)
    (root / "logs" / "manifests" / f"{sha}.json").write_text(text, encoding="utf-8")
    audit.append(root / "logs" / "valkyrie-audit.jsonl", "intake", ["intake", "(a later valkyrie-ir)"],
                 outputs=[{"path": "case.json", "sha256": sha}])


def _tree(root: Path) -> dict[str, str]:
    """Every file and directory of the case with the SHA-256 of each file."""
    out = {}
    for p in sorted(root.rglob("*")):
        out[str(p.relative_to(root))] = "dir" if p.is_dir() else hashlib.sha256(p.read_bytes()).hexdigest()
    return out


def _min_reader(d):
    d["min_reader"] = "99.0"


def _unknown_source(d):
    d["evidence"].append({"evidence_id": 99, "path": "evidence/ual.json", "source_type": "m365-ual", "role": "parsed",
                          "sha256": "0" * 64})


def _unknown_role(d):
    d["evidence"][0]["role"] = "partitioned"


def _store_schema(d):
    d["evidence"][0]["store_schema"] = 3


def _min_reader_not_a_version(d):
    d["min_reader"] = "next\x1b[2J"


KINDS = {"min_reader": (_min_reader, "this case needs valkyrie-ir 99.0 or later"),
         "source_type": (_unknown_source, "this case needs a later valkyrie-ir"),
         "role": (_unknown_role, "this case needs a later valkyrie-ir"),
         "store_schema": (_store_schema, "this case needs a later valkyrie-ir"),
         "min_reader not a version": (_min_reader_not_a_version, "this case needs a later valkyrie-ir")}


def _commands(root: Path) -> dict[str, list[str]]:
    c = str(root)
    export = str(sorted((root / "analysis" / "valkyrie" / "enrichment").glob("*"))[-1])
    restricted = str(sorted((root / "analysis" / "valkyrie" / "restricted").glob("recipients-*"))[-1])
    return {
        "verify": ["verify", c],
        "sendgrid report": ["sendgrid", "report", c],
        "sendgrid report --shareable": ["sendgrid", "report", c, "--shareable"],
        "intake": ["intake", c, str(root / "evidence" / "a.csv"), "--source", "sendgrid-activity-csv", *WINDOW],
        "case repair": ["case", "repair", c],
        "case repair --dry-run": ["case", "repair", c, "--dry-run"],
        "evidence annotate": ["evidence", "annotate", c, "1", "--note", "x"],
        "show": ["show", c, "0123456789abcdef"],
        "sendgrid recipients": ["sendgrid", "recipients", c, "--include-personal-data"],
        "sendgrid recipients --delete": ["sendgrid", "recipients", c, "--delete", restricted],
        "sendgrid enrich-export": ["sendgrid", "enrich-export", c],
        "sendgrid enrich-import": ["sendgrid", "enrich-import", c, export, "--enriched-by", "x"],
        "sendgrid enrich-run": ["sendgrid", "enrich-run", c, export, "--provider", "openai-compatible", "--model", "m",
                                "--base-url", "http://127.0.0.1:9/v1"],
    }


COMMANDS = ("verify", "sendgrid report", "sendgrid report --shareable", "intake", "case repair",
            "case repair --dry-run", "evidence annotate", "show", "sendgrid recipients", "sendgrid recipients --delete",
            "sendgrid enrich-export", "sendgrid enrich-import", "sendgrid enrich-run")


def test_the_built_case_is_one_every_command_reads(built, tmp_path, capsys):
    root = _copy(built, tmp_path)
    assert set(_commands(root)) == set(COMMANDS)
    assert main(["verify", str(root)]) == 0
    _restate(root, lambda d: d.update(min_reader="0.2.0"))       # what this version reads, stated
    assert main(["verify", str(root)]) == 0
    assert main(["sendgrid", "report", str(root)]) in OK


@pytest.mark.parametrize("command", COMMANDS)
@pytest.mark.parametrize("kind", list(KINDS))
def test_newer_case_is_refused_before_anything_changes(built, tmp_path, monkeypatch, capsys, kind, command):
    for var in ("OPENAI_API_KEY", "ANTHROPIC_API_KEY"):
        monkeypatch.delenv(var, raising=False)
    root = _copy(built, tmp_path)
    change, message = KINDS[kind]
    _restate(root, change)
    (root / "logs" / ".valkyrie.lock").unlink(missing_ok=True)
    before = _tree(root)
    capsys.readouterr()
    assert main(_commands(root)[command]) == 3
    io = capsys.readouterr()
    assert message in io.err and f"this is valkyrie-ir {__version__}" in io.err and "Nothing was changed" in io.err
    assert "\x1b" not in io.err and io.out == ""
    assert _tree(root) == before          # no lock file, no audit entry, no store or manifest change


def _no_role(d):
    del d["evidence"][0]["role"]


def _no_source_type(d):
    del d["evidence"][0]["source_type"]


def _evidence_not_a_list(d):
    d["evidence"] = {"1": d["evidence"][0]}


def _entry_not_an_object(d):
    d["evidence"].append("evidence/b.csv")


def _id_not_an_integer(d):
    d["evidence"][0]["evidence_id"] = "1"


DAMAGE = {"no role": (_no_role, "evidence 1 has no role"),
          "no source_type": (_no_source_type, "evidence 1 has no source_type"),
          "evidence not a list": (_evidence_not_a_list, "its 'evidence' is an object, not a list"),
          "entry not an object": (_entry_not_an_object, "evidence entry 2 is a string, not an object"),
          "id not an integer": (_id_not_an_integer, "evidence entry 1 has evidence_id '1', not an integer"),
          "not an object": (lambda d: [d], "it holds a list, not an object")}


@pytest.mark.parametrize("command", ("verify", "sendgrid report", "intake", "case repair", "show"))
@pytest.mark.parametrize("kind", list(DAMAGE))
def test_entry_without_source_type_or_role_is_refused_before_anything_changes(built, tmp_path, monkeypatch, capsys,
                                                                              kind, command):
    for var in ("OPENAI_API_KEY", "ANTHROPIC_API_KEY"):
        monkeypatch.delenv(var, raising=False)
    root = _copy(built, tmp_path)
    change, message = DAMAGE[kind]
    _restate(root, change)
    (root / "logs" / ".valkyrie.lock").unlink(missing_ok=True)
    before = _tree(root)
    capsys.readouterr()
    assert main(_commands(root)[command]) == 3
    err = capsys.readouterr().err
    assert "is not a valkyrie-ir case manifest" in err and message in err and "Nothing was changed" in err
    assert _tree(root) == before


def test_what_a_later_version_states_is_reported_before_damage_and_counted(built, tmp_path, capsys):
    root = _copy(built, tmp_path)

    def change(d):
        d["min_reader"] = "1.0"
        base = d["evidence"][0]
        d["evidence"] = [dict(base, evidence_id=i, source_type=f"later-{i}") for i in range(1, 9)]
        del d["evidence"][7]["role"]
    _restate(root, change)
    assert main(["verify", str(root)]) == 3
    err = capsys.readouterr().err
    assert "this case needs valkyrie-ir 1.0 or later" in err and "; and 4 more" in err
    assert "evidence 1 has source_type 'later-1', which this version does not know" in err


def test_versions_are_compared_as_version_numbers():
    key = case_mod.version_key
    assert key("0.10.0") > key("0.9.0") and key("0.2") == key("0.2.0") == key("v0.2.0")
    assert key("0.3.0.dev1") < key("0.3.0a1") < key("0.3.0rc1") < key("0.3.0") < key("0.3.0.post1")
    assert key("1!0.1") > key("99.0") and key("0.2.0+local.1") == key("0.2.0")
    assert key("9" * 5000) > key("8" * 5000)                     # a number of any length, by its value
    assert key("soon") is None and key(3) is None and key("0.2.0 ") is None
    # a development or pre-release build reads what its release reads
    assert case_mod.newer_case({"min_reader": "0.2.0"}, "0.2.0.dev1") == (None, [])
    assert case_mod.newer_case({"min_reader": "0.2.0rc2"}, "0.2.0.dev1") == (None, [])
    assert case_mod.newer_case({"min_reader": "0.2.1"}, "0.2.0.dev1")[0] == "0.2.1"
    assert case_mod.newer_case({"min_reader": "0.2.0.post1"}, "0.2.0")[0] == "0.2.0.post1"
    needed, reasons = case_mod.newer_case({"min_reader": 3})
    assert needed is None and "is not a version number this version can compare" in reasons[0]
    for schema in (3, 2.5, "2", None, True):
        _needed, reasons = case_mod.newer_case({"evidence": [{"evidence_id": 1, "store_schema": schema}]})
        assert len(reasons) == 1 and "store_schema" in reasons[0], schema
    for schema in (1, 2, 2.0):
        assert case_mod.newer_case({"evidence": [{"evidence_id": 1, "store_schema": schema}]}) == (None, [])
    assert case_mod.manifest_damage({"case_id": "x"}) == []      # a manifest without evidence yet


def test_a_case_json_that_is_not_json_is_an_error_not_a_crash(built, tmp_path, capsys):
    root = _copy(built, tmp_path)
    (root / "case.json").write_bytes(b"\xff\xfe not json")
    with pytest.raises(CaseError, match="cannot read"):
        Case.open(root)
    assert main(["verify", str(root)]) == 3
    (root / "case.json").write_text("[" * 100000)
    assert main(["verify", str(root)]) == 3


# ----- what this version writes for a later reader (K2, K3 of the v0.3.0 design) ------------------------------------
# The roles valkyrie-ir 0.2.0.dev1 reads (master at a8835c0, the first build with the reader check); a manifest whose
# roles, source types and keys stay within these is one that 0.2.0.dev1 opens.
ROLES_0_2_0_DEV1 = ("parsed", "container", "member-not-parsed", "member-skipped", "member-duplicate")
SENDGRID_TYPES = ("sendgrid-activity-csv", "sendgrid-activity-json", "sendgrid-stats-json", "sendgrid-email-logs",
                  "sendgrid-webhook", "sendgrid-config")


def test_k2_a_sendgrid_case_of_every_source_type_states_nothing_for_a_later_reader(tmp_path):
    """Every SendGrid source type taken in through the CLI: no min_reader, no store_schema, and only the roles and
    source types 0.2.0.dev1 reads, so that a SendGrid-only case written by this version stays readable by it."""
    from tests.test_valkyrie_ir_v020_combined import ORDERS, _build
    built = _build(tmp_path, ORDERS["A"])
    assert set(built["rc"]["intake"].values()) <= set(OK)
    data = json.loads((built["root"] / "case.json").read_text(encoding="utf-8"))
    assert "min_reader" not in data and case_mod.min_reader_needed(data) is None
    assert {e["source_type"] for e in data["evidence"]} == set(SENDGRID_TYPES)
    assert {e["role"] for e in data["evidence"]} <= set(ROLES_0_2_0_DEV1)
    assert not any("store_schema" in e for e in data["evidence"])
    assert set(data) <= {"case_id", "created_utc", "created_by_tool", "evidence_dirs", "evidence"}
    assert case_mod.newer_case(data, "0.2.0.dev1") == (None, [])


def _fake_pack(monkeypatch, pack: str, name: str, table: str):
    """A pack ``pack`` with one source type ``name`` of store schema 3, registered as a later version registers it."""
    import sys
    import types
    from valkyrie_ir import registry
    st = registry.SourceType(name, None, True, False, False, True, "synthetic", pack=pack, store_schema=3)
    m = types.ModuleType(f"valkyrie_ir_fake_{pack}")
    m.names = lambda: (st.name,)
    m.get = lambda n: st if n == st.name else None
    m.tables = lambda: (table,)
    m.schema = lambda: ""
    m.tables_written = lambda n: (table,) if n == st.name else ()
    monkeypatch.setitem(sys.modules, m.__name__, m)
    monkeypatch.setattr(registry, "PACKS", registry.PACKS + (registry.Pack(pack, f"{pack}_", m.__name__,
                                                                           (st.name,)),))
    monkeypatch.setattr(registry, "SOURCE_TYPES", registry.SOURCE_TYPES + (st,))
    assert registry.problems() == []
    return st


def _fake_m365(monkeypatch):
    """A pack 'm365' with one source type of store schema 3, registered as a later version registers it."""
    return _fake_pack(monkeypatch, "m365", "m365-ual", "m365_ual")


def _entry(eid, source_type, role="parsed", **kw):
    return {"evidence_id": eid, "path": f"evidence/{eid}.json", "source_type": source_type, "role": role,
            "sha256": "0" * 64, **kw}


def test_k3_what_needs_a_v030_reader(monkeypatch):
    sg = {"case_id": "x", "evidence": [_entry(1, "sendgrid-activity-csv"), _entry(2, "sendgrid-config")]}
    assert case_mod.min_reader_needed(sg) is None
    assert case_mod.min_reader_needed({"case_id": "x"}) is None
    assert case_mod.min_reader_needed({**sg, "declarations": {}}) == "0.3.0"
    assert case_mod.min_reader_needed({"evidence": [_entry(1, "sendgrid-webhook", role="recognized")]}) == "0.3.0"
    assert case_mod.min_reader_needed({"evidence": [_entry(1, "m365-ual", store_schema=3)]}) is None  # not registered
    _fake_m365(monkeypatch)
    assert case_mod.min_reader_needed({"evidence": [_entry(1, "sendgrid-email-logs"),
                                                    _entry(2, "m365-ual", store_schema=3)]}) == "0.3.0"


@pytest.mark.parametrize("pack, name, table", [("m365", "m365-ual", "m365_ual"),
                                               ("ipintel", "ip-intel", "ipintel_net")])
def test_k3_an_entry_of_each_v030_pack_needs_a_v030_reader(monkeypatch, pack, name, table):
    entry = {"evidence": [_entry(1, "sendgrid-activity-csv"), _entry(2, name, store_schema=3)]}
    if pack == "m365":   # not registered yet: a stand-in; the ipintel pack is registered
        assert case_mod.min_reader_needed(entry) is None
        _fake_pack(monkeypatch, pack, name, table)
    assert case_mod.min_reader_needed(entry) == "0.3.0"


def test_k3_the_packs_that_need_a_v030_reader():
    assert set(case_mod.V030_PACKS) == {"m365", "ipintel"}


def test_k3_a_v030_reader_reads_what_k3_writes_and_this_version_refuses_it(monkeypatch):
    _fake_m365(monkeypatch)
    data = {"case_id": "x", "min_reader": "0.3.0", "declarations": {},
            "evidence": [_entry(1, "sendgrid-activity-csv"), _entry(2, "m365-ual", store_schema=3),
                         _entry(3, "m365-ual", role="recognized")]}
    for reader in ("0.3.0.dev1", "0.3.0rc1", "0.3.0", "0.3.1"):
        assert case_mod.newer_case(data, reader) == (None, []), reader
    needed, reasons = case_mod.newer_case(data, "0.2.0.dev1")
    assert needed == "0.3.0" and reasons == ["case.json states min_reader 0.3.0"]
    # store schema 3 is read for a source type registered at 3, not for a SendGrid entry
    sg3 = {"evidence": [_entry(1, "sendgrid-activity-csv", store_schema=3)]}
    assert case_mod.newer_case(sg3, "0.3.0")[1] == [
        "evidence 1 has store_schema 3; this version reads store_schema 2 and earlier for source_type "
        "'sendgrid-activity-csv'"]
    assert case_mod.newer_case({"evidence": [_entry(1, "m365-ual", store_schema=4)]}, "0.3.0")[1] == [
        "evidence 1 has store_schema 4; this version reads store_schema 3 and earlier for source_type 'm365-ual'"]
    assert case_mod.MAX_STORE_SCHEMA == 3 and "recognized" in case_mod.KNOWN_ROLES


def test_k3_save_writes_min_reader_and_never_a_case_this_version_cannot_open(tmp_path, monkeypatch):
    case = Case.init(tmp_path / "case")
    monkeypatch.setattr(case_mod, "__version__", "0.2.0.dev1")   # a reader earlier than the min_reader written
    before = (case.root / "case.json").read_bytes()
    assert "min_reader" not in json.loads(before)
    case.data["evidence"].append(_entry(1, "sendgrid-activity-csv", role="recognized"))
    with pytest.raises(CaseError, match="case.json was not written: valkyrie-ir .* could not open the case it would "
                                        "write .*case.json states min_reader 0.3.0"):
        case.save()
    assert case.data["min_reader"] == "0.3.0"                   # what K3 states for such a case
    assert (case.root / "case.json").read_bytes() == before      # and nothing written that this version would refuse
    del case.data["min_reader"]
    case.data["evidence"][0]["role"] = "parsed"
    case.save()
    assert "min_reader" not in json.loads((case.root / "case.json").read_text(encoding="utf-8"))
    monkeypatch.undo()                                           # this version, 0.3.0 or a build of it, writes it
    case.data["evidence"][0]["role"] = "recognized"
    case.save()
    assert json.loads((case.root / "case.json").read_text(encoding="utf-8"))["min_reader"] == "0.3.0"


def _v030_case(d):
    """case.json as K3 says v0.3.0 writes a Microsoft 365 case: min_reader 0.3.0, entries of store schema 3, a
    recognized entry and a declarations key."""
    d["min_reader"] = "0.3.0"
    d["declarations"] = {}
    d["evidence"].append({"evidence_id": 98, "path": "evidence/ual.json", "source_type": "m365-ual", "role": "parsed",
                          "sha256": "0" * 64, "store_schema": 3})
    d["evidence"].append({"evidence_id": 99, "path": "evidence/hawk.csv", "source_type": "m365-ual",
                          "role": "recognized", "sha256": "1" * 64})


@pytest.mark.parametrize("command", COMMANDS)
def test_k3_a_v030_microsoft_365_case_is_refused_before_anything_changes(built, tmp_path, monkeypatch, capsys,
                                                                         command):
    for var in ("OPENAI_API_KEY", "ANTHROPIC_API_KEY"):
        monkeypatch.delenv(var, raising=False)
    monkeypatch.setattr(case_mod, "__version__", "0.2.0.dev1")   # a reader earlier than 0.3.0
    root = _copy(built, tmp_path)
    _restate(root, _v030_case)
    (root / "logs" / ".valkyrie.lock").unlink(missing_ok=True)
    before = _tree(root)
    capsys.readouterr()
    assert main(_commands(root)[command]) == 3
    err = capsys.readouterr().err
    assert "this case needs valkyrie-ir 0.3.0 or later" in err and "Nothing was changed" in err
    assert "evidence 98 has source_type 'm365-ual', which this version does not know" in err
    assert _tree(root) == before
