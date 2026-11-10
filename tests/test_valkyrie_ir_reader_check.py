"""The reader check: a case that a later valkyrie-ir wrote, and a case.json that no valkyrie-ir wrote, are refused
with exit code 3 before the command creates, locks or records anything.

Fixtures: synthetic. The case is built by the commands under test from an activity CSV with the column names of
SendGrid's support article on the Email Activity CSV export and invented values (.example domains, RFC 5737
addresses). The manifests of a later version are that case's case.json with the stated change, written and
recorded in the audit log the way valkyrie-ir records case.json, with a copy under logs/manifests/, so that without
the reader check each command would go on.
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
    d["min_reader"] = "0.3.0"


def _unknown_source(d):
    d["evidence"].append({"evidence_id": 99, "path": "evidence/ual.json", "source_type": "m365-ual", "role": "parsed",
                          "sha256": "0" * 64})


def _unknown_role(d):
    d["evidence"][0]["role"] = "partitioned"


def _store_schema(d):
    d["evidence"][0]["store_schema"] = 3


def _min_reader_not_a_version(d):
    d["min_reader"] = "next\x1b[2J"


KINDS = {"min_reader": (_min_reader, "this case needs valkyrie-ir 0.3.0 or later"),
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
