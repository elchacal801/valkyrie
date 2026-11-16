"""The owner's answers on M5 run 3 built in M5 run 4: the per-user (owner) principal sets of the coverage rules and
``m365 coverage --by user`` over them (Q43, Q56), their counts in ``m365 report --shareable`` (Q60), the cause
``user_filter_excludes`` of the [B11] cell (Q57), the field an identity-gate refusal names (Q61), the name set read
with SQL ``DISTINCT`` (Q62) and ``evidence annotate --user-filter`` (Q63).

Fixtures: SYNTHETIC, SCHEMA-DERIVED generator bundles (examples/m365/make_synthetic_tenant.py; each file's
provenance.json says from which page) and SCHEMA-DERIVED fixtures (tests/m365_ual_fixtures.py,
tests/m365_entra_fixtures.py and tests/m365_snapshot_fixtures.py say from which pages).
"""

import json
import shutil
import subprocess
import sys
from pathlib import Path

import duckdb
import pytest

from valkyrie_ir import coverage, pseudonyms
from valkyrie_ir.case import Case
from valkyrie_ir.cli import main
from valkyrie_ir.m365 import coverage_rules, identity_gate

ROOT = Path(__file__).resolve().parent.parent
GENERATOR = ROOT / "examples" / "m365" / "make_synthetic_tenant.py"


@pytest.fixture(scope="module")
def bundles(tmp_path_factory) -> Path:
    out = tmp_path_factory.mktemp("gen") / "bundles"
    proc = subprocess.run([sys.executable, "-I", str(GENERATOR), str(out), "--profile", "all"], capture_output=True,
                          text=True, timeout=300)
    assert proc.returncode == 0, proc.stderr
    return out


def _profile(bundles: Path, tmp_path: Path, name: str, skip=()) -> tuple[Path, dict]:
    root = tmp_path / "case"
    assert main(["case", "init", str(root)]) == 0
    ev = root / "evidence" / "b"
    shutil.copytree(bundles / name, ev)
    truth = json.loads((bundles / name / "GROUND_TRUTH.json").read_text())
    for f in truth["files"]:
        if f["path"] in skip:
            continue
        a = list(f["intake"])
        if "--query-object" in a:
            a[a.index("--query-object") + 1] = str(ev / a[a.index("--query-object") + 1])
        assert main(["intake", str(root), str(ev / f["path"]), *a]) in (0, 1), f["path"]
    if truth.get("declare"):
        assert main(["m365", "declare", str(root), *truth["declare"]]) == 0
    return root, truth


def _results(root):
    return sorted((root / "analysis" / "valkyrie" / "results").glob("coverage-*.json"))


def _reports(root):
    return sorted(p for p in (root / "reports").glob("*") if p.is_file())


# ----- per-user cells (Q43, Q56) ------------------------------------------------------------------------------------

def test_each_user_of_the_license_snapshot_has_an_owner_set_with_its_own_retention(bundles, tmp_path, capsys):
    root, truth = _profile(bundles, tmp_path, "e5-mixed")
    capsys.readouterr()
    assert main(["m365", "coverage", str(root), "--json"]) == 1
    doc = json.loads(capsys.readouterr().out)
    key = pseudonyms.load(Case.open(root))
    want = {pseudonyms.token(key, "user", u["upn"]): u for u in truth["world"]["users"]}
    owners = [c for c in doc["cells"] if c["principal_set"]["kind"] == "owner"]
    assert {m for c in owners for m in c["principal_set"]["members"]} == set(want)
    principals = {p["token"]: p for p in doc["facts"]["principals"]}
    assert set(principals) == set(want)
    retention = truth["case"]["licenses"]["user_retention"]
    for tok, u in want.items():
        assert principals[tok]["retention_class"] == retention[u["upn"]]
        assert principals[tok]["domain_type"] == "tenant" and principals[tok]["domain"] == u["upn"].split("@")[1]
    # every owner set lives on the tenant-wide path only, in the record class all
    assert {(c["family"], c["path"], c["record_class"]) for c in owners} == {("ual", "search-unifiedauditlog", "all")}


def test_coverage_by_user_groups_by_the_owner_sets(bundles, tmp_path, capsys):
    root, truth = _profile(bundles, tmp_path, "smb-late")
    capsys.readouterr()
    assert main(["m365", "coverage", str(root), "--by", "user"]) == 1
    out = capsys.readouterr().out
    key = pseudonyms.load(Case.open(root))
    for u in truth["world"]["users"]:
        tok = pseudonyms.token(key, "user", u["upn"])
        assert f"  principal set owner {tok}\n" in out
        assert u["upn"] not in out and u["upn"].split("@")[0] not in pseudonyms.TOKEN.sub("", out)
    assert "  principal set user_filter filter.e2\n" in out and "  principal set tenant\n" in out
    assert "per-user principal sets (owner, by pseudonym): " in out


def test_the_rules_make_no_key_and_build_no_owner_set_without_one(bundles, tmp_path):
    root, _ = _profile(bundles, tmp_path, "e5-mixed")
    case = Case.open(root)
    con = duckdb.connect(str(case.db_path), read_only=True)
    try:
        got = coverage_rules.assess(case, con, coverage.case_window(case.data))
    finally:
        con.close()
    assert pseudonyms.load(case) is None and not (root / "analysis" / "valkyrie" / "keys").exists()
    assert got["facts"]["principals"] == [] and "no pseudonym key" in got["facts"]["principals_not_built"]
    assert not [s for s in got["rules"][0].scopes if s.principal_set.kind == "owner"]


def test_two_users_with_one_pseudonym_refuse_the_cells(bundles, tmp_path, capsys, monkeypatch):
    root, _ = _profile(bundles, tmp_path, "e5-mixed")
    assert main(["m365", "coverage", str(root)]) == 1   # makes the key; the cells are built
    before = _results(root)
    log = (root / "logs" / "valkyrie-audit.jsonl").read_bytes()
    monkeypatch.setattr(pseudonyms, "token", lambda key, cls, value: f"{cls}-0000beef")
    capsys.readouterr()
    assert main(["m365", "coverage", str(root)]) == 3
    err = capsys.readouterr().err
    assert "collision" in err and "user-0000beef" in err and "@" not in err
    assert _results(root) == before and (root / "logs" / "valkyrie-audit.jsonl").read_bytes() == log


def test_the_shareable_report_counts_the_owner_sets_without_their_pseudonyms(bundles, tmp_path, capsys):
    root, truth = _profile(bundles, tmp_path, "e5-mixed")
    capsys.readouterr()
    assert main(["m365", "report", str(root), "--shareable"]) == 1
    files = _reports(root)
    full = json.loads(next(f for f in files if f.name.startswith("m365-2") and f.suffix == ".json").read_text())
    assert len(full["principals"]) == len(truth["world"]["users"])
    assert any(s["principal_set"]["kind"] == "owner" for s in full["coverage"]["scopes"])
    sdoc = json.loads(next(f for f in files if f.name.startswith("m365-shareable-") and f.suffix == ".json")
                      .read_text())
    retention = truth["case"]["licenses"]["user_retention"]
    classes: dict = {}
    for c in retention.values():
        classes[c] = classes.get(c, 0) + 1
    pu = sdoc["per_user"]
    assert (pu["principal_sets"], pu["by_domain_type"], pu["by_retention_class"]) == (
        len(truth["world"]["users"]), {"tenant": len(truth["world"]["users"])}, dict(sorted(classes.items())))
    owner_days = sum(r["days"] for s in full["coverage"]["scopes"] if s["principal_set"]["kind"] == "owner"
                     for r in s["runs"])
    assert sum(pu["user_days_by_code"].values()) == owner_days
    assert "principals" not in sdoc
    assert not [s for s in sdoc["coverage"]["scopes"] if s["principal_set"]["kind"] == "owner"]
    for f in files:
        if f.name.startswith("m365-shareable-"):
            assert not pseudonyms.TOKEN.search(f.read_text()), f.name
    md = next(f for f in files if f.name.startswith("m365-shareable-") and f.suffix == ".md").read_text()
    assert f"{len(truth['world']['users'])} per-user principal set(s), counted here without their pseudonyms" in md


# ----- Q57 ----------------------------------------------------------------------------------------------------------

def test_the_b11_cell_carries_the_cause_user_filter_excludes(bundles, tmp_path, capsys):
    root, _ = _profile(bundles, tmp_path, "smb-late")
    capsys.readouterr()
    assert main(["m365", "coverage", str(root), "--json"]) == 1
    cells = [c for c in json.loads(capsys.readouterr().out)["cells"]
             if c["record_class"] == coverage_rules.SHARED_CLASS]
    assert cells and {(c["code"], c["cause"]) for c in cells} == {("not_observable", "user_filter_excludes")}
