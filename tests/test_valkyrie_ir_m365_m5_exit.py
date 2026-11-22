"""The exit check of milestone M5 (design section 11.2), as a test:

1. every generator profile gives exactly the coverage cells its ``GROUND_TRUTH.json`` states;
2. ``references check`` resolves every P0 reference;
3. no user principal name, address, display name or device name in any report or result file: for every profile,
   every file that ``m365 coverage`` (``--json`` and each ``--by``), ``m365 report`` (full and ``--shareable``),
   ``m365 timeline`` (the pseudonymized export), ``m365 pivot`` (``--json``, on an identity, an IP address and a
   message ID) and ``m365 restricted`` write outside the restricted folder, and the audit log's command lines. The
   restricted folders hold identities in clear by design (section 8): their files are checked to be in the restricted
   folder only, what ``m365 restricted`` prints is checked like a result file, and the restricted timeline export is
   checked to hold the user principal names (a positive control: the scan finds what it looks for).

The check is not vacuous: the result files hold pseudonyms, and every pseudonym of every report and result file is
in the pseudonym map of ``m365 restricted``. Q71: the shareable Markdown says that its cell counts include the
per-user cells.

Fixtures: SYNTHETIC, SCHEMA-DERIVED generator bundles (examples/m365/make_synthetic_tenant.py), written once per
module.
"""

import csv
import json
import shutil
import subprocess
import sys
from pathlib import Path

import duckdb
import pytest

from tests.test_valkyrie_ir_m365_generator import _expand
from valkyrie_ir import pseudonyms, references
from valkyrie_ir import catalog as core_catalog
from valkyrie_ir.case import Case
from valkyrie_ir.cli import main
from valkyrie_ir.m365 import identity_gate

ROOT = Path(__file__).resolve().parent.parent
GENERATOR = ROOT / "examples" / "m365" / "make_synthetic_tenant.py"
PROFILES = ("smb-late", "p1-mid", "e5-mixed")


@pytest.fixture(scope="module")
def bundles(tmp_path_factory) -> Path:
    out = tmp_path_factory.mktemp("gen") / "bundles"
    proc = subprocess.run([sys.executable, "-I", str(GENERATOR), str(out), "--profile", "all"], capture_output=True,
                          text=True, timeout=300)
    assert proc.returncode == 0, proc.stderr
    return out


def _case(bundles, tmp_path, name) -> tuple:
    root = tmp_path / "case"
    assert main(["case", "init", str(root)]) == 0
    ev = root / "evidence" / "b"
    shutil.copytree(bundles / name, ev)
    truth = json.loads((bundles / name / "GROUND_TRUTH.json").read_text())
    for f in truth["files"]:
        a = list(f["intake"])
        if "--query-object" in a:
            a[a.index("--query-object") + 1] = str(ev / a[a.index("--query-object") + 1])
        assert main(["intake", str(root), str(ev / f["path"]), *a]) in (0, 1), f["path"]
    if truth.get("declare"):
        assert main(["m365", "declare", str(root), *truth["declare"]]) == 0
    return root, truth


def _people(truth) -> list:
    """The identity values of the profile's world: UPNs, local parts, display names, mailbox and organization names
    (the generator gives its sign-ins no device name)."""
    out = [x for u in truth["world"]["users"] for x in (u["upn"], u["upn"].split("@")[0])]
    out += [f"Synthetic User {n:02d}" for n in range(1, 8)] + ["Synthetic Shared Mailbox", "Synthetic Contoso"]
    return out


def _message_id(root):
    con = duckdb.connect(str(Case.open(root).db_path), read_only=True)
    try:
        for table in ("m365_trace", "m365_ual"):
            try:
                got = con.execute(f"SELECT min(internet_message_id) FROM {table} WHERE internet_message_id IS NOT "
                                  f"NULL").fetchone()[0]
            except duckdb.CatalogException:
                continue
            if got:
                return got
    finally:
        con.close()
    return None


@pytest.mark.parametrize("name", PROFILES)
def test_the_m5_exit_criteria_hold_for_the_profile(bundles, tmp_path, capsys, name):
    root, truth = _case(bundles, tmp_path, name)
    capsys.readouterr()

    # 1. the cells GROUND_TRUTH.json states, exactly
    assert main(["m365", "coverage", str(root), "--json"]) == 1
    doc = json.loads(capsys.readouterr().out)
    want = truth["coverage"]
    assert doc["window"] == want["window"]
    got = {(c["family"], c["path"], c["record_class"], c["principal_set"]["kind"], tuple(c["principal_set"]["members"]),
            c["day"]): (c["code"], c["cause"], tuple(c["qualifiers"])) for c in doc["cells"]}
    expected = _expand(want["cells"], pseudonyms.load(Case.open(root)))
    assert set(got) == set(expected)
    assert {k: v for k, v in got.items() if expected[k] != v} == {}

    # 3. every output of the M5 commands
    printed = []   # what the commands print that the design treats as an output (not the terminal rows in clear)
    for args in (["--by", "source"], ["--by", "user"], ["--by", "day"]):
        assert main(["m365", "coverage", str(root), *args]) == 1
        o = capsys.readouterr()
        printed += [o.out, o.err]
    assert main(["m365", "report", str(root)]) == 1
    assert main(["m365", "report", str(root), "--shareable"]) == 1
    o = capsys.readouterr()
    printed += [o.out, o.err]
    upn = truth["world"]["users"][0]["upn"]
    ip = truth["world"]["attacker_ip"]
    assert main(["m365", "timeline", str(root), "--format", "jsonl"]) == 1
    assert main(["m365", "timeline", str(root), "--format", "jsonl", "--identity", upn]) == 1
    assert main(["m365", "pivot", str(root), "--identity", upn, "--json"]) == 1
    assert main(["m365", "pivot", str(root), "--ip", ip, "--json"]) == 1
    mid = _message_id(root)
    if mid is not None:
        assert main(["m365", "pivot", str(root), "--message-id", mid, "--json"]) == 1
    capsys.readouterr()   # the terminal rows of timeline and pivot hold identities in clear (section 8)
    assert main(["m365", "restricted", str(root), "--include-personal-data"]) == 0
    o = capsys.readouterr()
    printed += [o.out, o.err]
    assert main(["m365", "timeline", str(root), "--format", "jsonl", "--include-personal-data"]) == 1
    capsys.readouterr()

    reports = sorted(p for p in (root / "reports").glob("*") if p.is_file())
    results = sorted((root / "analysis" / "valkyrie" / "results").glob("*"))
    assert len([f for f in reports if f.name.startswith("m365-shareable-")]) == 5
    assert {f.name.split("-")[0] for f in results} == {"coverage", "timeline", "pivot"}
    files = reports + results
    people = _people(truth)
    log = (root / "logs" / "valkyrie-audit.jsonl").read_text(encoding="utf-8")
    for t in [f.read_text(encoding="utf-8") for f in files] + printed + [log]:
        low = pseudonyms.TOKEN.sub("<pseudonym>", t).lower()   # a pseudonym is no local part (Q56)
        assert not [x for x in people if x.lower() in low]
        assert not identity_gate.ADDRESS.search(t)
    for f in reports:
        if f.name.startswith("m365-shareable-"):
            t = f.read_text(encoding="utf-8")
            assert not pseudonyms.TOKEN.search(t) and truth["world"]["tenant_id"].lower() not in t.lower(), f.name

    # not vacuous: the result files hold pseudonyms, each one in the restricted pseudonym map
    tokens = {m.group(0) for f in files for m in pseudonyms.TOKEN.finditer(f.read_text(encoding="utf-8"))}
    assert {t.split("-")[0] for t in tokens} >= {"user", "ip"}
    (folder,) = (root / "analysis" / "valkyrie" / "restricted").glob("m365-*")
    with open(folder / "pseudonyms.csv", newline="", encoding="utf-8") as fh:
        mapped = {r["pseudonym"] for r in csv.DictReader(fh)}
    assert tokens <= mapped, sorted(tokens - mapped)[:5]
    if mid is not None:
        assert pseudonyms.token(pseudonyms.load(Case.open(root)), "msg", mid) in tokens

    # the restricted folders: files only there, identities in clear there (a positive control)
    entries = [json.loads(x) for x in log.splitlines()]
    for e in entries:
        if e.get("command") == "m365 restricted" or (e.get("command") == "m365 timeline"
                                                     and e["result"].get("restricted")):
            assert e["outputs"] and all(x["path"].startswith("analysis/valkyrie/restricted/") for x in e["outputs"])
    (tl,) = (root / "analysis" / "valkyrie" / "restricted").glob("timeline-*")
    assert upn in (tl / "timeline.jsonl").read_text(encoding="utf-8")

    # Q71: the shareable Markdown says its cell counts include the per-user cells
    sj = json.loads(next(f for f in reports if f.name.startswith("m365-shareable-") and f.suffix == ".json")
                    .read_text())
    md = next(f for f in reports if f.name.startswith("m365-shareable-") and f.suffix == ".md").read_text()
    if sj.get("per_user"):
        n = sum(sj["per_user"]["user_days_by_code"].values())
        assert sj["per_user"]["cells"] == n
        assert f"These counts include the {n:,} cell(s) of the per-user principal sets" in md
    else:
        assert "per-user principal sets, whose scopes" not in md

    assert main(["verify", str(root)]) == 0


def test_some_profile_has_per_user_cells_and_a_message_id(bundles, tmp_path, capsys):
    """The checks above meet both branches: e5-mixed has per-user cells, and message IDs in its UAL."""
    root, _ = _case(bundles, tmp_path, "e5-mixed")
    assert _message_id(root) is not None
    capsys.readouterr()
    assert main(["m365", "report", str(root), "--shareable"]) == 1
    (sj,) = [f for f in (root / "reports").glob("m365-shareable-*.json")]
    assert json.loads(sj.read_text())["per_user"]["principal_sets"] > 0


def test_references_check_resolves_every_p0_reference(capsys):
    from valkyrie_ir.m365 import catalog
    reg = core_catalog.registry()
    assert reg.playbooks == (catalog.P0,)
    result = references.run_check(reg)
    assert result.registered == 26 and result.errors == []
    assert main(["references", "check", "--exit-code"]) == 0
    assert capsys.readouterr().out.splitlines()[-1].startswith("26 registered reference(s): 0 error(s)")
