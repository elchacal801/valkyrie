"""The metamorphic remove-each-file rule of design section 10.1 over the generator's profiles: removing any one file
of a bundle never turns a cell into ``covered`` that was not, and never takes a qualifier from a ``covered`` cell.

The exclusion of Q47: a ``Get-AdminAuditLogConfig`` snapshot that states auditing off at collection is the analyst's
statement (``stated_by_analyst``), and removing it can turn the days after the latest UAL record from
``recording_not_established`` into what the files give them. Such a file is excluded from the rule, keyed on the fact
the rules read (valkyrie_ir.m365.licenses.auditing_at_collection, OFF_AT_COLLECTION, and its evidence ids), not on a
file name. No profile states auditing off, so a variant of ``e5-mixed`` whose ``Get-AdminAuditLogConfig`` file is the
generator's ``audit-config-false-exchange-online`` defect exercises the exclusion, and the test shows that removing
that file does turn cells covered.

Fixtures: SYNTHETIC, SCHEMA-DERIVED (examples/m365/make_synthetic_tenant.py; each file's provenance.json says from
which page). Every file of the three profiles is removed in turn; each case is built in process through
valkyrie_ir.cli.main, so the module runs in about half a minute.
"""

import json
import shutil
import subprocess
import sys
from pathlib import Path

import duckdb
import pytest

from valkyrie_ir import pseudonyms
from valkyrie_ir.case import Case
from valkyrie_ir.cli import main
from valkyrie_ir.m365 import licenses

ROOT = Path(__file__).resolve().parent.parent
GENERATOR = ROOT / "examples" / "m365" / "make_synthetic_tenant.py"
OFF_DEFECT = "audit-config-false-exchange-online"
AALC = "snapshot/admin-audit-log-config.json"


@pytest.fixture(scope="module")
def bundles(tmp_path_factory) -> Path:
    out = tmp_path_factory.mktemp("meta") / "bundles"
    proc = subprocess.run([sys.executable, "-I", str(GENERATOR), str(out), "--profile", "all", "--defect", OFF_DEFECT],
                          capture_output=True, text=True, timeout=300)
    assert proc.returncode == 0, proc.stderr
    # e5-mixed with auditing stated off at collection: its Get-AdminAuditLogConfig file replaced by the defect's
    off = out / "e5-mixed-off"
    shutil.copytree(out / "e5-mixed", off)
    defect = out / "defects" / OFF_DEFECT
    (off / AALC).write_bytes((defect / "admin-audit-log-config.json").read_bytes())
    truth = json.loads((off / "GROUND_TRUTH.json").read_text())
    want = json.loads((defect / "GROUND_TRUTH.json").read_text())["files"][0]["intake"]
    for f in truth["files"]:
        if f["path"] == AALC:
            f["intake"] = want
    (off / "GROUND_TRUTH.json").write_text(json.dumps(truth))
    return out


def _run(bundle: Path, work: Path, skip: int | None, capsys) -> dict | None:
    """The cells of ``m365 coverage`` over the bundle without its file ``skip`` (None: every file), keyed so that a
    filtered file's principal set names its file rather than its evidence id, and the off-at-collection evidence
    paths; None when the case has no incident window."""
    truth = json.loads((bundle / "GROUND_TRUTH.json").read_text())
    root = work / "case"
    assert main(["case", "init", str(root)]) == 0
    ev = root / "evidence" / "b"
    shutil.copytree(bundle, ev)
    order = []
    for i, f in enumerate(truth["files"]):
        if i == skip:
            continue
        args = list(f["intake"])
        if "--query-object" in args:
            j = args.index("--query-object") + 1
            args[j] = str(ev / args[j])
        assert main(["intake", str(root), str(ev / f["path"]), *args]) in (0, 1), f["path"]
        order.append(f["path"])
    if truth.get("declare"):
        assert main(["m365", "declare", str(root), *truth["declare"]]) == 0
    capsys.readouterr()
    rc = main(["m365", "coverage", str(root), "--json"])
    io = capsys.readouterr()
    if rc == 3:
        assert "the incident window has no" in io.err
        shutil.rmtree(work)
        return None
    assert rc in (0, 1), io.err
    doc = json.loads(io.out)
    c = Case.open(root)
    con = duckdb.connect(str(c.db_path), read_only=True)
    try:
        aud = licenses.auditing_at_collection(licenses.state(c, con))
    finally:
        con.close()
    ids = {e["evidence_id"]: e["path"].removeprefix("evidence/b/") for e in c.evidence}
    off = {ids[i] for i in aud["evidence_ids"]} if aud["state"] == licenses.OFF_AT_COLLECTION else set()

    # an owner set (Q43) is named by its user's pseudonym under this case's key: keyed by the user instead
    key = pseudonyms.load(c)
    users = {pseudonyms.token(key, "user", u["upn"]): u["upn"] for u in truth["world"]["users"]} if key else {}

    def who(cell):
        ps = cell["principal_set"]
        if ps["kind"] == "owner":
            return "owner:" + ",".join(users[m] for m in ps["members"])
        return ps["kind"] + ":" + ",".join(order[int(m.split(".e")[1]) - 1] for m in ps["members"])
    # the span is part of the key: removing a file can move the window, and with it the first and last day's span
    cells = {(x["family"], x["path"], x["record_class"], who(x), x["day"], json.dumps(x["span"])):
             (x["code"], frozenset(x["qualifiers"])) for x in doc["cells"]}
    shutil.rmtree(work)
    return {"cells": cells, "off": off, "files": [f["path"] for f in truth["files"]]}


def _worse(full: dict, got: dict) -> list:
    """The cells of ``got`` that are covered where ``full`` is not covered, or covered without a qualifier ``full``
    has."""
    return [k for k, (code, qs) in got.items() if code == "covered"
            and (k not in full or full[k][0] != "covered" or not full[k][1] <= qs)]


@pytest.mark.parametrize("profile", ["smb-late", "p1-mid", "e5-mixed", "e5-mixed-off"])
def test_removing_any_file_never_turns_a_cell_covered_or_drops_a_qualifier(bundles, tmp_path, capsys, profile):
    bundle = bundles / profile
    full = _run(bundle, tmp_path / "full", None, capsys)
    assert full is not None and full["cells"]
    assert (profile == "e5-mixed-off") == bool(full["off"])
    checked = 0
    for i, path in enumerate(full["files"]):
        got = _run(bundle, tmp_path / f"without-{i}", i, capsys)
        if got is None:   # without this file no entry states a requested start or a collection time
            assert profile == "e5-mixed" or profile == "e5-mixed-off", path
            assert path == "ual/sual-tenant-wide.csv"
            continue
        bad = _worse(full["cells"], got["cells"])
        if path in full["off"]:   # Q47: the analyst's statement that auditing was off at collection
            assert bad, "removing the off-at-collection snapshot is expected to turn cells covered (Q47)"
            continue
        assert bad == [], (path, [(k, got["cells"][k], full["cells"].get(k)) for k in bad[:3]])
        checked += 1
    assert checked == len(full["files"]) - (1 if profile.startswith("e5-mixed") else 0) - len(full["off"])
