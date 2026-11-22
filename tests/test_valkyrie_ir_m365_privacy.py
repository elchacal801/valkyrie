"""The per-case pseudonym key (valkyrie_ir.pseudonyms), the identity gate (valkyrie_ir.m365.identity_gate) over
``m365 coverage`` and ``m365 report``, ``--user-filter`` with its shared-mailbox cell [B11], and ``m365 report
--shareable`` with its CSV tables (design section 8; M5 run 3, Q39, Q50 and Q54); and the privacy test over every
generator profile and every output file, full and shareable.

Fixtures: SCHEMA-DERIVED (tests/m365_ual_fixtures.py, tests/m365_entra_fixtures.py and tests/m365_snapshot_fixtures.py
say from which pages; a device name and a user principal name with a non-ASCII domain are set on a sign-in record of
the v1.0 signIn page's properties, ``deviceDetail.displayName`` and ``userPrincipalName``) and SYNTHETIC,
SCHEMA-DERIVED generator bundles (examples/m365/make_synthetic_tenant.py).
"""

import csv
import io
import json
import os
import shutil
import stat
import subprocess
import sys
from pathlib import Path

import pytest

from tests import m365_entra_fixtures as efx
from tests import m365_snapshot_fixtures as sfx
from tests import m365_ual_fixtures as ufx
from valkyrie_ir import pseudonyms
from valkyrie_ir.case import Case
from valkyrie_ir.cli import main
from valkyrie_ir.m365 import identity_gate, report

ROOT = Path(__file__).resolve().parent.parent
GENERATOR = ROOT / "examples" / "m365" / "make_synthetic_tenant.py"
COLLECTED = "2026-10-06T09:00:00Z"
DEVICE = "LAPTOP-JO-7731"
IDN_UPN = "jose@bücher.example"
IDN_NAME = "José Bücher"


def _case(tmp_path, name="case") -> Path:
    root = tmp_path / name
    assert main(["case", "init", str(root)]) == 0
    return root


def _file(root, name: str, data: bytes) -> Path:
    p = root / "evidence" / name
    p.write_bytes(data)
    p.chmod(0o444)
    return p


def _ual(root, *extra, start="2026-09-25T00:00:00Z", name="ual.csv"):
    p = _file(root, name, ufx.csv_bytes(ufx.SUAL_HEADER, ufx.session(3)))
    return main(["intake", str(root), str(p), "--source", "m365-ual", "--requested-start", start,
                 "--requested-end", COLLECTED, "--collected-utc", COLLECTED, *extra])


def _signins(root):
    """A v1.0 sign-in list whose record names a device and a user with a non-ASCII domain."""
    rec = efx.signin_v1(1, userPrincipalName=IDN_UPN, userDisplayName=IDN_NAME,
                        deviceDetail={"deviceId": efx.guid(3, 9), "displayName": DEVICE, "operatingSystem": "Windows",
                                      "browser": "Edge", "isCompliant": None, "isManaged": None, "trustType": None})
    p = _file(root, "signins.json", efx.body_bytes(efx.body([rec])))
    return main(["intake", str(root), str(p), "--source", "entra-signins", "--collected-utc", COLLECTED,
                 "--request", efx.request()])


def _mailboxes(root, names):
    rows = [dict(sfx.mailbox(n + 1), Name=nm) for n, nm in enumerate(names)]
    p = _file(root, "mailboxes.csv", sfx.csv_bytes(rows))
    return main(["intake", str(root), str(p), "--source", "m365-snapshot", "--collected-utc", COLLECTED,
                 "--command", sfx.MAILBOX_ALL])


def _entries(root):
    return json.loads((root / "case.json").read_text(encoding="utf-8"))["evidence"]


def _audit(root):
    return [json.loads(x) for x in (root / "logs" / "valkyrie-audit.jsonl").read_text().splitlines()]


def _outputs(root):
    return sorted(p for d in ("reports", "analysis/valkyrie/results") for p in (root / d).glob("*") if p.is_file())


def _con(root):
    import duckdb
    return duckdb.connect(str(Case.open(root).db_path), read_only=True)


# ----- the pseudonym key --------------------------------------------------------------------------------------------

def test_the_key_is_made_once_per_case_private_and_never_written_out(tmp_path, capsys):
    root = _case(tmp_path)
    assert _ual(root) in (0, 1)
    assert not (root / "analysis" / "valkyrie" / "keys").exists()   # intake makes no key
    assert main(["m365", "coverage", str(root)]) == 1
    p = pseudonyms.key_path(Case.open(root))
    key = p.read_bytes()
    assert len(key) == 32
    assert stat.S_IMODE(os.stat(p).st_mode) == 0o600 and stat.S_IMODE(os.stat(p.parent).st_mode) == 0o700
    assert main(["m365", "report", str(root), "--shareable"]) == 1
    assert p.read_bytes() == key   # never replaced
    log = _audit(root)
    ids = [e["result"]["pseudonym_key"] for e in log if "pseudonym_key" in (e.get("result") or {})]
    assert ids == [{"key_id": pseudonyms.key_id(key), "created": True},
                   {"key_id": pseudonyms.key_id(key), "created": False}]
    out = capsys.readouterr()
    texts = [out.out, out.err, (root / "logs" / "valkyrie-audit.jsonl").read_text()]
    texts += [x.read_text(encoding="utf-8") for x in _outputs(root)]
    for t in texts:
        assert key.hex() not in t and key.hex().upper() not in t
    assert main(["verify", str(root)]) == 0


def test_a_case_without_an_incident_window_gets_no_key(tmp_path):
    root = _case(tmp_path)
    assert main(["m365", "coverage", str(root)]) == 3
    assert main(["m365", "report", str(root)]) == 3
    assert not pseudonyms.key_path(Case.open(root)).exists()


def test_verify_reports_a_replaced_or_removed_key(tmp_path, capsys):
    root = _case(tmp_path)
    assert _ual(root) in (0, 1)
    assert main(["m365", "coverage", str(root)]) == 1
    p = pseudonyms.key_path(Case.open(root))
    p.chmod(0o600)
    p.write_bytes(os.urandom(32))
    capsys.readouterr()
    assert main(["verify", str(root)]) == 1
    assert "it was replaced after pseudonyms were written" in capsys.readouterr().out
    p.unlink()
    assert main(["verify", str(root)]) == 1
    assert "is missing: the pseudonyms written with it cannot be made again" in capsys.readouterr().out


def test_a_key_file_of_the_wrong_size_is_an_error_and_is_not_replaced(tmp_path, capsys):
    root = _case(tmp_path)
    assert _ual(root) in (0, 1)
    p = pseudonyms.key_path(Case.open(root))
    p.parent.mkdir(parents=True)
    p.write_bytes(b"short")
    assert main(["m365", "coverage", str(root)]) == 3
    assert "does not hold a 32-byte key" in capsys.readouterr().err and p.read_bytes() == b"short"


def test_pseudonyms_are_stable_normalized_per_class_and_differ_between_keys():
    k1, k2 = b"\x01" * 32, b"\x02" * 32
    t = pseudonyms.token(k1, "user", "Jo@Bücher.Example")
    assert pseudonyms.TOKEN.fullmatch(t) and t.startswith("user-")
    assert pseudonyms.token(k1, "user", " jo@xn--bcher-kva.example ") == t
    assert pseudonyms.token(k1, "user", "jo@bücher.example") == t
    assert pseudonyms.token(k2, "user", "jo@bücher.example") != t
    assert pseudonyms.token(k1, "device", "jo@bücher.example").startswith("device-")
    with pytest.raises(ValueError):
        pseudonyms.token(k1, "person", "x")


# ----- the identity gate --------------------------------------------------------------------------------------------

def test_the_name_set_holds_upns_display_names_device_names_and_mailbox_names(tmp_path):
    root = _case(tmp_path)
    assert _ual(root) in (0, 1)
    assert _signins(root) in (0, 1)
    assert _mailboxes(root, ["Synthetic User 01"]) in (0, 1)
    con = _con(root)
    try:
        got = identity_gate.names(con)
    finally:
        con.close()
    assert got[DEVICE] == "device"
    assert got[IDN_UPN] == "user" and got[IDN_NAME] == "user" and got["Synthetic User 01"] == "user"
    assert identity_gate.names(None) == {}


def test_the_address_pattern_finds_non_ascii_domains_and_not_the_reports_own_at_signs():
    for s in ("jose@bücher.example", "jo.x+t@mail.пример.example", "a@b.co"):
        assert identity_gate.ADDRESS.search(s), s
    for s in ("ms-learn-ir:x.y@2026-11-10", "(@odata.nextLink)", "at collection", "user-1a2b3c4d5e6f"):
        assert not identity_gate.ADDRESS.search(s), s


def _leaky(monkeypatch, text):
    real = report.build

    def leaky(case, con, now):
        doc = real(case, con, now)
        doc["labels"].append({"evidence_id": 1, "label": text})
        return doc
    monkeypatch.setattr(report, "build", leaky)


def test_a_report_holding_an_address_with_a_non_ascii_domain_is_refused(tmp_path, capsys, monkeypatch):
    """Run 2's ASCII pattern (report.ADDRESS) does not find this address; the gate does."""
    assert not report.ADDRESS.search(IDN_UPN)
    root = _case(tmp_path)
    assert _ual(root) in (0, 1)
    _leaky(monkeypatch, f"label {IDN_UPN}")
    before = (root / "logs" / "valkyrie-audit.jsonl").read_bytes()
    capsys.readouterr()
    assert main(["m365", "report", str(root)]) == 3
    assert "holds an address" in capsys.readouterr().err
    assert list((root / "reports").glob("m365-*")) == []
    assert (root / "logs" / "valkyrie-audit.jsonl").read_bytes() == before


def test_a_device_or_display_name_becomes_its_pseudonym_in_the_full_report_and_refuses_the_shareable(
        tmp_path, capsys, monkeypatch):
    root = _case(tmp_path)
    assert _ual(root) in (0, 1)
    assert _signins(root) in (0, 1)
    _leaky(monkeypatch, f"seen on {DEVICE} by {IDN_NAME.upper()}")
    assert main(["m365", "report", str(root)]) == 1
    key = pseudonyms.load(Case.open(root))
    files = list((root / "reports").glob("m365-*"))
    assert len(files) == 2
    for f in files:
        t = f.read_text(encoding="utf-8")
        assert DEVICE.lower() not in t.lower() and "bücher" not in t.lower() and "bucher" not in t.lower()
        assert pseudonyms.token(key, "device", DEVICE) in t and pseudonyms.token(key, "user", IDN_NAME) in t
    hits = _audit(root)[-1]["result"]["identity_gate"]
    assert hits == {"device": 1, "user": 1}   # the Markdown is made from the masked document
    before = (root / "logs" / "valkyrie-audit.jsonl").read_bytes()
    capsys.readouterr()
    assert main(["m365", "report", str(root), "--shareable"]) == 3
    err = capsys.readouterr().err
    assert "refusing to write the shareable m365 report: it holds pseudonym" in err
    assert DEVICE not in err and len(list((root / "reports").glob("m365-*"))) == 2
    assert (root / "logs" / "valkyrie-audit.jsonl").read_bytes() == before


def test_coverage_output_and_result_pass_the_gate(tmp_path, capsys, monkeypatch):
    from valkyrie_ir.m365 import coverage_output
    root = _case(tmp_path)
    assert _ual(root) in (0, 1)
    assert _signins(root) in (0, 1)
    real = coverage_output.compute

    def leaky(case, con, now):
        cov, facts = real(case, con, now)
        facts["labels"].append({"evidence_id": 1, "label": f"on {DEVICE}"})
        return cov, facts
    monkeypatch.setattr(coverage_output, "compute", leaky)
    capsys.readouterr()
    assert main(["m365", "coverage", str(root)]) == 1
    out = capsys.readouterr().out
    key = pseudonyms.load(Case.open(root))
    assert DEVICE not in out and f"on {pseudonyms.token(key, 'device', DEVICE)}" in out
    res = list((root / "analysis" / "valkyrie" / "results").glob("coverage-*.json"))[0].read_text()
    assert DEVICE not in res and pseudonyms.token(key, "device", DEVICE) in res
    assert main(["m365", "coverage", str(root), "--json"]) == 1
    assert DEVICE not in capsys.readouterr().out


def test_one_word_names_of_the_outputs_own_words_are_not_looked_for(tmp_path, capsys):
    """A mailbox named Coverage, Tenant or Window neither masks nor refuses the report's own words."""
    root = _case(tmp_path)
    assert _ual(root) in (0, 1)
    assert _mailboxes(root, ["Coverage", "Tenant", "Window", "Synthetic User 01"]) in (0, 1)
    assert main(["m365", "report", str(root), "--shareable"]) == 1
    md = next((root / "reports").glob("m365-2*.md")).read_text(encoding="utf-8")
    assert "## Coverage" in md and "Tenant ID:" in md and "Incident window" in md
    assert "Synthetic User 01" not in md
    assert _audit(root)[-1]["result"]["identity_gate"] == {}


def test_a_collision_refuses_only_among_pseudonyms_that_are_written(monkeypatch):
    monkeypatch.setattr(pseudonyms, "token", lambda key, cls, value: f"{cls}-000000000000")
    g = identity_gate.Gate(b"\0" * 32, {"Alpha Person": "user", "Beta Person": "user", "Gamma Person": "user"})
    assert g.mask_text("by Alpha Person") == "by user-000000000000"   # the other two values are not compared
    assert g.mask_text("by Alpha Person again") == "by user-000000000000 again"
    with pytest.raises(pseudonyms.PseudonymError, match="collision"):
        g.mask_text("by Beta Person")


def test_mask_keeps_keys_and_refuse_mode_names_classes_not_values():
    g = identity_gate.Gate(b"\0" * 32, {"Jo Example": "user"}, forbid=["8f2c1b9e-3d4a-4c5b-9e6f-0a1b2c3d4e5f"])
    doc = g.mask({"Jo Example": ["Jo Example"]})
    assert list(doc) == ["Jo Example"] and doc["Jo Example"][0].startswith("user-")
    assert g.found({"a": "tenant 8F2C1B9E-3D4A-4C5B-9E6F-0A1B2C3D4E5F"}) == ["tenant ID"]
    assert g.found(["x user-1a2b3c4d5e6f"]) == ["pseudonym"]
    with pytest.raises(identity_gate.GateRefusal) as e:
        g.check({"k": "JO EXAMPLE"}, "the thing")
    assert "user" in str(e.value) and "Jo" not in str(e.value) and "JO" not in str(e.value)


# ----- --user-filter (Q39) ------------------------------------------------------------------------------------------

def test_user_filter_records_the_statement_and_adds_the_shared_mailbox_cell(tmp_path, capsys):
    root = _case(tmp_path)
    assert _ual(root, "--filter", "UserIds: two users", "--user-filter") in (0, 1)
    e = _entries(root)[0]
    assert (e["filter_kind"], e["filter_kind_basis"]) == ("user", "stated_by_analyst")
    capsys.readouterr()
    assert main(["m365", "coverage", str(root), "--json"]) == 1
    doc = json.loads(capsys.readouterr().out)
    cells = [c for c in doc["cells"] if c["record_class"] == "mailbox.shared_and_delegate"]
    assert cells and {(c["code"], c["cause"], tuple(c["qualifiers"])) for c in cells} == {
        ("not_observable", "user_filter_excludes", ("stated_by_analyst",))}   # Q57
    assert all(c["principal_set"] == {"kind": "user_filter", "members": ["filter.e1"]} and "B11" in c["basis"]
               for c in cells)
    assert [x["filter_kind"] for x in doc["facts"]["entries"]] == ["user"]


def test_without_user_filter_a_filtered_file_has_no_shared_mailbox_cell(tmp_path, capsys):
    root = _case(tmp_path)
    assert _ual(root, "--filter", "UserIds: two users") in (0, 1)
    assert "filter_kind" not in _entries(root)[0]
    capsys.readouterr()
    assert main(["m365", "coverage", str(root), "--json"]) == 1
    doc = json.loads(capsys.readouterr().out)
    assert not [c for c in doc["cells"] if c["record_class"] == "mailbox.shared_and_delegate"]


@pytest.mark.parametrize("extra, source, message", [
    ((), "m365-ual", "applies only with a recorded filter"),
    (("--filter", "x"), "exo-message-trace", "--user-filter does not apply to --source exo-message-trace"),
    (("--filter", "x"), "sendgrid-activity-csv", "--user-filter does not apply to --source sendgrid-activity-csv"),
])
def test_user_filter_is_refused_without_a_filter_or_for_another_source(tmp_path, capsys, extra, source, message):
    root = _case(tmp_path)
    p = _file(root, "f.csv", ufx.csv_bytes(ufx.SUAL_HEADER, ufx.session(2)))
    capsys.readouterr()
    assert main(["intake", str(root), str(p), "--source", source, "--user-filter", *extra]) in (2, 3)
    assert message in capsys.readouterr().err
    assert _entries(root) == []


# ----- --shareable (Q50, Q54) ---------------------------------------------------------------------------------------

def test_shareable_writes_its_files_without_the_tenant_id_and_the_full_report_keeps_it(tmp_path, capsys):
    root = _case(tmp_path)
    assert _ual(root) in (0, 1)
    assert main(["m365", "declare", str(root), "--tenant-id", ufx.TENANT]) in (0, 1)
    capsys.readouterr()
    assert main(["m365", "report", str(root), "--shareable"]) == 1
    out = capsys.readouterr().out
    names = sorted(p.name for p in (root / "reports").glob("m365-*"))
    stamp = names[0].split("-", 1)[1].split(".")[0]
    assert names == [f"m365-{stamp}.json", f"m365-{stamp}.md", f"m365-shareable-{stamp}-coverage.csv",
                     f"m365-shareable-{stamp}-evidence.csv", f"m365-shareable-{stamp}-p0.csv",
                     f"m365-shareable-{stamp}.json", f"m365-shareable-{stamp}.md"]
    assert out.count("Shareable: ") == 5
    tenant = ufx.TENANT.lower()
    full = (root / "reports" / f"m365-{stamp}.json").read_text()
    assert json.loads(full)["case"]["tenant_id"] == tenant or tenant in full.lower()
    for n in names[2:]:
        t = (root / "reports" / n).read_text(encoding="utf-8")
        assert tenant not in t.lower(), n
        assert not pseudonyms.TOKEN.search(t), n
    sj = json.loads((root / "reports" / f"m365-shareable-{stamp}.json").read_text())
    assert sj["kind"] == "m365-report-shareable" and "tenant_id" not in sj["case"]
    assert "tenant_id" not in sj["case"]["declarations"]
    rows = list(csv.reader(io.StringIO((root / "reports" / f"m365-shareable-{stamp}-coverage.csv").read_text())))
    assert rows[0] == ["scope", "family", "path", "record_class", "principal_set", "from_day", "to_day", "days", "code",
                       "cause", "qualifiers", "basis"]
    assert sum(int(r[7]) for r in rows[1:]) == sj["coverage"]["cells"]
    p0 = list(csv.reader(io.StringIO((root / "reports" / f"m365-shareable-{stamp}-p0.csv").read_text())))
    assert [r[0] for r in p0[1:]] == [s["id"] for s in sj["p0"]]
    ev = list(csv.reader(io.StringIO((root / "reports" / f"m365-shareable-{stamp}-evidence.csv").read_text())))
    assert ev[0][0] == "evidence_id" and len(ev) == 2
    entry = _audit(root)[-1]
    assert entry["result"]["shareable"] is True
    assert sorted(Path(o["path"]).name for o in entry["outputs"]) == names
    assert main(["verify", str(root)]) == 0


def test_shareable_conflicts_keep_only_the_declarations_name(tmp_path, capsys):
    root = _case(tmp_path)
    assert _ual(root) in (0, 1)
    other = "11111111-2222-4333-8444-555555555555"
    assert main(["m365", "declare", str(root), "--tenant-id", other]) in (0, 1)
    assert main(["m365", "report", str(root), "--shareable"]) == 1
    sj = json.loads(next((root / "reports").glob("m365-shareable-*.json")).read_text())
    assert sj["case"]["conflicts"] and all(list(c) == ["declaration"] for c in sj["case"]["conflicts"])
    for p in (root / "reports").glob("m365-shareable-*"):
        assert other not in p.read_text() and ufx.TENANT.lower() not in p.read_text().lower()


def test_csv_cells_a_spreadsheet_would_read_as_formulas_are_neutralized():
    text = report._csv_text(["a", "b"], [["=HYPERLINK(\"x\")", 3], [None, True], [["x", "y"], "+1"]])
    rows = list(csv.reader(io.StringIO(text)))
    assert rows[1] == ["'=HYPERLINK(\"x\")", "3"] and rows[2] == ["", "yes"] and rows[3] == ["x; y", "'+1"]


# ----- the privacy test over every generator profile ----------------------------------------------------------------

@pytest.fixture(scope="module")
def bundles(tmp_path_factory) -> Path:
    out = tmp_path_factory.mktemp("gen") / "bundles"
    proc = subprocess.run([sys.executable, "-I", str(GENERATOR), str(out), "--profile", "all"], capture_output=True,
                          text=True, timeout=300)
    assert proc.returncode == 0, proc.stderr
    return out


@pytest.mark.parametrize("name", ["smb-late", "p1-mid", "e5-mixed"])
def test_no_identity_value_in_any_output_of_a_profile(bundles, tmp_path, capsys, name):
    """Every output file of m365 coverage (each --by and --json) and m365 report --shareable, full and shareable,
    and every line they print: no user principal name, local part with its domain, display name, mailbox name or
    organization name of the profile's world; the shareable files also no tenant ID and no pseudonym."""
    root = tmp_path / "case"
    assert main(["case", "init", str(root)]) == 0
    ev = root / "evidence" / "b"
    shutil.copytree(bundles / name, ev)
    truth = json.loads((bundles / name / "GROUND_TRUTH.json").read_text())
    for f in truth["files"]:
        a = list(f["intake"])
        if "--query-object" in a:
            a[a.index("--query-object") + 1] = str(ev / a[a.index("--query-object") + 1])
        assert main(["intake", str(root), str(ev / f["path"]), *a]) in (0, 1)
    if truth.get("declare"):
        assert main(["m365", "declare", str(root), *truth["declare"]]) == 0
    capsys.readouterr()
    texts = []
    for args in (["--json"], ["--by", "source"], ["--by", "user"], ["--by", "day"]):
        assert main(["m365", "coverage", str(root), *args]) == 1
        o = capsys.readouterr()
        texts += [o.out, o.err]
    assert main(["m365", "report", str(root), "--shareable"]) == 1
    o = capsys.readouterr()
    texts += [o.out, o.err]
    files = _outputs(root)
    assert len([f for f in files if f.name.startswith("m365-shareable-")]) == 5
    assert len([f for f in files if f.name.startswith("coverage-")]) == 4
    people = [x for u in truth["world"]["users"] for x in (u["upn"], u["upn"].split("@")[0])]
    people += [f"Synthetic User {n:02d}" for n in range(1, 8)] + ["Synthetic Shared Mailbox", "Synthetic Contoso"]
    tenant = truth["world"]["tenant_id"].lower()
    for t in texts + [f.read_text(encoding="utf-8") for f in files]:
        low = pseudonyms.TOKEN.sub("<pseudonym>", t).lower()   # Q56: a pseudonym is no local part
        assert not [x for x in people if x.lower() in low]
        assert not identity_gate.ADDRESS.search(t)
    for f in files:
        if f.name.startswith("m365-shareable-"):
            t = f.read_text(encoding="utf-8").lower()
            assert tenant not in t and not pseudonyms.TOKEN.search(t), f.name
    full = next(f for f in files if f.name.startswith("m365-2") and f.suffix == ".json")
    assert tenant in full.read_text().lower()   # Q54: the full report keeps the tenant ID
    assert main(["verify", str(root)]) == 0
