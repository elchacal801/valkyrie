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
    monkeypatch.setattr(pseudonyms, "token", lambda key, cls, value: f"{cls}-00000000beef")
    capsys.readouterr()
    assert main(["m365", "coverage", str(root)]) == 3
    err = capsys.readouterr().err
    assert "collision" in err and "user-00000000beef" in err and "@" not in err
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


# ----- Q62: the name set read with SQL DISTINCT ---------------------------------------------------------------------

def _names_before(con) -> dict:
    """The name set as M5 run 3 read it, row by row in Python (valkyrie_ir.m365.identity_gate at 8e9f12f), kept here
    to show that the DISTINCT reading drops no name."""
    from valkyrie_ir import store
    take = identity_gate._take
    out: dict = {}
    have = store.existing_tables(con)
    if "m365_identity_obs" in have:
        for v, _kt in con.execute("SELECT DISTINCT key_raw, key_type FROM m365_identity_obs WHERE key_type IN "
                                  "('upn', 'smtp_address', 'display_name')").fetchall():
            take(out, "user", v)
    if "m365_signin" in have:
        for upn, dn, raw in con.execute("SELECT upn_raw, user_display_name, raw FROM m365_signin").fetchall():
            take(out, "user", upn)
            take(out, "user", dn)
            try:
                d = (json.loads(raw) or {}).get("deviceDetail") if raw else None
            except ValueError:
                d = None
            if isinstance(d, dict):
                take(out, "device", d.get("displayName"))
    if "m365_dir_audit" in have:
        for ib, tr in con.execute("SELECT initiated_by, target_resources FROM m365_dir_audit").fetchall():
            for blob in (ib, tr):
                try:
                    v = json.loads(blob) if blob else None
                except ValueError:
                    continue
                for o in identity_gate._walk_users(v):
                    take(out, "user", o.get("userPrincipalName"))
                    take(out, "user", o.get("displayName"))
    if "m365_snap_object" in have:
        for attrs, raw in con.execute("SELECT attrs, raw FROM m365_snap_object").fetchall():
            for blob in (attrs, raw):
                try:
                    o = json.loads(blob) if blob else None
                except ValueError:
                    continue
                if isinstance(o, dict):
                    for k in identity_gate.SNAPSHOT_KEYS:
                        take(out, "user", o.get(k))
    if "m365_ual" in have:
        for (ad,) in con.execute("SELECT audit_data FROM m365_ual WHERE audit_data IS NOT NULL AND "
                                 "CAST(audit_data AS VARCHAR) LIKE '%DeviceProperties%'").fetchall():
            try:
                props = (json.loads(ad) or {}).get("DeviceProperties")
            except (ValueError, AttributeError):
                continue
            for p in props if isinstance(props, list) else ():
                if isinstance(p, dict) and p.get("Name") in identity_gate.DEVICE_PROPERTY_NAMES:
                    take(out, "device", p.get("Value"))
    return out


def _both(root):
    con = duckdb.connect(str(Case.open(root).db_path), read_only=True)
    try:
        return identity_gate.names(con), _names_before(con)
    finally:
        con.close()


@pytest.mark.parametrize("name", ["smb-late", "p1-mid", "e5-mixed"])
def test_the_distinct_name_set_is_the_row_by_row_one_over_each_profile(bundles, tmp_path, name):
    root, _ = _profile(bundles, tmp_path, name)
    new, old = _both(root)
    assert old and dict(new) == old
    assert set(new.fields) == set(new) and all(new.fields.values())


def test_the_distinct_name_set_is_the_row_by_row_one_over_the_captures_and_fixtures(tmp_path):
    from tests import m365_entra_fixtures as efx
    from tests import m365_snapshot_fixtures as sfx
    root = tmp_path / "case"
    assert main(["case", "init", str(root)]) == 0

    def put(name, data):
        p = root / "evidence" / name
        p.write_bytes(data)
        p.chmod(0o444)
        return str(p)
    cap = ROOT / "tests" / "fixtures" / "m365" / "captures" / "invictus" / "auditrecords-excerpt.csv"
    assert main(["intake", str(root), put("invictus.csv", cap.read_bytes()), "--source", "m365-ual"]) == 1
    recs = [efx.signin_v1(n, deviceDetail={"deviceId": efx.guid(3, n), "displayName": f"LAPTOP-{n:04d}",
                                           "operatingSystem": "Windows", "browser": "Edge", "isCompliant": None,
                                           "isManaged": None, "trustType": None}) for n in (1, 2, 2)]
    assert main(["intake", str(root), put("signins.json", efx.body_bytes(efx.body(recs))), "--source",
                 "entra-signins", "--collected-utc", "2026-10-06T09:00:00Z", "--request", efx.request()]) in (0, 1)
    rows = [dict(sfx.mailbox(n + 1), Name=f"Mailbox Name {n}") for n in range(3)]
    assert main(["intake", str(root), put("mailboxes.csv", sfx.csv_bytes(rows)), "--source", "m365-snapshot",
                 "--collected-utc", "2026-10-06T09:00:00Z", "--command", sfx.MAILBOX_ALL]) in (0, 1)
    new, old = _both(root)
    assert old and dict(new) == old
    assert {v for v, c in new.items() if c == "device"} >= {"LAPTOP-0001", "LAPTOP-0002"}
    assert new.fields["LAPTOP-0001"] == "m365_signin.raw deviceDetail.displayName"
    assert new.fields["Mailbox Name 0"].startswith("m365_snap_object.")


# ----- Q61: a refusal names the field, never the value --------------------------------------------------------------

def test_a_refusal_names_where_the_hit_is_and_the_field_it_came_from_never_the_value():
    ns = identity_gate.NameSet()
    identity_gate._take(ns, "user", "Quinlan Example", "m365_snap_object.raw Name")
    identity_gate._take(ns, "user", "quinlan@contoso.example", "m365_signin.upn_raw")
    g = identity_gate.Gate(b"\1" * 32, ns)
    with pytest.raises(identity_gate.GateRefusal) as e:
        g.check({"cells": [{"scope": "ok"}, {"scope": "x Quinlan Example y"}]}, "the shareable thing")
    msg = str(e.value)
    assert "at cells[1].scope" in msg and "from m365_snap_object.raw Name" in msg and "user" in msg
    assert "Quinlan" not in msg and "quinlan" not in msg
    with pytest.raises(identity_gate.GateRefusal) as e:
        g.mask({"facts": {"inputs": ["a", "see quinlan@contoso.example"]}}, "the m365 report")
    msg = str(e.value)
    assert "an address at facts.inputs[1]" in msg and "from m365_signin.upn_raw" in msg and "quinlan" not in msg
    with pytest.raises(identity_gate.GateRefusal) as e:
        g.mask_text("line one\nline two holds other@elsewhere.example", "the coverage output")
    msg = str(e.value)
    assert "at line 2" in msg and "not in the case's name set" in msg and "other" not in msg
    with pytest.raises(identity_gate.GateRefusal) as e:   # a key from the case reads <key>, never its text
        g.check({"Quinlan Example": 1}, "the thing")
    assert "<key> (key)" in str(e.value) and "Quinlan" not in str(e.value)


# ----- Q63: evidence annotate --user-filter -------------------------------------------------------------------------

COLLECTED = "2026-10-06T09:00:00Z"


def _small_case(tmp_path, *extra):
    from tests import m365_ual_fixtures as ufx
    root = tmp_path / "small"
    assert main(["case", "init", str(root)]) == 0
    p = root / "evidence" / "ual.csv"
    p.write_bytes(ufx.csv_bytes(ufx.SUAL_HEADER, ufx.session(3)))
    p.chmod(0o444)
    assert main(["intake", str(root), str(p), "--source", "m365-ual", "--requested-start", "2026-09-25T00:00:00Z",
                 "--requested-end", COLLECTED, "--collected-utc", COLLECTED, *extra]) in (0, 1)
    return root


def _entry(root, eid=1):
    return next(e for e in json.loads((root / "case.json").read_text())["evidence"] if e["evidence_id"] == eid)


def _shared_cells(root, capsys):
    capsys.readouterr()
    assert main(["m365", "coverage", str(root), "--json"]) == 1
    return [c for c in json.loads(capsys.readouterr().out)["cells"]
            if c["record_class"] == coverage_rules.SHARED_CLASS]


def test_annotate_user_filter_records_the_statement_and_coverage_gives_the_b11_cell(tmp_path, capsys):
    root = _small_case(tmp_path, "--filter", "UserIds: two users")
    assert _shared_cells(root, capsys) == []
    assert main(["evidence", "annotate", str(root), "1", "--user-filter"]) == 0
    e = _entry(root)
    assert (e["filter_kind"], e["filter_kind_basis"]) == ("user", "stated_by_analyst")
    assert e["annotations"][-1]["changes"]["filter_kind"] == {"old": None, "new": "user"}
    cells = _shared_cells(root, capsys)
    assert cells and {(c["code"], c["cause"], tuple(c["qualifiers"])) for c in cells} == {
        ("not_observable", "user_filter_excludes", ("stated_by_analyst",))}
    assert main(["evidence", "annotate", str(root), "1", "--user-filter"]) == 0
    assert "Nothing to change." in capsys.readouterr().out
    assert main(["verify", str(root)]) == 0


def test_annotate_user_filter_with_a_filter_given_now(tmp_path, capsys):
    root = _small_case(tmp_path)
    assert main(["evidence", "annotate", str(root), "1", "--user-filter", "--filter", "UserIds: one user"]) == 0
    e = _entry(root)
    assert (e["filter"], e["filter_kind"]) == ("UserIds: one user", "user")
    assert _shared_cells(root, capsys)


def test_annotate_user_filter_refuses_an_entry_without_a_filter_and_other_source_types(tmp_path, capsys):
    from tests import m365_entra_fixtures as efx
    root = _small_case(tmp_path)
    capsys.readouterr()
    assert main(["evidence", "annotate", str(root), "1", "--user-filter"]) == 3
    assert "applies only with a recorded filter" in capsys.readouterr().err
    p = root / "evidence" / "signins.json"
    p.write_bytes(efx.body_bytes(efx.body([efx.signin_v1(1)])))
    p.chmod(0o444)
    assert main(["intake", str(root), str(p), "--source", "entra-signins", "--collected-utc", COLLECTED,
                 "--request", efx.request()]) in (0, 1)
    before = (root / "case.json").read_bytes()
    capsys.readouterr()
    assert main(["evidence", "annotate", str(root), "2", "--user-filter"]) == 3
    assert "applies to parsed --source m365-ual evidence" in capsys.readouterr().err
    assert (root / "case.json").read_bytes() == before


# ----- owner sets: collector_unknown, a class not established, a user without a UPN -----------------------------

def test_a_recognized_file_gives_collector_unknown_to_owner_scopes_too():
    from datetime import datetime, timezone
    from valkyrie_ir.coverage import PrincipalSet, Scope, Window
    w = Window(datetime(2026, 10, 1, tzinfo=timezone.utc), datetime(2026, 10, 3, tzinfo=timezone.utc),
               "incident_start_declared", "remediated_utc_declared")
    owner = Scope("ual", "search-unifiedauditlog", "all", PrincipalSet("owner", ("user-00000000abcd",)))
    filt = Scope("ual", "search-unifiedauditlog", "all", PrincipalSet("user_filter", ("filter.e1",)))
    e = {"evidence_id": 9, "source_type": "m365-ual", "requested_start": "2026-10-01T00:00:00Z",
         "requested_end": "2026-10-03T00:00:00Z"}
    got = coverage_rules.recognized_findings(e, [owner, filt], [], w)
    assert [(f.scope.principal_set.kind, sorted(f.qualifiers)) for f in got] == [("owner", ["collector_unknown"])]


def test_an_owner_set_whose_class_is_not_established_takes_both_bounds(bundles, tmp_path, capsys, monkeypatch):
    root, _ = _profile(bundles, tmp_path, "e5-mixed")
    assert main(["m365", "coverage", str(root)]) == 1   # the key
    real = coverage_rules._user_classes
    monkeypatch.setattr(coverage_rules, "_user_classes",
                        lambda st: {k: "not_established" for k in real(st)})
    seen = {}
    real_ret = coverage_rules.retention_findings

    def spy(scope, candidates, collected, window):
        seen[scope.key()] = [r.basis for r in candidates]
        return real_ret(scope, candidates, collected, window)
    monkeypatch.setattr(coverage_rules, "retention_findings", spy)
    case = Case.open(root)
    con = duckdb.connect(str(case.db_path), read_only=True)
    try:
        got = coverage_rules.assess(case, con, coverage.case_window(case.data))
    finally:
        con.close()
    owners = [s for s in got["rules"][0].scopes if s.principal_set.kind == "owner"]
    assert owners and all(len(seen[s.key()]) == 2 for s in owners)
    assert {p["retention_class"] for p in got["facts"]["principals"]} == {"not_established"}


def test_a_user_without_a_upn_is_named_by_its_object_id():
    from valkyrie_ir.m365 import snapshot
    st = {snapshot.USERS: {"objects": {"abc": {"userPrincipalName": None}, "def": {"userPrincipalName": "a@b.example"}}}}
    key = b"\3" * 32
    got = {k: (tok, ident) for k, tok, ident in coverage_rules.owner_tokens(key, st, {"abc": "x", "def": "y"})}
    assert got["abc"] == (pseudonyms.token(key, "user", "object:abc"), "object:abc")
    assert coverage_rules._domain_of("object:abc", set()) == {"domain_type": "unknown", "domain": None}
    assert coverage_rules._domain_of("a@b.example", {"b.example"}) == {"domain_type": "tenant", "domain": "b.example"}
    assert coverage_rules._domain_of("a@mail.other.example", {"b.example"})["domain_type"] == "external"
