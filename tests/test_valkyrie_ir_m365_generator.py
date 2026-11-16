"""The synthetic tenant generator (examples/m365/make_synthetic_tenant.py, design section 10.1): it is deterministic
from its seed, each profile's files parse with the counts its GROUND_TRUTH.json states, and each defect injector
yields the result it states (capped, rejects, field states, not_evaluable, refusals, the unique view, identity links).
GROUND_TRUTH.json is written by the generator from its world model and each injector's statement, never from
valkyrie-ir's output, so these tests compare two independent accounts. The data is SYNTHETIC and schema-derived (the
generator's docstring names the pages); none of it is a capture.

The defects of 50,000 and 1,000,000 records are written only with --large; their caps are checked on the cap
functions with the counts GROUND_TRUTH.json would state, as tests/test_valkyrie_ir_m365_ual_caps.py checks the
1,000,000-row Purview cap, and the 50,000-row caps end to end there."""

import hashlib
import json
import subprocess
import sys
from pathlib import Path

import duckdb
import pytest

from valkyrie_ir import identity, pseudonyms
from valkyrie_ir.case import Case
from valkyrie_ir.cli import main
from valkyrie_ir.m365 import graph
from valkyrie_ir.m365.ual import caps

ROOT = Path(__file__).resolve().parent.parent
GENERATOR = ROOT / "examples" / "m365" / "make_synthetic_tenant.py"
# The digest of every file `--profile all --defects` writes with the default seed: the same on Python 3.10, 3.12 and
# 3.13, so a change of the generator's output is a change of this value. M5 run 1 (Q36) changed it from
# b8380880c8ccec3c012afc80a358d5f2656352de3c6f2af652950bb276ca7260 (112 files, M4 run 2): smb-late renders its
# snapshots taken after remediation, e5-mixed gains a Get-OrganizationConfig snapshot, p1-mid's not_rendered line no
# longer says e5-mixed is not built, three defects are added, and the GROUND_TRUTH.json and provenance.json of the
# three profiles change with them (cf208f67127ce35d3133b133afbe9c68190a4c60d5eca8579de11e1b18edd12e). M5 run 1's
# second change adds the expected coverage cells to the GROUND_TRUTH.json of smb-late, p1-mid and e5-mixed (with
# p1-mid's declare options) and restates three rows of DEFERRED.json; no evidence file changes
# (4c2f0745d6d5a90812f2997312b053764136fad15e13bad1300b804a9065cdc3). M5 run 3 (Q39) states smb-late's Purview CSV as a
# user filter (--user-filter in its intake options), adds the B11 cell of its principal set to its GROUND_TRUTH.json
# coverage and restates the shared-mailbox row of DEFERRED.json; no evidence file changes
# (b8a2f14476c0ed242e8da292a0d86b74e0a668be4cd8c2d1a61b76a4e54c63f7). M5 run 4 adds the per-user (owner) cells of
# smb-late and e5-mixed (Q43, Q56) and the cause user_filter_excludes of the B11 cell (Q57) to their GROUND_TRUTH.json
# coverage and restates the shared-mailbox row of DEFERRED.json; no evidence file changes.
TREE_SHA256 = "68668849749e4e2b6577a93f5a00d3e2165020bf919e3f9951617d15bfb3d78b"
TREE_FILES = 129
# The digest of the 51 evidence files (every file but GROUND_TRUTH.json, provenance.json and DEFERRED.json) the
# generator wrote at M4 run 2: M5 run 1 adds files and changes ground truths, provenance lines and DEFERRED.json, and
# changes none of them.
EARLIER_EVIDENCE_SHA256 = "5f5e98f83818c456a8fd50ee6ecb0cae22b76d8563ffcc08cfc6146ae869fc99"
M5_FILES = ("smb-late/snapshot/", "e5-mixed/snapshot/organization-config.json",
            "defects/audit-config-false-exchange-online/", "defects/audit-config-false-security-compliance/",
            "defects/organization-config-audit-disabled/")


def _run(out: Path, *args) -> subprocess.CompletedProcess:
    return subprocess.run([sys.executable, "-I", str(GENERATOR), str(out), *args], capture_output=True, text=True,
                          timeout=300)


def _load_generator():
    import importlib.util
    spec = importlib.util.spec_from_file_location("make_synthetic_tenant", GENERATOR)
    mod = importlib.util.module_from_spec(spec)
    sys.modules["make_synthetic_tenant"] = mod
    spec.loader.exec_module(mod)
    return mod


@pytest.fixture(scope="module")
def generated(tmp_path_factory) -> Path:
    out = tmp_path_factory.mktemp("gen") / "bundles"
    proc = _run(out, "--profile", "all", "--defects")
    assert proc.returncode == 0, proc.stderr
    assert "Wrote bundle smb-late" in proc.stdout and "(synthetic, schema-derived)" in proc.stdout
    return out


def _digest(root: Path) -> dict:
    return {str(p.relative_to(root)): hashlib.sha256(p.read_bytes()).hexdigest()
            for p in sorted(root.rglob("*")) if p.is_file()}


def test_the_generator_is_deterministic_and_never_overwrites(generated, tmp_path):
    tree = _digest(generated)
    assert len(tree) == TREE_FILES
    assert hashlib.sha256(json.dumps(tree, sort_keys=True).encode()).hexdigest() == TREE_SHA256
    again = tmp_path / "again"
    assert _run(again, "--profile", "all", "--defects").returncode == 0
    assert _digest(again) == _digest(generated)
    proc = _run(again)
    assert proc.returncode == 2 and "nothing was written" in proc.stderr
    other = tmp_path / "other"
    assert _run(other, "--seed", "7").returncode == 0
    a = json.loads((other / "smb-late" / "GROUND_TRUTH.json").read_text())
    b = json.loads((generated / "smb-late" / "GROUND_TRUTH.json").read_text())
    assert a["world"]["tenant_id"] != b["world"]["tenant_id"] and a["seed"] == 7


def test_the_evidence_files_of_earlier_runs_are_unchanged(generated):
    """M5 run 1 adds snapshot files and defects and restates ground truths; every evidence file the generator wrote
    before keeps its bytes."""
    tree = _digest(generated)
    earlier = {k: v for k, v in tree.items()
               if not k.endswith(("GROUND_TRUTH.json", "provenance.json", "DEFERRED.json"))
               and not k.startswith(M5_FILES)}
    assert len(earlier) == 51
    assert hashlib.sha256(json.dumps(earlier, sort_keys=True).encode()).hexdigest() == EARLIER_EVIDENCE_SHA256


def test_every_file_has_a_provenance_line_that_says_it_is_not_a_capture(generated):
    bundles = [p.parent for p in generated.rglob("GROUND_TRUTH.json")]
    assert len(bundles) == 3 + sum(1 for _ in (generated / "defects").iterdir() if _.is_dir())
    for b in bundles:
        prov = [json.loads(x) for x in (b / "provenance.json").read_text().splitlines()]
        files = {str(p.relative_to(b)) for p in b.rglob("*") if p.is_file()} - {"provenance.json", "GROUND_TRUTH.json"}
        assert {x["file"] for x in prov} == files
        assert all(x["provenance"].startswith("synthetic, schema-derived from https://") and
                   x["provenance"].endswith("not a capture") for x in prov)


def test_the_world_of_smb_late(generated):
    t = json.loads((generated / "smb-late" / "GROUND_TRUTH.json").read_text())
    w = t["world"]
    assert w["entra_edition"] == "entra_free" and w["audit_plan"] == "audit_standard"
    assert w["history_start_utc"] < w["auditing_on_utc"] < w["incident_start_utc"] < w["remediated_utc"] \
        < w["collected_utc"]
    assert {u["mailbox"] for u in w["users"]} == {"user", "shared"}
    assert [d["federated"] for d in w["domains"]] == [False, True]
    assert {u["license"] for u in w["users"] if u["mailbox"] == "user"} == {"business_standard"}
    assert {x["shape"] for x in t["not_rendered"]} == {"signin.portal_csv"}   # its snapshots are rendered (Q36)
    assert all(u["upn"].endswith(".example") for u in w["users"])


# ----- the bundles read as GROUND_TRUTH.json states ----------------------------------------------------------------

def _entries(root):
    return json.loads((root / "case.json").read_text(encoding="utf-8"))["evidence"]


def _args(bundle: Path, intake: list) -> list:
    out = list(intake)
    if "--query-object" in out:
        i = out.index("--query-object") + 1
        out[i] = str(bundle / out[i])
    return out


def _check_entry(e: dict, want: dict, con, label: str) -> None:
    for k in ("shape", "records_parsed", "records_rejected", "records_audit_data_not_read", "cap_state",
              "observed_first_utc", "observed_last_utc", "tenant_ids", "header_repeats", "prefer_unknown_enums",
              "snapshot_kind", "completeness", "security_record_types", "powershell_session"):
        if k in want and want[k] is not None:
            assert e.get(k) == want[k], (label, k, e.get(k), want[k])
    if "cap_basis_contains" in want:
        assert want["cap_basis_contains"] in "; ".join(e["cap_basis"]), (label, e["cap_basis"])
    if "qualifiers_include" in want:
        assert set(want["qualifiers_include"]) <= set(e["qualifiers"]), (label, e["qualifiers"])
    for f, states in (want.get("field_states") or {}).items():
        assert e["field_states"].get(f) == states, (label, f, e["field_states"].get(f))
    if "cross_tenant_records" in want:
        assert e["cross_tenant"]["records"] == want["cross_tenant_records"]
    if want.get("command_line_masked"):   # the command line held an address: the entry keeps it masked
        assert "<email>" in e["command_line"] and "@" not in e["command_line"], (label, e["command_line"])
    if "smtp_recipient_observations" in want:
        got = con.execute("SELECT count(*) FROM m365_identity_obs WHERE evidence_id = ? AND key_type = "
                          "'smtp_address' AND role = 'recipient'", [e["evidence_id"]]).fetchone()[0]
        assert got == want["smtp_recipient_observations"], (label, got)
    if "ts_basis" in want:
        got = con.execute("SELECT DISTINCT ts_basis FROM m365_ual WHERE evidence_id = ?", [e["evidence_id"]]).fetchall()
        assert got == [(want["ts_basis"],)]


def _bundles(generated):
    return sorted(p.parent for p in generated.rglob("GROUND_TRUTH.json"))


def _ids(generated):
    return [str(p.relative_to(generated)) for p in _bundles(generated)]


BUNDLES = ["e5-mixed", "p1-mid", "smb-late"] + [f"defects/{n}" for n in (
    "audit-config-false", "audit-config-false-exchange-online", "audit-config-false-security-compliance",
    "auditlogquery-limit-exceeded", "auditlogquery-no-query-object", "graph-next-link",
    "graph-several-bodies", "identity-variants", "joined-exports", "license-snapshot-next-link",
    "license-snapshot-no-defender", "mailbox-filtered", "md-dates", "organization-config-audit-disabled", "missing-field", "no-prefer-header",
    "overlapping-slices", "rejected-rows", "same-file-twice", "second-tenant", "split-in-two",
    "sual-mixed-session-commands", "sual-more-records-available", "sual-result-count-above-rows", "sual-result-size",
    "trace-joined-reports", "type28-absent-no-license-snapshot", "unparseable-audit-data",
    "user-licenses-without-select", "v1-list-read-for-session-id")]


def test_the_bundles_listed_here_are_the_ones_written(generated):
    assert _ids(generated) == sorted(BUNDLES)


@pytest.mark.parametrize("name", BUNDLES)
def test_each_bundle_reads_as_its_ground_truth_states(generated, tmp_path, capsys, name):
    bundle = generated / name
    truth = json.loads((bundle / "GROUND_TRUTH.json").read_text())
    root = tmp_path / "case"
    assert main(["case", "init", str(root)]) == 0
    ev = root / "evidence" / "bundle"
    ev.mkdir()
    for p in sorted(bundle.rglob("*")):
        if p.is_file():
            q = ev / p.relative_to(bundle)
            q.parent.mkdir(parents=True, exist_ok=True)
            q.write_bytes(p.read_bytes())
            q.chmod(0o444)
    capsys.readouterr()
    for f in truth["files"]:
        want = f["expect"]
        n_before = len(_entries(root))
        rc = main(["intake", str(root), str(ev / f["path"]), *_args(ev, f["intake"])])
        io = capsys.readouterr()
        if "refused" in want:
            assert rc == 3 and want["refused"] in io.err and len(_entries(root)) == n_before, f["label"]
            continue
        if "skipped" in want:
            assert rc in (0, 1) and want["skipped"] in io.err and len(_entries(root)) == n_before, f["label"]
            continue
        assert rc in (0, 1), (f["label"], io.err)
        e = _entries(root)[-1]
        con = duckdb.connect(str(Case.open(root).db_path), read_only=True)
        try:
            _check_entry(e, want, con, f["label"])
        finally:
            con.close()
        if "identity" in want:
            _check_identity(root, want["identity"], e)
    case = truth.get("case") or {}
    con = duckdb.connect(str(Case.open(root).db_path), read_only=True)
    try:
        if "m365_ual_rows" in case:
            assert con.execute("SELECT count(*) FROM m365_ual").fetchone()[0] == case["m365_ual_rows"]
        if "m365_ual_unique_rows" in case:
            assert con.execute("SELECT count(*) FROM m365_ual_unique").fetchone()[0] == case["m365_ual_unique_rows"]
        if "m365_trace_rows" in case:
            assert con.execute("SELECT count(*) FROM m365_trace").fetchone()[0] == case["m365_trace_rows"]
    finally:
        con.close()
    if case.get("tenant_id"):
        assert json.loads((root / "case.json").read_text())["evidence"][0]["tenant_id"] == case["tenant_id"]
    if "licenses" in case:
        _check_licenses(root, case["licenses"])
    if "coverage" in truth:
        _check_coverage(root, truth, capsys)
    assert main(["verify", str(root)]) == 0


def _expand(runs, key=None) -> dict:
    """The runs of days as cells; an owner set of GROUND_TRUTH.json names its user, whose pseudonym under the case's
    key (valkyrie_ir.pseudonyms) is the member the output holds."""
    from datetime import date, timedelta
    out = {}
    for r in runs:
        d, last = date.fromisoformat(r["from_day"]), date.fromisoformat(r["to_day"])
        while d <= last:
            ps = r["principal_set"]
            members = (pseudonyms.token(key, "user", ps["user"]),) if ps["kind"] == "owner" else tuple(ps["members"])
            out[(r["family"], r["path"], r["record_class"], ps["kind"], members, d.isoformat())] = \
                (r["code"], r["cause"], tuple(r["qualifiers"]))
            d += timedelta(days=1)
    return out


def _check_coverage(root, truth: dict, capsys) -> None:
    """m365 coverage over the bundle gives exactly the cells GROUND_TRUTH.json states (the M5 exit criterion's first
    part): the same window, the same scopes and days, and per cell the same code, cause and qualifiers. Its output and
    result file hold no user principal name, display name or mailbox name of the world."""
    if truth.get("declare"):
        assert main(["m365", "declare", str(root), *truth["declare"]]) == 0
    capsys.readouterr()
    assert main(["m365", "coverage", str(root), "--json"]) == 1
    io = capsys.readouterr()
    doc = json.loads(io.out)
    want = truth["coverage"]
    assert doc["window"] == want["window"]
    got = {(c["family"], c["path"], c["record_class"], c["principal_set"]["kind"], tuple(c["principal_set"]["members"]),
            c["day"]): (c["code"], c["cause"], tuple(c["qualifiers"])) for c in doc["cells"]}
    expected = _expand(want["cells"], pseudonyms.load(Case.open(root)))
    assert set(got) == set(expected)
    assert {k: v for k, v in got.items() if expected[k] != v} == {}
    texts = [io.out, io.err] + [p.read_text(encoding="utf-8") for p in
                                (root / "analysis" / "valkyrie" / "results").glob("coverage-*.json")]
    for by in ("source", "user", "day"):
        assert main(["m365", "coverage", str(root), "--by", by]) == 1
        o = capsys.readouterr()
        texts += [o.out, o.err]
    people = [x for u in truth["world"]["users"] for x in (u["upn"], u["upn"].split("@")[0])]
    people += [f"Synthetic User {n:02d}" for n in range(1, 8)] + ["Synthetic Shared Mailbox", "Synthetic Contoso"]
    texts = [pseudonyms.TOKEN.sub("<pseudonym>", t) for t in texts]   # Q56: a pseudonym is no local part
    for t in texts:
        assert "@" not in t and not [x for x in people if x.lower() in t.lower()], [x for x in people if x in t]


def _check_licenses(root, want: dict) -> None:
    """What the case's snapshots and security records state, against what GROUND_TRUTH.json says they must
    (valkyrie_ir.m365.licenses; the Q19 rule for record type 28)."""
    from valkyrie_ir import coverage
    from valkyrie_ir.m365 import licenses
    c = Case.open(root)
    con = duckdb.connect(str(c.db_path), read_only=True)
    try:
        st = licenses.state(c, con)
        present = licenses.present_types(con)
    finally:
        con.close()
    dfo = licenses.defender(st)
    if "defender" in want:
        assert {k: dfo[k] for k in ("plan1", "plan2")} == want["defender"]
    if "absence" in want:
        got = {str(rt): licenses.absence(rt, dfo, rt in present)["answer"] for rt in map(int, want["absence"])}
        assert got == want["absence"]
    for upn, cls in (want.get("user_retention") or {}).items():
        assert licenses.user_retention(st, upn=upn)["class"] == cls, upn
    if "auditing_at_collection" in want:
        assert licenses.auditing_at_collection(st)["state"] == want["auditing_at_collection"]
    if "mailbox_auditing_at_collection" in want:
        assert licenses.mailbox_auditing_at_collection(st)["state"] == want["mailbox_auditing_at_collection"]
    if "federated_domains" in want:
        assert licenses.federated_domains(st)["domains"] == want["federated_domains"]
    if "coverage_cell_rt28" in want:   # an uncapped UAL file over the window, with the license findings
        e = next(x for x in json.loads((root / "case.json").read_text())["evidence"] if x.get("source_type")
                 == "m365-ual")
        t0, t1 = e["observed_first_utc"], e["observed_last_utc"]
        win = coverage.Window(t0, t1, "earliest_requested_start", "latest_collected_utc")
        scope = coverage.Scope("ual", e["collector"], "security.rt28")
        rule = coverage.Rule("t", files=(coverage.FileSpan(scope, t0, t1, e["evidence_id"]),),
                             findings=tuple(licenses.coverage_findings(win, dfo, present, path=e["collector"])),
                             scopes=(scope,))
        cells = [x for x in coverage.combine([rule], win) if x["record_class"] == "security.rt28"]
        assert {x["code"] for x in cells} == {want["coverage_cell_rt28"]}
        answer = coverage.query_answer(cells[0], 0)
        assert answer["answer"] != "logged_none_found" or want["coverage_cell_rt28"] == "covered"


def _check_identity(root, want: dict, e: dict) -> None:
    con = duckdb.connect(str(Case.open(root).db_path), read_only=True)
    try:
        res = identity.resolve(con)
        per_record = con.execute("SELECT record_id, count(DISTINCT subject) FROM m365_identity_obs WHERE role = 'actor' "
                                 "AND subject LIKE 'actor[%' GROUP BY record_id").fetchall()
    finally:
        con.close()
    s = res.summary()
    assert set(want["heuristic_links_include"]) <= set(s["heuristic_links"]), s
    assert all(s["labeled"][lb] >= 1 for lb in want["labeled_include"]), s
    a, b = want["separate_upns"]
    ca, cb = res.cluster_of("upn", a), res.cluster_of("upn", b)
    assert ca is not None and cb is not None and ca.cluster_id != cb.cluster_id   # a heuristic link, not a merge
    assert max(n for _, n in per_record) == want["actor_subjects_of_one_record"]


# ----- the defects written only with --large ------------------------------------------------------------------------

def test_the_large_defects_are_capped_by_their_counts():
    gen = _load_generator()
    large = {d.name for d in gen.DEFECTS if d.large}
    assert large == {"purview-cap-standard", "purview-cap-premium", "sual-return-large-set",
                     "auditlogquery-one-million", "trace-enhanced-cap"}
    from valkyrie_ir.m365.trace import caps as trace_caps
    got = trace_caps.decide([100000], 1000)   # the rows trace-enhanced-cap writes (tests/test_valkyrie_ir_m365_trace.py
    assert got["cap_state"] == "capped"       # reads a file of that many rows end to end)
    P = caps.Part
    for rows in (50000, 1000000):
        assert caps.decide("ual.purview_csv", [P(rows=rows)])["cap_state"] == "capped"
    sess = P(rows=50000, result_index=list(range(1, 50001)), result_count=[50000] * 50000, has_result_columns=True)
    got = caps.decide("ual.sual_csv", [sess])
    assert got["cap_state"] == "capped" and "sual.return-large-set" in got["cap_basis"][0]
    page = graph.Page(1, 1, [], context="x")
    got = caps.decide_query([page], 1000000, request=None, part_of=None, query=None, query_ids=["q"])
    assert got["cap_state"] == "capped" and "auditlogquery.records-per-query" in got["cap_basis"][0]


def test_a_large_defect_is_written_on_request_with_its_row_count(tmp_path):
    """The renderer of the large Search-UnifiedAuditLog defect writes exactly the rows its GROUND_TRUTH.json states."""
    out = tmp_path / "large"
    proc = _run(out, "--no-profile", "--defect", "sual-return-large-set")
    assert proc.returncode == 0, proc.stderr
    t = json.loads((out / "defects" / "sual-return-large-set" / "GROUND_TRUTH.json").read_text())
    (f,) = t["files"]
    assert f["expect"]["records_parsed"] == 50000 and f["expect"]["cap_state"] == "capped"
    with open(out / "defects" / "sual-return-large-set" / f["path"], encoding="utf-8", newline="") as fh:
        import csv
        rows = list(csv.reader(fh))
    assert len(rows) == 50001 and rows[-1][-2:] == ["50000", "50000"]


def test_the_deferred_rows_of_the_defect_table_are_listed_with_their_reason(generated):
    d = json.loads((generated / "defects" / "DEFERRED.json").read_text())
    rows = " ".join(r["row"] for r in d["rows"])
    for words in ("MES window", "Entra portal file", "Message trace", "shared mailbox", "past retention",
                  "before auditing was on"):
        assert words in rows
    assert set(d["large_not_written"]) == {"purview-cap-standard", "purview-cap-premium", "sual-return-large-set",
                                           "auditlogquery-one-million", "trace-enhanced-cap"}
