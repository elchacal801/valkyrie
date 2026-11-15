"""The dated knowledge files of knowledge/m365/ and their loader (valkyrie_ir.knowledge.dated).

Fixtures: the files checked here are the package's own knowledge files, each entry with the source page it was read
from (Microsoft Learn pages and the other pages listed in each file, read on the file's checked date); the broken
files are SYNTHETIC, written in this file.
"""

import json
import re
from datetime import date, datetime, timezone
from pathlib import Path

import pytest

from valkyrie_ir import coverage as cv
from valkyrie_ir import timemodel as tm
from valkyrie_ir.knowledge import dated

ROOT = Path(__file__).resolve().parents[1]
NAMES = ("collectors", "retention", "evolvable_enums", "placeholders", "shapes", "first_party_apps", "licenses",
         "security_record_types")


def test_every_file_loads_with_its_checks():
    assert tuple(dated.FILE_CHECKS) == NAMES
    files = {p.stem for p in dated.M365_DIR.glob("*.json")}
    assert files == set(NAMES) | {"boundaries"}
    for name in NAMES:
        kf = dated.m365(name)
        assert kf.name == name and dated.is_day(kf.as_of)
        for s in kf.sources:
            assert s.url.startswith("https://") and s.checked <= kf.as_of
    assert tm.boundaries()                               # the boundaries file, on the same loader
    with pytest.raises(KeyError):
        dated.m365("boundaries")


def test_the_files_are_packaged():
    text = (ROOT / "pyproject.toml").read_text(encoding="utf-8")
    line = re.search(r'^"valkyrie_ir.knowledge" = \[(.*)\]$', text, re.M)
    assert line and '"m365/*.json"' in line.group(1)


def test_a_page_has_one_date_across_the_files():
    seen: dict[str, tuple] = {}
    for p in sorted(dated.M365_DIR.glob("*.json")):
        for s in json.loads(p.read_text(encoding="utf-8"))["sources"]:
            got = (s["checked"], s["page_updated"])
            assert seen.setdefault(s["url"], got) == got, s["url"]


def _cap(entry_id):
    e = dated.m365("collectors").entry(entry_id)
    return e["value"], e["bound"]


def test_the_caps_of_section_4_2():
    at_most = {"purview-portal.export-cap-standard": 50_000, "purview-portal.export-cap-premium": 1_000_000,
               "sual.result-size": 5_000, "sual.return-large-set": 50_000, "sual.mixed-session-commands": 10_000,
               "mes.get-ual-window": 5_000, "entra-portal.signin-cap": 100_000, "entra-portal.audit-cap": 250_000,
               "trace-v2.result-cap": 5_000, "eac.summary-cap": 20_000, "eac.enhanced-summary-cap": 100_000,
               "eac.extended-cap": 1_000}
    for i, n in at_most.items():
        assert _cap(i) == (n, "at_most"), i
    assert _cap("auditlogquery.records-per-query") == (1_000_000, "at_least")   # a baseline, not a fixed cap
    assert _cap("mgmt-api.window") == (24, "at_most") and _cap("mgmt-api.reach") == (7, "at_most")
    assert _cap("trace-v2.window") == (10, "at_most") and _cap("trace-v2.reach") == (90, "at_most")
    kinds = {e["fact"] for e in dated.m365("collectors").entries}
    assert {"cap", "cap_signal", "silent_drop", "license", "completeness_mode"} <= kinds
    signal = dated.m365("collectors").entry("auditlogquery.limit-indicator")["signal"]
    assert signal == "isRecordCountLimitExceeded true"


def _retention(entry_id) -> cv.Retention:
    kf = dated.m365("retention")
    e = kf.entry(entry_id)
    return cv.Retention(tuple(cv.RetentionSegment(None if s["since"] is None else date.fromisoformat(s["since"]),
                                                  days=s.get("days"), years=s.get("years"))
                              for s in e["segments"]), basis=tuple(e["claims"]))


def test_retention_entries_build_the_coverage_models_retention():
    utc = timezone.utc
    t = datetime(2026, 10, 1, tzinfo=utc)
    assert _retention("signin.entra-free").earliest_end(t) == datetime(2026, 10, 8, tzinfo=utc)
    for i in ("signin.entra-p1", "signin.entra-p2", "dir-audit.entra-p1", "dir-audit.entra-p2"):
        assert _retention(i).earliest_end(t) == datetime(2026, 10, 31, tzinfo=utc), i
    assert _retention("dir-audit.entra-free").earliest_end(t) == datetime(2026, 10, 8, tzinfo=utc)
    std = _retention("ual.audit-standard")
    assert std.earliest_end(datetime(2023, 10, 16, 23, 59, tzinfo=utc)) == datetime(2024, 1, 14, 23, 59, tzinfo=utc)
    assert std.earliest_end(datetime(2023, 10, 17, tzinfo=utc)) == datetime(2024, 4, 14, tzinfo=utc)
    a16 = tm.boundary("audit_standard_retention_180_days")          # the time model's boundary says the same
    seg = dated.m365("retention").entry("ual.audit-standard")["segments"]
    assert (seg[1]["since"], seg[0]["days"], seg[1]["days"]) == (a16.date, a16.get("retention_before_days"),
                                                                  a16.get("retention_from_days"))
    assert dated.m365("retention").entry("ual.non-user-records")["reach"] == "not_stated"
    assert _retention("trace.message-data").earliest_end(t) == datetime(2026, 12, 30, tzinfo=utc)
    assert _retention("trace.client-ip").earliest_end(t) == datetime(2026, 10, 11, tzinfo=utc)


def test_the_evolvable_enums_of_section_6_9():
    kf = dated.m365("evolvable_enums")
    got = {(e["api_version"], e["resource"], e["property"]) for e in kf.entries}
    assert got == {("beta", "signIn", "authenticationProtocol"), ("beta", "signIn", "crossTenantAccessType"),
                   ("beta", "signIn", "incomingTokenType"), ("beta", "signIn", "riskDetail"),
                   ("beta", "signIn", "tokenIssuerType"), ("v1.0", "signIn", "riskDetail")}
    # the flags enums of the beta $metadata (IsFlags) are marked, so that a value is split at its commas
    assert {e["property"] for e in kf.entries if e.get("flags")} == {"authenticationProtocol", "crossTenantAccessType",
                                                                    "incomingTokenType"}
    assert "microsoftRevokedSessions" in kf.entry("v1.signin.riskdetail")["members_with_header"]
    assert kf.entry("beta.signin.tokenissuertype")["members"][2] == "UnknownFutureValue"
    proto = kf.entry("beta.signin.authenticationprotocol")
    assert {"prtGrant", "refreshTokenGrant", "onBehalfOf"} <= set(proto["members_with_header"])
    assert "refreshToken" in kf.entry("beta.signin.incomingtokentype")["members_with_header"]
    for e in kf.entries:   # the members after the sentinel are those that need the header
        m = e["members"]
        (sentinel,) = [s for s in dated.SENTINELS if s in m]
        assert m[m.index(sentinel) + 1:] == e["members_with_header"]


def test_placeholders_and_shapes_hold_only_sourced_entries():
    p, q = dated.m365("placeholders").entries
    assert p["value"] == "unknownFutureValue" and "does not say" in p["note"]
    assert q["value"] == "UnknownFutureValue" and "does not say" in q["note"]
    shapes = dated.m365("shapes")
    assert [e["id"] for e in shapes.entries] == [
        "ual.csv-auditdata", "ual.purview_csv", "ual.sual_csv", "ual.mgmt_api_json", "ual.auditlogquery_json",
        "signin.graph_v1",
        "signin.graph_beta",
        "diraudit.graph_v1", "diraudit.graph_beta", "signin.portal_csv", "signin.portal_json", "signin.mes",
        "diraudit.portal_csv", "diraudit.portal_json", "diraudit.mes", "trace.eac_enhanced_csv", "trace.v2_csv",
        "trace.detail_v2_csv", "trace.eac_summary_csv", "trace.eac_extended_csv", "snapshot.graph_json",
        "snapshot.powershell_json", "snapshot.powershell_csv"]
    # the parsers are built from vendor schema pages; no shape is captured before a real sample is compared, and a
    # shape without a parser says so
    assert {e["status"] for e in shapes.entries if e["status"] != "no_parser"} == {"schema-derived"}
    assert all(e["recognized_by"].startswith("no parser") for e in shapes.entries if e["status"] == "no_parser")


def test_first_party_application_ids():
    kf = dated.m365("first_party_apps")
    ids = [e["app_id"] for e in kf.entries]
    assert len(ids) == len(set(ids)) == len(kf.entries) and ids == sorted(ids)
    office = kf.entry("app-00000002-0000-0ff1-ce00-000000000000")
    assert office["names"] == [{"name": "Office 365 Exchange Online", "source": "power-platform-apps-to-allow"}]
    two = kf.entry("app-fc03f97a-9db0-4627-a216-ec98ce54e018")     # one ID, two names on one page: both kept
    assert len({n["name"] for n in two["names"]}) == 2
    assert not any("39d63e7" in e["app_id"] or "9d8f559b" in e["app_id"] for e in kf.entries)


# ----- the schema, on synthetic files --------------------------------------------------------------------------

BASE = {"schema_version": 1, "as_of": "2026-11-12",
        "sources": [{"id": "p", "url": "https://example.invalid/p", "checked": "2026-11-12",
                     "page_updated": "not shown", "claims": ["A1"]}],
        "entries": [{"id": "e", "value": "v", "applies_to": "x", "statement": "s", "claims": ["A1"],
                     "sources": ["p"]}]}


def _with(path, **changes):
    doc = json.loads(json.dumps(BASE))
    for k, v in changes.items():
        if k.startswith("entry_"):
            doc["entries"][0][k[6:]] = v
        elif k.startswith("source_"):
            doc["sources"][0][k[7:]] = v
        else:
            doc[k] = v
    path.write_text(json.dumps(doc), encoding="utf-8")
    return path


def _load(path):
    check, empty, claims = dated.FILE_CHECKS["placeholders"]
    return dated.load(path, check, allow_empty=empty, require_claims=claims)


def test_a_valid_synthetic_file_loads(tmp_path):
    kf = _load(_with(tmp_path / "placeholders.json"))
    assert kf.entry("e")["value"] == "v" and kf.sources_of(kf.entry("e"))[0].page_updated == "not shown"
    assert _load(_with(tmp_path / "placeholders.json", entries=[])).entries == ()   # this file may be empty


@pytest.mark.parametrize("change, problem", [
    ({"schema_version": True}, "schema_version"),
    ({"as_of": "2026-02-30"}, "as_of is not a date"),
    ({"extra": 1}, "key 'extra' is not part of the schema"),
    ({"sources": []}, "sources is not a list"),
    ({"source_checked": None}, "has no checked date"),
    ({"source_checked": "2026-11-13"}, "checked after the file's as_of date"),
    ({"source_page_updated": "unknown"}, "has no page_updated date"),
    ({"source_url": "https://example.invalid/a b"}, "has no https URL"),
    ({"source_claims": "A1"}, "claims is not a list of claim tags"),
    ({"source_other": "x"}, "key 'other' is not part of the schema"),
    ({"entry_sources": []}, "names a source that is not listed"),
    ({"entry_claims": ["B9"]}, "states a claim tag that none of its sources supports"),
    ({"entry_quote": " "}, "has an empty quote"),
    ({"entry_value": ""}, "value is missing or not valid"),
    ({"entry_extra": 1}, "key 'extra' is not part of the schema"),
    ({"entries": [BASE["entries"][0], BASE["entries"][0]]}, "listed twice"),
])
def test_a_broken_file_is_refused_with_its_problem(tmp_path, change, problem):
    with pytest.raises(ValueError) as e:
        _load(_with(tmp_path / "placeholders.json", **change))
    assert problem in str(e.value)


def test_each_files_entry_schema_refuses_what_does_not_fit():
    c = dated.FILE_CHECKS
    assert any("bound" in p for p in c["collectors"][0]({"collector": "mes", "path": "p", "fact": "cap",
                                                         "statement": "s", "value": 5, "unit": "records"}))
    assert c["collectors"][0]({"collector": "nobody", "path": "p", "fact": "cap", "statement": "s"})
    seg = {"family": "ual", "license": "any", "applies_to": "tenant", "reach": "stated", "statement": "s"}
    assert not c["retention"][0]({**seg, "segments": [{"since": None, "days": 1}, {"since": "2024-01-01", "years": 1}]})
    for bad in ([{"since": "2024-01-01", "days": 1}], [{"since": None, "days": 1, "years": 1}],
                [{"since": None, "days": 0}], [{"since": None, "days": 1}, {"since": None, "days": 2}],
                [{"since": None, "days": 1}, {"since": "2024-01-02", "days": 2}, {"since": "2024-01-01", "days": 3}]):
        assert c["retention"][0]({**seg, "segments": bad}), bad
    enum = {"api_version": "beta", "resource": "r", "property": "p", "header": "Prefer: include-unknown-enum-members"}
    assert c["evolvable_enums"][0]({**enum, "members": ["a", "unknownFutureValue", "b"], "members_with_header": ["b"]}) \
        == []
    assert c["evolvable_enums"][0]({**enum, "members": ["a", "b"], "members_with_header": ["b"]})
    assert c["evolvable_enums"][0]({**enum, "members": ["a", "unknownFutureValue"], "members_with_header": ["c"]})
    app = {"id": "app-00000002-0000-0ff1-ce00-000000000000", "app_id": "00000002-0000-0ff1-ce00-000000000000",
           "names": [{"name": "n", "source": "p"}], "sources": ["p"]}
    assert c["first_party_apps"][0](app) == []
    assert c["first_party_apps"][0]({**app, "app_id": "00000002-0000-0FF1-CE00-000000000000"})
    assert c["first_party_apps"][0]({**app, "id": "app-x"})
    assert c["first_party_apps"][0]({**app, "names": [{"name": "n", "source": "q"}]})
    assert c["shapes"][0]({"source_type": "m365-ual", "recognized_by": "x", "status": "captured"}) == []
    assert c["shapes"][0]({"source_type": "m365-ual", "recognized_by": "x", "status": "guessed"})
    assert c["shapes"][0]({"source_type": "m365-ual", "recognized_by": "x", "status": "no_parser"}) == []
    assert "status is missing or not valid" in c["shapes"][0]({"source_type": "m365-ual", "recognized_by": "x"})
    assert dated.SHAPE_STATUSES[0] == "no_parser"


@pytest.mark.parametrize("status", [None, "guessed", "parsed", "No_parser", ""])
def test_a_shapes_file_with_a_bad_status_is_refused(tmp_path, status):
    doc = json.loads((dated.M365_DIR / "shapes.json").read_text(encoding="utf-8"))
    if status is None:
        del doc["entries"][0]["status"]
    else:
        doc["entries"][0]["status"] = status
    path = tmp_path / "shapes.json"
    path.write_text(json.dumps(doc), encoding="utf-8")
    check, empty, claims = dated.FILE_CHECKS["shapes"]
    with pytest.raises(ValueError, match="status is missing or not valid"):
        dated.load(path, check, allow_empty=empty, require_claims=claims)
    doc["entries"][0]["status"] = "no_parser"
    path.write_text(json.dumps(doc), encoding="utf-8")
    assert dated.load(path, check, allow_empty=empty, require_claims=claims).entries[0]["status"] == "no_parser"
