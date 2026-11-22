"""The coverage model (valkyrie_ir.coverage): scope, codes, causes, qualifiers, precedence, deadlines, the metamorphic
rules over cells and the result file.

Fixtures: every input here is a hand-built SYNTHETIC cell set (file spans, findings and retention classes written
in this file). None is a capture of a Microsoft 365 export. The retention numbers and dates are the ones the v0.3.0
design cites with their claim tags (Entra Free 7 days [A1]; Audit (Standard) 90 days before 2023-10-17 and 180 days
from it [A16]; one year per user [A6]; message trace 90 days and client IP 10 days [A15]); no other number is used.
"""

import itertools
import json
import types
from datetime import date, datetime, timedelta, timezone

import pytest

from valkyrie_ir import coverage as cv
from valkyrie_ir import registry
from valkyrie_ir.case import Case, CaseError
from valkyrie_ir.coverage import FileSpan, Finding, PrincipalSet, Rule, Scope, Window

UTC = timezone.utc
D0 = datetime(2025, 3, 1, tzinfo=UTC)
UAL = Scope("ual", "search-unifiedauditlog", "mailbox")
SIGNIN = Scope("signin", "entra-portal", "interactive")


def T(days: float = 0, hours: float = 0) -> datetime:
    return D0 + timedelta(days=days, hours=hours)


def W(start_days=0, end_days=1, start_basis="earliest_requested_start"):
    return Window(T(start_days), T(end_days), start_basis, "latest_collected_utc")


def cells(rules, window=None):
    return cv.combine(rules, window or W())


def one(rules, window=None) -> dict:
    out = cells(rules, window)
    assert len(out) == 1, out
    return out[0]


def F(code, start=0, end=1, scope=UAL, **kw) -> Finding:
    return Finding(scope, T(start), T(end), code, **kw)


def FS(eid, start=0, end=1, scope=UAL, **kw) -> FileSpan:
    return FileSpan(scope, T(start), T(end), eid, **kw)


DAYS7 = cv.Retention((cv.RetentionSegment(None, days=7),), basis=("A1",))
AUDIT_STD = cv.Retention((cv.RetentionSegment(None, days=90), cv.RetentionSegment(date(2023, 10, 17), days=180)),
                         basis=("A16",))
ONE_YEAR = cv.Retention((cv.RetentionSegment(None, years=1),), basis=("A6",))


# ----- the declared vocabulary ---------------------------------------------------------------------------------

def test_the_codes_are_the_designs_in_its_order():
    assert cv.CODES == ("not_observable", "not_recording", "expired", "recording_not_established",
                        "retention_not_established", "vendor_held_unavailable", "vendor_held_requested", "ui_only",
                        "not_collected", "capped", "gap_unexplained", "covered")
    assert [cv.ORDER[c] for c in cv.CODES] == [1, 2, 3, 4, 5, 6, 6, 7, 8, 9, 10, 11]
    assert set(cv.MEANINGS) == set(cv.CODES)
    assert cv.FAMILIES == ("ual", "signin", "dir_audit", "trace", "snapshot")
    assert cv.QUALIFIERS == ("completeness_mode_default", "collector_drops_silently", "collector_unknown",
                             "filter_unrecorded", "cap_not_evaluable", "edge_heuristic", "stated_by_analyst",
                             "vendor_incomplete", "time_zone_assumed")
    assert cv.CAUSES == {"not_observable": ("search_path_excludes", "at_identity_provider", "user_filter_excludes"),
                         "not_recording": ("not_enabled_before_incident", "disabled_in_window", "license_excludes"),
                         "not_collected": ("path_needs_premium_license",)}


def test_every_code_has_one_place_where_it_applies():
    places = [cv.ALWAYS, cv.WHERE_HELD, cv.WHERE_NOT_HELD, cv.FILE_CODES]
    assert sorted(c for p in places for c in p) == sorted(cv.CODES)


# ----- one fixture per code, cause and qualifier (the M2 exit criterion) ---------------------------------------
# name: (rules, expected code, expected cause, qualifiers the cell must carry)

FIXTURES = {
    # codes
    "teams client chat is never recorded [B6]": ([Rule("r", findings=(F("not_observable", basis=("B6",)),))],
                                                 "not_observable", None, ()),
    "non-E5 mailbox events through a search path [B9]": (
        [Rule("r", files=(FS(1),), findings=(F("not_observable", cause="search_path_excludes", basis=("B9",)),))],
        "not_observable", "search_path_excludes", ()),
    "failed sign-ins of a federated domain [C5]": (
        [Rule("r", files=(FS(1, scope=SIGNIN),),
              findings=(F("not_observable", scope=SIGNIN, cause="at_identity_provider", basis=("C5",)),))],
        "not_observable", "at_identity_provider", ()),
    "shared-mailbox and delegate activity in a user-filtered export [B11]": (
        [Rule("r", findings=(F("not_observable", cause="user_filter_excludes", basis=("B11",)),))],
        "not_observable", "user_filter_excludes", ()),
    "UAL before auditing was turned on [A2]": (
        [Rule("r", findings=(F("not_recording", cause="not_enabled_before_incident", basis=("A2",)),))],
        "not_recording", "not_enabled_before_incident", ()),
    "auditing turned off inside the window": (
        [Rule("r", files=(FS(1),), findings=(F("not_recording", 0.5, 1, cause="disabled_in_window"),))],
        "not_recording", "disabled_in_window", ()),
    "Defender for Office 365 types without a license [B4]": (
        [Rule("r", findings=(F("not_recording", cause="license_excludes", basis=("B4",)),))],
        "not_recording", "license_excludes", ()),
    "Entra Free sign-ins older than 7 days [A1]": (
        [Rule("r", findings=tuple(cv.expiry(SIGNIN, DAYS7, T(9), T(0), T(1))))], "expired", None, ()),
    "auditing status unknown on a plan where it is off by default [A2]": (
        [Rule("r", files=(FS(1),), findings=(F("recording_not_established", basis=("A2",)),))],
        "recording_not_established", None, ()),
    "unknown licenses [B12]": ([Rule("r", findings=(F("retention_not_established", basis=("B12",)),))],
                               "retention_not_established", None, ()),
    "only the vendor holds it": ([Rule("r", findings=(F("vendor_held_unavailable"),))],
                                 "vendor_held_unavailable", None, ()),
    "requested from the vendor": ([Rule("r", findings=(F("vendor_held_requested"),))],
                                  "vendor_held_requested", None, ()),
    "the EAC SMTP AUTH clients report [C10]": ([Rule("r", findings=(F("ui_only", basis=("C10",)),))],
                                               "ui_only", None, ()),
    "a day between two UAL slices": ([Rule("r", files=(FS(1, -1, 0), FS(2, 1, 2)))], "not_collected", None, ()),
    "Graph sign-ins on Free [A3]": (
        [Rule("r", findings=(F("not_collected", scope=SIGNIN, cause="path_needs_premium_license",
                               basis=("A3",)),))],
        "not_collected", "path_needs_premium_license", ()),
    "a Purview export of exactly 50,000 rows [F2]": (
        [Rule("r", files=(FS(1, capped=True, qualifiers={"vendor_incomplete"}, basis=("F2",)),))],
        "capped", None, ("vendor_incomplete",)),
    "records stop inside the window": ([Rule("r", files=(FS(1),), findings=(F("gap_unexplained", 0.75, 1),))],
                                       "gap_unexplained", None, ()),
    "recording, retained, collected and not capped": ([Rule("r", files=(FS(1),))], "covered", None, ()),
    # qualifiers
    "Search-UnifiedAuditLog without -HighCompleteness [B14]": (
        [Rule("r", files=(FS(1, qualifiers={"completeness_mode_default"}, basis=("B14",)),))],
        "covered", None, ("completeness_mode_default",)),
    "an MES window that may exceed 5,000 [B14]": (
        [Rule("r", files=(FS(1, qualifiers={"collector_drops_silently", "cap_not_evaluable"}),))],
        "covered", None, ("collector_drops_silently", "cap_not_evaluable")),
    "a file whose collector is unknown": ([Rule("r", files=(FS(1, qualifiers={"collector_unknown"}),))],
                                          "covered", None, ("collector_unknown",)),
    "no filter was stated": ([Rule("r", files=(FS(1, qualifiers={"filter_unrecorded"}),))],
                             "covered", None, ("filter_unrecorded",)),
    "a span taken from observed records": ([Rule("r", files=(FS(1, qualifiers={"edge_heuristic"}),))],
                                           "covered", None, ("edge_heuristic",)),
    "zone assumed": ([Rule("r", files=(FS(1, qualifiers={"time_zone_assumed"}),))], "covered", None, ("time_zone_assumed",)),
    "auditing on since a date the analyst stated": (
        [Rule("r", files=(FS(1),), findings=(F(None, qualifiers={"stated_by_analyst"},
                                               declarations=("auditing_on_since",)),))],
        "covered", None, ("stated_by_analyst",)),
}


@pytest.mark.parametrize("name", sorted(FIXTURES))
def test_each_fixture_gives_its_code_cause_and_qualifiers(name):
    rules, code, cause, quals = FIXTURES[name]
    c = one(rules)
    assert (c["code"], c["cause"]) == (code, cause)
    assert set(quals) <= set(c["qualifiers"])


def test_every_code_cause_and_qualifier_is_produced_by_a_fixture():
    got = [one(r) for r, *_ in FIXTURES.values()]
    assert {c["code"] for c in got} == set(cv.CODES)
    assert {c["cause"] for c in got} - {None} == set(cv.ALL_CAUSES)
    assert {q for c in got for q in c["qualifiers"]} == set(cv.QUALIFIERS)


def test_a_cell_carries_its_scope_evidence_and_claim_tags():
    c = one(FIXTURES["a Purview export of exactly 50,000 rows [F2]"][0])
    assert {k: c[k] for k in ("family", "path", "record_class", "principal_set", "day")} == {
        "family": "ual", "path": "search-unifiedauditlog", "record_class": "mailbox",
        "principal_set": {"kind": "tenant", "members": []}, "day": "2025-03-01"}
    assert (c["evidence_ids"], c["basis"]) == ([1], ["F2"])
    assert c["span"] == {"start_utc": "2025-03-01T00:00:00Z", "end_utc": "2025-03-02T00:00:00Z"}


# ----- precedence --------------------------------------------------------------------------------------------

NOT_HELD = sorted(cv.ALWAYS | cv.WHERE_NOT_HELD, key=cv.CODES.index)
HELD = sorted(cv.ALWAYS | cv.WHERE_HELD, key=cv.CODES.index)


@pytest.mark.parametrize("a, b", list(itertools.combinations(NOT_HELD, 2)))
def test_where_no_file_holds_the_day_the_earlier_code_wins(a, b):
    assert one([Rule("r", findings=(F(b), F(a)))])["code"] == a


@pytest.mark.parametrize("capped", [False, True])
@pytest.mark.parametrize("a, b", list(itertools.combinations(HELD, 2)))
def test_where_a_file_holds_the_day_the_earlier_code_wins(a, b, capped):
    assert one([Rule("r", files=(FS(1, capped=capped),), findings=(F(b), F(a)))])["code"] == a


@pytest.mark.parametrize("code", sorted(cv.ALWAYS))
def test_source_codes_win_over_the_files(code):
    assert one([Rule("r", files=(FS(1), FS(2, capped=True)), findings=(F(code),))])["code"] == code


def test_capped_comes_before_gap_unexplained_and_gap_before_covered():
    assert one([Rule("r", files=(FS(1, capped=True),), findings=(F("gap_unexplained"),))])["code"] == "capped"
    assert one([Rule("r", files=(FS(1),), findings=(F("gap_unexplained"),))])["code"] == "gap_unexplained"


def test_the_two_vendor_codes_share_an_order_and_unavailable_comes_first():
    assert cv.ORDER["vendor_held_unavailable"] == cv.ORDER["vendor_held_requested"]
    c = one([Rule("r", findings=(F("vendor_held_requested", 0, 0.5), F("vendor_held_unavailable", 0.5, 1)))])
    assert c["code"] == "vendor_held_unavailable"


@pytest.mark.parametrize("code", sorted(cv.WHERE_NOT_HELD))
def test_a_code_about_absence_does_not_apply_where_a_file_holds_the_day(code):
    # a file that holds the day shows it was retained and collected when the file was taken
    assert one([Rule("r", files=(FS(1),), findings=(F(code),))])["code"] == "covered"
    assert one([Rule("r", files=(FS(1, capped=True),), findings=(F(code),))])["code"] == "capped"


def test_a_gap_applies_only_inside_a_collected_window():
    assert one([Rule("r", findings=(F("gap_unexplained"),))])["code"] == "not_collected"


def test_a_day_held_by_an_earlier_file_is_not_expired_against_a_later_collection():
    early = FS(1, 0, 1)                                         # collected while the day was retained
    late = cv.expiry(UAL, DAYS7, T(30), T(0), T(1))
    assert {f.code for f in late} == {"expired"}
    assert one([Rule("r", files=(early,), findings=tuple(late))])["code"] == "covered"
    assert one([Rule("r", findings=tuple(late))])["code"] == "expired"


def test_a_cell_is_only_as_good_as_its_weakest_part():
    # a file over half the day: the other half is in no file
    assert one([Rule("r", files=(FS(1, 0, 0.5),))])["code"] == "not_collected"
    # an uncapped file over half and a capped one over the whole day
    c = one([Rule("r", files=(FS(1, 0, 0.5), FS(2, 0, 1, capped=True)))])
    assert (c["code"], c["evidence_ids"]) == ("capped", [2])
    # the union of two files covers the day
    assert one([Rule("r", files=(FS(1, 0, 0.5), FS(2, 0.5, 1)))])["code"] == "covered"


def test_an_uncapped_file_lifts_a_capped_one_where_both_hold_the_day():
    c = one([Rule("r", files=(FS(1), FS(2, capped=True)))])
    assert (c["code"], c["evidence_ids"]) == ("covered", [1])


def test_a_limit_is_lifted_only_by_a_file_without_it():
    assert one([Rule("r", files=(FS(1, qualifiers={"filter_unrecorded"}), FS(2)))])["qualifiers"] == []
    both = one([Rule("r", files=(FS(1, qualifiers={"filter_unrecorded", "edge_heuristic"}),
                                 FS(2, qualifiers={"filter_unrecorded"})))])
    assert both["qualifiers"] == ["filter_unrecorded"]


def test_qualifiers_of_the_weakest_parts_add_up():
    c = one([Rule("r", files=(FS(1, 0, 0.5, qualifiers={"filter_unrecorded"}),
                              FS(2, 0.5, 1, qualifiers={"edge_heuristic"})))])
    assert c["qualifiers"] == ["filter_unrecorded", "edge_heuristic"]


def test_a_qualifier_only_finding_adds_to_any_code():
    c = one([Rule("r", findings=(F("not_recording", cause="disabled_in_window"),
                                 F(None, qualifiers={"stated_by_analyst"})))])
    assert (c["code"], c["qualifiers"]) == ("not_recording", ["stated_by_analyst"])


def test_the_first_cause_in_declared_order_is_named():
    c = one([Rule("r", findings=(F("not_recording", 0, 0.5, cause="license_excludes"),
                                 F("not_recording", 0.5, 1, cause="not_enabled_before_incident")))])
    assert c["cause"] == "not_enabled_before_incident"


def test_cells_are_per_scope_and_utc_day_and_edge_days_are_judged_on_their_part():
    rules = [Rule("r", files=(FS(1, 0, 3),), scopes=(SIGNIN,))]
    out = cells(rules, Window(T(0, 12), T(2, 6), "incident_start_declared", "remediated_utc_declared"))
    assert [(c["family"], c["day"], c["code"]) for c in out] == [
        ("signin", "2025-03-01", "not_collected"), ("signin", "2025-03-02", "not_collected"),
        ("signin", "2025-03-03", "not_collected"),
        ("ual", "2025-03-01", "covered"), ("ual", "2025-03-02", "covered"), ("ual", "2025-03-03", "covered")]
    assert out[3]["span"] == {"start_utc": "2025-03-01T12:00:00Z", "end_utc": "2025-03-02T00:00:00Z"}
    assert out[5]["span"] == {"start_utc": "2025-03-03T00:00:00Z", "end_utc": "2025-03-03T06:00:00Z"}


def test_principal_sets_are_separate_cells():
    shared = Scope("ual", "purview-portal", "mailbox", PrincipalSet("owner", ("user-0a1b2c3d4e5f",)))
    filtered = Scope("ual", "purview-portal", "mailbox", PrincipalSet("user_filter", ("user-1", "user-2")))
    out = cells([Rule("r", files=(FS(1, scope=filtered),),
                      findings=(F("not_observable", scope=shared, basis=("B11",)),))])
    assert [(c["principal_set"]["kind"], c["code"]) for c in out] == [("owner", "not_observable"),
                                                                    ("user_filter", "covered")]


def test_nothing_assessed_is_not_evaluable_never_covered():
    cov = cv.assess([], W(), T(2))
    assert cov.cells == [] and cov.status() == "not_evaluable"
    assert cv.assess([Rule("r", files=(FS(1),))], W(), T(2)).status() == "covered"
    assert cv.assess([Rule("r", files=(FS(1, qualifiers={"edge_heuristic"}),))], W(), T(2)).status() == \
        "covered_with_limits"
    assert cv.assess([Rule("r", files=(FS(1, capped=True),))], W(), T(2)).status() == "not_covered"


# ----- query answers -------------------------------------------------------------------------------------------

def test_an_empty_query_over_a_covered_cell_is_logged_none_found():
    covered = one([Rule("r", files=(FS(1),))])
    limited = one([Rule("r", files=(FS(1, qualifiers={"completeness_mode_default"}),))])
    capped = one([Rule("r", files=(FS(1, capped=True),))])
    assert cv.query_answer(covered, 0)["answer"] == "logged_none_found"
    assert cv.query_answer(covered, 0)["text"] == "none found"
    assert cv.query_answer(limited, 0)["text"] == "none found, with limits (completeness_mode_default)"
    assert cv.describe(limited) == "covered, with limits (completeness_mode_default)"
    a = cv.query_answer(capped, 0)
    assert a["answer"] == "capped" and "none" not in a["text"] and a["text"].startswith("not evaluable")
    assert cv.query_answer(capped, 4)["code"] == "capped"
    assert cv.query_answer(capped, 4)["text"] == "4 found; coverage capped"


@pytest.mark.parametrize("count", [None, -1, True, 1.0])
def test_a_query_that_could_not_run_has_no_count(count):
    with pytest.raises(ValueError):
        cv.query_answer(one([Rule("r", files=(FS(1),))]), count)


# ----- validation ----------------------------------------------------------------------------------------------

@pytest.mark.parametrize("make", [
    lambda: F("covered"), lambda: F("capped"), lambda: F("no_such_code"), lambda: F(None),
    lambda: F("not_recording", cause="search_path_excludes"), lambda: F("expired", cause="license_excludes"),
    lambda: F(None, qualifiers={"no_such_qualifier"}), lambda: F("ui_only", basis=("X1",)),
    lambda: F("ui_only", 1, 1), lambda: F("ui_only", 1, 0), lambda: FS(0), lambda: FS(True),
    lambda: Finding(UAL, datetime(2025, 3, 1), T(1), "ui_only"),
    lambda: Scope("exchange", "x", "mailbox"), lambda: Scope("ual", "Search UAL", "mailbox"),
    lambda: Scope("ual", "x", "mail\nbox"), lambda: Scope("ual", "x", "<script>"),
    lambda: Scope("ual", "x", "mailbox\n"), lambda: Scope("ual", "x\n", "mailbox"),
    lambda: PrincipalSet("user_filter", ("user-1\n",)), lambda: F("ui_only", basis=("A1\n",)),
    lambda: cv.RetentionClass("ual", "e5\n", ONE_YEAR),
    lambda: F(None, qualifiers={"stated_by_analyst"}, declarations=("auditing_on_since\n",)),
    lambda: PrincipalSet("user_filter", ("someone@example.com",)), lambda: PrincipalSet("user_filter", ()),
    lambda: PrincipalSet("tenant", ("user-1",)), lambda: PrincipalSet("everyone"),
    lambda: Window(T(0), T(1), "guess", "latest_collected_utc"),
    lambda: Window(T(1), T(0), "incident_start_declared", "latest_collected_utc"),
    lambda: Window(T(0), T(1), "incident_start_declared", "x"),
    lambda: Window(T(0), T(1), "incident_start_declared", "last_collection"),
    lambda: Window(T(0), T(1), "incident_start_declared", "remediated_declared"),
    lambda: Window(T(0), T(1), "earliest_requested_start", None),
    lambda: cv.RetentionSegment(None, days=7, years=1), lambda: cv.RetentionSegment(None),
    lambda: cv.RetentionSegment(None, days=0), lambda: cv.Retention(()),
    lambda: cv.Retention((cv.RetentionSegment(date(2023, 1, 1), days=7),)),
    lambda: cv.RetentionClass("ual", "E5 users", ONE_YEAR),
])
def test_what_cannot_be_placed_is_refused(make):
    with pytest.raises((ValueError, TypeError)):
        make()


def test_a_window_basis_outside_its_set_is_refused_by_name():
    with pytest.raises(ValueError, match="window end basis 'last_collection' is not one of"):
        Window(T(0), T(1), "incident_start_declared", "last_collection")
    with pytest.raises(ValueError, match="window start basis 'guess' is not one of"):
        Window(T(0), T(1), "guess", "latest_collected_utc")
    for sb in cv.WINDOW_START_BASES:
        for eb in cv.WINDOW_END_BASES:
            assert Window(T(0), T(1), sb, eb).as_dict()["end_basis"] == eb


def test_times_are_read_into_utc():
    t = cv.utc("2025-03-01T02:00:00+02:00")
    assert t == D0 and cv.iso(t) == "2025-03-01T00:00:00Z"
    assert cv.utc("2025-03-01T00:00:00Z") == D0
    assert cv.iso(D0 + timedelta(microseconds=5)) == "2025-03-01T00:00:00.000005Z"
    with pytest.raises(ValueError):
        cv.utc("2025-03-01T00:00:00")
    with pytest.raises(ValueError):
        cv.utc("3/1/2025")


# ----- expiry and deadlines ------------------------------------------------------------------------------------

def _codes(findings):
    return [(f.code, cv.iso(f.start), cv.iso(f.end)) for f in findings]


def test_expiry_at_the_exact_edge_of_a_day():
    day = (datetime(2025, 3, 1, tzinfo=UTC), datetime(2025, 3, 2, tzinfo=UTC))
    # collected exactly 7 days after the day began: its first records are just still held
    assert cv.expiry(SIGNIN, DAYS7, datetime(2025, 3, 8, tzinfo=UTC), *day) == []
    tiny = cv.expiry(SIGNIN, DAYS7, datetime(2025, 3, 8, 0, 0, 1, tzinfo=UTC), *day)
    assert _codes(tiny) == [("expired", "2025-03-01T00:00:00Z", "2025-03-01T00:00:01Z")]
    w = Window(*day, "incident_start_declared", "remediated_utc_declared")
    assert one([Rule("r", findings=tuple(tiny))], w)["code"] == "expired"
    whole = cv.expiry(SIGNIN, DAYS7, datetime(2025, 3, 9, tzinfo=UTC), *day)
    assert _codes(whole) == [("expired", "2025-03-01T00:00:00Z", "2025-03-02T00:00:00Z")]


def test_expiry_reads_collection_times_in_any_offset_as_utc():
    day = (datetime(2025, 3, 1, tzinfo=UTC), datetime(2025, 3, 2, tzinfo=UTC))
    a = cv.expiry(SIGNIN, DAYS7, "2025-03-08T12:00:00Z", *day)
    b = cv.expiry(SIGNIN, DAYS7, "2025-03-08T07:00:00-05:00", *day)
    assert _codes(a) == _codes(b) == [("expired", "2025-03-01T00:00:00Z", "2025-03-01T12:00:00Z")]


def test_expiry_across_the_2023_10_17_retention_boundary():
    start, end = datetime(2023, 10, 15, tzinfo=UTC), datetime(2023, 10, 19, tzinfo=UTC)
    # 2024-01-15: 90 days have passed for 10-15 and 10-16, while 10-17 on keeps 180 days
    out = cv.expiry(UAL, AUDIT_STD, datetime(2024, 1, 15, tzinfo=UTC), start, end)
    assert _codes(out) == [("expired", "2023-10-15T00:00:00Z", "2023-10-17T00:00:00Z")]
    assert out[0].basis == ("A16",)
    out = cv.expiry(UAL, AUDIT_STD, datetime(2024, 4, 15, tzinfo=UTC), start, end)
    assert _codes(out) == [("expired", "2023-10-15T00:00:00Z", "2023-10-17T00:00:00Z"),
                           ("expired", "2023-10-17T00:00:00Z", "2023-10-18T00:00:00Z")]


def test_one_year_reads_as_365_days_to_a_calendar_year_and_the_band_between_is_not_established():
    start, end = datetime(2023, 3, 1, tzinfo=UTC), datetime(2023, 3, 2, tzinfo=UTC)
    assert ONE_YEAR.earliest_end(start) == datetime(2024, 2, 29, tzinfo=UTC)     # 365 days, over a leap day
    assert ONE_YEAR.latest_end(start) == datetime(2024, 3, 1, tzinfo=UTC)       # the calendar year
    out = cv.expiry(UAL, ONE_YEAR, datetime(2024, 2, 29, 12, tzinfo=UTC), start, end)
    assert _codes(out) == [("retention_not_established", "2023-03-01T00:00:00Z", "2023-03-01T12:00:00Z")]
    out = cv.expiry(UAL, ONE_YEAR, datetime(2024, 3, 1, 12, tzinfo=UTC), start, end)
    assert _codes(out) == [("expired", "2023-03-01T00:00:00Z", "2023-03-01T12:00:00Z"),
                           ("retention_not_established", "2023-03-01T12:00:00Z", "2023-03-02T00:00:00Z")]


def test_a_leap_day_plus_one_year():
    feb29 = datetime(2024, 2, 29, 6, tzinfo=UTC)
    assert ONE_YEAR.earliest_end(feb29) == datetime(2025, 2, 28, 6, tzinfo=UTC)
    # read late, any time on 29 February (or 1 March) of a leap year ends at the end of 1 March: never decreasing
    assert ONE_YEAR.latest_end(feb29) == datetime(2025, 3, 1, 23, 59, 59, 999999, tzinfo=UTC)
    assert ONE_YEAR.latest_end(datetime(2024, 3, 1, 20, tzinfo=UTC)) == datetime(2025, 3, 1, 23, 59, 59, 999999,
                                                                                  tzinfo=UTC)
    assert ONE_YEAR.latest_end(datetime(2024, 3, 2, tzinfo=UTC)) == datetime(2025, 3, 2, tzinfo=UTC)
    # a year without a leap day: both readings agree
    t = datetime(2025, 3, 1, tzinfo=UTC)
    assert ONE_YEAR.earliest_end(t) == ONE_YEAR.latest_end(t) == datetime(2026, 3, 1, tzinfo=UTC)
    # days run through 29 February
    assert DAYS7.earliest_end(datetime(2024, 2, 25, tzinfo=UTC)) == datetime(2024, 3, 3, tzinfo=UTC)


@pytest.mark.parametrize("year", [2024, 2025])
def test_the_latest_reading_never_decreases_around_a_leap_day(year):
    """Every hour of 27 February to 3 March, in a leap year and in a year without one; the binary search of expiry
    and deadlines needs a non-decreasing latest_end."""
    t, stop = datetime(year, 2, 27, tzinfo=UTC), datetime(year, 3, 4, tzinfo=UTC)
    prev = None
    while t < stop:
        for r in (ONE_YEAR, cv.Retention((cv.RetentionSegment(None, years=4),))):
            end = r.latest_end(t)
            assert end >= r.earliest_end(t) and end - t >= timedelta(days=365)
        end = ONE_YEAR.latest_end(t)
        assert prev is None or end >= prev, t
        prev = end
        t += timedelta(hours=1)


def test_records_of_a_leap_day_are_not_expired_on_1_march_of_the_next_year():
    """Collected at 2025-03-01T12:00Z, records of 2024-02-29 12:00 to 24:00 may still be held (a calendar year from
    29 February ends on 1 March): never ``expired``."""
    out = cv.expiry(UAL, ONE_YEAR, "2025-03-01T12:00:00Z", "2024-02-28T00:00:00Z", "2024-03-03T00:00:00Z")
    expired = [(f.start, f.end) for f in out if f.code == "expired"]
    assert expired == [(datetime(2024, 2, 28, tzinfo=UTC), datetime(2024, 2, 29, tzinfo=UTC))]
    noon = datetime(2024, 2, 29, 12, tzinfo=UTC)
    assert not any(f.start < datetime(2024, 3, 1, tzinfo=UTC) and f.end > noon for f in out if f.code == "expired")
    assert ("retention_not_established", "2024-02-29T00:00:00Z", "2024-03-01T12:00:00Z") in _codes(out)


def test_a_deadline_part_that_ends_on_1_march_after_a_leap_day():
    w = Window(datetime(2024, 2, 29, tzinfo=UTC), datetime(2024, 3, 1, 1, tzinfo=UTC), "incident_start_declared",
               "remediated_utc_declared")
    (d,) = cv.deadlines([cv.RetentionClass("ual", "e5", ONE_YEAR)], w, datetime(2025, 3, 1, 6, tzinfo=UTC))
    (part,) = d["parts"]
    # the last records of the part may be held to the end of 1 March; gone_by is the instant after
    assert part["gone_by_utc"] == "2025-03-02T00:00:00Z" and part["state"] == "leaving"
    assert part["leaves_from_utc"] == "2025-02-28T00:00:00Z"


def _window(start, end, sb="incident_start_declared"):
    return Window(start, end, sb, "remediated_utc_declared")


def test_deadlines_per_family_and_license_class_with_their_parts():
    rcs = [cv.RetentionClass("ual", "audit_standard", AUDIT_STD), cv.RetentionClass("signin", "entra_free", DAYS7),
           cv.RetentionClass("ual", "e5", ONE_YEAR)]
    w = _window(datetime(2023, 10, 10, tzinfo=UTC), datetime(2023, 10, 20, tzinfo=UTC))
    out = cv.deadlines(rcs, w, datetime(2023, 10, 18, tzinfo=UTC))
    assert [(d["family"], d["license_class"]) for d in out] == [("ual", "audit_standard"), ("ual", "e5"),
                                                               ("signin", "entra_free")]
    std = out[0]
    assert std["basis"] == ["A16"] and std["deadline_utc"] == "2024-01-08T00:00:00Z"
    assert [(p["from_utc"], p["to_utc"], p["retention"], p["leaves_from_utc"], p["gone_by_utc"])
            for p in std["parts"]] == [
        ("2023-10-10T00:00:00Z", "2023-10-17T00:00:00Z", {"days": 90}, "2024-01-08T00:00:00Z",
         "2024-01-15T00:00:00Z"),
        ("2023-10-17T00:00:00Z", "2023-10-20T00:00:00Z", {"days": 180}, "2024-04-14T00:00:00Z",
         "2024-04-17T00:00:00Z")]
    assert std["parts"][0]["state"] == "ahead" and std["parts"][0]["whole_days_left"] == 82
    free = out[2]["parts"][0]
    assert (free["leaves_from_utc"], free["gone_by_utc"], free["state"]) == (
        "2023-10-17T00:00:00Z", "2023-10-27T00:00:00Z", "leaving")
    e5 = out[1]["parts"][0]
    assert (e5["leaves_from_utc"], e5["gone_by_utc"]) == ("2024-10-09T00:00:00Z", "2024-10-20T00:00:00Z")


def test_deadline_states_at_their_edges():
    w = _window(datetime(2025, 3, 1, tzinfo=UTC), datetime(2025, 3, 2, tzinfo=UTC))
    rc = [cv.RetentionClass("signin", "entra_free", DAYS7)]

    def state(now):
        return cv.deadlines(rc, w, now)[0]["parts"][0]["state"]

    assert state(datetime(2025, 3, 7, 23, 59, 59, tzinfo=UTC)) == "ahead"
    assert state(datetime(2025, 3, 8, tzinfo=UTC)) == "ahead"       # still held at that instant, as in expiry
    assert state(datetime(2025, 3, 8, 0, 0, 0, 1, tzinfo=UTC)) == "leaving"
    assert state(datetime(2025, 3, 8, 23, 59, 59, tzinfo=UTC)) == "leaving"
    assert state(datetime(2025, 3, 9, tzinfo=UTC)) == "passed"
    assert state("2025-03-08T01:00:00+02:00") == "ahead"       # 2025-03-07T23:00Z
    ahead = cv.deadlines(rc, w, datetime(2025, 3, 1, 1, tzinfo=UTC))[0]["parts"][0]
    assert ahead["whole_days_left"] == 6


def test_deadlines_over_a_leap_day():
    w = _window(datetime(2024, 2, 28, tzinfo=UTC), datetime(2024, 3, 1, tzinfo=UTC))
    out = cv.deadlines([cv.RetentionClass("trace", "any", cv.Retention((cv.RetentionSegment(None, days=90),),
                                                                       basis=("A15",)))],
                       w, datetime(2024, 3, 1, tzinfo=UTC))
    p = out[0]["parts"][0]
    assert (p["leaves_from_utc"], p["gone_by_utc"]) == ("2024-05-28T00:00:00Z", "2024-05-30T00:00:00Z")
    out = cv.deadlines([cv.RetentionClass("ual", "e5", ONE_YEAR)], w, datetime(2024, 3, 1, tzinfo=UTC))
    p = out[0]["parts"][0]
    # the last records of 29 February are held to the end of 1 March under the calendar reading
    assert (p["leaves_from_utc"], p["gone_by_utc"]) == ("2025-02-27T00:00:00Z", "2025-03-02T00:00:00Z")


def test_a_retention_stated_twice_is_refused():
    rc = cv.RetentionClass("signin", "entra_free", DAYS7)
    with pytest.raises(ValueError):
        cv.deadlines([rc, rc], W(), T(1))


def test_assess_gathers_deadlines_and_declarations_used():
    rules = [Rule("a", files=(FS(1),), findings=(F(None, qualifiers={"stated_by_analyst"},
                                                   declarations=("auditing_on_since",)),),
                  retentions=(cv.RetentionClass("signin", "entra_free", DAYS7),))]
    cov = cv.assess(rules, W(), T(3))
    assert cov.declarations_used == ["auditing_on_since"]
    assert [d["license_class"] for d in cov.deadlines] == ["entra_free"]
    assert cov.computed_against_utc == T(3)


# ----- metamorphic rules (design section 10.1) over hand-built cell sets ---------------------------------------

SCOPES = (UAL, Scope("ual", "purview-portal", "teams"))
BASE_FILES = (
    FS(1, 0, 2.5, qualifiers={"completeness_mode_default"}),
    FS(2, 1.5, 4, capped=True, qualifiers={"vendor_incomplete"}),
    FS(3, 3, 5),
    FS(4, 0.25, 2.75, qualifiers={"filter_unrecorded", "edge_heuristic"}),
    FS(5, 0, 5, scope=SCOPES[1], qualifiers={"collector_unknown"}),
)
BASE_FINDINGS = (
    F("not_recording", 0, 0.5, cause="not_enabled_before_incident", basis=("A2",)),
    *cv.expiry(UAL, DAYS7, T(8, 6), T(-1), T(6)),
    F("gap_unexplained", 4.5, 5),
    F(None, 2, 3, qualifiers={"stated_by_analyst"}),
    F("not_observable", 2, 3, scope=SCOPES[1], cause="search_path_excludes", basis=("B9",)),
)
MW = Window(T(-1), T(6), "earliest_requested_start", "latest_collected_utc")


def _cells(files, findings=BASE_FINDINGS, window=MW):
    return {(c["family"], c["path"], c["record_class"], c["day"]): c
            for c in cv.combine([Rule("m", files=tuple(files), findings=tuple(findings), scopes=SCOPES)], window)}


def _not_better(before: dict, after: dict) -> list[str]:
    """What makes ``after`` better than ``before``: a later code, or the same code with a qualifier dropped."""
    out = []
    for k, b in before.items():
        a = after[k]
        if a["code"] == "covered" and b["code"] != "covered":
            out.append(f"{k}: became covered")
        if cv.CODES.index(a["code"]) > cv.CODES.index(b["code"]):
            out.append(f"{k}: {b['code']} became {a['code']}")
        if a["code"] == b["code"] and not set(b["qualifiers"]) <= set(a["qualifiers"]):
            out.append(f"{k}: {b['code']} lost {sorted(set(b['qualifiers']) - set(a['qualifiers']))}")
    return out


def test_the_hand_built_set_exercises_the_codes_it_needs():
    got = {c["code"] for c in _cells(BASE_FILES).values()}
    assert {"not_recording", "expired", "not_collected", "capped", "gap_unexplained", "covered",
            "not_observable"} <= got


def _subsets(items):
    for n in range(len(items) + 1):
        yield from itertools.combinations(items, n)


def test_removing_any_file_never_makes_a_cell_covered_or_drops_a_qualifier():
    for subset in _subsets(BASE_FILES):
        before = _cells(subset)
        for x in subset:
            after = _cells([f for f in subset if f is not x])
            assert not _not_better(before, after), (sorted(f.evidence_id for f in subset), x.evidence_id)


def _strip(cs):
    return {k: {kk: vv for kk, vv in v.items() if kk != "evidence_ids"} for k, v in cs.items()}


def test_duplicating_a_file_changes_no_cell():
    for subset in _subsets(BASE_FILES):
        before = _cells(subset)
        for x in subset:
            copy = FileSpan(x.scope, x.start, x.end, 100 + x.evidence_id, x.capped, x.qualifiers, x.basis)
            assert _strip(_cells([*subset, copy])) == _strip(before)
            assert _cells([*subset, x]) == before                   # the same entry given twice


def _split(f: FileSpan, at: datetime) -> tuple[FileSpan, FileSpan]:
    q = f.qualifiers | {"cap_not_evaluable"}
    return (FileSpan(f.scope, f.start, at, f.evidence_id, f.capped, q, f.basis),
            FileSpan(f.scope, at, f.end, 200 + f.evidence_id, f.capped, q, f.basis))


def _merge(a: FileSpan, b: FileSpan) -> FileSpan:
    return FileSpan(a.scope, min(a.start, b.start), max(a.end, b.end), 300 + a.evidence_id, a.capped or b.capped,
                    a.qualifiers | b.qualifiers | {"cap_not_evaluable"}, tuple(set(a.basis) | set(b.basis)))


def test_splitting_a_file_never_removes_a_code_or_a_qualifier():
    for subset in _subsets(BASE_FILES):
        before = _cells(subset)
        for x in subset:
            for frac in (0.5, 0.37):
                at = x.start + (x.end - x.start) * frac
                after = _cells([f for f in subset if f is not x] + list(_split(x, at)))
                assert not _not_better(before, after)
                for k, b in before.items():                         # every code and qualifier stays
                    assert after[k]["code"] == b["code"] or cv.CODES.index(after[k]["code"]) < \
                        cv.CODES.index(b["code"])


def test_merging_files_never_removes_a_code_or_a_qualifier():
    for subset in _subsets(BASE_FILES):
        before = _cells(subset)
        for a, b in itertools.combinations(subset, 2):
            if a.scope != b.scope or a.end < b.start or b.end < a.start:
                continue                                            # only files that touch are joined
            after = _cells([f for f in subset if f is not a and f is not b] + [_merge(a, b)])
            assert not _not_better(before, after)


def test_truncating_a_file_at_a_cap_makes_what_it_holds_capped():
    for x in BASE_FILES:
        held_end = x.start + (x.end - x.start) / 2
        cut = FileSpan(x.scope, x.start, held_end, x.evidence_id, True, x.qualifiers, x.basis)
        rest = [f for f in BASE_FILES if f is not x]
        before, after = _cells(BASE_FILES), _cells(rest + [cut])
        assert not _not_better(before, after)
        # over the span it holds, every part is capped; its day as a whole is capped or worse
        held = cv.combine([Rule("m", files=(cut,))], Window(cut.start, cut.end, "earliest_requested_start",
                                                                  "latest_collected_utc"))
        assert held and {c["code"] for c in held} == {"capped"}
        alone = _cells([cut], findings=())
        day = (x.scope.family, x.scope.path, x.scope.record_class, x.start.date().isoformat())
        assert alone[day]["code"] in ("capped", "not_collected")


def _shift_file(f, k):
    return FileSpan(f.scope, f.start + k, f.end + k, f.evidence_id, f.capped, f.qualifiers, f.basis)


def _shift_finding(f, k):
    return Finding(f.scope, f.start + k, f.end + k, f.code, f.cause, f.qualifiers, f.evidence_ids, f.basis,
                   f.declarations)


@pytest.mark.parametrize("days", [1, 3, -2, 366, 400])
def test_shifting_every_time_by_whole_days_shifts_every_cell_and_deadline(days):
    k = timedelta(days=days)
    collected, now = T(8, 6), T(9)
    rcs = (cv.RetentionClass("ual", "entra_free", DAYS7),
           cv.RetentionClass("trace", "any", cv.Retention((cv.RetentionSegment(None, days=90),), basis=("A15",))))

    def run(shift):
        findings = [f for f in BASE_FINDINGS if f.code != "expired"]
        findings = [_shift_finding(f, shift) for f in findings]
        findings += cv.expiry(UAL, DAYS7, collected + shift, T(-1) + shift, T(6) + shift)
        files = [_shift_file(f, shift) for f in BASE_FILES]
        w = Window(MW.start + shift, MW.end + shift, MW.start_basis, MW.end_basis)
        return cv.assess([Rule("m", files=tuple(files), findings=tuple(findings), scopes=SCOPES,
                               retentions=rcs)], w, now + shift)

    a, b = run(timedelta(0)), run(k)
    assert len(a.cells) == len(b.cells)
    for x, y in zip(a.cells, b.cells):
        assert date.fromisoformat(y["day"]) - date.fromisoformat(x["day"]) == k
        assert {kk: v for kk, v in x.items() if kk not in ("day", "span")} == \
            {kk: v for kk, v in y.items() if kk not in ("day", "span")}
    for x, y in zip(a.deadlines, b.deadlines):
        for p, q in zip(x["parts"], y["parts"]):
            for key in ("from_utc", "to_utc", "leaves_from_utc", "gone_by_utc"):
                assert cv.utc(q[key]) - cv.utc(p[key]) == k
            assert p["state"] == q["state"] and p.get("whole_days_left") == q.get("whole_days_left")


def test_a_shift_across_a_dated_retention_boundary_does_not_shift_the_deadline():
    # the documented exception: 2023-10-17 is a fixed date [A16], so a window moved across it changes retention
    w = _window(datetime(2023, 10, 16, tzinfo=UTC), datetime(2023, 10, 17, tzinfo=UTC))
    w2 = _window(datetime(2023, 10, 17, tzinfo=UTC), datetime(2023, 10, 18, tzinfo=UTC))
    rc = [cv.RetentionClass("ual", "audit_standard", AUDIT_STD)]
    a = cv.deadlines(rc, w, datetime(2023, 10, 20, tzinfo=UTC))[0]["deadline_utc"]
    b = cv.deadlines(rc, w2, datetime(2023, 10, 21, tzinfo=UTC))[0]["deadline_utc"]
    assert (a, b) == ("2024-01-14T00:00:00Z", "2024-04-14T00:00:00Z")


# ----- compute through the packs, and the result file ----------------------------------------------------------

def test_compute_reads_the_rules_of_every_pack_that_has_them(monkeypatch):
    plain = types.ModuleType("valkyrie_ir_fake_plain")             # a pack without coverage rules
    fake = types.ModuleType("valkyrie_ir_fake_cov")
    fake.coverage_rules = lambda case, con: [Rule("fake", files=(FS(7),))]
    for m in (plain, fake):
        monkeypatch.setitem(__import__("sys").modules, m.__name__, m)
    monkeypatch.setattr(registry, "PACKS", (registry.Pack("fakeplain", "fakeplain_", plain.__name__, ()),))
    cov = cv.compute(None, None, W(), T(2))
    assert cov.cells == [] and cov.status() == "not_evaluable"
    monkeypatch.setattr(registry, "PACKS", (registry.Pack("fakeplain", "fakeplain_", plain.__name__, ()),
                                            registry.Pack("fakecov", "fakecov_", fake.__name__, ())))
    cov = cv.compute(None, None, W(), T(2))
    assert [(c["code"], c["evidence_ids"]) for c in cov.cells] == [("covered", [7])]


def test_the_result_file_is_written_under_results_and_never_twice(tmp_path):
    case = Case.init(tmp_path / "case")
    cov = cv.assess([Rule("r", files=(FS(1, qualifiers={"edge_heuristic"}),),
                          retentions=(cv.RetentionClass("signin", "entra_free", DAYS7),))], W(), T(2))
    p1 = cv.write_result(case, cov, "20261111T120000Z")
    p2 = cv.write_result(case, cov, "20261111T120000Z")
    assert p1.name == "coverage-20261111T120000Z.json" and p2.name == "coverage-20261111T120000Z_02.json"
    assert p1.parent == case.results_dir.resolve()
    doc = json.loads(p1.read_text(encoding="utf-8"))
    assert doc["kind"] == "coverage" and doc["status"] == "covered_with_limits"
    assert doc["banner"].endswith("runs no detections. Nothing here is a finding, and the absence of a lead is "
                                  "not evidence that nothing happened.")
    assert doc["computed_against_utc"] == "2025-03-03T00:00:00Z" and doc["deadline_note"] == cv.DEADLINE_NOTE
    assert doc["window"]["start_basis"] == "earliest_requested_start"
    assert [c["code"] for c in doc["codes"]] == list(cv.CODES)
    assert doc["cells"][0]["qualifiers"] == ["edge_heuristic"] and doc["deadlines"][0]["family"] == "signin"


def test_the_result_file_of_nothing_assessed_says_not_evaluable(tmp_path):
    case = Case.init(tmp_path / "case")
    doc = json.loads(cv.write_result(case, cv.assess([], W(), T(1)), "20261111T120000Z").read_text())
    assert doc["status"] == "not_evaluable" and doc["cells"] == []


def test_a_result_that_holds_an_address_is_refused_before_anything_is_written(tmp_path):
    case = Case.init(tmp_path / "case")
    cov = cv.assess([Rule("r", files=(FS(1),))], W(), T(2))
    cov.cells[0]["principal_set"] = {"kind": "owner", "members": ["victim@example.com"]}
    with pytest.raises(CaseError):
        cv.write_result(case, cov, "20261111T120000Z")
    assert list(case.results_dir.iterdir()) == []
    for stamp in ("../x", "20261111T120000Z\n"):
        with pytest.raises(ValueError):
            cv.write_result(case, cov, stamp)


def test_a_file_of_several_exports_with_a_cap_in_one_part_stays_capped():
    """Design section 5.3 as the owner settled it: when one file holds several exports, a cap found in any part
    keeps the merged file capped (merging never removes a code), with the qualifier cap_not_evaluable for the parts
    no signal decides. Reading the merged file as not capped would turn the capped day into covered."""
    part1 = FS(1, 0, 1, capped=True)          # an export at its cap
    part2 = FS(2, 1, 2)                       # an export below its cap
    w = W(0, 2)
    before = {c["day"]: c for c in cells([Rule("parts", files=(part1, part2))], w)}
    assert [before[d]["code"] for d in sorted(before)] == ["capped", "covered"]
    merged = FS(3, 0, 2, capped=part1.capped or part2.capped, qualifiers={"cap_not_evaluable"})
    after = {c["day"]: c for c in cells([Rule("merged", files=(merged,))], w)}
    assert [after[d]["code"] for d in sorted(after)] == ["capped", "capped"]
    assert all(c["qualifiers"] == ["cap_not_evaluable"] for c in after.values())

    def key(cs):
        return {("ual", "search-unifiedauditlog", "mailbox", d): c for d, c in cs.items()}
    assert _not_better(key(before), key(after)) == []
    read_uncapped = FS(3, 0, 2, qualifiers={"cap_not_evaluable"})
    wrong = {c["day"]: c for c in cells([Rule("merged", files=(read_uncapped,))], w)}
    assert _not_better(key(before), key(wrong)) == [
        f"{('ual', 'search-unifiedauditlog', 'mailbox', T(0).date().isoformat())}: became covered",
        f"{('ual', 'search-unifiedauditlog', 'mailbox', T(0).date().isoformat())}: capped became covered"]
    # without a cap in any part, the merged file is covered with the limit stated, never plainly covered
    clean = FS(4, 0, 2, qualifiers={"cap_not_evaluable"})
    got = cells([Rule("clean", files=(clean,))], w)
    assert {(c["code"], tuple(c["qualifiers"])) for c in got} == {("covered", ("cap_not_evaluable",))}
    assert cv.describe(got[0]).startswith("covered, with limits")
