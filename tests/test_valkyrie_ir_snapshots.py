"""The snapshot library (valkyrie_ir.snapshots): kinds, snapshots, completeness, merged state, "time unknown" and the
differences between snapshots; and a check that the SendGrid configuration tests that run on it
(tests/test_valkyrie_ir_snapshots_lib_*.py) reach every function the fixture replaces.

Fixtures: SYNTHETIC responses and objects, written in this file in the shape the library reads (the shape of the
SendGrid configuration pack's sg_cfg_response and sg_cfg_object rows); the kinds are illustrations, not a vendor's.
The SendGrid scenario is that of tests/test_valkyrie_ir_config_followup.py (schema-derived fixtures).
"""

from datetime import datetime, timedelta

import pytest

from valkyrie_ir import snapshots as lib

T0 = datetime(2026, 11, 1, 9, 0, 0)
SPAN = 3600


def _rule(rs):
    return (lib.INCOMPLETE, "a page cursor is still open") if any(r.get("cursor_open") for r in rs) \
        else (lib.COMPLETE, "")


KIND = lib.SnapshotKind("domain", ("GET /domains",), ("id",), ("created_utc",), ("verified", "federated"), (),
                        completeness_rule=_rule, ignored_fields=("etag",))
KINDS = {"domain": KIND}


def _resp(snap, t, **kw):
    return {"evidence_id": kw.pop("eid", 1), "kind": "domain", "snapshot": snap, "view": None, "collected_utc": t,
            "date_utc": kw.pop("date", None), "failed": kw.pop("failed", False),
            "records_rejected": kw.pop("rejected", 0), **kw}


def _obj(snap, key, attrs, t, ordinal=1, eid=1, created=None):
    return {"evidence_id": eid, "ordinal": ordinal, "record_id": f"{snap}-{key}-{ordinal}", "kind": "domain",
            "object_key": key, "attrs": attrs, "time_basis": "response", "date_utc": None, "collected_utc": t,
            "snapshot": snap, "view": None, "created_utc": created}


def test_a_kind_declares_its_key_and_its_rule():
    assert KIND.key_fields == ("id",) and KIND.completeness_rule([]) == (lib.COMPLETE, "")
    with pytest.raises(ValueError):
        lib.SnapshotKind("x", (), (), (), None, ())
    with pytest.raises(ValueError):
        lib.SnapshotKind("x", (), ("id",), (), ("a",), (), ignored_fields=("a",))
    bare = lib.SnapshotKind("x", (), ("id",), (), None, ())
    assert bare.completeness_rule([]) == (lib.NOT_EVALUABLE, "no completeness rule is declared for this kind")


def test_the_label_defaults_to_the_collection_time():
    assert lib.label({"snapshot": "S1", "collected_utc": "2026-11-01T09:00:00Z"}) == "S1"
    assert lib.label({"collected_utc": "2026-11-01T09:00:00Z"}) == "2026-11-01T09:00:00Z"


def test_snapshots_are_grouped_by_label_in_collection_order():
    rs = [_resp("S2", T0 + timedelta(days=1), eid=2), _resp("S1", T0, eid=1, region="eu"),
          _resp("S1", T0 + timedelta(minutes=5), eid=3, date=T0)]
    s1, s2 = lib.group(rs, SPAN, collect={"regions": "region"})
    assert (s1["snapshot"], s2["snapshot"]) == ("S1", "S2")
    assert s1["evidence_ids"] == [1, 3] and s1["regions"] == {"eu"} and s1["date_first"] == T0
    assert not s1["mixed_times"]
    (late,) = lib.group([_resp("S", T0), _resp("S", T0 + timedelta(hours=2))], SPAN)
    assert late["mixed_times"] and lib.mixed(late["responses"], SPAN) == (T0, T0 + timedelta(hours=2))


def test_completeness_from_the_rule_never_complete_with_a_rejected_element_or_mixed_times():
    assert lib.completeness(KIND, [], SPAN)["state"] == lib.NOT_PULLED
    assert lib.completeness(KIND, [_resp("S", T0)], SPAN)["state"] == lib.COMPLETE
    c = lib.completeness(KIND, [_resp("S", T0, cursor_open=True)], SPAN)
    assert (c["state"], c["reason"]) == (lib.INCOMPLETE, "a page cursor is still open")
    c = lib.completeness(KIND, [_resp("S", T0, rejected=2)], SPAN)
    assert c["state"] == lib.INCOMPLETE and c["rejected"] == 2 and lib.REJECTED in c["reason"]
    c = lib.completeness(KIND, [_resp("S", T0), _resp("S", T0 + timedelta(hours=3))], SPAN)
    assert c["state"] == lib.INCOMPLETE and lib.MIXED in c["reason"]
    c = lib.completeness(KIND, [_resp("S", T0, failed=True, rejected=5)], SPAN)
    assert c["rejected"] == 0                     # a failed response holds no element
    bad = lib.SnapshotKind("x", (), ("id",), (), None, (), completeness_rule=lambda rs: ("fine", ""))
    with pytest.raises(ValueError):
        lib.completeness(bad, [_resp("S", T0)], SPAN)


def test_copies_merge_into_one_object_and_differences_within_a_snapshot_are_listed():
    a = _obj("S", "d1", {"verified": False, "etag": "1"}, T0, ordinal=1)
    b = _obj("S", "d1", {"verified": True, "etag": "2"}, T0 + timedelta(minutes=1), ordinal=2)
    m = lib.merge([b, a], KIND)
    assert m["attrs"] == {"verified": True, "etag": "2"} and m["differs"] == ["verified"]   # etag is ignored
    assert m["copies"] == 2 and m["record_ids"] == [a["record_id"], b["record_id"]]
    lean = lib.SnapshotKind("domain", (), ("id",), ("created_utc",), None, (), lean=True)
    m = lib.merge([_obj("S", "d1", {"verified": True}, T0), _obj("S", "d1", {"verified": None}, T0, ordinal=2)],
                  lean)
    assert m["attrs"] == {"verified": True} and m["differs"] == []


def test_an_object_without_a_time_is_time_unknown():
    st = lib.states([_obj("S", "d1", {}, T0), _obj("S", "d2", {}, T0, ordinal=2, created=T0)], KINDS.__getitem__)
    objs = st[("S", None)]["domain"]
    assert lib.time_state(objs["d1"]) == lib.TIME_UNKNOWN and lib.time_state(objs["d2"]) is None


def _case(*snaps):
    """(snapshots with completeness, states) of snapshots given as (label, offset in days, objects, rule kwargs)."""
    resp, objs = [], []
    for label, day, attrs, kw in snaps:
        t = T0 + timedelta(days=day)
        resp.append(_resp(label, t, **kw))
        objs += [_obj(label, key, a, t, ordinal=i + 1) for i, (key, a) in enumerate(attrs.items())]
    st = lib.states(objs, KINDS.__getitem__)
    ss = lib.group(resp, SPAN)
    for s in ss:
        s["kinds"] = {"domain": lib.completeness(KIND, [r for r in s["responses"] if r["kind"] == "domain"], SPAN)}
    return ss, st


def _rows(ss, st):
    return [(d["from_snapshot"], d["to_snapshot"], d["change"], d["key"], d["field"], d["old"], d["new"],
             d["reason"]) for d in lib.differences(ss, st, KINDS)]


def test_differences_between_two_complete_snapshots():
    ss, st = _case(("S1", 0, {"a": {"verified": False, "etag": "1"}, "b": {}}, {}),
                   ("S2", 1, {"a": {"verified": True, "etag": "9"}, "c": {}}, {}))
    assert _rows(ss, st) == [("S1", "S2", "added", "c", None, None, None, None),
                             ("S1", "S2", "removed", "b", None, None, None, None),
                             ("S1", "S2", "changed", "a", "verified", False, True, None)]


def test_a_partial_snapshot_between_never_hides_a_change_and_reads_not_comparable():
    ss, st = _case(("S1", 0, {"a": {"federated": False}}, {}),
                   ("S2", 1, {}, {"cursor_open": True}),
                   ("S3", 2, {"a": {"federated": True}}, {}))
    assert _rows(ss, st) == [("S1", "S2", "not comparable", None, None, None, None, "incomplete in S2"),
                             ("S1", "S3", "changed", "a", "federated", False, True, None)]


def test_snapshots_that_did_not_pull_a_kind_after_the_last_that_held_it_read_not_comparable():
    ss, st = _case(("S1", 0, {"a": {}}, {}), ("S2", 1, {}, {}), ("S3", 2, {}, {}))
    ss[2]["kinds"] = {}          # S3 did not pull the kind at all
    ss[1]["kinds"]["domain"] = lib.completeness(KIND, [], SPAN)
    assert _rows(ss, st) == [("S1", "S3", "not comparable", None, None, None, None,
                              "not pulled in S2; not pulled in S3")]


def test_the_sendgrid_state_tests_reach_every_replaced_function(tmp_path, on_library):
    from tests import snapshots_on_library as adapter
    from tests import test_valkyrie_ir_config_followup as followup
    adapter.CALLS.clear()
    followup.test_an_empty_complete_key_list_reads_none_never_not_pulled(tmp_path)
    assert {name.strip("_") for name in adapter.REPLACED} == {"states", "diff_fields", "set_changes", "mixed",
                                                              "snapshots"}
    for name in ("states", "mixed", "snapshots"):
        assert adapter.CALLS[name] > 0, name


def test_a_sendgrid_scenario_with_two_snapshots_reaches_the_difference_functions(tmp_path, on_library):
    from tests import snapshots_on_library as adapter
    from tests import test_valkyrie_ir_config as config
    adapter.CALLS.clear()
    config.test_two_snapshots_differences_and_leads(tmp_path)
    assert adapter.CALLS["set_changes"] > 0 and adapter.CALLS["diff_fields"] > 0


from tests.snapshots_on_library import on_library  # noqa: E402,F401
