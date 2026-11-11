"""Field states, the m365_field_stats table and roles in field maps (valkyrie_ir.fields).

Fixtures: SYNTHETIC values and field maps written in this file. The field and column names in the example maps
are illustrations of the API, not a vendor's schema, and none of the values is a capture.
"""

import pytest

from valkyrie_ir import fields as fl
from valkyrie_ir.fields import MISSING, FieldMap, FieldSpec, FieldStats, classify


def test_the_states_and_roles_are_the_designs():
    assert fl.STATES == ("populated", "empty", "null", "absent_or_empty", "not_in_export", "not_in_schema",
                         "vendor_placeholder", "enum_mask_possible", "redacted", "unparseable",
                         "serialization_damaged", "truncated_depth", "ambiguous")
    assert set(fl.MEANINGS) == set(fl.STATES)
    assert set(fl.FLAG_STATES) <= set(fl.STATES)
    assert fl.ROLES == ("actor", "effective_identity", "target", "recipient", "sender", "client_app", "resource",
                        "device", "proxy")


# value, classify arguments, expected state: one line or more per state
CASES = [
    ("alice-key", {"source": "json"}, "populated"),
    (0, {"source": "json"}, "populated"),
    (False, {"source": "json"}, "populated"),
    ("x", {"source": "csv"}, "populated"),
    ("", {"source": "json"}, "empty"),
    ([], {"source": "json"}, "empty"),
    ({}, {"source": "json"}, "empty"),
    (None, {"source": "json"}, "null"),
    ("", {"source": "csv"}, "absent_or_empty"),
    (None, {"source": "csv"}, "absent_or_empty"),
    (MISSING, {"source": "csv"}, "not_in_export"),
    (MISSING, {"source": "json"}, "not_in_export"),
    (MISSING, {"source": "json", "in_schema": False}, "not_in_schema"),
    (None, {"source": "json", "in_schema": False}, "not_in_schema"),
    ("PLACEHOLDER-A", {"source": "json", "placeholders": {"PLACEHOLDER-A"}}, "vendor_placeholder"),
    ("member-x", {"source": "json", "enum_mask": True}, "enum_mask_possible"),
    (None, {"source": "json", "enum_mask": True}, "enum_mask_possible"),
    ("PLACEHOLDER-A", {"source": "json", "enum_mask": True, "placeholders": {"PLACEHOLDER-A"}},
     "enum_mask_possible"),
    (MISSING, {"source": "json", "enum_mask": True}, "not_in_export"),
    ("[masked]", {"source": "csv", "flag": "redacted"}, "redacted"),
    ("{not json", {"source": "csv", "flag": "unparseable"}, "unparseable"),
    ("System.Object[]", {"source": "csv", "flag": "serialization_damaged"}, "serialization_damaged"),
    ("@{a=1}", {"source": "json", "flag": "truncated_depth"}, "truncated_depth"),
    ("3/4/2025", {"source": "csv", "flag": "ambiguous"}, "ambiguous"),
    ("present", {"source": "json", "in_schema": False}, "populated"),
]


@pytest.mark.parametrize("value, kw, state", CASES)
def test_classify(value, kw, state):
    assert classify(value, **kw) == state


def test_every_state_is_produced_by_a_case():
    assert {s for *_, s in CASES} == set(fl.STATES)


@pytest.mark.parametrize("kw", [{"source": "xml"}, {"source": "json", "flag": "populated"},
                                {"source": "json", "flag": "not_in_export"}])
def test_classify_refuses_what_it_cannot_place(kw):
    with pytest.raises(ValueError):
        classify("x", **kw)


def test_field_stats_count_every_record_and_say_what_is_not_evaluable():
    st = FieldStats()
    for v in ["a", "b", "", None, MISSING, "c"]:
        st.record("client_ip", v, source="json")
    st.record("session_id", MISSING, source="json", in_schema=False)
    assert st.counts("client_ip") == {"populated": 3, "empty": 1, "null": 1, "not_in_export": 1}
    assert st.evaluable("client_ip") == {"field": "client_ip", "read": True, "populated": 3, "not_evaluable": 3,
                                         "by_state": {"empty": 1, "null": 1, "not_in_export": 1}}
    assert st.evaluable("session_id")["populated"] == 0 and st.evaluable("session_id")["not_evaluable"] == 1
    assert st.rows(4) == [(4, "client_ip", "populated", 3), (4, "client_ip", "empty", 1),
                          (4, "client_ip", "null", 1), (4, "client_ip", "not_in_export", 1),
                          (4, "session_id", "not_in_schema", 1)]


def test_a_field_never_read_is_not_evaluable_never_zero():
    e = FieldStats().evaluable("user_agent")
    assert e["read"] is False and e["populated"] is None and e["not_evaluable"] is None


def test_field_stats_merge_and_refuse_bad_input():
    a, b = FieldStats(), FieldStats()
    a.add("operation", "populated", 2)
    b.add("operation", "populated", 3)
    b.add("operation", "unparseable")
    a.merge(b)
    assert a.counts("operation") == {"populated": 5, "unparseable": 1}
    for args in [("Operation", "populated"), ("op", "none"), ("op", "populated", 0), ("op", "populated", True)]:
        with pytest.raises(ValueError):
            a.add(*args)
    with pytest.raises(ValueError):
        a.rows(0)


def test_the_m365_field_stats_table_takes_the_rows():
    duckdb = pytest.importorskip("duckdb")
    con = duckdb.connect()
    con.execute(fl.FIELD_STATS_SCHEMA)
    con.execute(fl.FIELD_STATS_SCHEMA)                       # IF NOT EXISTS
    cols = con.execute("SELECT column_name, data_type, is_nullable FROM information_schema.columns "
                       "WHERE table_name = 'm365_field_stats' ORDER BY ordinal_position").fetchall()
    assert cols == [("evidence_id", "INTEGER", "NO"), ("field", "VARCHAR", "NO"), ("state", "VARCHAR", "NO"),
                    ("n", "BIGINT", "NO")]
    st = FieldStats()
    st.add("ual_id", "populated", 9611)
    st.add("audit_data", "unparseable", 3)
    assert fl.insert_rows(con, st.rows(1)) == 2
    assert fl.insert_rows(con, []) == 0
    assert con.execute("SELECT field, state, n FROM m365_field_stats ORDER BY field").fetchall() == [
        ("audit_data", "unparseable", 3), ("ual_id", "populated", 9611)]
    with pytest.raises(ValueError):
        fl.insert_rows(con, [(1, "x", "zero", 1)])


def test_the_table_is_not_registered_by_any_pack_yet():
    from valkyrie_ir import registry, store
    assert fl.FIELD_STATS_TABLE.startswith("m365_")
    assert fl.FIELD_STATS_TABLE not in store.all_tables() and fl.FIELD_STATS_TABLE not in registry.tables()


# ----- roles in field maps -------------------------------------------------------------------------------------

def _map(*specs):
    return FieldMap("example.shape", tuple(specs))


def test_a_field_map_declares_the_role_of_each_identity_and_ip_field():
    m = _map(FieldSpec("user_id", "UserId", "identity", "actor"),
             FieldSpec("client_ip", "ClientIP", "ip", "actor"),
             FieldSpec("recipients", "Recipients", "identity", "recipient", multi=True),
             FieldSpec("proxy_ip", "ProxyIP", "ip", "proxy"),
             FieldSpec("operation", "Operation", "other")).check()
    assert [f.name for f in fl.actor_fields(m)] == ["user_id", "client_ip"]
    assert [f.name for f in m.with_role("recipient")] == ["recipients"]
    assert m.field("operation").kind == "other"
    with pytest.raises(KeyError):
        m.field("nope")
    with pytest.raises(ValueError):
        m.with_role("owner")


@pytest.mark.parametrize("specs, problem", [
    ((FieldSpec("user_id", "UserId", "identity"),), "declares no role"),
    ((FieldSpec("client_ip", "ClientIP", "ip", "owner"),), "declares no role"),
    ((FieldSpec("operation", "Operation", "other", "actor"),), "only identity and ip fields"),
    ((FieldSpec("x", "X", "blob"),), "kind"),
    ((FieldSpec("x", "", "other"),), "no source"),
    ((FieldSpec("Bad Name", "X", "other"),), "lower-case identifier"),
    ((FieldSpec("x", "X", "other"), FieldSpec("x", "Y", "other")), "more than once"),
    ((FieldSpec("x", "X", "ip", "actor", multi=True),), "list of principals"),
    ((FieldSpec("sender", "From", "identity", "actor"), FieldSpec("rcpt", "From", "identity", "recipient")),
     "never an actor's"),
    ((FieldSpec("ip", "ClientIP", "ip", "actor"), FieldSpec("px", "ClientIP", "ip", "proxy")), "never an actor's"),
])
def test_a_field_map_that_breaks_a_role_rule_is_refused(specs, problem):
    m = _map(*specs)
    assert any(problem in p for p in m.problems()), m.problems()
    with pytest.raises(ValueError):
        m.check()


def test_every_role_can_be_declared():
    m = _map(*(FieldSpec(f"f_{r}", f"Col{i}", "identity", r) for i, r in enumerate(fl.ROLES)))
    assert m.check() and [len(m.with_role(r)) for r in fl.ROLES] == [1] * len(fl.ROLES)


def test_a_list_of_principals_is_read_entry_by_entry_never_merged():
    spec = FieldSpec("actors", "Actor", "identity", "actor", multi=True)
    entries = [{"K": "user-0a1b2c3d", "T": 5}, {"K": "First-party app name", "T": 1}, {"T": 2}, "not an object",
               {"K": "", "T": 3}]
    obs = fl.list_entries(spec, entries, id_key="K", type_key="T")
    assert [(o["index"], o["state"], o["value"], o["type_raw"]) for o in obs] == [
        (0, "populated", "user-0a1b2c3d", 5), (1, "populated", "First-party app name", 1),
        (2, "not_in_export", None, 2), (3, "unparseable", "not an object", None), (4, "empty", "", 3)]
    assert {o["role"] for o in obs} == {"actor"}
    assert fl.list_entries(spec, MISSING, id_key="K", type_key="T") == []
    assert fl.list_entries(spec, {"K": "x"}, id_key="K", type_key="T")[0]["state"] == "unparseable"
    with pytest.raises(ValueError):
        fl.list_entries(FieldSpec("u", "U", "identity", "actor"), [], id_key="K", type_key="T")
