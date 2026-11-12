"""Identity resolution (valkyrie_ir.identity): observations, clusters and the basis of every link.

Fixtures: synthetic. No Microsoft 365 parser exists yet, so the observations are built by hand (each marked
synthetic=True), with the field names and list layout of the UAL and sign-in schemas as design sections 6.6 and 6.12
describe them (UserId and UserKey of a UAL record, userId and userPrincipalName of a sign-in record, an Actor list
whose entries carry ID and Type). Every value is invented: .example domains, GUIDs made for the test.
"""

import duckdb
import pytest

from valkyrie_ir import fields, identity
from valkyrie_ir.identity import Observation

OID_A = "11111111-2222-4333-8444-555555555555"
OID_B = "99999999-8888-4777-8666-555555555555"


def obs(table, rid, field, key_type, raw, role="actor", subject="actor"):
    return Observation(table, rid, field, key_type, raw, role, subject, synthetic=True)


def test_values_of_one_subject_in_one_record_merge():
    """An object ID and a UPN in one sign-in record; a UPN and a UserKey (PUID) in one UAL record."""
    res = identity.resolve_observations([
        obs("m365_signin", "s1", "user_object_id", "object_id", OID_A),
        obs("m365_signin", "s1", "upn_raw", "upn", "jo@contoso.example"),
        obs("m365_ual", "u1", "user_id_raw", "upn", "jo@contoso.example"),
        obs("m365_ual", "u1", "user_key", "puid", "10032001A2B3C4D5"),
        obs("m365_ual", "u2", "user_key", "puid", "10032001A2B3C4D5"),
    ])
    (c,) = res.clusters
    assert [(m.key_type, m.key_exact, m.records) for m in c.members] == [
        ("object_id", OID_A, [("m365_signin", "s1")]),
        ("puid", "10032001A2B3C4D5", [("m365_ual", "u1"), ("m365_ual", "u2")]),
        ("upn", "jo@contoso.example", [("m365_signin", "s1"), ("m365_ual", "u1")])]
    assert sorted((x["record_id"], tuple(x["key_types"])) for x in c.record_links) == [
        ("s1", ("object_id", "upn")), ("u1", ("puid", "upn"))]
    assert not c.ambiguous and res.links == []


def test_a_guid_is_one_key_in_any_of_its_written_forms():
    res = identity.resolve_observations([
        obs("m365_signin", "s1", "user_object_id", "object_id", OID_A.upper()),
        obs("m365_signin", "s2", "user_object_id", "object_id", "{" + OID_A + "}"),
    ])
    assert len(res.clusters) == 1 and res.clusters[0].keys("object_id") == [OID_A]


def test_case_variants_of_a_userid_are_two_clusters_and_one_heuristic_link():
    res = identity.resolve_observations([
        obs("m365_ual", "u1", "user_id_raw", "upn", "Jo.Smith@Contoso.example"),
        obs("m365_ual", "u2", "user_id_raw", "upn", "jo.smith@contoso.example"),
        obs("m365_ual", "u3", "user_id_raw", "upn", "jo.smith@contoso.example"),
    ])
    assert len(res.clusters) == 2
    (li,) = res.links
    assert li.basis == "heuristic" and li.reason == "case_folded_upn"
    assert li.clusters == ("cluster-1", "cluster-2")
    assert li.records == (("m365_ual", "u1"), ("m365_ual", "u2"), ("m365_ual", "u3"))
    assert res.summary()["heuristic_links"] == {"case_folded_upn": 1}


def test_a_guest_upn_links_to_its_home_address_without_merging():
    res = identity.resolve_observations([
        obs("m365_ual", "u1", "user_id_raw", "upn", "kim_partner.example#EXT#@contoso.onmicrosoft.example"),
        obs("m365_ual", "u2", "user_id_raw", "upn", "Kim@Partner.example"),
    ])
    assert len(res.clusters) == 2
    assert [(li.reason, li.basis) for li in res.links] == [("ext_guest_form", "heuristic")]
    assert identity.guest_home("kim_partner.example#EXT#@contoso.onmicrosoft.example") == "kim@partner.example"
    assert identity.guest_home("first_last@contoso.example") is None
    assert identity.guest_home("nounderscore#EXT#@contoso.example") is None


def test_display_names_link_heuristically_and_never_merge():
    """Two people can share a display name: each joins its own subject's cluster, and the clusters are linked."""
    res = identity.resolve_observations([
        obs("m365_signin", "s1", "upn_raw", "upn", "jo@contoso.example"),
        obs("m365_signin", "s1", "display_name", "display_name", "Jo  Smith"),
        obs("m365_signin", "s2", "upn_raw", "upn", "jsmith@contoso.example"),
        obs("m365_signin", "s2", "display_name", "display_name", "jo smith"),
        obs("m365_signin", "s3", "display_name", "display_name", "Jo Smith"),   # alone: its own cluster
    ])
    assert len(res.clusters) == 3
    assert {li.reason for li in res.links} == {"display_name"} and len(res.links) == 3
    jo = res.cluster_of("upn", "jo@contoso.example")
    assert {m.key_type for m in jo.members} == {"upn", "display_name"}


def test_conflicting_object_ids_make_a_cluster_ambiguous():
    """A UPN reused for a second account links two object IDs."""
    res = identity.resolve_observations([
        obs("m365_signin", "s1", "user_object_id", "object_id", OID_A),
        obs("m365_signin", "s1", "upn_raw", "upn", "desk@contoso.example"),
        obs("m365_signin", "s2", "user_object_id", "object_id", OID_B),
        obs("m365_signin", "s2", "upn_raw", "upn", "desk@contoso.example"),
        obs("m365_signin", "s3", "user_object_id", "object_id", "aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee"),
    ])
    amb = [c for c in res.clusters if c.ambiguous]
    assert len(amb) == 1 and amb[0].ambiguous_why == ("object_id",) and sorted(amb[0].keys("object_id")) == sorted(
        [OID_A, OID_B])
    assert res.summary()["ambiguous"] == 1 and res.summary()["clusters"] == 2


def test_a_service_principal_prefix_is_a_label_not_a_type():
    res = identity.resolve_observations([
        obs("m365_ual", "u1", "user_id_raw", "upn", "ServicePrincipal_" + OID_A),
        obs("m365_ual", "u2", "user_id_raw", "upn", "jo@contoso.example"),
    ])
    sp = res.cluster_of("upn", "ServicePrincipal_" + OID_A)
    assert sp.labels == ("service_principal_prefix",) and [m.key_type for m in sp.members] == ["upn"]
    assert res.cluster_of("upn", "jo@contoso.example").labels == ()
    assert res.summary()["labeled"] == {"service_principal_prefix": 1, "non_identifying": 0}


def test_a_mixed_actor_list_keeps_a_user_and_an_app_apart():
    """The Actor list of a UAL record type 8 entry can name a user and a first-party application together; each
    entry is its own subject, read by its type, and the application's entry takes the role client_app."""
    spec = fields.FieldSpec("actor", "Actor", "identity", role="actor", multi=True)
    entries = fields.list_entries(spec, [{"ID": "jo@contoso.example", "Type": 5},
                                         {"ID": "10032001A2B3C4D5", "Type": 3},
                                         {"ID": "Microsoft Office", "Type": 1},
                                         {"ID": "", "Type": 5},
                                         {"ID": "x", "Type": 99},
                                         "not an object"], id_key="ID", type_key="Type")
    types = {5: ("upn", None), 3: ("puid", None), 1: ("display_name", "client_app")}
    got, skipped = identity.from_list_entries("m365_ual", "u8", entries, types, synthetic=True)
    assert [(o.subject, o.key_type, o.role) for o in got] == [
        ("actor[0]", "upn", "actor"), ("actor[1]", "puid", "actor"), ("actor[2]", "display_name", "client_app")]
    assert [(s["index"], s["why"]) for s in skipped] == [(3, "state empty"), (4, "type not in the field map"),
                                                         (5, "state unparseable")]
    res = identity.resolve_observations(got + [obs("m365_ual", "u8", "object_id", "object_id", OID_A,
                                                   role="target", subject="target")])
    assert len(res.clusters) == 4   # never merged into one principal
    subset = res.actor_subset("m365_ual", "u8")
    assert len(subset["initiator"]) == 2 and len(subset["acting_app"]) == 1 and len(subset["target"]) == 1
    assert subset["effective_identity"] == []
    assert set(subset["acting_app"]).isdisjoint(subset["initiator"])


def test_one_subject_has_one_role():
    with pytest.raises(identity.IdentityError) as e:
        identity.resolve_observations([obs("m365_ual", "u1", "user_id_raw", "upn", "jo@contoso.example"),
                                       obs("m365_ual", "u1", "target_upn", "upn", "kim@contoso.example",
                                           role="target")])
    assert "one subject has one role" in str(e.value) and "contoso" not in str(e.value)


@pytest.mark.parametrize("bad, msg", [
    (dict(key_type="email"), "key_type is not one of"),
    (dict(role="owner"), "role is not one of"),
    (dict(key_raw="  "), "key_raw is empty"),
    (dict(key_raw=None), "key_raw is empty"),
    (dict(subject="Actor 1"), "subject is not"),
    (dict(record_id=""), "no record_id"),
    (dict(field="UserId"), "field is not"),
])
def test_an_observation_that_does_not_fit_is_refused_without_its_value(bad, msg):
    kw = dict(record_table="m365_ual", record_id="u1", field="user_id_raw", key_type="upn",
              key_raw="secret.person@contoso.example", role="actor", subject="actor")
    kw.update(bad)
    with pytest.raises(identity.IdentityError) as e:
        Observation(**kw).check()
    assert msg in str(e.value) and "secret.person" not in str(e.value)


def test_a_store_without_identity_observations_is_not_evaluable_not_empty():
    con = duckdb.connect(":memory:")
    try:
        res = identity.resolve(con)
        assert not res.evaluable and res.reason == identity.NOT_EVALUABLE and res.clusters == []
        assert res.summary() == {"evaluable": False, "reason": identity.NOT_EVALUABLE}
        assert res.actor_subset("m365_ual", "u1") == {"not_evaluable": identity.NOT_EVALUABLE}
        con.execute(identity.IDENTITY_OBS_SCHEMA)
        rows = [(1, "m365_signin", "s1", "user_object_id", "actor", "object_id", OID_A, OID_A, "actor"),
                (1, "m365_signin", "s1", "upn_raw", "actor", "upn", "Jo@contoso.example", "jo@contoso.example",
                 "actor"),
                (2, "m365_ual", "u1", "user_id_raw", "actor", "upn", "jo@contoso.example", "jo@contoso.example",
                 "actor")]
        con.executemany(f"INSERT INTO {identity.IDENTITY_OBS_TABLE} VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)", rows)
        res = identity.resolve(con)
    finally:
        con.close()
    assert res.evaluable and len(res.clusters) == 2 and [li.reason for li in res.links] == ["case_folded_upn"]
    assert res.summary() == {"evaluable": True, "observations": 3, "clusters": 2, "ambiguous": 0,
                             "labeled": {"service_principal_prefix": 0, "non_identifying": 0},
                             "heuristic_links": {"case_folded_upn": 1}}


def test_the_summary_holds_no_identity_value():
    res = identity.resolve_observations([obs("m365_ual", "u1", "user_id_raw", "upn", "secret@contoso.example"),
                                         obs("m365_ual", "u2", "user_id_raw", "upn", "Secret@contoso.example")])
    assert "secret" not in repr(res.summary()).lower() and "contoso" not in repr(res.summary())


def test_key_norm_and_the_table_definition():
    assert obs("t", "r", "f", "upn", "Jo@Contoso.example").key_norm == "jo@contoso.example"
    assert obs("t", "r", "f", "display_name", " Jo \t Smith ").key_norm == "jo smith"
    assert obs("t", "r", "f", "object_id", OID_A.upper()).key_norm == OID_A
    assert obs("t", "r", "f", "object_id", "not-a-guid").key_exact == "not-a-guid"   # kept as written
    assert "subject      VARCHAR NOT NULL" in identity.IDENTITY_OBS_SCHEMA
    assert "evidence_id  INTEGER NOT NULL" in identity.IDENTITY_OBS_SCHEMA
    assert set(identity.MERGE_KEYS) == set(identity.KEY_TYPES) - {"display_name"}


# ----- ambiguity over every conflicting key type, and the all-zero GUID (M2 review) ---------------------------

@pytest.mark.parametrize("key_type, a, b", [("puid", "1003BFFD00000001", "1003BFFD00000002"),
                                            ("sid", "S-1-5-21-1-2-3-1001", "S-1-5-21-1-2-3-1002"),
                                            ("app_id", OID_A, OID_B),
                                            ("object_id", OID_A, OID_B),
                                            ("sp_object_id", OID_A, OID_B)])
def test_a_cluster_with_two_values_of_a_conflicting_key_is_ambiguous(key_type, a, b):
    """Case A of the review: one UPN shared by two records whose PUIDs differ links two principals; the cluster
    says so."""
    res = identity.resolve_observations([
        obs("m365_ual", "r1", "user_id", "upn", "app@sharepoint"), obs("m365_ual", "r1", "user_key", key_type, a),
        obs("m365_ual", "r2", "user_id", "upn", "app@sharepoint"), obs("m365_ual", "r2", "user_key", key_type, b)])
    (c,) = res.clusters
    assert c.ambiguous and c.ambiguous_why == (key_type,)
    assert set(identity.CONFLICT_KEYS) == {"object_id", "sp_object_id", "puid", "sid", "app_id"}


def test_two_upns_in_one_cluster_are_not_ambiguous():
    """A renamed user: one object ID with its old and new UPN."""
    res = identity.resolve_observations([
        obs("m365_signin", "s1", "user_id", "object_id", OID_A),
        obs("m365_signin", "s1", "upn", "upn", "jo@a.example"),
        obs("m365_signin", "s2", "user_id", "object_id", OID_A),
        obs("m365_signin", "s2", "upn", "upn", "jo.b@a.example")])
    (c,) = res.clusters
    assert sorted(c.keys("upn")) == ["jo.b@a.example", "jo@a.example"] and not c.ambiguous


@pytest.mark.parametrize("nil", ["00000000-0000-0000-0000-000000000000", "{00000000-0000-0000-0000-000000000000}",
                                 "00000000000000000000000000000000", "urn:uuid:00000000-0000-0000-0000-000000000000"])
@pytest.mark.parametrize("key_type", ["object_id", "app_id", "sp_object_id", "mailbox_guid"])
def test_the_all_zero_guid_links_nothing(nil, key_type):
    """Case B of the review: two sign-ins of different users that both carry the all-zero GUID stay two principals;
    the value is labeled, and it makes no cluster ambiguous."""
    res = identity.resolve_observations([
        obs("m365_signin", "s1", "user_id", key_type, nil), obs("m365_signin", "s1", "upn", "upn", "alice@x.example"),
        obs("m365_signin", "s2", "user_id", key_type, "00000000-0000-0000-0000-000000000000"),
        obs("m365_signin", "s2", "upn", "upn", "bob@y.example"),
        obs("m365_signin", "s3", "user_id", key_type, OID_A),
        obs("m365_signin", "s3", "upn", "upn", "alice@x.example")])
    assert len(res.clusters) == 2
    alice, bob = res.cluster_of("upn", "alice@x.example"), res.cluster_of("upn", "bob@y.example")
    assert alice is not bob and not alice.ambiguous and not bob.ambiguous
    assert "non_identifying" in alice.labels and "non_identifying" in bob.labels
    assert res.summary()["labeled"]["non_identifying"] == 2
    assert not identity.Observation("t", "r", "f", key_type, nil, "actor", "a").identifying
    # the same text under a key type that is not a GUID is an ordinary value
    assert identity.Observation("t", "r", "f", "puid", nil, "actor", "a").identifying
