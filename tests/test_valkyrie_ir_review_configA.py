"""Regression tests for the account configuration pack (--source sendgrid-config): the state merged per request across
snapshots, objects counted once, the forwarding settings and a teammate's subuser access read per request, scopes
that one snapshot does not give, the differences of a kind read per teammate at scale, the lead on a key with sends
when no snapshot pulled the parent account's key list, the lead on 'enabled', a failed cursor page, and the copy of
a webhook the other packs read.

Every response is synthetic and schema-derived (tests/sg_config_fixtures.py, from the SendGrid OpenAPI
specification), not a capture; the activity records are written in the documented CSV export columns.
"""

import csv
import json
import time
from datetime import datetime
from pathlib import Path

import duckdb

from tests import sg_config_fixtures as fx
from valkyrie_ir.cli import main
from valkyrie_ir.sendgrid import config

OK = (0, 1)
API = fx.API
T1, T2 = "2026-10-06T15:00:00Z", "2026-10-08T15:00:00Z"
HDR = ["processed", "message_id", "event", "api_key_id", "email", "originating_ip", "subject", "from"]


def _case(tmp_path) -> Path:
    root = tmp_path / "case"
    assert main(["case", "init", str(root)]) == 0
    return root


def _when(s: str) -> datetime:
    return datetime.strptime(s, "%Y-%m-%dT%H:%M:%SZ")


def _intake(root: Path, files, snapshot=None, collected=T1, *extra) -> int:
    args = ["intake", str(root)] + [str(f) for f in files] + ["--source", "sendgrid-config", "--collected-utc",
                                                               collected]
    if snapshot:
        args += ["--snapshot", snapshot]
    return main(args + list(extra))


def _one(folder: Path, name: str, url: str, body, when=T1, status=200) -> Path:
    return fx.write_response(folder, name, url, body, _when(when), status)


def _multi(folder: Path, name: str, items, when=T1) -> Path:
    """One file of several responses: items are (url, body, status, Date)."""
    folder.mkdir(parents=True, exist_ok=True)
    p = folder / f"{name}.json"
    p.write_text("".join(json.dumps(b) + "\n" for _, b, _, _ in items))
    (folder / f"{name}.request.txt").write_text("".join(f"GET {u}\n" for u, _, _, _ in items))
    (folder / f"{name}.headers.txt").write_text("".join(fx.headers(_when(d or when), s) for _, _, s, d in items))
    return p


def _snapshot(root: Path, acc, label: str, collected: str, skip=()) -> list[Path]:
    folder = root / "evidence" / f"config-{label}"
    files = fx.write_snapshot(folder, acc, collected, skip)
    fx.read_only(folder)
    assert _intake(root, files, label, collected) in OK
    return files


def _only(*names) -> tuple:
    """The skip list of fx.write_snapshot that pulls only the files named."""
    return tuple(n for n in dict.fromkeys(n for n, _, _ in fx.responses(fx.Account())) if n not in names)


def _activity(root: Path, rows, start: str, end: str, name: str = "activity.csv") -> None:
    p = root / "evidence" / name
    with open(p, "w", newline="", encoding="utf-8") as f:
        w = csv.writer(f)
        w.writerow(HDR)
        w.writerows(rows)
    p.chmod(0o444)
    assert main(["intake", str(root), str(p), "--source", "sendgrid-activity-csv", "--filter", "all",
                 "--requested-start", start, "--requested-end", end]) in OK


def _report(root: Path, *extra) -> tuple[str, dict]:
    assert main(["sendgrid", "report", str(root), *extra]) in OK
    md = sorted((root / "reports").glob("sendgrid-triage-*.md"))[-1].read_text()
    js = json.loads(sorted((root / "reports").glob("sendgrid-triage-*.json"))[-1].read_text())
    return md, js


def _results(root: Path) -> Path:
    return sorted((root / "analysis" / "valkyrie" / "results").glob("sendgrid-2*"))[-1]


def _leads(js: dict) -> list[dict]:
    return js["config"]["leads"]["top"]


def _rows(js: dict, kind: str) -> list[dict]:
    return [r for r in js["config"]["endpoints"] if r["kind"] == kind]

# ----- the state merged per request ---------------------------------------------------------------------------------

def test_a_later_snapshot_with_the_scopes_of_some_keys_keeps_the_scopes_of_the_others(tmp_path):
    root = _case(tmp_path)
    acc = fx.Account()
    _snapshot(root, acc, "S1", T1)
    k1 = acc.api_keys[0]
    folder = root / "evidence" / "config-S2"
    keys = _one(folder, "api_keys", f"{API}/api_keys?limit=100",
                {"result": [{"api_key_id": k["api_key_id"], "name": k["name"]} for k in acc.api_keys]}, when=T2)
    det = _one(folder, "api_key_details", f"{API}/api_keys/{k1['api_key_id']}",
               {"result": [{"api_key_id": k1["api_key_id"], "name": k1["name"],
                            "scopes": ["mail.send", "api_keys.create"]}]}, when=T2)
    assert _intake(root, [keys, det], "S2", T2) in OK
    md, js = _report(root)
    t = js["config"]["state"][0]["tables"]["api_key_detail"]
    assert t["snapshots"] == ["S1", "S2"] and t["state"] == "complete"
    rows = {r["api_key_id"]: r for r in t["top"]}
    assert rows[k1["api_key_id"]]["snapshot"] == "S2" and rows[k1["api_key_id"]]["scopes_count"] == 2
    assert rows["Rt7yU2iOpA5sDf8gHj1kLz"]["snapshot"] == "S1" and rows["Rt7yU2iOpA5sDf8gHj1kLz"]["scopes_count"] == 10
    assert any("dev-key" in x["text"] and "10 scope(s)" in x["text"] for x in _leads(js))   # its lead stays
    s2 = next(r for r in _rows(js, "api_key_detail") if r["snapshot"] == "S2")
    assert s2["state"] == "incomplete" and "scopes not pulled for 2 of 3 key(s)" in s2["reason"]
    assert "API keys (from snapshot `S1`, `S2`). Showing 3 of 3." in md


# ----- objects counted once ----------------------------------------------------------------------------------------

def test_a_page_pulled_twice_and_a_filtered_request_beside_the_list_count_each_object_once(tmp_path):
    root = _case(tmp_path)
    acc = fx.Account()
    acc.subusers.append({"disabled": False, "id": 222, "username": "second", "email": "s@harbor-freight-co.example"})
    folder = root / "evidence" / "c"
    keys = {"result": [{"api_key_id": k["api_key_id"], "name": k["name"]} for k in acc.api_keys]}
    f = _multi(folder, "api_keys", [(f"{API}/api_keys?limit=100", keys, 200, None)] * 2)
    g = _multi(folder, "subusers", [(f"{API}/subusers?limit=500&offset=0", acc.subusers, 200, None),
                                    (f"{API}/subusers?limit=500&username=second", acc.subusers[1:], 200, None)])
    assert _intake(root, [f], "S1") in OK
    assert _intake(root, [g], "S1") in OK
    md, js = _report(root, "--shareable")
    assert _rows(js, "api_key")[0]["objects"] == 3 and _rows(js, "subuser")[0]["objects"] == 2
    sjs = json.loads(sorted((root / "reports").glob("sendgrid-shareable-*.json"))[-1].read_text())
    counts = sjs["config"]["snapshots"][0]["objects_per_kind"]
    assert counts["API keys"] == 3 and counts["subusers"] == 2
    assert _rows(js, "teammate")[0]["objects"] is None   # not pulled: not known, never 0
    assert "teammates" not in counts


# ----- kinds read per request: the forwarding settings and a teammate's subuser access ------------------------------

def test_a_forwarding_setting_not_pulled_later_is_not_removed_and_keeps_its_lead(tmp_path):
    root = _case(tmp_path)
    acc = fx.Account()
    acc.forward_bounce = {"email": "collector@attacker-mail.example", "enabled": True}
    _snapshot(root, acc, "S1", T1)
    _snapshot(root, acc, "S2", T2, skip=("forward_bounce",))
    md, js = _report(root)
    ch = [c for c in js["config"]["changes"]["top"] if c["kind"] == "mail_forward"]
    assert not [c for c in ch if c["change"] == "removed"]
    nc = [c for c in ch if c["change"] == "not comparable"]
    assert [c["object_key"] for c in nc] == ["forward_bounce"] and "not pulled in S2" in nc[0]["reason"]
    s2 = next(r for r in _rows(js, "mail_forward") if r["snapshot"] == "S2")
    assert s2["state"] == "incomplete" and "forward_bounce was not pulled" in s2["reason"]
    texts = [x["text"] for x in _leads(js) if x["type"] == "account"]
    assert any("forward_bounce" in t and "outside the account's domains" in t for t in texts)
    rows = js["config"]["state"][0]["tables"]["mail_forward"]["top"]
    assert {r["setting"] for r in rows} == {"forward_spam", "forward_bounce"}


def _access(user: str, subs: list[int]):
    return (f"{API}/teammates/{user}/subuser_access?limit=100",
            {"has_restricted_subuser_access": True,
             "subuser_access": [{"id": s, "username": f"sub{s}", "email": f"s{s}@harbor-freight-co.example",
                                 "disabled": False, "permission_type": "admin", "scopes": []} for s in subs],
             "_metadata": {"next_params": {"limit": 100}}}, 200, None)


def test_a_teammates_subuser_access_not_pulled_later_is_not_removed(tmp_path):
    root = _case(tmp_path)
    for label, t, users in (("S1", T1, ["owner", "ops-ana"]), ("S2", T2, ["owner"])):
        f = _multi(root / "evidence" / f"c{label}", "access",
                   [_access(u, [1, 2] if u == "owner" else [3]) for u in users], t)
        assert _intake(root, [f], label, t) in OK
    md, js = _report(root)
    ch = [c for c in js["config"]["changes"]["top"] if c["kind"] == "teammate_subuser_access"]
    assert [c["change"] for c in ch] == ["not comparable"]
    assert "not pulled in S2, for the subuser access of 1 teammate(s)" in ch[0]["reason"]
    assert "ops-ana" not in ch[0]["reason"]   # a teammate's username is personal: counted, not named
    t = js["config"]["state"][0]["tables"]["teammate_subuser_access"]
    assert t["total"] == 3 and t["snapshots"] == ["S1", "S2"]
    assert {(r["teammate"], r["subuser_id"]) for r in t["top"]} == {("owner", "1"), ("owner", "2"), ("ops-ana", "3")}


def test_a_failed_cursor_page_of_one_teammate_leaves_the_others_complete(tmp_path):
    root = _case(tmp_path)
    url, body, _, _ = _access("owner", [1, 2])
    body["_metadata"] = {"next_params": {"limit": 2, "after_subuser_id": 2}}
    f = _multi(root / "evidence" / "c", "access", [
        (f"{API}/teammates/owner/subuser_access?limit=2", body, 200, None),
        (f"{API}/teammates/owner/subuser_access?limit=2&after_subuser_id=2", {"errors": [{"message": "busy"}]}, 503,
         None),
        _access("ops-ana", [3])])
    assert _intake(root, [f], "S1") in OK
    md, js = _report(root)
    row = _rows(js, "teammate_subuser_access")[0]
    assert row["state"] == "incomplete" and row["reason"] == "owner: the page after cursor 2 failed"
    assert row["objects"] == 3 and row["failed_responses"] == 1


# ----- scopes that one snapshot does not give ----------------------------------------------------------------------

def test_scopes_a_response_does_not_give_are_not_comparable_never_a_change_to_none(tmp_path):
    root = _case(tmp_path)
    acc = fx.Account()
    k1 = acc.api_keys[0]
    for label, t, scopes in (("S1", T1, None), ("S2", T2, ["mail.send"])):
        folder = root / "evidence" / f"config-{label}"
        obj = {"api_key_id": k1["api_key_id"], "name": k1["name"]}
        if scopes is not None:
            obj["scopes"] = scopes
        keys = _one(folder, "api_keys", f"{API}/api_keys?limit=100",
                    {"result": [{"api_key_id": k1["api_key_id"], "name": k1["name"]}]}, when=t)
        det = _one(folder, "api_key_details", f"{API}/api_keys/{k1['api_key_id']}", {"result": [obj]}, when=t)
        assert _intake(root, [keys, det], label, t) in OK
    md, js = _report(root)
    ch = [c for c in js["config"]["changes"]["top"] if c["kind"] == "api_key_detail"]
    assert [(c["object_key"], c["change"]) for c in ch] == [(k1["api_key_id"], "not comparable")]
    assert [(c["change"], "not known in S1" in (c["reason"] or "")) for c in ch] == [("not comparable", True)]
    csv_text = (_results(root) / "config_changes.csv").read_text(encoding="utf-8")
    assert ",changed,scopes," not in csv_text and ",not comparable,scopes," in csv_text
    assert not [x for x in _leads(js) if "had its scopes" in x["text"]]


# ----- differences of a kind read per teammate, at scale -----------------------------------------------------------

def test_differences_of_a_kind_read_per_teammate_take_linear_time():
    from valkyrie_ir.sendgrid.config import state
    n, m = 1000, 20

    def objs():
        return {f"user{i}/{j}": {"kind": "teammate_subuser_access", "record_id": f"r{i}-{j}", "attrs": {"x": 1},
                                 "times": {}} for i in range(n) for j in range(m)}
    a, b = objs(), objs()
    b["user7/3"]["attrs"] = {"x": 2}
    del b["user9/0"]
    c = {"state": state.COMPLETE, "groups": {f"user{i}": (state.COMPLETE, "") for i in range(n)}}
    t0 = time.monotonic()
    rows = state._request_differences("teammate_subuser_access", {}, {"snapshot": "S1"}, {"snapshot": "S2"}, c, c,
                                      a, b)
    took = time.monotonic() - t0
    assert sorted((r["key"], r["change"], str(r["field"])) for r in rows) == [("user7/3", "changed", "x"),
                                                                              ("user9/0", "removed", "None")]
    assert took < 2, took


# ----- a key with sends when no snapshot holds the parent account's complete key list ----------------------------

def _sends(root: Path, key: str) -> None:
    _activity(root, [["2026-10-05 10:00:00", f"m{i}", "processed", key, f"r{i}@victim.example", "203.0.113.7", "Hi",
                      "a@spoof.example"] for i in range(2)], "2026-10-01T00:00:00Z", "2026-10-12T00:00:00Z")


def test_a_key_with_sends_gets_a_lead_when_no_snapshot_pulled_the_key_list(tmp_path):
    root = _case(tmp_path / "a")
    _snapshot(root, fx.Account(), "S1", T1, skip=("api_keys", "api_key_details"))
    _sends(root, "NEWKEY1")
    md, js = _report(root)
    lead = [x for x in _leads(js) if "NEWKEY1" in x["text"]]
    assert len(lead) == 1 and lead[0]["attention"]
    assert "no snapshot holds the parent account's complete key list (`S1`: not pulled)" in lead[0]["text"]
    assert "Pull GET /v3/api_keys?limit=100" in lead[0]["text"]
    # a key list pulled in part does not place the key either
    root = _case(tmp_path / "b")
    f = _one(root / "evidence" / "c", "api_keys", f"{API}/api_keys?limit=1",
             {"result": [{"api_key_id": "Kq3vT1aXQwS9bLm2nC4dEe", "name": "production-mailer"}]})
    assert _intake(root, [f], "S1") in OK
    _sends(root, "NEWKEY1")
    md, js = _report(root)
    lead = [x for x in _leads(js) if "NEWKEY1" in x["text"]]
    assert len(lead) == 1 and "(`S1`: possibly incomplete)" in lead[0]["text"]


# ----- the lead on 'enabled' ------------------------------------------------------------------------------------------

def test_an_enabled_value_missing_from_a_response_is_not_read_as_off(tmp_path):
    root = _case(tmp_path)
    acc = fx.Account()
    _snapshot(root, acc, "S1", T1)
    acc2 = acc.clone()
    del acc2.webhooks[0]["enabled"]
    _snapshot(root, acc2, "S2", T2)
    md, js = _report(root)
    lead = next(x["text"] for x in _leads(js) if "'enabled'" in x["text"])
    assert "has 'enabled' true in the earlier snapshot and not in the response (not known) in the later one" in lead
    assert not [x for x in _leads(js) if "was turned off" in x["text"]]


# ----- the copy of a webhook the other packs read ---------------------------------------------------------------------

def test_event_webhooks_gives_the_copy_with_the_latest_date_header(tmp_path):
    root = _case(tmp_path)
    acc = fx.Account()
    later = acc.clone()
    later.webhooks[0]["enabled"] = False
    f = _multi(root / "evidence" / "c", "event_webhooks", [
        (f"{API}/user/webhooks/event/settings/all", {"webhooks": later.webhooks}, 200, "2026-10-06T15:10:00Z"),
        (f"{API}/user/webhooks/event/settings/all", {"webhooks": acc.webhooks}, 200, "2026-10-06T15:00:00Z")])
    assert _intake(root, [f], "S1") in OK
    con = duckdb.connect(str(root / "analysis" / "valkyrie" / "evidence.duckdb"), read_only=True)
    try:
        hooks = config.event_webhooks(con)
    finally:
        con.close()
    assert len(hooks) == 1 and hooks[0]["enabled"] is False   # the later response, although it is first in the file
