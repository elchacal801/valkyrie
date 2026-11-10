"""Account configuration snapshots: what makes an endpoint incomplete (rejected objects, one label at two collection
times), the account's domains per view, the checks of a response against its request line, what the manifest and the
messages keep of a request line, how identifiers, short values and receiver URLs are shown, and what 'verify' checks
of the store.

Every response is synthetic and schema-derived (tests/sg_config_fixtures.py, from the SendGrid OpenAPI
specification), not a capture.
"""

import csv
import hashlib
import json
import re
from datetime import datetime
from pathlib import Path

import duckdb
import pytest

from tests import sg_config_fixtures as fx
from valkyrie_ir.cli import main
from valkyrie_ir.sendgrid.config import catalog, intake
from valkyrie_ir.sendgrid.config.shown import Shown

OK = (0, 1)
API = fx.API
T1, T2 = "2026-10-06T15:00:00Z", "2026-10-08T15:00:00Z"
AK = f"{API}/api_keys?limit=100"
WH = f"{API}/user/webhooks/event/settings/all"


def _case(tmp_path) -> Path:
    root = tmp_path / "case"
    assert main(["case", "init", str(root)]) == 0
    return root


def _entries(root: Path) -> list[dict]:
    return json.loads((root / "case.json").read_text())["evidence"]


def _put(root: Path, snap: str, name: str, items, collected=T1, obo=None, extra=()) -> int:
    """Write the responses ``items`` ([(URL, body)]; a str body is written as it is) as one snapshot file with its
    request lines and header blocks, and intake it. Returns the exit code."""
    folder = root / "evidence" / f"cfg-{snap}{'-' + obo if obo else ''}"
    folder.mkdir(parents=True, exist_ok=True)
    p = folder / f"{name}.json"
    p.write_text("".join((b if isinstance(b, str) else json.dumps(b)) + "\n" for _, b in items), encoding="utf-8")
    (folder / f"{name}.request.txt").write_text("".join(f"GET {u}\n" for u, _ in items), encoding="utf-8")
    when = datetime.strptime(collected, "%Y-%m-%dT%H:%M:%SZ")
    (folder / f"{name}.headers.txt").write_text("".join(fx.headers(when) for _ in items), encoding="utf-8")
    args = ["intake", str(root), str(p), "--source", "sendgrid-config", "--collected-utc", collected, "--snapshot",
            snap]
    if obo:
        args += ["--on-behalf-of", obo]
    return main(args + list(extra))


def _report(root: Path, *extra) -> tuple[str, dict]:
    assert main(["sendgrid", "report", str(root), *extra]) in OK
    md = sorted((root / "reports").glob("sendgrid-triage-*.md"))[-1].read_text()
    js = json.loads(sorted((root / "reports").glob("sendgrid-triage-*.json"))[-1].read_text())
    return md, js


def _table(root: Path, name: str) -> list[dict]:
    p = sorted(root.rglob(name))[-1]
    with open(p, encoding="utf-8", newline="") as f:
        return list(csv.DictReader(f))


def _state(root: Path, snap: str, kind: str, view="parent account") -> dict:
    return next(r for r in _table(root, "config_snapshots.csv")
                if (r["snapshot"], r["view"], r["kind"]) == (snap, view, kind))


def _outputs(root: Path) -> str:
    """Every output outside the evidence, the store and the restricted folder, as one text."""
    out = []
    for p in sorted(root.rglob("*")):
        rel = p.relative_to(root).as_posix()
        if p.is_file() and not rel.startswith("evidence/") and "/restricted/" not in rel \
                and p.suffix not in (".duckdb", ".lock", ".wal"):
            out.append(p.read_text(errors="replace"))
    return "\n".join(out)


def _key(i: int, **kw) -> dict:
    return {"api_key_id": f"key{i:04d}", "name": f"n{i}", **kw}


def _activity(root: Path, rows: list[list[str]], start: str, end: str) -> None:
    p = root / "evidence" / "activity.csv"
    with open(p, "w", newline="", encoding="utf-8") as f:
        w = csv.writer(f)
        w.writerow(["processed", "message_id", "event", "api_key_id", "email", "originating_ip", "subject", "from"])
        w.writerows(rows)
    assert main(["intake", str(root), str(p), "--source", "sendgrid-activity-csv", "--filter", "all",
                 "--requested-start", start, "--requested-end", end]) in OK


# ----- a rejected object leaves its endpoint incomplete ------------------------------------------------------------

def test_a_rejected_object_makes_its_endpoint_incomplete_and_is_not_read_as_removed(tmp_path, capsys):
    root = _case(tmp_path)
    hooks = [{"id": "w1", "url": "https://a.example/x", "enabled": True},
             {"id": "w2", "url": "https://b.example/x", "enabled": True}]
    assert _put(root, "S1", "api_keys", [(AK, {"result": [_key(1), _key(2)]})]) in OK
    assert _put(root, "S1", "wh", [(WH, {"webhooks": hooks})]) in OK
    # key0002 holds an unpaired surrogate escape, webhook w2 a key given twice: both are rejected
    assert _put(root, "S2", "api_keys", [(AK, '{"result": [{"api_key_id":"key0001","name":"n1"},'
                                              '{"api_key_id":"key0002","name":"n\\ud83d"}]}')], T2) in OK
    assert _put(root, "S2", "wh", [(WH, '{"webhooks": [{"id": "w1", "url": "https://a.example/x", "enabled": true}, '
                                        '{"id": "w2", "url": "https://b.example/x", "enabled": true, '
                                        '"friendly_name": "a", "friendly_name": "b"}]}')], T2) in OK
    assert "an object missing from it is not read as removed" in capsys.readouterr().err
    md, js = _report(root)
    for kind in ("api_key", "event_webhook"):
        assert _state(root, "S1", kind)["state"] == "complete"
        row = _state(root, "S2", kind)
        assert row["state"] == "incomplete"
        assert "1 element(s) of its response(s) were rejected at intake" in row["reason"]
    changes = _table(root, "config_changes.csv")
    assert [(c["kind"], c["change"]) for c in changes] == [("api_key", "not comparable"),
                                                           ("event_webhook", "not comparable")]
    assert not any("was removed" in x["text"] for x in _table(root, "config_leads.csv"))
    assert "API keys (incomplete). Showing 1 of 1." in md


def test_a_list_whose_every_object_is_rejected_is_incomplete_never_empty(tmp_path):
    root = _case(tmp_path)
    assert _put(root, "S1", "api_keys", [(AK, '{"result": [{"api_key_id": "key0001", "name": "a", "name": "b"}]}')]) \
        in OK
    assert _put(root, "S1", "allow", [(f"{API}/access_settings/whitelist",
                                       '{"result": [{"id": 1, "ip": "192.0.2.1", "ip": "192.0.2.2"}]}')]) in OK
    md, js = _report(root)
    keys = _state(root, "S1", "api_key")
    assert keys["state"] == "incomplete" and keys["objects"] == "0"
    scopes = _state(root, "S1", "api_key_detail")
    assert scopes["state"] == "not pulled" and "holds no key" not in scopes["reason"]
    assert _state(root, "S1", "ip_allowlist")["state"] == "incomplete"
    assert "API keys (incomplete): no object read; 1 rejected at intake" in md
    assert "IP Access Management allowlist (incomplete): no object read; 1 rejected at intake" in md
    assert "allowlist is empty" not in md   # an empty list is a state; a list of rejected entries is not
    assert main(["sendgrid", "report", str(root), "--shareable"]) in OK
    smd = sorted((root / "reports").glob("sendgrid-shareable-*.md"))[-1].read_text()
    assert "the key list is complete and holds no key" not in smd
    assert "API keys: none in the responses (the key list is incomplete)" in smd


def test_a_key_with_sends_is_not_called_revoked_when_the_list_rejected_an_object(tmp_path):
    root = _case(tmp_path)
    _activity(root, [[str(fx.unix("2026-10-05T10:00:00Z")), "m1.f", "processed", "key0002", "r1@victim.example",
                      "192.0.2.1", "Hello", "a@spoof.example"]], "2026-10-05T00:00:00Z", "2026-10-06T00:00:00Z")
    assert _put(root, "S1", "api_keys", [(AK, '{"result": [{"api_key_id":"key0001","name":"n1"},'
                                              '{"api_key_id":"key0002","name":"n\\ud83d"}]}')]) in OK
    _report(root)
    lead = next(x["text"] for x in _table(root, "config_leads.csv") if "key0002" in x["text"])
    assert "no snapshot holds the parent account's complete key list" in lead and "S1`: incomplete" in lead
    assert "it was revoked or deleted before snapshot" not in lead


def test_a_rejected_detail_or_subuser_access_object_leaves_its_request_incomplete(tmp_path):
    root = _case(tmp_path)
    access = f"{API}/teammates/bob/subuser_access?limit=100"
    sub = {"id": 1, "username": "s1", "email": "s1@corp.example", "permission_type": "admin", "scopes": []}
    for snap, when in (("S1", T1), ("S2", T2)):
        assert _put(root, snap, "api_keys", [(AK, {"result": [_key(1)]})], when) in OK
    assert _put(root, "S1", "akd", [(f"{API}/api_keys/key0001", {"result": [_key(1, scopes=["mail.send"])]})]) in OK
    assert _put(root, "S1", "acc", [(access, {"subuser_access": [sub, dict(sub, id=2, username="s2")]})]) in OK
    assert _put(root, "S2", "akd", [(f"{API}/api_keys/key0001",
                                     '{"result": [{"api_key_id": "key0001", "name": "n1", "scopes": [], '
                                     '"scopes": ["mail.send", "api_keys.create"]}]}')], T2) in OK
    assert _put(root, "S2", "acc", [(access, '{"subuser_access": [' + json.dumps(sub) + ', {"id": 2, "id": 3}]}')],
                T2) in OK
    _report(root)
    scopes = _state(root, "S2", "api_key_detail")
    assert scopes["state"] == "incomplete" and "rejected at intake" in scopes["reason"]
    row = _state(root, "S2", "teammate_subuser_access")
    assert row["state"] == "incomplete" and "rejected at intake" in row["reason"]
    changes = [(c["kind"], c["change"]) for c in _table(root, "config_changes.csv")]
    # neither the key's scopes nor the teammate's access to subuser 2 reads as changed or removed
    assert sorted(changes) == [("api_key_detail", "not comparable"), ("teammate_subuser_access", "not comparable")]


# ----- one snapshot label, two collection times --------------------------------------------------------------------

def test_intake_refuses_a_second_pull_under_the_label_of_an_earlier_one(tmp_path, capsys):
    root = _case(tmp_path)
    assert _put(root, "S1", "ak_a", [(AK, {"result": [_key(1), _key(2)]})], T1) in OK
    capsys.readouterr()
    assert _put(root, "S1", "ak_b", [(AK, {"result": [_key(1)]})], T2) == 3
    err = capsys.readouterr().err
    assert "snapshot 'S1' (parent account) already holds evidence 1, collected 2026-10-06T15:00:00Z, 2 days from" in err
    assert "within 1 hour of each other" in err and "new --snapshot label" in err and "nothing was stored" in err
    assert len(_entries(root)) == 1
    # the same file under a label of its own is read, and the removed key is stated
    p = root / "evidence" / "cfg-S1" / "ak_b.json"
    assert main(["intake", str(root), str(p), "--source", "sendgrid-config", "--collected-utc", T2, "--snapshot",
                 "S2"]) in OK
    _report(root)
    assert [(c["object_key"], c["change"]) for c in _table(root, "config_changes.csv")] == [("key0002", "removed")]
    assert main(["verify", str(root)]) == 0


def test_the_files_of_one_label_may_lie_up_to_the_stated_span_apart_and_views_are_separate(tmp_path):
    assert intake.SNAPSHOT_SPAN_S == 3600
    root = _case(tmp_path)
    assert _put(root, "S1", "ak", [(AK, {"result": [_key(1)]})], "2026-10-06T15:00:00Z") in OK
    assert _put(root, "S1", "wh", [(WH, {"webhooks": []})], "2026-10-06T16:00:00Z") in OK
    assert _put(root, "S1", "ps", [(f"{API}/user/webhooks/parse/settings", {"result": []})],
                "2026-10-06T16:00:01Z") == 3
    # a subuser's view under the same label is another snapshot
    assert _put(root, "S1", "ak", [(AK, {"result": [_key(9)]})], T2, obo="sub1") in OK
    _report(root)
    assert _state(root, "S1", "api_key")["state"] == "complete"
    assert _state(root, "S1", "event_webhook")["state"] == "complete"


def test_a_label_whose_collection_times_were_set_apart_is_flagged_and_its_endpoints_are_incomplete(tmp_path, capsys):
    root = _case(tmp_path)
    assert _put(root, "S1", "ak_a", [(AK, {"result": [_key(1), _key(2)]})], T1) in OK
    assert _put(root, "S1", "ak_b", [(AK, {"result": [_key(1)]})], T1) in OK
    assert _put(root, "S1", "wh", [(WH, {"webhooks": []})], T1) in OK
    assert main(["evidence", "annotate", str(root), "2", "--collected-utc", T2]) == 0
    capsys.readouterr()
    md, js = _report(root)
    err = capsys.readouterr().err
    assert ("snapshot `S1` holds files collected from 2026-10-06T15:00:00Z to 2026-10-08T15:00:00Z under one "
            "label") in err
    row = _state(root, "S1", "api_key")
    assert row["state"] == "incomplete" and "collected 2 days apart" in row["reason"] \
        and "own --snapshot label" in row["reason"]
    assert _state(root, "S1", "event_webhook")["state"] == "complete"   # pulled at one time
    snap = js["config"]["snapshots"][0]
    assert snap["collection_times_apart"] is True and snap["collected_last_utc"] == T2
    assert main(["verify", str(root)]) == 0   # the corrected time is the manifest's; the store keeps the intake's


# ----- the account's domains, per view -----------------------------------------------------------------------------

def test_a_subusers_domain_is_not_an_account_domain_for_the_parent_account(tmp_path):
    root = _case(tmp_path)
    dom = f"{API}/whitelabel/domains?limit=50"
    assert _put(root, "S1", "dom", [(dom, [{"id": 1, "domain": "corp.example"}])]) in OK
    assert _put(root, "S1", "wh", [(WH, {"webhooks": [{"id": "w1", "url": "https://collect.evil.example/x",
                                                       "enabled": True}]})]) in OK
    assert _put(root, "S1", "tm", [(f"{API}/teammates?limit=500", {"result": [
        {"username": "mallory", "email": "m@evil.example", "is_admin": True}]})]) in OK
    # the subuser's view authenticates evil.example and has a webhook on the parent account's domain
    assert _put(root, "S1", "dom", [(dom, [{"id": 2, "domain": "evil.example"}])], obo="newsub") in OK
    assert _put(root, "S1", "wh", [(WH, {"webhooks": [
        {"id": "w8", "url": "https://hooks.corp.example/x", "enabled": True},
        {"id": "w9", "url": "https://other.example/x", "enabled": True}]})], obo="newsub") in OK
    md, js = _report(root)
    leads = [x["text"] for x in _table(root, "config_leads.csv")]
    assert any("teammate mallory" in t and "outside the account's domains" in t for t in leads)
    assert any("Event Webhook w1" in t and "outside the account's domains" in t for t in leads)
    assert any("Event Webhook w9" in t and "outside the account's domains" in t for t in leads)
    assert not any("Event Webhook w8" in t for t in leads)   # the parent account's domain counts for its subuser
    assert js["config"]["account_domains_by_view"] == {"on-behalf-of newsub": ["evil.example"],
                                                      "parent account": ["corp.example"]}
    rows = js["config"]["state"]
    parent = next(s for s in rows if s["view"] == "parent account")["tables"]
    assert parent["teammate"]["top"][0]["outside_account_domains"] is True
    assert parent["event_webhook"]["top"][0]["outside_account_domains"] is True


def test_account_domains_of_a_view_unit():
    sh = Shown(None, {"parent account": {"corp.example"}, "on-behalf-of s": {"sub.example"}})
    assert sh.outside("a.corp.example") is False and sh.outside("sub.example") is True
    assert sh.outside("sub.example", "on-behalf-of s") is False
    assert sh.outside("corp.example", "on-behalf-of s") is False
    assert sh.outside("sub.example", "on-behalf-of other") is True
    only_sub = Shown(None, {"on-behalf-of s": {"sub.example"}})
    assert only_sub.outside("sub.example") is None   # no domain is known for the parent account: not evaluable
    assert only_sub.outside("x.example", "on-behalf-of s") is True


# ----- a receiver changed in the sending window, with no account domain known ----------------------------------------

@pytest.mark.parametrize("with_domain", [False, True])
def test_a_webhook_changed_in_the_sending_window_needs_attention_whatever_is_known_of_the_domains(tmp_path,
                                                                                                 with_domain):
    root = _case(tmp_path)
    _activity(root, [[str(fx.unix("2026-10-05T10:00:00Z")), "m1.f", "processed", "k", "r1@victim.example",
                      "192.0.2.1", "Hello", "a@spoof.example"],
                     [str(fx.unix("2026-10-05T12:00:00Z")), "m2.f", "processed", "k", "r2@victim.example",
                      "192.0.2.1", "Hello", "a@spoof.example"]], "2026-10-05T00:00:00Z", "2026-10-06T00:00:00Z")
    assert _put(root, "S1", "wh", [(WH, {"webhooks": [
        {"id": "w1", "url": "https://collect.attacker.example/x", "enabled": True,
         "created_date": "2026-10-05T11:00:00Z", "updated_date": "2026-10-05T11:00:00Z"},
        {"id": "w2", "url": "https://old.attacker.example/x", "enabled": True,
         "created_date": "2025-01-05T11:00:00Z", "updated_date": "2025-01-05T11:00:00Z"}]})]) in OK
    if with_domain:
        assert _put(root, "S1", "dom", [(f"{API}/whitelabel/domains?limit=50", [{"id": 1, "domain": "corp.example"}])]
                    ) in OK
    _report(root)
    leads = {x["key"]: x for x in _table(root, "config_leads.csv") if x["type"] == "webhook"}
    assert leads["w1"]["attention"] == "True"
    assert "last changed 2026-10-05T11:00:00Z (in the sending window)" in leads["w1"]["text"]
    assert ("not evaluable" in leads["w1"]["text"]) is (not with_domain)
    assert leads["w2"]["attention"] == "False" and "outside the sending window" in leads["w2"]["text"]


# ----- what is kept of a request line --------------------------------------------------------------------------------

def test_a_request_line_given_on_the_command_line_stays_out_of_the_manifest(tmp_path, capsys):
    root = _case(tmp_path)
    who = "jane.roe@person-leak.example"
    folder = root / "evidence" / "d"
    folder.mkdir(parents=True)
    p = folder / "td.json"
    p.write_text(json.dumps({"username": who, "email": who, "user_type": "teammate", "is_admin": False,
                             "scopes": ["mail.send"]}))
    line = f"GET {API}/teammates/{who}"
    assert main(["intake", str(root), str(p), "--source", "sendgrid-config", "--collected-utc", T1, "--snapshot",
                 "S1", "--request", line]) in OK
    e = _entries(root)[0]
    assert "request" not in e and e["request_sha256"] == hashlib.sha256(line.encode()).hexdigest()
    assert e["endpoint"] == "/v3/teammates/{username}" and e["records_parsed"] == 1
    kept = (root / "case.json").read_text() + "".join(
        f.read_text(errors="replace") for f in (root / "logs").rglob("*") if f.is_file() and "audit" not in f.name)
    assert "jane.roe" not in kept
    assert "jane.roe" not in "".join(capsys.readouterr())
    assert main(["verify", str(root)]) == 0
    # the line lives in the store, and 'verify' checks it against the recorded SHA-256
    con = duckdb.connect(str(next(root.rglob("*.duckdb"))))
    assert con.execute("SELECT request_line FROM sg_cfg_response").fetchone()[0] == line
    con.execute("UPDATE sg_cfg_response SET request_line = ?", [f"GET {API}/teammates/bob"])
    con.close()
    capsys.readouterr()
    assert main(["verify", str(root)]) == 1
    assert "the request line in the store no longer matches the SHA-256" in "".join(capsys.readouterr())


@pytest.mark.parametrize("line, needle", [
    ("POST https://api.sendgrid.com/v3/teammates/jane.roe@person-leak.example", "is a POST request"),
    ("GET https://api.sendgrid.com/v3/tracking_settings?u=jane.roe@person-leak.example", "not an endpoint"),
    ("GET https://files.example/v3/teammates/jane.roe(at)person-leak.example", "is not api.sendgrid.com"),
])
def test_a_refused_request_line_is_shown_with_its_address_replaced(tmp_path, capsys, line, needle):
    root = _case(tmp_path)
    folder = root / "evidence" / "d"
    folder.mkdir(parents=True)
    p = folder / "td.json"
    p.write_text("{}")
    (folder / "td.request.txt").write_text(line + "\n")
    for extra in ([], ["--request", line]):
        capsys.readouterr()
        assert main(["intake", str(root), str(p), "--source", "sendgrid-config", "--collected-utc", T1] + extra) == 3
        err = capsys.readouterr().err
        assert needle in err and "<email>" in err and "jane.roe" not in err and "person-leak" not in err
    assert "jane.roe" not in (root / "case.json").read_text()


def test_shown_line_keeps_the_url_readable():
    assert intake.shown_line("GET https://api.sendgrid.com/v3/teammates/jane.roe@x.example/subuser_access?limit=1") \
        == "GET https://api.sendgrid.com/v3/teammates/<email>/subuser_access?limit=1"
    assert intake.shown_line("GET https://api.sendgrid.com/v3/subusers?username=a%40b.example&limit=5") \
        == "GET https://api.sendgrid.com/v3/subusers?username=<email>&limit=5"
    assert intake.shown_line("GET https://api.sendgrid.com/v3/api_keys?limit=100") \
        == "GET https://api.sendgrid.com/v3/api_keys?limit=100"


def test_a_key_given_twice_at_the_top_of_a_response_is_named_without_an_address(tmp_path):
    root = _case(tmp_path)
    assert _put(root, "S1", "ak", [(AK, {"result": [_key(1)]}),
                                   (AK, '{"result": [], "zed@person-leak.example": 1, "zed@person-leak.example": 2}')]
                ) in OK
    e = _entries(root)[0]
    assert e["failed_responses"] == 1 and "<email>" in e["failures"][0]["error_message"]
    assert "person-leak" not in (root / "case.json").read_text()


# ----- values that are not what the endpoint documents -------------------------------------------------------------

def test_a_parse_hostname_that_is_a_fraction_is_rejected_as_no_identity(tmp_path):
    root = _case(tmp_path)
    assert _put(root, "S1", "ps", [(f"{API}/user/webhooks/parse/settings", {"result": [
        {"hostname": 1.5, "url": "https://a.example/x"},
        {"hostname": "P.Corp.example", "url": "https://a.example/y"}]})]) in OK
    e = _entries(root)[0]
    assert e["records_parsed"] == 1 and e["records_rejected"] == 1
    assert e["reject_examples"][0]["reason"].startswith("no identity (its 'hostname'")
    assert main(["verify", str(root)]) == 0


@pytest.mark.parametrize("urls, count, rows", [
    (7, None, [("contact export 'urls' (not a list of links)", "7")]),
    ("https://dl.example/one.csv?sig=1", 1, [("contact export download link", "https://dl.example/one.csv?sig=1")]),
    (["https://dl.example/a", "https://dl.example/b"], 2, [("contact export download link", "https://dl.example/a"),
                                                           ("contact export download link", "https://dl.example/b")]),
    (None, 0, []),
])
def test_contact_export_urls_that_are_no_list_do_not_stop_the_restricted_folder(tmp_path, urls, count, rows):
    assert catalog.BY_KIND["contact_export"].attrs({"id": "e1", "urls": urls}, {})["urls_count"] == count
    root = _case(tmp_path)
    assert _put(root, "S1", "ex", [(f"{API}/marketing/contacts/exports", {"result": [
        {"id": "e1", "status": "ready", "urls": urls, "expires_at": "2026-10-20T00:00:00Z"}]})]) in OK
    assert _put(root, "S1", "pend", [(f"{API}/teammates/pending", {"result": [
        {"email": "new@corp.example", "token": "tok-1", "scopes": [], "is_admin": False}]})]) in OK
    _report(root)
    assert main(["sendgrid", "recipients", str(root), "--include-personal-data"]) in OK
    secrets = _table(root, "account_secrets.csv")
    assert [(r["what"], r["value"]) for r in secrets if r["kind"] == "contact_export"] == rows
    assert any(r["what"] == "invite token" for r in secrets)


def test_an_integer_too_long_to_convert_is_refused_as_a_number_out_of_range(tmp_path, capsys):
    root = _case(tmp_path)
    for name, body in (("big_time", '[{"id": 7, "type": "usage_limit", "created_at": ' + "9" * 5000 + "}]"),
                       ("big_id", '[{"type": "usage_limit", "id": ' + "9" * 5000 + "}]")):
        capsys.readouterr()
        assert _put(root, "S1", name, [(f"{API}/alerts", body)]) == 3
        err = capsys.readouterr().err
        assert "holds a number out of range (99999999999999999999… (5,000 digits))" in err
        assert "nothing was stored" in err and "Exceeds the limit" not in err and "unexpected" not in err
    assert _entries(root) == []


# ----- a response under the wrong request line -----------------------------------------------------------------------

def _wrong_pairs():
    acc = fx.Account()
    keys = {"result": [_key(1), _key(2)]}
    return [
        ("api keys as mail settings", f"{API}/mail_settings?limit=500&offset=0", keys, "GET /v3/mail_settings"),
        ("api keys as teammates", f"{API}/teammates?limit=500&offset=0", keys, "GET /v3/teammates"),
        ("api keys as templates", f"{API}/templates?generations=legacy,dynamic&page_size=200", keys,
         "GET /v3/templates"),
        ("domains as subusers", f"{API}/subusers?limit=500&offset=0", acc.domains, "GET /v3/subusers"),
        ("alerts as SSO integrations", f"{API}/sso/integrations", acc.alerts, "GET /v3/sso/integrations"),
        ("subusers as alerts", f"{API}/alerts", acc.subusers, "GET /v3/alerts"),
        ("teammates as api keys", AK, {"result": acc.teammates}, "GET /v3/api_keys"),
        ("mail settings as contact exports", f"{API}/marketing/contacts/exports",
         {"result": [{"name": "footer", "title": "Footer", "enabled": False, "description": "d", "id": 1}]},
         "GET /v3/marketing/contacts/exports"),
        ("allowlist as access activity", f"{API}/access_settings/activity?limit=100",
         {"result": [{"id": 1, "ip": "192.0.2.1", "created_at": 1, "updated_at": 2}]},
         "GET /v3/access_settings/activity"),
        ("verified senders as allowlist", f"{API}/access_settings/whitelist", {"result": acc.verified_senders},
         "GET /v3/access_settings/whitelist"),
    ]


@pytest.mark.parametrize("title, url, body, endpoint", _wrong_pairs(), ids=[x[0] for x in _wrong_pairs()])
def test_a_list_of_another_endpoints_objects_is_refused(tmp_path, capsys, title, url, body, endpoint):
    root = _case(tmp_path)
    assert _put(root, "S1", "x", [(url, body)]) == 3
    err = capsys.readouterr().err
    assert f"none of them is an object of {endpoint}" in err and "none of the fields of" in err
    assert "nothing was stored" in err and _entries(root) == []


def test_one_foreign_element_in_a_list_is_rejected_and_the_endpoint_is_incomplete(tmp_path):
    root = _case(tmp_path)
    assert _put(root, "S1", "su", [(f"{API}/subusers?limit=500&offset=0", [
        {"id": 1, "username": "s1", "email": "s1@corp.example", "disabled": False},
        {"id": 2, "username": "owner", "domain": "corp.example", "subdomain": "em", "dns": {}}])]) in OK
    e = _entries(root)[0]
    assert e["records_parsed"] == 1 and e["records_rejected"] == 1
    assert e["reject_examples"][0]["reason"] == "none of the fields of subusers (email, disabled, region)"
    _report(root)
    assert _state(root, "S1", "subuser")["state"] == "incomplete"


@pytest.mark.parametrize("url, body, what", [
    (f"{API}/api_keys/key0001", {"result": [_key(2, scopes=["mail.send"])]}, "the api_key_id in the path"),
    (f"{API}/api_keys/key0001", _key(2, scopes=["mail.send"]), "the api_key_id in the path"),
    (f"{API}/teammates/alice", {"username": "bob", "email": "b@a.example", "scopes": []}, "the username in the path"),
    (f"{API}/templates/d-1", {"id": "d-2", "name": "t", "generation": "dynamic", "versions": []},
     "the template_id in the path"),
    (f"{API}/user/webhooks/event/settings/signed/w1", {"id": "w2", "public_key": fx.PUBLIC_KEY}, "the id in the path"),
])
def test_a_detail_response_of_another_object_than_its_request_names_is_refused(tmp_path, capsys, url, body, what):
    root = _case(tmp_path)
    assert _put(root, "S1", "d", [(url, body)]) == 3
    err = capsys.readouterr().err
    assert "holds another object than its request line names" in err and what in err
    assert "bob" not in err and "key0002" not in err   # the values stay out of the message
    assert _entries(root) == []


def test_a_detail_response_is_matched_to_its_path_without_regard_to_case_or_url_encoding(tmp_path):
    root = _case(tmp_path)
    assert _put(root, "S1", "td", [
        (f"{API}/teammates/Jane%40Corp.example", {"username": "jane@corp.example", "email": "jane@corp.example",
                                                  "scopes": ["mail.send"]}),
        (f"{API}/teammates/ops-ana", {"email": "ana@corp.example", "scopes": []})]) in OK   # no username: not judged
    e = _entries(root)[0]
    assert e["records_parsed"] == 1 and e["records_rejected"] == 1
    assert catalog.other_object(catalog.BY_KIND["api_key_detail"], {"api_key_id": 12}, {"api_key_id": "12"}) is False


def test_every_documented_response_of_the_fixture_account_fits_its_endpoint():
    acc = fx.Account()
    acc.pending.append({"email": "p@corp.example", "scopes": [], "is_admin": False, "token": "t",
                        "expiration_date": 1791700000})
    acc.allowlist.append({"id": 1, "ip": "192.0.2.1/32", "created_at": 1, "updated_at": 2})
    acc.exports.append({"id": "e1", "status": "ready", "urls": [], "export_type": "contacts_export"})
    acc.sso.append({"id": "s1", "name": "idp", "enabled": True, "signin_url": "https://i.example/in",
                    "signout_url": "https://i.example/out", "entity_id": "https://i.example/e",
                    "completed_integration": True, "last_updated": 1})
    sender = {"id": 1, "nickname": "n", "from": {"email": "a@b.example", "name": "N"},
              "reply_to": {"email": "a@b.example"}, "address": "a", "city": "c", "country": "x",
              "verified": {"status": True}, "locked": False}
    acc.marketing_senders.append(sender)
    acc.legacy_senders.append(dict(sender, id=2))
    seen = set()
    for _name, url, body in fx.responses(acc):
        req = intake.parse_request(f"GET {url}", "test")
        ep = req["ep"]
        els, _key_, _note = catalog.elements(ep, body)
        for _ptr, el in els:
            assert catalog.misfit(ep, el) is None, (ep.kind, el)
            assert not catalog.other_object(ep, el, req["params"]), (ep.kind, el)
            seen.add(ep.kind)
    assert {"api_key", "teammate", "teammate_pending", "subuser", "alert", "mail_setting", "parse_setting",
            "ip_allowlist", "ip_access_activity", "verified_sender", "marketing_sender", "legacy_sender",
            "authenticated_domain", "link_branding", "template", "contact_export", "sso_integration",
            "api_key_detail", "teammate_detail", "template_detail"} <= seen


# ----- receiver URLs, identifiers and short values in the outputs ----------------------------------------------------

@pytest.mark.parametrize("url, shown", [
    ("https://hooks.slack.example/services/T0001/B0002/PATHTOKENabcdef123456",
     "https://hooks.slack.example/services/<masked>"),
    ("https://rcv.example/inbound/key=PARSEKEY9988;sig=SIGSECRET77", "https://rcv.example/inbound/<masked>"),
    ("https://rcv.example/key=PARSEKEY9988;sig=SIGSECRET77", "https://rcv.example/<masked>"),
    ("https://rcv.example/9f8e7d6c5b4a39281706f5e4d3c2b1a0", "https://rcv.example/<masked>"),
    ("https://rcv.example/a-very-long-first-segment-that-may-be-a-token", "https://rcv.example/<masked>"),
    ("https://rcv.example/sendgrid?token=abc", "https://rcv.example/sendgrid?token=<masked>"),
    ("https://rcv.example/sendgrid/", "https://rcv.example/sendgrid/"),
    ("https://rcv.example/v3/events", "https://rcv.example/v3/<masked>"),
    ("https://rcv.example", "https://rcv.example"),
    ("https://u:p@rcv.example:8443/in/x#frag", "https://<masked>@rcv.example:8443/in/<masked>#<masked>"),
])
def test_a_url_is_shown_up_to_the_first_segment_of_its_path(url, shown):
    assert catalog.mask_url(url) == shown


def test_secrets_in_a_receiver_path_stay_in_the_restricted_folder(tmp_path):
    root = _case(tmp_path)
    hook = "https://hooks.slack.example/services/T0001/B0002/PATHTOKENabcdef123456"
    parse = "https://rcv.example/inbound/key=PARSEKEY9988;sig=SIGSECRET77"
    assert _put(root, "S1", "wh", [(WH, {"webhooks": [{"id": "w1", "enabled": True, "url": hook}]})]) in OK
    assert _put(root, "S1", "ps", [(f"{API}/user/webhooks/parse/settings", {"result": [
        {"hostname": "p.corp.example", "url": parse}]})]) in OK
    md, js = _report(root)
    assert main(["sendgrid", "report", str(root), "--shareable"]) in OK
    out = _outputs(root)
    assert not any(x in out for x in ("PATHTOKEN", "T0001", "B0002", "PARSEKEY", "SIGSECRET"))
    assert "`https://hooks[.]slack[.]example/services/<masked>`" in md
    assert "`https://rcv[.]example/inbound/<masked>`" in md
    assert main(["sendgrid", "recipients", str(root), "--include-personal-data"]) in OK
    assert {r["value"] for r in _table(root, "account_secrets.csv") if r["what"] == "receiver URL"} == {hook, parse}


class _Names:
    """A name set that masks the word 'mail' (as the set of a case does when a recipient's mailbox is 'mail')."""

    def mask(self, s):
        return re.sub(r"\bmail\b", "<rcpt-mailbox>", s), ""


def test_ident_keeps_plain_identifiers_and_replaces_addresses():
    sh = Shown(_Names())
    assert sh.ident("mail.send") == "mail.send" and sh.ident("d-mail-1") == "d-mail-1"   # no name is masked in one
    assert sh.ident("jane.roe@victim.example") == "<email>"
    assert sh.ident("jane.roe(at)victim.example") == "<email>" and sh.ident("jane.roe%40victim.example") == "<email>"
    assert sh.ident("mail of jane.roe@victim.example") == "<rcpt-mailbox> of <email>"   # a text: masked as one
    assert sh.ident(46) == 46 and sh.ident(None) is None and sh.ident(True) is True
    assert sh.key(fx.PUBLIC_KEY) == fx.PUBLIC_KEY and sh.key("key of jane.roe@victim.example") == "key of <email>"


def _planted(acc, who: str) -> None:
    """An account whose identifiers and short values hold the address ``who``."""
    acc.alerts[0].update(type=who, frequency=f"daily {who}")
    acc.templates[0].update(id=who, generation=who)
    acc.templates[0]["versions"][0].update(template_id=who, editor=who, id=f"v-{who}")
    acc.verified_senders[0].update(id=who)
    acc.exports.append({"id": who, "status": who, "export_type": who, "created_at": "2026-10-05T10:00:00Z",
                        "urls": []})
    acc.api_keys[0]["scopes"] = ["mail.send", who]
    acc.api_keys[1]["api_key_id"] = who
    acc.webhooks[0].update(id=who, public_key=f"key {who}")
    acc.subusers[0].update(region=who)
    acc.teammates[1].update(user_type=who)
    acc.domains[0]["dns"]["dkim1"]["type"] = who
    acc.reading_scopes.append(who)


def test_a_recipient_address_in_an_identifier_or_a_short_value_is_replaced_and_the_report_is_written(tmp_path):
    who = "zq.oddname@victim.example"
    root = _case(tmp_path)
    _activity(root, [["1791252000", "m1.f", "processed", "k", who, "192.0.2.1", "Hello", "a@spoof.example"],
                     ["1791252060", "m2.f", "processed", "k", "mail@victim.example", "192.0.2.1", "Hello",
                      "a@spoof.example"]], "2026-10-06T00:00:00Z", "2026-10-07T00:00:00Z")
    acc = fx.Account()
    _planted(acc, who)
    folder = root / "evidence" / "config-S1"
    for f in fx.write_snapshot(folder, acc, T1):
        assert main(["intake", str(root), str(f), "--source", "sendgrid-config", "--collected-utc", T1, "--snapshot",
                     "S1"]) in OK
    md, js = _report(root)                                        # the privacy gate does not refuse it
    assert main(["sendgrid", "report", str(root), "--shareable"]) in OK
    out = _outputs(root)
    assert who not in out and "zq.oddname" not in out and "oddname" not in out
    objects = {(r["kind"], r["object_key"]): json.loads(r["fields"]) for r in _table(root, "config_objects.csv")}
    alert = objects[("alert", "46")]
    assert alert["type"] != who and "@" not in alert["type"] and "@" not in alert["frequency"]
    detail = next(v for (k, _), v in objects.items() if k == "api_key_detail" and v["name"] == "production-mailer")
    # a scope is an identifier: the recipient mailbox 'mail' is not masked inside 'mail.send'
    assert "mail.send" in detail["scopes"] and all("@" not in s for s in detail["scopes"])
    assert all("@" not in k for _, k in objects)
    # the rows of a key, a template and their details still meet, though their IDs are shown alike
    assert "| `dev-key` |" in md and "not pulled | not pulled" not in md


# ----- what 'verify' checks of the collection time -------------------------------------------------------------------

def test_verify_compares_the_stored_collection_time_with_the_one_given_at_intake(tmp_path, capsys):
    root = _case(tmp_path)
    assert _put(root, "S1", "ak", [(AK, {"result": [_key(1)]})]) in OK
    e = _entries(root)[0]
    assert e["collected_utc_at_intake"] == T1 == e["collected_utc"]
    assert main(["evidence", "annotate", str(root), "1", "--collected-utc", "2026-10-06T15:20:00Z"]) == 0
    assert _entries(root)[0]["collected_utc_at_intake"] == T1
    assert main(["verify", str(root)]) == 0
    con = duckdb.connect(str(next(root.rglob("*.duckdb"))))
    con.execute("UPDATE sg_cfg_response SET collected_utc = TIMESTAMP '2026-10-01 00:00:00'")
    con.close()
    capsys.readouterr()
    assert main(["verify", str(root)]) == 1
    assert "1 response(s) differ in collected_utc from the collection time given at intake (2026-10-06T15:00:00Z)" \
        in "".join(capsys.readouterr())
