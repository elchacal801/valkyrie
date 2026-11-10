"""Regression tests for the account configuration pack (--source sendgrid-config), second review: differences taken
across a snapshot that pulled an endpoint in part or not at all (for list kinds, for API key scopes and for the
forwarding settings), the account's domains (an account e-mail on a mailbox provider's domain, and a domain that a
later snapshot shows first), and configuration times that the response gives but that could not be read or lie
outside the plausible range.

Every response is synthetic and schema-derived (tests/sg_config_fixtures.py, from the SendGrid OpenAPI
specification), not a capture.
"""

import csv
import json
from pathlib import Path

from tests import sg_config_fixtures as fx
from valkyrie_ir.cli import main

OK = (0, 1)
T1, T2, T3 = "2026-10-06T15:00:00Z", "2026-10-08T15:00:00Z", "2026-10-10T15:00:00Z"


def _case(tmp_path) -> Path:
    root = tmp_path / "case"
    assert main(["case", "init", str(root)]) == 0
    return root


def _snapshot(root: Path, acc, label: str, collected: str, skip=()) -> None:
    folder = root / "evidence" / f"config-{label}"
    files = fx.write_snapshot(folder, acc, collected, skip)
    fx.read_only(folder)
    assert main(["intake", str(root)] + [str(f) for f in files]
                + ["--source", "sendgrid-config", "--collected-utc", collected, "--snapshot", label]) in OK


def _only(*names) -> tuple:
    """The skip list of fx.write_snapshot that pulls only the files named."""
    return tuple(n for n in dict.fromkeys(n for n, _, _ in fx.responses(fx.Account())) if n not in names)


def _report(root: Path) -> tuple[str, dict]:
    assert main(["sendgrid", "report", str(root)]) in OK
    md = sorted((root / "reports").glob("sendgrid-triage-*.md"))[-1].read_text()
    js = json.loads(sorted((root / "reports").glob("sendgrid-triage-*.json"))[-1].read_text())
    return md, js


def _results(root: Path) -> Path:
    return sorted((root / "analysis" / "valkyrie" / "results").glob("sendgrid-2*"))[-1]


def _changes(js: dict, kind: str) -> list[dict]:
    return [c for c in js["config"]["changes"]["top"] if c["kind"] == kind]


def _leads(js: dict) -> list[dict]:
    return js["config"]["leads"]["top"]


def _headline(md: str) -> str:
    return md[:md.find("\n## 2")]


# ----- differences across a snapshot that pulled an endpoint in part or not at all ----------------------------------

def test_a_snapshot_of_the_keys_only_between_two_full_ones_does_not_hide_their_changes(tmp_path):
    root = _case(tmp_path)
    acc = fx.Account()
    _snapshot(root, acc, "S1", T1)
    _snapshot(root, acc, "S2", T2, skip=_only("api_keys", "api_key_details"))   # a quick check of the keys
    acc3 = acc.clone()
    acc3.webhooks[0]["url"] = "https://collector.attacker-host.example/hook"
    acc3.teammates.append({"username": "eve", "email": "eve@harbor-freight-co.example", "first_name": "",
                           "last_name": "", "user_type": "admin", "is_admin": True, "scopes": ["mail.send"]})
    acc3.forward_bounce = {"email": "drop@attacker-host.example", "enabled": True}
    _snapshot(root, acc3, "S3", T3)
    md, js = _report(root)
    hook = _changes(js, "event_webhook")
    assert {(c["from_snapshot"], c["to_snapshot"], c["change"], c["field"]) for c in hook} >= {
        ("S1", "S3", "changed", "url_host"), ("S1", "S3", "changed", "url_shown")}
    assert all(c["between_utc"] == f"{T1} and {T3}" for c in hook)
    assert not [c for c in hook if c["change"] == "not comparable"]   # compared across S2, never "not comparable"
    assert [(c["from_snapshot"], c["to_snapshot"], c["change"]) for c in _changes(js, "teammate")] == [
        ("S1", "S3", "added")]
    fwd = [c for c in _changes(js, "mail_forward") if c["object_key"] == "forward_bounce"]
    assert {(c["from_snapshot"], c["to_snapshot"], c["change"]) for c in fwd} == {("S1", "S3", "changed")}
    texts = {x["text"]: x["attention"] for x in _leads(js)}
    assert any(a and "had its URL changed between snapshot `S1`" in t and "and `S3`" in t for t, a in texts.items())
    assert any(a and "teammate eve" in t and "was added between snapshot `S1`" in t for t, a in texts.items())
    assert any("forward_bounce" in t and "was turned on or changed between snapshot `S1`" in t for t in texts)
    rows = list(csv.DictReader(open(_results(root) / "config_changes.csv", encoding="utf-8")))
    assert any(r["kind"] == "event_webhook" and r["from_snapshot"] == "S1" and r["to_snapshot"] == "S3"
               and r["field"] == "url_host" for r in rows)


def test_scopes_widened_across_a_snapshot_without_key_details_are_a_change_and_a_lead(tmp_path):
    root = _case(tmp_path)
    acc = fx.Account()
    _snapshot(root, acc, "S1", T1)
    _snapshot(root, acc, "S2", T2, skip=_only("api_keys"))   # the key list, no key details
    acc3 = acc.clone()
    acc3.api_keys[0]["scopes"] = ["mail.send", "api_keys.create", "user.email.update"]   # production-mailer
    _snapshot(root, acc3, "S3", T3)
    md, js = _report(root)
    ch = [c for c in _changes(js, "api_key_detail") if c["change"] != "not comparable"]
    assert [(c["from_snapshot"], c["to_snapshot"], c["object_key"], c["change"], c["field"]) for c in ch] == [
        ("S1", "S3", "Kq3vT1aXQwS9bLm2nC4dEe", "changed", "scopes")]
    assert "api_keys.create" in ch[0]["new"] and "user.email.update" in ch[0]["new"]
    lead = [x for x in _leads(js) if "production-mailer" in x["text"] and "between snapshot" in x["text"]]
    assert len(lead) == 1 and lead[0]["attention"]
    assert "had its scopes widened between snapshot `S1`" in lead[0]["text"] and "and `S3`" in lead[0]["text"]


def test_key_scopes_a_later_snapshot_did_not_pull_are_not_comparable_never_unchanged(tmp_path):
    root = _case(tmp_path)
    acc = fx.Account()
    _snapshot(root, acc, "S1", T1, skip=_only("api_keys", "api_key_details"))
    _snapshot(root, acc, "S2", T2, skip=_only("api_keys"))   # the last snapshot: the key list only
    md, js = _report(root)
    nc = [c for c in _changes(js, "api_key_detail") if c["change"] == "not comparable"]
    assert [(c["from_snapshot"], c["to_snapshot"]) for c in nc] == [("S1", "S2")]
    assert "not pulled in S2" in nc[0]["reason"] and "scopes of 3 key(s)" in nc[0]["reason"]
    assert all(k["api_key_id"] in nc[0]["reason"] for k in acc.api_keys)
    assert "| `S1` | `S2` | parent account | `API key scopes` | not comparable" in md


# ----- the account's domains --------------------------------------------------------------------------------------

def _consumer_account():
    acc = fx.Account()
    acc.email = "valkyrie-fixture-owner@gmail.com"
    acc.teammates.append({"username": "helper", "email": "valkyrie-fixture-helper@gmail.com", "first_name": "", "last_name": "",
                          "user_type": "admin", "is_admin": True, "scopes": ["mail.send", "api_keys.create"]})
    acc.pending = [{"email": "valkyrie-fixture-invite@gmail.com", "scopes": ["mail.send"], "is_admin": True,
                    "token": "abc123tokenvalue", "expiration_date": fx.unix("2026-10-13T14:00:00Z")}]
    acc.forward_bounce = {"email": "valkyrie-fixture-bounces@gmail.com", "enabled": True}
    return acc


def test_an_account_e_mail_on_a_mailbox_provider_does_not_make_that_provider_an_account_domain(tmp_path):
    root = _case(tmp_path)
    _snapshot(root, _consumer_account(), "S1", T1)
    md, js = _report(root)
    assert js["config"]["account_domains"] == ["harbor-freight-co.example"]
    assert [(x["domain"], x["why"]) for x in js["config"]["account_domains_not_counted"]] == [
        ("gmail.com", "mailbox provider")]
    out = [x["text"] for x in _leads(js) if "outside the account's domains" in x["text"]]
    assert any("teammate helper" in t and "gmail[.]com" in t for t in out)
    assert any("teammate invite to <invite>@gmail[.]com" in t for t in out)
    assert any("forward_bounce" in t and "gmail[.]com" in t for t in out)
    assert not any("harbor-freight-co[.]example)` has an e-mail address outside" in t for t in out)
    assert "the account e-mail is on `gmail[.]com`, a mailbox provider's domain" in _headline(md)
    people = js["config"]["state"][0]["tables"]["teammate"]["top"]
    assert {r["username"]: r["outside_account_domains"] for r in people} == {"owner": False, "ops-ana": False,
                                                                              "helper": True}


def test_without_any_account_domain_people_on_a_mailbox_provider_are_not_evaluable_never_silent(tmp_path):
    root = _case(tmp_path)
    acc = _consumer_account()
    acc.domains, acc.links = [], []   # no domain authentication: the account e-mail is the only candidate
    _snapshot(root, acc, "S1", T1)
    md, js = _report(root)
    assert js["config"]["account_domains"] == []
    texts = [x["text"] for x in _leads(js)]
    assert any("teammate helper" in t and "is not evaluable" in t for t in texts)
    assert any("forward_bounce" in t and "is not evaluable" in t for t in texts)
    assert "no account domain is known" in _headline(md)


def test_a_domain_a_later_snapshot_shows_first_is_not_an_account_domain(tmp_path):
    root = _case(tmp_path)
    acc = fx.Account()
    _snapshot(root, acc, "S1", T1)
    acc2 = acc.clone()
    acc2.email = "ops@evil-relay.example"
    acc2.forward_bounce = {"email": "drop@evil-relay.example", "enabled": True}
    acc2.webhooks[0]["url"] = "https://hooks.evil-relay.example/c"
    _snapshot(root, acc2, "S2", T2)
    md, js = _report(root)
    assert js["config"]["account_domains"] == ["harbor-freight-co.example"]
    nc = js["config"]["account_domains_not_counted"]
    assert [(x["domain"], x["source"], x["why"], x["snapshot"], x["first_snapshot"]) for x in nc] == [
        ("evil-relay.example", "account e-mail", "later", "S2", "S1")]
    leads = {x["text"]: x["attention"] for x in _leads(js)}
    assert any("hooks[.]evil-relay[.]example`, outside the account's domains" in t for t in leads)
    assert any("forward_bounce" in t and "outside the account's domains (`evil-relay[.]example`)" in t
               for t in leads)
    assert [a for t, a in leads.items() if "the account e-mail changed" in t] == [True]
    assert "`evil-relay[.]example` (account e-mail) first appears in snapshot `S2`" in _headline(md)


# ----- configuration times that could not be read ------------------------------------------------------------------

def test_times_that_could_not_be_read_are_shown_as_written_and_named_in_the_headline_and_a_lead(tmp_path):
    root = _case(tmp_path)
    acc = fx.Account()
    acc.exports = [{"id": "exp-1", "status": "ready", "export_type": "contacts", "user_id": "555",
                    "created_at": "Tue, 06 Oct 2026 15:05:00 GMT", "updated_at": "Tue, 06 Oct 2026 15:06:00 GMT",
                    "completed_at": "Tue, 06 Oct 2026 15:06:00 GMT", "expires_at": "Tue, 13 Oct 2026 15:06:00 GMT",
                    "urls": ["https://exports.example/x"], "contact_count": 5000}]
    acc.templates[0]["updated_at"] = "2020-12-12 58:26:65"   # the specification's own example value
    acc.alerts[0]["created_at"] = fx.unix("2005-01-10T09:00:00Z")   # before the plausible range
    _snapshot(root, acc, "S1", T1)
    md, js = _report(root)
    row = next(x for x in md.splitlines() if x.startswith("| `exp-1`"))
    assert "time unknown" not in row and "unparsed: `Tue, 06 Oct 2026 15:05:00 GMT`" in row
    head = _headline(md)
    assert "6 time value(s) in the responses could not be read and 1 lie outside the plausible range" in head
    assert js["config"]["times_unparsed"] == 6 and js["config"]["times_implausible"] == 1
    assert any(x.startswith("| `") and "unparsed: `2020-12-12 58:26:65`" in x for x in md.splitlines())
    assert any(x.startswith("| `46`") and f"implausible: `{fx.unix('2005-01-10T09:00:00Z')}`" in x
               for x in md.splitlines())
    exp = [x for x in _leads(js) if x["type"] == "contact-export"]
    assert any("creation time (unparsed, as written `Tue, 06 Oct 2026 15:05:00 GMT`)" in x["text"]
               and "contact export exp-1" in x["text"] for x in exp)
    assert any(x["type"] == "account" and "creation time (implausible" in x["text"] for x in _leads(js))
    objs = list(csv.DictReader(open(_results(root) / "config_objects.csv", encoding="utf-8")))
    e = next(r for r in objs if r["kind"] == "contact_export")
    assert e["created_utc"] == "" and "created_utc: unparsed: Tue, 06 Oct 2026 15:05:00 GMT" in e["time_problems"]
