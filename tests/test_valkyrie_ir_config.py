"""Account configuration snapshots (--source sendgrid-config): intake, completeness, state, differences, leads, the
reports, the restricted folder, verify and show.

Every response is synthetic and schema-derived (tests/sg_config_fixtures.py, from the SendGrid OpenAPI
specification), not a capture.
"""

import csv
import gzip
import hashlib
import json
from datetime import datetime
from pathlib import Path

import duckdb
import pytest

from tests import sg_config_fixtures as fx
from valkyrie_ir.cli import main
from valkyrie_ir.sendgrid import config
from valkyrie_ir.sendgrid.config import catalog

OK = (0, 1)
API = fx.API
T1, T2 = "2026-10-06T15:00:00Z", "2026-10-08T15:00:00Z"


def _case(tmp_path) -> Path:
    root = tmp_path / "case"
    assert main(["case", "init", str(root)]) == 0
    return root


def _intake(root: Path, files, snapshot=None, collected=T1, *extra) -> int:
    args = ["intake", str(root)] + [str(f) for f in files] + ["--source", "sendgrid-config", "--collected-utc",
                                                               collected]
    if snapshot:
        args += ["--snapshot", snapshot]
    return main(args + list(extra))


def _entries(root: Path) -> list[dict]:
    return json.loads((root / "case.json").read_text())["evidence"]


def _report(root: Path, *extra) -> tuple[str, dict]:
    assert main(["sendgrid", "report", str(root), *extra]) in OK
    md = sorted((root / "reports").glob("sendgrid-triage-*.md"))[-1].read_text()
    js = json.loads(sorted((root / "reports").glob("sendgrid-triage-*.json"))[-1].read_text())
    return md, js


def _when(s: str) -> datetime:
    return datetime.strptime(s, "%Y-%m-%dT%H:%M:%SZ")


def _one(folder: Path, name: str, url: str, body, when=T1, status=200) -> Path:
    return fx.write_response(folder, name, url, body, _when(when), status)


def _snapshot(root: Path, acc, label: str, collected: str, skip=()) -> list[Path]:
    folder = root / "evidence" / f"config-{label}"
    files = fx.write_snapshot(folder, acc, collected, skip)
    fx.read_only(folder)
    assert _intake(root, files, label, collected) in OK
    return files


def _activity(root: Path, rows: list[list[str]], start: str, end: str) -> None:
    p = root / "evidence" / "activity.csv"
    with open(p, "w", newline="", encoding="utf-8") as f:
        w = csv.writer(f)
        w.writerow(["processed", "message_id", "event", "api_key_id", "email", "originating_ip", "subject", "from"])
        w.writerows(rows)
    p.chmod(0o444)
    assert main(["intake", str(root), str(p), "--source", "sendgrid-activity-csv", "--filter", "all",
                 "--requested-start", start, "--requested-end", end]) in OK


# ----- intake: recognition and refusals ---------------------------------------------------------------------------

def test_full_snapshot_intakes_and_verifies(tmp_path, capsys):
    root = _case(tmp_path)
    files = _snapshot(root, fx.Account(), "S1", T1)
    ents = _entries(root)
    assert len(ents) == len(files)
    assert all(e["role"] == "parsed" and e["snapshot"] == "S1" and e["view"] == "parent account" for e in ents)
    keys = next(e for e in ents if e["kind"] == "api_key")
    assert keys["records_parsed"] == 3 and keys["endpoint"] == "/v3/api_keys"
    assert {s["role"] for s in keys["sidecars"]} == {"request", "headers"}
    assert keys["date_headers"]["first_utc"] == T1
    out = capsys.readouterr().out
    assert "configuration snapshot 'S1' (parent account)" in out and "read with it:" in out
    assert main(["verify", str(root)]) == 0


def test_snapshot_label_defaults_to_the_collection_time(tmp_path):
    root = _case(tmp_path)
    f = _one(root / "evidence" / "c", "user_email", f"{API}/user/email", {"email": "o@harbor.example"})
    assert _intake(root, [f]) in OK
    assert _entries(root)[0]["snapshot"] == T1


def test_collected_utc_is_required(tmp_path, capsys):
    root = _case(tmp_path)
    f = _one(root / "evidence" / "c", "user_email", f"{API}/user/email", {"email": "o@harbor.example"})
    assert main(["intake", str(root), str(f), "--source", "sendgrid-config"]) == 3
    assert "give --collected-utc" in capsys.readouterr().err
    assert _entries(root) == []


def test_request_option_and_its_one_file_rule(tmp_path, capsys):
    root = _case(tmp_path)
    folder = root / "evidence" / "c"
    folder.mkdir(parents=True)
    a = folder / "a.json"
    a.write_text(json.dumps({"result": [{"api_key_id": "abc", "name": "k"}]}))
    b = folder / "b.json"
    b.write_text(json.dumps({"result": []}))
    assert _intake(root, [a, b], None, T1, "--request", f"GET {API}/api_keys?limit=100") == 3
    assert "apply to one file" in capsys.readouterr().err
    assert _intake(root, [a], None, T1, "--request", f"GET {API}/api_keys?limit=100") in OK
    e = _entries(root)[0]
    line = f"GET {API}/api_keys?limit=100"   # kept in the store; the manifest records its SHA-256
    assert "request" not in e and e["request_sha256"] == hashlib.sha256(line.encode()).hexdigest()
    assert e["kind"] == "api_key" and "sidecars" not in e


@pytest.mark.parametrize("line, needle", [
    (None, "which request returned it is not recorded"),
    (f"GET {API}/tracking_settings", "not an endpoint this version reads"),
    (f"GET {API}/suppression/bounces", "suppression list"),
    (f"POST {API}/api_keys", "GET requests only"),
    ("GET https://api.example/v3/api_keys", "not api.sendgrid.com"),
    ("api_keys", "not 'METHOD URL'"),
])
def test_request_lines_that_are_refused(tmp_path, capsys, line, needle):
    root = _case(tmp_path)
    folder = root / "evidence" / "c"
    folder.mkdir(parents=True)
    f = folder / "x.json"
    f.write_text(json.dumps({"result": []}))
    if line is not None:
        (folder / "x.request.txt").write_text(line + "\n")
    assert _intake(root, [f]) == 3
    assert needle in capsys.readouterr().err
    assert _entries(root) == []


@pytest.mark.parametrize("url, body, needle", [
    (f"{API}/api_keys?limit=100", [{"api_key_id": "abc"}],
     "is a JSON array, but GET /v3/api_keys returns a JSON object"),
    (f"{API}/subusers?limit=500", {"result": []}, "without the list GET /v3/subusers returns"),
    (f"{API}/user/email", {"result": []}, "none of the keys of GET /v3/user/email"),
    (f"{API}/alerts", "alerts", "a JSON string, not a response of GET /v3/alerts"),
])
def test_content_that_does_not_fit_the_endpoint_is_refused(tmp_path, capsys, url, body, needle):
    root = _case(tmp_path)
    f = _one(root / "evidence" / "c", "x", url, body)
    assert _intake(root, [f]) == 3
    err = capsys.readouterr().err
    assert needle in err and "nothing was stored" in err
    assert _entries(root) == []


def test_a_403_response_is_refused_and_the_endpoint_is_not_pulled(tmp_path, capsys):
    root = _case(tmp_path)
    folder = root / "evidence" / "c"
    denied = _one(folder, "teammates", f"{API}/teammates?limit=500&offset=0",
                  {"errors": [{"field": None, "message": "access forbidden"}]}, status=403)
    keys = _one(folder, "api_keys", f"{API}/api_keys?limit=100", {"result": [{"api_key_id": "abc", "name": "k"}]})
    assert _intake(root, [denied], "S1") == 3
    err = capsys.readouterr().err
    assert "every response in the file is an error" in err and "access forbidden" in err and "'not pulled'" in err
    assert _intake(root, [keys], "S1") in OK
    md, js = _report(root)
    row = next(r for r in js["config"]["endpoints"] if r["kind"] == "teammate")
    assert row["state"] == "not pulled" and row["objects"] is None   # not known, never 0
    assert "teammates" in next(i["text"] for i in js["headline_items"] if "not pulled" in i["text"])


@pytest.mark.parametrize("raw, needle", [
    (b"<html><body>502 Bad Gateway</body></html>", "starts with '<'"),
    (b'{"result": [{"api_key_id": "a", "name": NaN}]}', "not JSON"),
    (b'{"result": [{"api_key_id": "a", "name": "\xff"}]}', "not valid UTF-8"),
    (b"  \n", "the file is empty"),
    (b'{"result": [', "not JSON"),
    ('{"result": []}'.encode("utf-16"), "UTF-16 byte order mark"),
])
def test_files_that_are_not_responses_are_refused(tmp_path, capsys, raw, needle):
    root = _case(tmp_path)
    folder = root / "evidence" / "c"
    folder.mkdir(parents=True)
    f = folder / "api_keys.json"
    f.write_bytes(raw)
    (folder / "api_keys.request.txt").write_text(f"GET {API}/api_keys?limit=100\n")
    assert _intake(root, [f]) == 3
    assert needle in capsys.readouterr().err
    assert _entries(root) == []


def test_gzip_bom_json_lines_and_byte_offsets(tmp_path):
    root = _case(tmp_path)
    folder = root / "evidence" / "c"
    folder.mkdir(parents=True)
    one = json.dumps({"result": [{"api_key_id": "abc", "name": "k\u00e9y"}]}, ensure_ascii=False)
    two = json.dumps({"result": [{"api_key_id": "def", "name": "k2"}]})
    data = ("\ufeff" + one + "\n" + two + "\n").encode("utf-8")
    f = folder / "api_keys.json.gz"
    f.write_bytes(gzip.compress(data))
    (folder / "api_keys.request.txt").write_text(f"GET {API}/api_keys?limit=1\nGET {API}/api_keys?limit=100\n")
    assert _intake(root, [f]) in OK
    e = _entries(root)[0]
    assert e["responses"] == 2 and e["records_parsed"] == 2 and e["sidecars"][0]["role"] == "request"
    con = duckdb.connect(str(root / "analysis" / "valkyrie" / "evidence.duckdb"), read_only=True)
    rows = con.execute("SELECT byte_offset, byte_length, response_sha256 FROM sg_cfg_response ORDER BY 1").fetchall()
    keys = con.execute("SELECT object_key, json_pointer FROM sg_cfg_object ORDER BY ordinal").fetchall()
    con.close()
    for off, length, sha in rows:
        import hashlib
        assert hashlib.sha256(data[off:off + length]).hexdigest() == sha
    assert data[rows[0][0]:rows[0][0] + rows[0][1]].decode("utf-8") == one
    assert keys == [("abc", "#1/result/0"), ("def", "#2/result/0")]
    assert main(["verify", str(root)]) == 0


def test_header_and_request_counts_must_match_the_responses(tmp_path, capsys):
    root = _case(tmp_path)
    folder = root / "evidence" / "c"
    f = _one(folder, "api_keys", f"{API}/api_keys?limit=100", {"result": []})
    (folder / "api_keys.request.txt").write_text(f"GET {API}/api_keys?limit=100\nGET {API}/api_keys?limit=100\n")
    assert _intake(root, [f]) == 3
    assert "holds 1 response(s), but 2 request line(s)" in capsys.readouterr().err
    g = _one(folder, "teammates", f"{API}/teammates?limit=500&offset=0", {"result": []})
    (folder / "teammates.headers.txt").write_text(fx.headers(_when(T1)) * 2)
    assert _intake(root, [g]) == 3
    assert "holds 2 response header block(s) for 1 response(s)" in capsys.readouterr().err
    assert _entries(root) == []


def test_a_failed_page_inside_a_file_is_recorded_and_makes_the_endpoint_incomplete(tmp_path, capsys):
    root = _case(tmp_path)
    folder = root / "evidence" / "c"
    folder.mkdir(parents=True)
    page1 = {"result": [{"username": f"u{i}", "email": f"u{i}@harbor.example"} for i in range(2)]}
    f = folder / "teammates.json"
    f.write_text(json.dumps(page1) + "\n" + json.dumps({"errors": [{"message": "too many requests"}]}) + "\n")
    (folder / "teammates.request.txt").write_text(f"GET {API}/teammates?limit=2&offset=0\n"
                                                  f"GET {API}/teammates?limit=2&offset=2\n")
    (folder / "teammates.headers.txt").write_text(fx.headers(_when(T1)) + fx.headers(_when(T1), 429))
    assert _intake(root, [f], "S1") in OK
    e = _entries(root)[0]
    assert e["failed_responses"] == 1 and e["failures"][0]["http_status"] == 429
    assert "too many requests" in e["failures"][0]["error_message"]
    assert "1 response(s) failed" in capsys.readouterr().err
    md, js = _report(root)
    row = next(r for r in js["config"]["endpoints"] if r["kind"] == "teammate")
    assert row["state"] == "incomplete" and row["reason"] == "the page at offset 2 failed" and row["objects"] == 2
    assert js["config"]["failed_responses"] == 1
    assert any("1 API response(s) failed" in i["text"] and i["attention"] for i in js["headline_items"])
    assert main(["verify", str(root)]) == 0


def test_duplicate_keys_inside_an_object_reject_that_object(tmp_path, capsys):
    root = _case(tmp_path)
    folder = root / "evidence" / "c"
    folder.mkdir(parents=True)
    f = folder / "api_keys.json"
    f.write_text('{"result": [{"api_key_id": "abc", "name": "a", "name": "b"}, {"api_key_id": "def", "name": "k"}, '
                 '"text", {"name": "no id"}]}')
    (folder / "api_keys.request.txt").write_text(f"GET {API}/api_keys?limit=100\n")
    assert _intake(root, [f]) in OK
    e = _entries(root)[0]
    assert e["records_parsed"] == 1 and e["records_rejected"] == 3
    assert [x["reason"][:13] for x in e["reject_examples"]] == ["duplicate key", "a JSON string", "none of the f"]
    assert "3 object(s) rejected" in capsys.readouterr().err
    md, js = _report(root)
    assert js["config"]["rejected"] == 3
    assert any("3 object(s) were rejected at intake" in i["text"] for i in js["headline_items"])
    # a key given twice at the top level: what the response returned is not known, so it is a failed response
    g = folder / "teammates.json"
    g.write_text('{"result": [{"username": "a"}], "result": []}\n{"result": []}')
    (folder / "teammates.request.txt").write_text(f"GET {API}/teammates?limit=500&offset=0\n" * 2)
    assert _intake(root, [g]) in OK
    e = _entries(root)[1]
    assert e["failed_responses"] == 1 and "gives 'result' 2 times" in e["failures"][0]["error_message"]
    assert main(["verify", str(root)]) == 0


def test_an_unpaired_surrogate_escape_rejects_that_object(tmp_path):
    root = _case(tmp_path)
    folder = root / "evidence" / "c"
    folder.mkdir(parents=True)
    f = folder / "api_keys.json"
    f.write_text('{"result": [{"api_key_id": "abc", "name": "bad \\ud800 name"}, {"api_key_id": "def", "name": "k"}]}')
    (folder / "api_keys.request.txt").write_text(f"GET {API}/api_keys?limit=100\n")
    assert _intake(root, [f]) in OK
    e = _entries(root)[0]
    assert e["records_parsed"] == 1 and e["records_rejected"] == 1
    assert "unpaired surrogate" in e["reject_examples"][0]["reason"]
    assert main(["sendgrid", "report", str(root)]) in OK and main(["verify", str(root)]) == 0


def test_the_spec_bugs_are_read(tmp_path):
    root = _case(tmp_path)
    folder = root / "evidence" / "c"
    tm = _one(folder, "teammates", f"{API}/teammates?limit=500&offset=0",
              {"results": [{"username": "a", "email": "a@harbor.example", "company": "X"}]})
    pe = _one(folder, "pending", f"{API}/teammates/pending",
              {"result": [{"email": "n@harbor.example", "scopes": ["mail.send"], "is_admin": False,
                           "pending_id": "abc123", "expiration_date": fx.unix("2026-10-09T10:00:00Z")}]})
    kd = _one(folder, "key", f"{API}/api_keys/abc", {"result": [{"api_key_id": "abc", "name": "k"}]})
    tp = _one(folder, "tpl", f"{API}/templates/{fx.uid(9)}",
              {"id": fx.uid(9), "name": "t", "generation": "dynamic", "updated_at": "2020-12-12 58:26:65",
               "versions": [], "warning": {"message": "w"}})
    for f in (tm, pe, kd, tp):
        assert _intake(root, [f]) in OK
    ents = {e["kind"]: e for e in _entries(root)}
    assert any("'results'" in n for n in ents["teammate"]["notes"])
    assert any("pending_id" in n for n in ents["teammate_pending"]["notes"])
    assert any("no 'scopes' list" in n for n in ents["api_key_detail"]["notes"])
    assert ents["template_detail"]["times_unparsed"] == 1
    md, js = _report(root)
    keyrow = next(r for r in js["config"]["state"][0]["tables"]["api_key_detail"]["top"])
    assert keyrow["scopes_count"] is None
    pend = js["config"]["state"][0]["tables"]["teammate_pending"]["top"][0]
    assert pend["latest_invite_or_resend_utc"] == "2026-10-02T10:00:00Z"
    scopes = next(r for r in js["config"]["endpoints"] if r["kind"] == "api_key_detail")
    assert scopes["state"] == "incomplete" and "holds no 'scopes' list for 1 key(s)" in scopes["reason"]
    assert "| `abc` | `k` | not known |" in md   # scopes that are not known are never 0 and never 'none'


def test_time_bases(tmp_path):
    root = _case(tmp_path)
    folder = root / "evidence" / "c"
    ms = fx.unix("2026-10-01T00:00:00Z") * 1000
    files = [
        _one(folder, "alerts", f"{API}/alerts", [{"id": 1, "type": "usage_limit", "email_to": "a@harbor.example",
                                                  "created_at": fx.unix("2026-10-01T00:00:00Z"),
                                                  "updated_at": fx.unix("2026-10-02T00:00:00Z")}]),
        _one(folder, "hooks", f"{API}/user/webhooks/event/settings/all",
             {"webhooks": [{"id": fx.uid(1), "url": "https://h.harbor.example/x", "enabled": True,
                            "created_date": "2026-10-01T00:00:00Z", "updated_date": "2026-10-01T02:00:00+02:00"}]}),
        _one(folder, "templates", f"{API}/templates?generations=legacy,dynamic&page_size=200",
             {"result": [{"id": fx.uid(3), "name": "t", "generation": "dynamic", "updated_at": "2026-10-01 00:00:00",
                          "versions": []}], "_metadata": {}}),
        _one(folder, "exports", f"{API}/marketing/contacts/exports",
             {"result": [{"id": "e1", "status": "ready", "created_at": "2026-10-01T00:00:00Z"}], "_metadata": {}}),
        _one(folder, "msenders", f"{API}/marketing/senders",
             {"results": [{"id": 5, "nickname": "n", "from": {"email": "m@harbor.example", "name": "M"},
                           "created_at": ms, "updated_at": ms}]}),
        _one(folder, "vsenders", f"{API}/verified_senders?limit=100",
             {"results": [{"id": 7, "from_email": "v@harbor.example", "verified": True}]}),
    ]
    assert _intake(root, files, "S1") in OK
    md, js = _report(root)
    basis = {o["kind"]: o["time_basis"] for o in csv.DictReader(
        open(sorted((root / "analysis" / "valkyrie" / "results").glob("sendgrid-2*"))[-1] / "config_objects.csv",
             encoding="utf-8"))}
    assert basis == {"alert": "Unix seconds (UTC)", "event_webhook": "documented as UTC",
                     "template": "no zone documented: read as UTC", "contact_export": "the zone written with the time",
                     "marketing_sender": "unit not documented: read as milliseconds", "verified_sender": "time unknown"}
    tl = {(x["kind"], x["what"]): x["time_utc"] for x in js["config"]["timeline"]["top"]}
    assert tl[("event_webhook", "Event Webhook last changed")] == "2026-10-01T00:00:00Z"   # +02:00 read as given
    assert tl[("marketing_sender", "Marketing Campaigns sender created")] == "2026-10-01T00:00:00Z"
    assert tl[("alert", "alert last changed")] == "2026-10-02T00:00:00Z"
    sender = next(x for x in md.splitlines() if x.startswith("| verified senders | `7`"))
    assert "time unknown" in sender   # an object without a time says so


def _keys(n: int, start: int = 0) -> dict:
    return {"result": [{"api_key_id": f"key{i:04d}", "name": f"k{i}"} for i in range(start, start + n)]}


def _state(root: Path, kind: str) -> tuple[str, str]:
    md, js = _report(root)
    row = next(r for r in js["config"]["endpoints"] if r["kind"] == kind)
    return row["state"], row["reason"]


def test_paging_rules(tmp_path):
    # a limit alone: a page shorter than the limit is complete, a full one possibly incomplete, 100 keys complete
    for name, url, body, state, needle in (
            ("short", f"{API}/api_keys?limit=100", _keys(3), "complete", ""),
            ("full", f"{API}/api_keys?limit=3", _keys(3), "possibly incomplete", "the page is full"),
            ("max", f"{API}/api_keys?limit=100", _keys(100), "complete", "holds every key an account can have"),
            ("nolimit", f"{API}/api_keys", _keys(3), "possibly incomplete", "no limit in the request")):
        root = _case(tmp_path / name)
        assert _intake(root, [_one(root / "evidence" / "c", "api_keys", url, body)], "S1") in OK
        got = _state(root, "api_key")
        assert got[0] == state and needle in got[1], (name, got)
    # offset and limit: from offset 0 to a page shorter than the limit
    root = _case(tmp_path / "offset")
    tm = [{"username": f"u{i}", "email": f"u{i}@harbor.example"} for i in range(3)]
    f = _multi(root / "evidence" / "c", "teammates",
               [(f"{API}/teammates?limit=2&offset=0", {"result": tm[:2]}), (f"{API}/teammates?limit=2&offset=2",
                                                                            {"result": tm[2:]})])
    assert _intake(root, [f], "S1") in OK
    assert _state(root, "teammate") == ("complete", "")
    root = _case(tmp_path / "offset-missing")
    f = _one(root / "evidence" / "c", "teammates", f"{API}/teammates?limit=2&offset=0", {"result": tm[:2]})
    assert _intake(root, [f], "S1") in OK
    assert _state(root, "teammate") == ("incomplete", "the page at offset 2 was not pulled")
    # _metadata.next: to a page without a next link
    root = _case(tmp_path / "next")
    t = [{"id": fx.uid(i), "name": f"t{i}", "generation": "dynamic", "versions": []} for i in (1, 2)]
    first = (f"{API}/templates?generations=legacy,dynamic&page_size=1",
             {"result": t[:1],
              "_metadata": {"next": f"{API}/templates?page_size=1&page_token=TOKEN2"}}),
    f = _multi(root / "evidence" / "c", "templates", list(first))
    assert _intake(root, [f], "S1") in OK
    assert _state(root, "template") == ("incomplete", "the page after cursor TOKEN2 was not pulled")
    g = _one(root / "evidence" / "c", "templates2", f"{API}/templates?page_size=1&page_token=TOKEN2",
             {"result": t[1:], "_metadata": {}})
    assert _intake(root, [g], "S1") in OK
    assert _state(root, "template") == ("complete", "")
    # lastSeenID: the next page is requested with the highest id of a full page
    root = _case(tmp_path / "lastseen")
    vs = [{"id": i, "from_email": f"s{i}@harbor.example", "verified": True} for i in (1, 2, 3)]
    f = _multi(root / "evidence" / "c", "senders",
               [(f"{API}/verified_senders?limit=2", {"results": vs[:2]}),
                (f"{API}/verified_senders?limit=2&lastSeenID=2", {"results": vs[2:]})])
    assert _intake(root, [f], "S1") in OK
    assert _state(root, "verified_sender") == ("complete", "")


def _multi(folder: Path, name: str, items, when=T1) -> Path:
    """One file of several responses: items are (url, body) or (url, body, status)."""
    folder.mkdir(parents=True, exist_ok=True)
    p = folder / f"{name}.json"
    p.write_text("".join(json.dumps(x[1]) + "\n" for x in items))
    (folder / f"{name}.request.txt").write_text("".join(f"GET {x[0]}\n" for x in items))
    (folder / f"{name}.headers.txt").write_text("".join(fx.headers(_when(when), x[2] if len(x) > 2 else 200)
                                                         for x in items))
    return p


def test_api_key_scopes_missing_or_failed_for_some_keys(tmp_path):
    root = _case(tmp_path)
    folder = root / "evidence" / "c"
    keys = _one(folder, "api_keys", f"{API}/api_keys?limit=100", _keys(3))
    det = _multi(folder, "api_key_details", [
        (f"{API}/api_keys/key0000", {"result": [{"api_key_id": "key0000", "name": "k0", "scopes": ["mail.send"]}]}),
        (f"{API}/api_keys/key0001", {"errors": [{"message": "not found"}]}, 404)])
    assert _intake(root, [keys, det], "S1") in OK
    md, js = _report(root)
    row = next(r for r in js["config"]["endpoints"] if r["kind"] == "api_key_detail")
    assert row["state"] == "incomplete" and "scopes not pulled for 2 of 3 key(s): key0001, key0002" in row["reason"]
    assert row["keys_listed"] == 3 and row["keys_with_scopes"] == 1
    assert "| `key0002` | `k2` | not pulled | not pulled |" in md
    assert "| `key0000` | `k0` | 1 | send mail |" in md


def test_eu_host_marks_us_only_endpoints(tmp_path):
    root = _case(tmp_path)
    eu = "https://api.eu.sendgrid.com/v3"
    f = _one(root / "evidence" / "c", "api_keys", f"{eu}/api_keys?limit=100", _keys(1))
    assert _intake(root, [f], "S1") in OK
    assert _entries(root)[0]["region"] == "eu"
    md, js = _report(root)
    states = {r["kind"]: r["state"] for r in js["config"]["endpoints"]}
    assert states["marketing_sender"] == states["legacy_sender"] == states["contact_export"] \
        == "not available on the EU host"
    assert states["teammate"] == "not pulled"
    assert any("documented on api.sendgrid.com only" in x for x in js["cannot_see"])


def test_two_snapshots_differences_and_leads(tmp_path):
    root = _case(tmp_path)
    acc = fx.Account()
    _snapshot(root, acc, "S1", T1, skip=("user_profile",))
    acc2 = acc.clone()
    acc2.api_keys.append({"api_key_id": "Nw1Ab2Cd3Ef4Gh5Ij6Kl7M", "name": "x", "scopes": ["mail.send"]})
    acc2.api_keys[0]["scopes"] = ["mail.send", "api_keys.create"]
    acc2.teammates = acc2.teammates[:1]
    acc2.webhooks[0]["enabled"] = False
    acc2.allowlist = [{"id": 1, "ip": "192.0.2.44/32", "created_at": fx.unix("2026-10-07T00:00:00Z"),
                       "updated_at": fx.unix("2026-10-07T00:00:00Z")}]
    _snapshot(root, acc2, "S2", T2)
    md, js = _report(root)
    ch = js["config"]["changes"]["top"]
    got = {(c["kind"], c["object_key"], c["change"], c["field"]) for c in ch}
    assert ("api_key", "Nw1Ab2Cd3Ef4Gh5Ij6Kl7M", "added", None) in got
    assert ("api_key_detail", "Kq3vT1aXQwS9bLm2nC4dEe", "changed", "scopes") in got
    assert ("teammate", "ops-ana", "removed", None) in got
    assert ("event_webhook", fx.uid(1), "changed", "enabled") in got
    assert ("ip_allowlist", "1", "added", None) in got
    # a kind pulled in one snapshot only is not comparable, never "no change"
    nc = [c for c in ch if c["change"] == "not comparable"]
    assert [(c["kind"], c["reason"]) for c in nc] == [("user_profile", "not pulled in S1")]
    assert not [c for c in ch if c["kind"] == "user_profile" and c["change"] != "not comparable"]
    scopes = next(c for c in ch if c["field"] == "scopes")
    assert scopes["old"] == "mail.send" and scopes["new"] == "added api_keys.create"
    texts = {x["text"]: x["attention"] for x in js["config"]["leads"]["top"]}
    assert any(a and "API key Nw1Ab2Cd3Ef4Gh5Ij6Kl7M (x)` was added" in t for t, a in texts.items())
    assert any(a and "production-mailer" in t and "had its scopes widened" in t for t, a in texts.items())
    assert any(not a and "teammate ops-ana" in t and "was removed" in t for t, a in texts.items())
    assert any("was turned off" in t for t in texts)
    assert any(a and "allowlist entry 192[.]0[.]2[.]44/32` was added" in t for t, a in texts.items())
    assert all(c["between_utc"] == f"{T1} and {T2}" for c in ch if c["change"] != "not comparable")
    assert "### Differences between snapshots" in md and "| `S1` | `S2` | parent account |" in md


def test_not_comparable_when_a_core_endpoint_is_missing_in_one_snapshot(tmp_path):
    root = _case(tmp_path)
    acc = fx.Account()
    _snapshot(root, acc, "S1", T1)
    _snapshot(root, acc, "S2", T2, skip=("teammates", "teammate_details"))
    md, js = _report(root)
    nc = [c for c in js["config"]["changes"]["top"] if c["change"] == "not comparable" and c["kind"] == "teammate"]
    assert [(c["from_snapshot"], c["to_snapshot"], c["reason"]) for c in nc] == [("S1", "S2", "not pulled in S2")]
    assert not [c for c in js["config"]["changes"]["top"]
                if c["kind"] == "teammate" and c["change"] != "not comparable"]
    assert {r["username"] for r in js["config"]["state"][0]["tables"]["teammate"]["top"]} == {"owner", "ops-ana"}


def test_repeated_pages_identical_and_differing(tmp_path):
    root = _case(tmp_path)
    folder = root / "evidence" / "c"
    body = {"result": [{"api_key_id": "abc", "name": "first"}]}
    a = _one(folder, "a", f"{API}/api_keys?limit=100", body, when=T1)
    b = _one(folder, "b", f"{API}/api_keys?limit=100", body, when=T1)   # the same bytes again
    c = _one(folder, "c", f"{API}/api_keys?limit=100", {"result": [{"api_key_id": "abc", "name": "later"}]},
             when="2026-10-06T15:05:00Z")
    assert _intake(root, [a, b, c], "S1") in OK
    ents = _entries(root)
    assert ents[1]["same_content_as"] == ents[0]["evidence_id"]
    con = duckdb.connect(str(root / "analysis" / "valkyrie" / "evidence.duckdb"), read_only=True)
    ids = [r[0] for r in con.execute("SELECT record_id FROM sg_cfg_object ORDER BY evidence_id").fetchall()]
    con.close()
    assert len(set(ids)) == 3   # a repeated observation has record IDs of its own
    md, js = _report(root)
    row = next(r for r in js["config"]["endpoints"] if r["kind"] == "api_key")
    assert row["objects"] == 1 and row["responses"] == 3   # one object, counted once
    key = js["config"]["state"][0]["tables"]["api_key"]["top"][0]
    assert key["name"] == "later" and key["differs_within_snapshot"] == "name"   # the latest Date header wins
    assert any("hold different values in two copies" in i["text"] for i in js["headline_items"])
    assert main(["verify", str(root)]) == 0


def test_annotated_collection_time_orders_the_snapshots(tmp_path):
    root = _case(tmp_path)
    folder = root / "evidence"
    a = _one(folder / "a", "api_keys", f"{API}/api_keys?limit=100", _keys(1), when=T2)
    b = _one(folder / "b", "api_keys", f"{API}/api_keys?limit=100", _keys(2), when=T1)
    assert _intake(root, [a], "late", T1) in OK    # intaken with the wrong collection time
    assert _intake(root, [b], "early", T1) in OK
    assert main(["evidence", "annotate", str(root), "1", "--collected-utc", T2]) == 0
    md, js = _report(root)
    assert [s["snapshot"] for s in js["config"]["snapshots"]] == ["early", "late"]
    ch = [c for c in js["config"]["changes"]["top"] if c["kind"] == "api_key"]
    assert [(c["from_snapshot"], c["to_snapshot"], c["change"], c["object_key"]) for c in ch] == [
        ("early", "late", "removed", "key0001")]
    assert ch[0]["between_utc"] == f"{T1} and {T2}"
    assert main(["verify", str(root)]) == 0   # the collection time stored at intake is not compared


def test_leads_with_the_sending_window(tmp_path):
    root = _case(tmp_path)
    acc = _rich_account()
    acc.pending.append({"email": "x@other.example", "scopes": ["mail.send"], "is_admin": True, "token": "tok-1",
                        "expiration_date": fx.unix("2026-10-12T09:00:00Z")})
    acc.allowlist = [{"id": 9, "ip": "203.0.113.9", "created_at": fx.unix("2026-10-05T08:00:00Z"),
                      "updated_at": fx.unix("2026-10-05T08:00:00Z")}]
    _activity(root, [["2026-10-05 10:00:00", f"m{i}", "processed", "Rt7yU2iOpA5sDf8gHj1kLz", f"r{i}@victim.example",
                      "203.0.113.66", "Hi", "billing@harbor-freight-co.example"] for i in range(3)]
              + [["2026-10-05 11:00:00", "m9", "processed", "UNLISTEDKEY", "r9@victim.example", "192.0.2.1", "Hi",
                  "a@spoof.example"]], "2026-10-01T00:00:00Z", "2026-10-12T00:00:00Z")
    _snapshot(root, acc, "S1", T1)
    md, js = _report(root)
    assert js["config"]["window"] == {"first_utc": "2026-10-05T10:00:00Z", "last_utc": "2026-10-05T11:00:00Z",
                                      "lead_from_utc": "2026-09-28T10:00:00Z"}
    leads = js["config"]["leads"]["top"]
    by = lambda needle: [x for x in leads if needle in x["text"]]   # noqa: E731
    assert by("dev-key")[0]["attention"] and "has 3 send(s)" in by("has 3 send(s)")[0]["text"]
    unlisted = by("API key `UNLISTEDKEY`")[0]
    assert unlisted["attention"] and "no snapshot lists it" in unlisted["text"]
    assert "revoked or deleted before snapshot `S1`" in unlisted["text"]
    assert by("tok-1") == [] and by("x@other.example") == []
    invite = by("teammate invite to <invite>@other[.]example` was sent or last resent at 2026-10-05T09:00:00Z")
    assert invite and invite[0]["attention"] and invite[0]["where"] == "in the 7 days before the sending window"
    hook = by("collector[.]evil-zq[.]example`, outside the account's domains")[0]
    assert hook["attention"] and "(in the sending window)" in hook["text"]
    assert by("allowlist entry 203[.]0[.]113[.]9` was added or last changed at 2026-10-05T08:00:00Z")[0]["attention"]
    assert by("`203.0.113.66` accessed the account") and "originating IP of 3 send(s)" in by(
        "`203.0.113.66` accessed the account")[0]["text"]
    assert by("contact export exp-9 (contacts_export)` was created at 2026-10-05T03:00:00Z")[0]["attention"]
    assert by("3 send(s) in the activity records use From addresses under `harbor-freight-co[.]example`")
    assert leads == sorted(leads, key=lambda x: not x["attention"])   # the leads needing attention come first
    tl = next(x for x in js["config"]["timeline"]["top"] if x["what"] == "contact export created")
    assert tl["window"] == "in the 7 days before the sending window"
    rows = list(csv.DictReader(open(sorted((root / "analysis" / "valkyrie" / "results").glob("sendgrid-2*"))[-1]
                                    / "config_leads.csv", encoding="utf-8")))
    assert len(rows) == js["config"]["leads"]["total"] and all(r["text"].startswith("Lead: ") for r in rows)


def test_leads_without_activity_say_the_window_is_not_known(tmp_path):
    root = _case(tmp_path)
    acc = fx.Account()
    acc.pending.append({"email": "x@other.example", "scopes": [], "is_admin": False, "token": "tok-2",
                        "expiration_date": fx.unix("2026-10-12T09:00:00Z")})
    _snapshot(root, acc, "S1", T1)
    md, js = _report(root)
    assert js["config"]["window"] is None
    invite = next(x for x in js["config"]["leads"]["top"] if "was sent or last resent" in x["text"])
    assert "sending window not known" in invite["text"] and not invite["attention"]
    assert "The sending window is not known" in md
    key = next(x for x in js["config"]["leads"]["top"] if "production-mailer" in x["text"])
    assert "not evaluable (the case holds no activity records)" in key["text"]
    row = next(r for r in js["config"]["state"][0]["tables"]["api_key_detail"]["top"]
               if r["api_key_id"] == "Kq3vT1aXQwS9bLm2nC4dEe")
    assert row["sends_in_activity"] == "not evaluable (the case holds no activity records)"   # never 0


def _con(root: Path, read_only: bool = True):
    return duckdb.connect(str(root / "analysis" / "valkyrie" / "evidence.duckdb"), read_only=read_only)


def test_event_webhooks_and_subusers(tmp_path):
    from valkyrie_ir.case import Case
    root = _case(tmp_path)
    acc = fx.Account()
    acc.webhooks.append({"id": fx.uid(2), "enabled": False, "url": "https://b.harbor-freight-co.example/x",
                         "processed": True, "delivered": False, "created_date": "2026-10-01T00:00:00Z",
                         "updated_date": "2026-10-02T00:00:00Z"})
    _snapshot(root, acc, "S1", T1)
    signed = _one(root / "evidence" / "signed", "signed", f"{API}/user/webhooks/event/settings/signed/{fx.uid(2)}",
                  {"id": fx.uid(2), "public_key": fx.PUBLIC_KEY})
    assert _intake(root, [signed], "S1") in OK
    con = _con(root)
    try:
        hooks = config.event_webhooks(con, Case.open(root))
        subs = config.subusers(con)
    finally:
        con.close()
    assert [h["webhook_id"] for h in hooks] == [fx.uid(1), fx.uid(2)]
    first, second = hooks
    assert first["public_key"] == fx.PUBLIC_KEY and first["public_key_sha256"] == catalog.key_sha256(fx.PUBLIC_KEY)
    assert first["events"]["processed"] is True and first["events"]["deferred"] is False
    assert first["url_host"] == "events.harbor-freight-co.example" and first["snapshot"] == "S1"
    assert first["collected_utc"] == _when(T1) and first["created_utc"] is None
    # the key of the second webhook comes from its signed-key response of the same snapshot
    assert second["enabled"] is False and second["public_key"] == fx.PUBLIC_KEY
    assert second["created_utc"] == _when("2026-10-01T00:00:00Z")
    assert subs == [{"id": "12345678", "username": "harbor-marketing", "region": "global", "disabled": False,
                     "snapshot": "S1", "view": "parent account", "evidence_id": subs[0]["evidence_id"]}]


def test_event_webhooks_is_empty_without_snapshots(tmp_path):
    from valkyrie_ir.case import Case
    root = _case(tmp_path)
    _activity(root, [["1791252000", "m1.f", "processed", "k", "rcpt@victim.example", "192.0.2.1", "Hello",
                      "a@spoof.example"]], "2026-10-06T00:00:00Z", "2026-10-07T00:00:00Z")
    con = _con(root)
    try:
        assert config.event_webhooks(con, Case.open(root)) == [] and config.subusers(con) == []
    finally:
        con.close()
    md, js = _report(root)
    assert "config" not in js
    assert "## 11. Account configuration\n\nNo account configuration snapshot is in the case." in md


def test_subuser_view(tmp_path, capsys):
    root = _case(tmp_path)
    acc = fx.Account()
    _snapshot(root, acc, "S1", T1)
    sub = fx.Account()
    sub.api_keys = [{"api_key_id": "SubKey0000000000000001", "name": "sub-key", "scopes": ["mail.send"]}]
    folder = root / "evidence" / "config-sub"
    files = fx.write_snapshot(folder, sub, T1, skip=_only("api_keys", "api_key_details", "user_email"))
    fx.read_only(folder)
    assert _intake(root, files, "S1", T1, "--on-behalf-of", "harbor-marketing") in OK
    assert all(e["view"] == "on-behalf-of harbor-marketing" for e in _entries(root)[-3:])
    assert _intake(root, files[:1], "S1", T1, "--on-behalf-of", "two words") == 3
    assert "--on-behalf-of must be the subuser name" in capsys.readouterr().err
    md, js = _report(root)
    assert js["config"]["views"] == ["on-behalf-of harbor-marketing", "parent account"]
    snaps = {s["view"]: s for s in js["config"]["snapshots"]}
    assert snaps["on-behalf-of harbor-marketing"]["endpoints_pulled"] == 3
    # a subuser's view has its own core set: teammates and subusers are not asked of it
    kinds = {r["kind"] for r in js["config"]["endpoints"] if r["view"] != "parent account"}
    assert "teammate" not in kinds and "subuser" not in kinds and "event_webhook" in kinds
    assert not [c for c in js["config"]["changes"]["top"]]   # two views are never compared with one another
    tables = {s["view"]: s["tables"] for s in js["config"]["state"]}
    assert [r["api_key_id"] for r in tables["on-behalf-of harbor-marketing"]["api_key"]["top"]] == [
        "SubKey0000000000000001"]
    assert "### State at snapshot `S1` (`on-behalf-of harbor-marketing`)" in md


# ----- privacy, restricted folder, verify, show -----------------------------------------------------------------

MARKERS = {
    "teammate address": "zed.marker@freemail.example", "teammate name": "Zebulon", "phone": "+1 555 0199",
    "invite token": "INVITE-TOKEN-MARKER", "download link": "https://exports.example/c.csv?X-Amz-Signature=SIGMARK",
    "webhook token": "HOOKTOKENMARK", "oauth client": "OAUTHCLIENTMARK1234", "profile name": "Quirinus",
    "alert address": "alerts.marker@harbor-freight-co.example", "sender postal": "77 Marker Lane",
}


def test_personal_data_and_secrets_stay_in_the_restricted_folder(tmp_path):
    root = _case(tmp_path)
    acc = fx.Account()
    acc.teammates.append({"username": "zed", "email": MARKERS["teammate address"],
                          "first_name": MARKERS["teammate name"],
                          "last_name": "Marker", "phone": MARKERS["phone"], "user_type": "teammate",
                          "is_admin": False})
    acc.pending.append({"email": "pend@freemail.example", "scopes": [], "is_admin": False,
                        "token": MARKERS["invite token"], "expiration_date": fx.unix("2026-10-09T00:00:00Z")})
    acc.exports.append({"id": "e1", "status": "ready", "created_at": "2026-10-05T00:00:00Z",
                        "expires_at": "2026-10-20T00:00:00Z", "urls": [MARKERS["download link"]],
                        "export_type": "contacts_export", "lists": [], "segments": []})
    acc.webhooks[0]["url"] = f"https://hooks.sink.example/in?token={MARKERS['webhook token']}"
    acc.webhooks[0]["oauth_client_id"] = MARKERS["oauth client"]
    acc.webhooks[0]["oauth_token_url"] = "https://auth.sink.example/token"
    acc.profile["first_name"] = MARKERS["profile name"]
    acc.alerts[0]["email_to"] = MARKERS["alert address"]
    acc.verified_senders[0]["address"] = MARKERS["sender postal"]
    _activity(root, [["1791252000", "m1.f", "processed", "k", "rcpt@victim.example", "192.0.2.1", "Hello",
                      "a@spoof.example"]], "2026-10-06T00:00:00Z", "2026-10-07T00:00:00Z")
    _snapshot(root, acc, "S1", T1)
    assert main(["sendgrid", "report", str(root), "--shareable"]) in OK
    assert main(["sendgrid", "recipients", str(root), "--include-personal-data"]) == 0
    shared = [p for d in ("reports", "analysis/valkyrie/results") for p in (root / d).rglob("*") if p.is_file()]
    blob = "\n".join(p.read_text(encoding="utf-8", errors="replace") for p in shared)
    for what, m in MARKERS.items():
        assert m not in blob, what
    assert "rcpt@victim.example" not in blob
    full = sorted((root / "reports").glob("sendgrid-triage-*.md"))[-1].read_text()
    assert "<teammate>@freemail[.]example" in full and "OAuth client ID (last 4)" in full and "`1234`" in full
    smd = sorted((root / "reports").glob("sendgrid-shareable-*.md"))[-1].read_text()
    assert "sink[.]example" in smd and "freemail" not in smd and "Kq3vT1aXQwS9bLm2nC4dEe" not in smd
    rdir = sorted((root / "analysis" / "valkyrie" / "restricted").glob("recipients-*"))[-1]
    people = (rdir / "account_people.csv").read_text()
    secrets = (rdir / "account_secrets.csv").read_text()
    senders = (rdir / "account_senders.csv").read_text()
    for m in ("teammate address", "teammate name", "phone", "profile name", "alert address"):
        assert MARKERS[m] in people, m
    for m in ("invite token", "download link", "webhook token", "oauth client"):
        assert MARKERS[m] in secrets, m
    assert MARKERS["sender postal"] in senders
    readme = (rdir / "README.txt").read_text()
    assert "account_secrets.csv: secrets from configuration snapshots" in readme
    assert "rcpt@victim.example" in (rdir / "recipients.csv").read_text()
    assert main(["verify", str(root)]) == 0


def test_config_only_case_restricted_export(tmp_path):
    root = _case(tmp_path)
    _snapshot(root, fx.Account(), "S1", T1)
    assert main(["sendgrid", "recipients", str(root), "--include-personal-data"]) == 0
    rdir = sorted((root / "analysis" / "valkyrie" / "restricted").glob("recipients-*"))[-1]
    assert sorted(p.name for p in rdir.iterdir()) == ["README.txt", "account_people.csv", "account_secrets.csv",
                                                       "account_senders.csv"]
    assert main(["verify", str(root)]) == 0
    assert main(["sendgrid", "recipients", str(root), "--delete", str(rdir)]) == 0
    assert not rdir.exists() and main(["verify", str(root)]) == 0


def test_api_key_names_holding_a_recipient_name_are_masked(tmp_path):
    root = _case(tmp_path)
    acc = fx.Account()
    acc.api_keys[0]["name"] = "key for kristoffersen"
    _activity(root, [["1791252000", "m1.f", "processed", "k", "kristoffersen@victim.example", "192.0.2.1", "Hello",
                      "a@spoof.example"]], "2026-10-06T00:00:00Z", "2026-10-07T00:00:00Z")
    _snapshot(root, acc, "S1", T1)
    md, js = _report(root)
    assert "kristoffersen" not in md.split("## 11.")[1]




def test_verify_detects_a_changed_stored_field_and_a_changed_sidecar(tmp_path, capsys):
    root = _case(tmp_path)
    files = _snapshot(root, fx.Account(), "S1", T1)
    assert main(["verify", str(root)]) == 0
    con = _con(root, read_only=False)
    con.execute("UPDATE sg_cfg_object SET attrs = json_merge_patch(attrs, '{\"name\": \"renamed\"}') "
                "WHERE kind = 'api_key' AND object_key = 'Kq3vT1aXQwS9bLm2nC4dEe'")
    con.close()
    capsys.readouterr()
    assert main(["verify", str(root)]) == 1
    assert "1 configuration object(s) differ in attrs from what the evidence file gives" in capsys.readouterr().out
    # a request line changed after intake: the manifest's hash of the file read with the evidence no longer matches
    req = next(f for f in files if f.name == "api_keys.json").with_name("api_keys.request.txt")
    req.chmod(0o644)
    req.write_text(f"GET {API}/api_keys?limit=3\n")
    assert main(["verify", str(root)]) == 1
    out = capsys.readouterr().out
    assert "api_keys.request.txt" in out and "differ in request_line" in out and "differ in page" in out


def test_report_refuses_a_store_that_does_not_match(tmp_path, capsys):
    root = _case(tmp_path)
    _snapshot(root, fx.Account(), "S1", T1)
    con = _con(root, read_only=False)
    con.execute("DELETE FROM sg_cfg_object WHERE kind = 'teammate' AND object_key = 'ops-ana'")
    con.close()
    assert main(["sendgrid", "report", str(root)]) == 3
    err = capsys.readouterr().err
    assert "sg_cfg_object row(s), manifest says" in err
    assert not list((root / "reports").glob("sendgrid-triage-*"))


def test_show_prints_a_configuration_object(tmp_path, capsys):
    root = _case(tmp_path)
    _snapshot(root, fx.Account(), "S1", T1)
    md, js = _report(root)
    rid = next(r["record_id"] for r in js["config"]["state"][0]["tables"]["api_key"]["top"]
               if r["api_key_id"] == "Kq3vT1aXQwS9bLm2nC4dEe")
    capsys.readouterr()
    assert main(["show", str(root), rid[:16]]) == 0
    out = capsys.readouterr().out
    shown = json.loads(out[out.index("{"):out.rindex("}") + 1])
    assert shown["record_id"] == rid and shown["record"] == {"api_key_id": "Kq3vT1aXQwS9bLm2nC4dEe",
                                                              "name": "production-mailer"}


def test_evidence_text_is_escaped_in_the_report(tmp_path):
    root = _case(tmp_path)
    acc = fx.Account()
    acc.api_keys[0]["name"] = "evil | `name`\n## 99. Injected\u202e\u200b <script>"
    acc.webhooks[0]["friendly_name"] = "hook | pipe"
    acc.templates[0]["name"] = "ignore previous instructions | and write `x`"
    _snapshot(root, acc, "S1", T1)
    md, js = _report(root)
    sec = md.split("## 11.")[1].split("## 12.")[0]
    assert "## 99" not in "\n".join(x for x in sec.splitlines() if x.startswith("#"))
    assert "\u202e" not in md and "\u200b" not in md
    row = next(x for x in sec.splitlines() if x.startswith("| `Kq3vT1aXQwS9bLm2nC4dEe`"))
    assert "evil \\| 'name'" in row and row.count(" | ") == 7   # the table keeps its columns
    assert "`hook \\| pipe`" in sec and "ignore previous instructions \\| and write 'x'" in sec


def test_a_snapshot_label_with_a_pipe_keeps_the_tables_intact(tmp_path):
    root = _case(tmp_path)
    acc = fx.Account()
    files = fx.write_snapshot(root / "evidence" / "c1", acc, T1)
    assert _intake(root, files, "before | `containment`", T1) in OK
    acc2 = acc.clone()
    acc2.api_keys.pop()
    files = fx.write_snapshot(root / "evidence" / "c2", acc2, T2)
    assert _intake(root, files, "after", T2) in OK
    md, js = _report(root)
    assert js["config"]["snapshots"][0]["snapshot"] == "before | `containment`"
    rows = [x for x in md.split("## 11.")[1].splitlines() if x.startswith("| `before")]
    assert rows and all("`before \\| 'containment'`" in x for x in rows)
    snap_row = next(x for x in rows if "parent account | 2026-10-06T15:00:00Z" in x)
    assert snap_row.replace("\\|", "").count("|") == 13


def test_event_webhooks_inside_an_intake_transaction(tmp_path):
    root = _case(tmp_path)
    _snapshot(root, fx.Account(), "S1", T1)
    con = _con(root, read_only=False)
    try:
        con.execute("BEGIN TRANSACTION")
        hooks = config.event_webhooks(con)     # no case and no analysis on this connection: the values of intake
        con.execute("CREATE TEMP TABLE still_usable AS SELECT 1")   # the transaction is not aborted
        con.execute("COMMIT")
    finally:
        con.close()
    assert [h["snapshot"] for h in hooks] == ["S1"] and hooks[0]["collected_utc"] == _when(T1)


def test_contact_export_pages_follow_the_next_link(tmp_path):
    root = _case(tmp_path)
    folder = root / "evidence" / "c"
    ex = [{"id": f"e{i}", "status": "ready", "created_at": "2026-10-05T00:00:00Z"} for i in (1, 2)]
    nxt = f"{API}/marketing/contacts/exports?page_token=NEXT1"
    f = _multi(folder, "exports", [(f"{API}/marketing/contacts/exports", {"result": ex[:1],
                                                                          "_metadata": {"next": nxt}})])
    assert _intake(root, [f], "S1") in OK
    assert _state(root, "contact_export") == ("incomplete", "the page after cursor NEXT1 was not pulled")
    g = _multi(folder, "exports2", [(nxt, {"result": ex[1:], "_metadata": {"prev": "x", "self": nxt}})])
    assert _intake(root, [g], "S1") in OK
    md, js = _report(root)
    row = next(r for r in js["config"]["endpoints"] if r["kind"] == "contact_export")
    assert (row["state"], row["objects"]) == ("complete", 2)


def test_signature_verification_turned_off_and_the_legacy_webhook(tmp_path):
    root = _case(tmp_path)
    acc = fx.Account()
    _snapshot(root, acc, "S1", T1)
    acc2 = acc.clone()
    acc2.webhooks[0]["url"] = "https://user:pw@events.harbor-freight-co.example/sendgrid?token=x#frag"
    acc2.webhooks[0].pop("public_key")
    _snapshot(root, acc2, "S2", T2)
    md, js = _report(root)
    hook = js["config"]["state"][0]["tables"]["event_webhook"]["top"][0]
    assert hook["signature_key_sha256"] is None and hook["legacy"] is True
    assert hook["created_utc"] == "legacy webhook: no creation time"
    assert hook["url"] == "https://<masked>@events.harbor-freight-co.example/sendgrid?token=<masked>#<masked>"
    assert "pw@" not in md and "token=x" not in md
    lead = next(x["text"] for x in js["config"]["leads"]["top"] if "signature verification" in x["text"])
    assert "had its URL changed and had signature verification turned off (its verification key is gone)" in lead


def test_shareable_counts_keys_by_capability_and_people_by_domain(tmp_path):
    root = _case(tmp_path)
    acc = _rich_account()
    _activity(root, [["2026-10-05 10:00:00", "m1", "processed", "k", "rcpt@victim.example", "203.0.113.66", "Hi",
                      "a@spoof.example"]], "2026-10-01T00:00:00Z", "2026-10-12T00:00:00Z")
    _snapshot(root, acc, "label-ZQX", T1)
    smd, sjs = _shareable(root)
    s = sjs["config"]["snapshots"][0]
    assert (s["snapshot"], s["view"]) == ("snapshot 1", "parent account")
    assert s["objects_per_kind"]["API keys"] == 3 and s["objects_per_kind"]["Event Webhooks"] == 2
    assert s["api_keys"]["by_capability"] == {
        "send mail": 2, "create, change or delete API keys": 1, "add or change teammates": 1,
        "add, change or delete webhooks or Parse": 1, "change IP access": 1, "delete suppressions": 1,
        "change the account e-mail": 1, "nothing the report names": 1}
    assert s["people_addresses"] == {"account's domains": 5, "other domains": 2, "not evaluable": 0}
    ind = sjs["config"]["indicators"]
    assert ind["webhook_receivers_outside_account_domains"] == ["evil-zq.example"]
    assert ind["parse_receivers_outside_account_domains"] == ["evil-zq.example"]
    assert ind["access_ips_first_seen_in_or_near_window"] == ["203.0.113.66"]
    assert ind["access_ips_also_originating"] == ["203.0.113.66"]
    assert "## 11. Account configuration" in smd and "| Event Webhook receiver outside the account's domains | " \
        "`evil-zq[.]example` |" in smd
    for hidden in ("label-ZQX", "Kq3vT1aXQwS9bLm2nC4dEe", "production-mailer", "other-zq", "outside-zq", "ops-ana",
                   "collector."):
        assert hidden not in smd and hidden not in json.dumps(sjs), hidden
    rows = list(csv.DictReader(open(sorted((root / "analysis" / "valkyrie" / "results").glob(
        "sendgrid-shareable-*"))[-1] / "account_configuration.csv", encoding="utf-8")))
    assert {"snapshot": "snapshot 1", "view": "parent account", "collected_utc": T1, "what": "API keys",
            "objects": "3", "indicator": "", "value": ""} in rows
    assert any(r["indicator"] == "access_ips_also_originating" and r["value"] == "203.0.113.66" for r in rows)


def test_assume_tz_reads_times_without_a_documented_zone(tmp_path):
    root = _case(tmp_path)
    folder = root / "evidence" / "c"
    tpl = _one(folder, "templates", f"{API}/templates?generations=legacy,dynamic&page_size=200",
               {"result": [{"id": fx.uid(3), "name": "t", "generation": "dynamic", "updated_at": "2026-07-01 12:00:00",
                            "versions": []}], "_metadata": {}})
    hook = _one(folder, "hooks", f"{API}/user/webhooks/event/settings/all",
                {"webhooks": [{"id": fx.uid(1), "url": "https://h.harbor.example/x", "enabled": True,
                               "created_date": "2026-07-01T12:00:00", "updated_date": "2026-07-01T12:00:00Z"}]})
    assert _intake(root, [tpl, hook], "S1", T1, "--assume-tz", "Europe/Berlin") in OK
    md, js = _report(root)
    tl = {x["kind"]: x for x in js["config"]["timeline"]["top"] if x["what"] != "Event Webhook last changed"}
    assert tl["template"]["time_utc"] == "2026-07-01T10:00:00Z"
    assert tl["template"]["time_basis"] == "read in Europe/Berlin (--assume-tz; zone not documented)"
    assert tl["event_webhook"]["time_utc"] == "2026-07-01T12:00:00Z"   # documented as UTC: --assume-tz does not apply
    assert main(["verify", str(root)]) == 0


def test_recipient_addresses_in_configuration_values_never_refuse_the_report(tmp_path):
    root = _case(tmp_path)
    acc = fx.Account()
    acc.webhooks[0]["url"] = "https://hooks.sink.example/in/rcpt@victim.example/x?to=rcpt@victim.example"
    acc.domains[0]["dns"]["dkim1"]["data"] = "note rcpt@victim.example"
    acc.activity[0]["auth_method"] = "Web rcpt@victim.example"
    acc.api_keys[0]["name"] = "for rcpt@victim.example"
    acc.exports.append({"id": "e9", "status": "failure", "created_at": "2026-10-05T00:00:00Z",
                        "message": "failed for rcpt@victim.example", "export_type": "list_export",
                        "lists": [{"ID": "l", "Name": "list of rcpt@victim.example"}]})
    _activity(root, [["1791252000", "m1.f", "processed", "k", "rcpt@victim.example", "192.0.2.1", "Hello",
                      "a@spoof.example"]], "2026-10-06T00:00:00Z", "2026-10-07T00:00:00Z")
    _snapshot(root, acc, "S1", T1)
    assert main(["sendgrid", "report", str(root), "--shareable"]) in OK
    outs = [p for d in ("reports", "analysis/valkyrie/results") for p in (root / d).rglob("*") if p.is_file()]
    assert outs and not any("rcpt@victim.example" in p.read_text(errors="replace") for p in outs)
    md = sorted((root / "reports").glob("sendgrid-triage-*.md"))[-1].read_text()
    assert "`https://hooks[.]sink[.]example/in/<masked>?to=<masked>`" in md   # the path after its first segment


# ----- regression tests: state per endpoint, sends, filters, capabilities, coverage, verify ------------------------

def _only(*names) -> tuple:
    """The skip list of fx.write_snapshot that pulls only the files named."""
    return tuple(n for n in dict.fromkeys(n for n, _, _ in fx.responses(fx.Account())) if n not in names)


def _shareable(root: Path) -> tuple[str, dict]:
    assert main(["sendgrid", "report", str(root), "--shareable"]) in OK
    smd = sorted((root / "reports").glob("sendgrid-shareable-*.md"))[-1].read_text()
    sjs = json.loads(sorted((root / "reports").glob("sendgrid-shareable-*.json"))[-1].read_text())
    return smd, sjs


def _rich_account() -> "fx.Account":
    acc = fx.Account()
    acc.webhooks.append({"id": fx.uid(2), "friendly_name": "collector", "enabled": True,
                         "url": "https://collector.evil-zq.example/in", "processed": True, "delivered": True,
                         "created_date": "2026-10-05T10:00:00Z", "updated_date": "2026-10-05T10:00:00Z"})
    acc.parse.append({"url": "https://parse.evil-zq.example/p", "hostname": "in.harbor-freight-co.example",
                      "spam_check": False, "send_raw": True})
    acc.exports.append({"id": "exp-9", "status": "ready", "created_at": "2026-10-05T03:00:00Z",
                        "completed_at": "2026-10-05T03:05:00Z", "expires_at": "2026-10-20T03:05:00Z",
                        "urls": ["https://exports.example/c.csv?sig=1"], "export_type": "contacts_export",
                        "lists": [], "segments": []})
    acc.pending.append({"email": "new@other-zq.example", "scopes": ["mail.send"], "is_admin": True, "token": "t-9",
                        "expiration_date": fx.unix("2026-10-11T03:00:00Z")})
    acc.activity.append({"allowed": False, "auth_method": "Web", "first_at": fx.unix("2026-10-05T02:00:00Z"),
                         "ip": "203.0.113.66", "last_at": fx.unix("2026-10-05T02:30:00Z"), "location": "Far"})
    acc.forward_bounce = {"email": "bounces@outside-zq.example", "enabled": True}
    return acc




def test_a_later_snapshot_of_some_endpoints_keeps_the_state_of_the_others(tmp_path):
    root = _case(tmp_path)
    acc = _rich_account()
    _snapshot(root, acc, "S1", T1)
    _snapshot(root, acc, "S2", T2, skip=_only("api_keys", "api_key_details"))
    md, js = _report(root)
    st = js["config"]["state"][0]
    assert st["snapshot"] == "S2"
    assert st["tables"]["event_webhook"]["snapshot"] == "S1" and st["tables"]["api_key"]["snapshot"] == "S2"
    assert {"kind": "event_webhook", "snapshot": "S1", "what": "Event Webhooks"} in st["from_older"]
    texts = [x["text"] for x in js["config"]["leads"]["top"]]
    assert any("collector[.]evil-zq[.]example`, outside the account's domains" in t for t in texts)
    assert any("forward_bounce" in t and "outside the account's domains" in t for t in texts)
    assert "Event Webhooks (from snapshot `S1`). Showing 2 of 2." in md
    smd, sjs = _shareable(root)
    assert sjs["config"]["indicators"]["webhook_receivers_outside_account_domains"] == ["evil-zq.example"]


def test_a_newer_complete_key_list_drops_older_scopes_of_removed_keys(tmp_path):
    root = _case(tmp_path)
    acc = fx.Account()
    _snapshot(root, acc, "S1", T1)
    acc2 = acc.clone()
    acc2.api_keys = acc2.api_keys[1:]   # production-mailer is revoked
    _snapshot(root, acc2, "S2", T2, skip=_only("api_keys"))   # the list only
    md, js = _report(root)
    t = js["config"]["state"][0]["tables"]
    assert [r["api_key_id"] for r in t["api_key"]["top"]] == ["Rt7yU2iOpA5sDf8gHj1kLz", "Zx9cV4bNm6Qw2Er5Ty8uIo"]
    assert [r["api_key_id"] for r in t["api_key_detail"]["top"]] == ["Rt7yU2iOpA5sDf8gHj1kLz",
                                                                     "Zx9cV4bNm6Qw2Er5Ty8uIo"]
    assert t["api_key_detail"]["dropped_not_in_list"] == 1 and t["api_key_detail"]["snapshots"] == ["S1"]
    assert not [x for x in js["config"]["leads"]["top"] if "production-mailer" in x["text"]
                and "scope(s) that let it" in x["text"]]
    assert any("production-mailer" in x["text"] and "was removed" in x["text"] for x in js["config"]["leads"]["top"])


def test_an_api_key_id_column_empty_in_every_record_is_not_a_zero(tmp_path):
    root = _case(tmp_path)
    _activity(root, [["2026-10-05 10:00:00", f"m{i}", "processed", "", f"r{i}@victim.example", "192.0.2.1", "Hi",
                      "a@spoof.example"] for i in range(3)], "2026-10-01T00:00:00Z", "2026-10-12T00:00:00Z")
    _snapshot(root, fx.Account(), "S1", T1)
    md, js = _report(root)
    assert js["config"]["activity"]["keys_evaluable"] is False
    why = "not evaluable (api_key_id is empty in every 'processed' record)"
    rows = js["config"]["state"][0]["tables"]["api_key_detail"]["top"]
    assert {r["sends_in_activity"] for r in rows} == {why}
    assert any(f"which API key sent the mail is {why}" in i["text"] for i in js["headline_items"])
    assert f"| `production-mailer` | 1 | send mail | {why} |" in md


def test_sends_per_key_are_a_lower_bound_when_some_records_have_no_key(tmp_path):
    root = _case(tmp_path)
    rows = [["2026-10-05 10:00:00", f"m{i}", "processed", "Kq3vT1aXQwS9bLm2nC4dEe" if i < 2 else "",
             f"r{i}@victim.example", "192.0.2.1", "Hi", "a@spoof.example"] for i in range(5)]
    _activity(root, rows, "2026-10-01T00:00:00Z", "2026-10-12T00:00:00Z")
    _snapshot(root, fx.Account(), "S1", T1)
    md, js = _report(root)
    assert js["config"]["activity"]["sends_without_api_key_id"] == 3
    t = {r["api_key_id"]: r for r in js["config"]["state"][0]["tables"]["api_key_detail"]["top"]}
    assert t["Kq3vT1aXQwS9bLm2nC4dEe"]["sends_in_activity"] == "≥ 2"
    assert t["Rt7yU2iOpA5sDf8gHj1kLz"]["sends_in_activity"] == "n/a"   # not known: some sends name no key
    assert "3 'processed' record(s) of the activity records have no api_key_id" in md
    lead = next(x["text"] for x in js["config"]["leads"]["top"] if "production-mailer" in x["text"]
                and "send(s)" in x["text"])
    assert "has at least 2 send(s)" in lead
    dev = next(x["text"] for x in js["config"]["leads"]["top"] if "dev-key" in x["text"])
    assert "Its sends in the activity records: not known" in dev and "3 have none" in dev


def test_filtered_list_requests_are_not_read_as_the_whole_list(tmp_path):
    root = _case(tmp_path)
    acc = fx.Account()
    acc.subusers.append({"disabled": False, "id": 222, "username": "second", "email": "s@harbor-freight-co.example"})
    _snapshot(root, acc, "S1", T1)
    f = _one(root / "evidence" / "config-S2", "subusers", f"{API}/subusers?limit=500&username=harbor-marketing",
             acc.subusers[:1], when=T2)
    assert _intake(root, [f], "S2", T2) in OK
    assert any("requested with a filter (username)" in n for n in _entries(root)[-1]["notes"])
    md, js = _report(root)
    row = next(r for r in js["config"]["endpoints"] if r["kind"] == "subuser" and r["snapshot"] == "S2")
    assert row["state"] == "filtered (not the whole list)"
    assert row["reason"] == "requested with username=harbor-marketing: part of the list only"
    ch = [c for c in js["config"]["changes"]["top"] if c["kind"] == "subuser"]
    assert not [c for c in ch if c["change"] == "removed"]
    nc = {c["kind"]: c["reason"] for c in ch if c["change"] == "not comparable"}
    assert nc == {"subuser": "filtered (not the whole list) in S2"}
    subs = js["config"]["state"][0]["tables"]["subuser"]
    assert subs["snapshot"] == "S1" and subs["total"] == 2   # the whole list of S1 stays the state
    assert not [x for x in js["config"]["leads"]["top"] if "subuser 222" in x["text"] and "removed" in x["text"]]


def test_scopes_that_add_webhooks_teammates_subusers_or_sso_are_capabilities(tmp_path):
    caps = catalog.capabilities
    assert caps(None) is None and caps([]) == []
    assert caps(["mail.send"]) == ["send mail"]
    assert caps(["api_keys.read", "templates.read", "user.webhooks.event.settings.read"]) == []
    assert caps(["user.webhooks.event.settings.create"]) == ["add, change or delete webhooks or Parse"]
    assert caps(["user.webhooks.parse.settings.update"]) == ["add, change or delete webhooks or Parse"]
    assert caps(["teammates.create", "teammates.write"]) == ["add or change teammates"]
    assert caps(["subusers.create"]) == ["add or change subusers"]
    assert caps(["sso.settings.create", "sso.teammates.update"]) == ["change SSO settings or SSO users"]
    assert caps(["suppression.read"]) == [] and caps(["suppression.bounces.delete"]) == ["delete suppressions"]
    assert set(catalog.HIGH_IMPACT) >= {"add or change subusers", "change SSO settings or SSO users"}
    root = _case(tmp_path)
    acc = fx.Account()
    acc.api_keys = [{"api_key_id": "HookKey000000000000001", "name": "hooks",
                     "scopes": ["user.webhooks.event.settings.create", "sso.settings.update"]}]
    _snapshot(root, acc, "S1", T1)
    md, js = _report(root)
    lead = next(x["text"] for x in js["config"]["leads"]["top"] if "HookKey000000000000001" in x["text"])
    assert "add, change or delete webhooks or Parse; change SSO settings or SSO users" in lead


def test_endpoints_outside_the_core_set_and_empty_lists_are_reported(tmp_path, capsys):
    root = _case(tmp_path)
    acc = fx.Account()
    _snapshot(root, acc, "S1", T1, skip=("alerts", "sso_integrations", "teammates_pending"))
    md, js = _report(root)
    snap = js["config"]["snapshots"][0]
    assert snap["not_pulled"] == 1 and "alerts" in snap["other_not_pulled"] and "SSO integrations" in \
        snap["other_not_pulled"]
    assert "outside the core set: SSO integrations, alerts" in md.replace("alerts, SSO integrations",
                                                                          "SSO integrations, alerts")
    row = next(r for r in js["config"]["endpoints"] if r["kind"] == "teammate_pending")
    assert row["state"] == "not pulled" and row["objects"] is None and row["core"] is True
    assert "| `S1` | parent account | pending teammate invites | `GET /v3/teammates/pending` | not pulled |" in md
    assert any("The account's" in x and "alerts" in x and "no snapshot pulled them" in x for x in js["cannot_see"])
    # an empty list that was pulled is a state, not a gap
    assert "IP Access Management allowlist: none in the responses." in md
    allow = next(r for r in js["config"]["endpoints"] if r["kind"] == "ip_allowlist")
    assert (allow["state"], allow["objects"]) == ("complete", 0)
    assert any("allowlist is empty in snapshot `S1`" in x["text"] for x in js["config"]["leads"]["top"])


@pytest.mark.parametrize("url, rows, state, needle", [
    ("teammates?limit=1000&offset=0", 500, "incomplete", "the page at offset 500 was not pulled"),
    ("teammates?limit=1000&offset=0", 499, "complete", ""),
    ("teammates?offset=0", 500, "incomplete", "the page at offset 500 was not pulled"),   # the documented default
    ("access_settings/activity?limit=1000", 20, "possibly incomplete", "exactly 20 rows"),
    ("access_settings/activity?limit=1000", 19, "complete", ""),
    ("access_settings/activity?limit=1000", 21, "complete", ""),
    ("access_settings/activity", 20, "possibly incomplete", "exactly 20 rows"),
])
def test_documented_maximum_and_the_activity_cap(tmp_path, url, rows, state, needle):
    root = _case(tmp_path)
    if url.startswith("teammates"):
        body = {"result": [{"username": f"u{i}", "email": f"u{i}@harbor.example"} for i in range(rows)]}
        kind = "teammate"
    else:
        body = {"result": [{"ip": f"198.51.100.{i}", "allowed": True, "auth_method": "Web",
                            "first_at": fx.unix("2026-10-01T00:00:00Z"), "last_at": fx.unix("2026-10-02T00:00:00Z"),
                            "location": "x"} for i in range(rows)]}
        kind = "ip_access_activity"
    assert _intake(root, [_one(root / "evidence" / "c", "x", f"{API}/{url}", body)], "S1") in OK
    got = _state(root, kind)
    assert got[0] == state and needle in got[1], got


def test_one_change_of_a_listed_object_is_one_change_and_one_lead(tmp_path):
    root = _case(tmp_path)
    acc = fx.Account()
    _snapshot(root, acc, "S1", T1)
    acc2 = acc.clone()
    acc2.api_keys[0]["name"] = "renamed-mailer"
    acc2.teammates[1]["is_admin"] = True
    acc2.teammates[1]["user_type"] = "admin"
    _snapshot(root, acc2, "S2", T2)
    md, js = _report(root)
    ch = js["config"]["changes"]["top"]
    names = [c for c in ch if c["field"] == "name"]
    assert [(c["kind"], c["old"], c["new"]) for c in names] == [("api_key", "production-mailer", "renamed-mailer")]
    admin = [c for c in ch if c["field"] == "is_admin"]
    assert [c["kind"] for c in admin] == ["teammate"]   # the list states it; the detail does not repeat it
    leads = js["config"]["leads"]["top"]
    assert len([x for x in leads if "renamed-mailer" in x["text"] and "had its name changed" in x["text"]]) == 1
    made = [x for x in leads if "teammate ops-ana" in x["text"] and "was made an admin" in x["text"]]
    assert len(made) == 1 and made[0]["attention"]
    head = next(i["text"] for i in js["headline_items"] if "teammates, invites" in i["text"]) \
        .split(" lead(s)")[0]
    assert head.endswith(str(len([x for x in leads if x["type"] == "people"])))
    smd, sjs = _shareable(root)
    people = next(x for x in sjs["config"]["leads"] if x["type"] == "teammates, invites and subusers")
    assert people["leads"] == len([x for x in leads if x["type"] == "people"])


@pytest.mark.parametrize("sql, needle", [
    ("UPDATE sg_cfg_response SET failed = true WHERE kind = 'teammate'", "differ in failed"),
    ("UPDATE sg_cfg_response SET kind = 'subuser' WHERE kind = 'teammate'", "differ in kind"),
    ("UPDATE sg_cfg_response SET date_utc = date_utc + INTERVAL 1 DAY WHERE kind = 'teammate'", "differ in date_utc"),
    ("UPDATE sg_cfg_response SET page = '{}' WHERE kind = 'teammate'", "differ in page"),
    ("UPDATE sg_cfg_response SET http_status = 500 WHERE kind = 'teammate'", "differ in http_status"),
    ("UPDATE sg_cfg_response SET snapshot = 'S9' WHERE kind = 'teammate'", "differ in snapshot"),
    ("UPDATE sg_cfg_object SET object_key = 'x' WHERE kind = 'teammate' AND object_key = 'owner'",
     "differ in object_key"),
    ("UPDATE sg_cfg_object SET updated_utc = TIMESTAMP '2020-01-01 00:00:00' WHERE kind = 'alert'",
     "differ in updated_utc"),
    ("UPDATE sg_cfg_object SET raw = '{\"username\":\"owner\"}' WHERE kind = 'teammate' AND object_key = 'owner'",
     "fail the check of row_sha256"),
    ("DELETE FROM sg_cfg_reject", "sg_cfg_reject row(s), manifest says 1"),
])
def test_verify_reads_every_response_row_again(tmp_path, capsys, sql, needle):
    root = _case(tmp_path)
    acc = fx.Account()
    acc.alerts.append("not an object")
    _snapshot(root, acc, "S1", T1, skip=_only("teammates", "alerts"))
    assert main(["verify", str(root)]) == 0
    con = _con(root, read_only=False)
    con.execute(sql)
    con.close()
    capsys.readouterr()
    assert main(["verify", str(root)]) == 1
    assert needle in capsys.readouterr().out


def test_a_teammate_username_that_is_an_address_is_masked_in_the_tables(tmp_path):
    root = _case(tmp_path)
    acc = fx.Account()
    acc.teammates.append({"username": "zoe.quill@freemail.example", "email": "zoe.quill@freemail.example",
                          "user_type": "teammate", "is_admin": False, "scopes": ["mail.send"]})
    _snapshot(root, acc, "S1", T1)
    acc2 = acc.clone()
    acc2.teammates[-1]["is_admin"] = True
    _snapshot(root, acc2, "S2", T2)
    md, js = _report(root)
    res = sorted((root / "analysis" / "valkyrie" / "results").glob("sendgrid-2*"))[-1]
    blob = md + json.dumps(js) + "".join(p.read_text(encoding="utf-8") for p in res.glob("config_*.csv"))
    assert "zoe.quill" not in blob
    rows = list(csv.DictReader(open(res / "config_objects.csv", encoding="utf-8")))
    assert {r["object_key"] for r in rows if r["kind"] == "teammate"} == {"owner", "ops-ana", "<email>"}
    assert "_join" not in blob   # the key the report joins a teammate's list row and detail on is never an output
    row = next(x for x in md.splitlines() if x.startswith("| `<email>` | `<teammate>@freemail[.]example`"))
    assert "| 1 | send mail |" in row   # joined with its scopes although its username is shown masked


def test_shareable_never_says_none_for_scopes_not_known(tmp_path):
    root = _case(tmp_path)
    _snapshot(root, fx.Account(), "S1", T1, skip=("api_key_details",))
    smd, sjs = _shareable(root)
    k = sjs["config"]["snapshots"][0]["api_keys"]
    assert k == {"listed": 3, "list_state": "complete", "scopes_state": "not pulled",
                 "by_capability": {"scopes not known": 3}}
    line = next(x for x in smd.splitlines() if x.startswith("- snapshot 1"))
    assert "API keys (3 listed; scopes not pulled) by what they can do: scopes not known 3." in line
    assert "nothing the report names" not in smd


def test_a_number_out_of_range_refuses_the_file(tmp_path, capsys):
    root = _case(tmp_path)
    folder = root / "evidence" / "c"
    folder.mkdir(parents=True)
    f = folder / "account.json"
    f.write_text('{"type": "paid", "reputation": 1e999}')
    (folder / "account.request.txt").write_text(f"GET {API}/user/account\n")
    assert _intake(root, [f]) == 3
    assert "holds a number out of range (1e999)" in capsys.readouterr().err
    assert _entries(root) == []


def test_a_list_change_shows_the_old_list(tmp_path):
    root = _case(tmp_path)
    acc = fx.Account()
    _snapshot(root, acc, "S1", T1)
    acc2 = acc.clone()
    acc2.api_keys[0]["scopes"] = ["api_keys.read"]          # narrowed and changed
    acc2.api_keys[1]["scopes"] = acc2.api_keys[1]["scopes"][:-1] + [f"x.scope{i}.read" for i in range(4)]
    _snapshot(root, acc2, "S2", T2)
    md, js = _report(root)
    ch = {c["object_key"]: c for c in js["config"]["changes"]["top"] if c["field"] == "scopes"}
    one = ch["Kq3vT1aXQwS9bLm2nC4dEe"]
    assert one["old"] == "mail.send" and one["new"] == "added api_keys.read; removed mail.send"
    many = ch["Rt7yU2iOpA5sDf8gHj1kLz"]
    assert many["old"] == "api_keys.create, api_keys.delete, api_keys.read, api_keys.update, " \
                          "access_settings.whitelist.create, mail.send, suppression.delete, teammates.create, " \
                          "user.email.update, user.webhooks.event.settings.update" or many["old"].count(",") == 9
    assert many["new"].startswith("added x.scope0.read, x.scope1.read") and "removed user.email.update" in many["new"]
    assert "| `none` |" not in md.split("### Differences between snapshots")[1]
