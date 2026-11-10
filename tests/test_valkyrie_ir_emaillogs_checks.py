"""Email Logs: responses that do not match the request recorded for them, search request bodies with keys outside
the documented body, errors next to the records of a response, e-mail addresses in the text intake keeps and
prints, long error messages, the lead for a key whose earlier requests are placed by their received time, and
search messages without a usable creation time.

Every input is synthetic and schema-derived, not a capture: the responses, request bodies, header blocks and
activity rows come from tests/sg_emaillogs_fixtures.py (schema-derived from tsg_logs_v3.json). The values that the
tests are about (a request body of another window, an ``errors`` string next to ``messages``, an address inside an
error message, a request line or a key) are added to those inputs by hand. A day's count is exact only when the
account's subuser set is known; ``_case_with_subusers`` adds a configuration snapshot that lists no subuser.
"""

import json
import time
from pathlib import Path

import duckdb
import pytest

from tests import sg_emaillogs_fixtures as F
from valkyrie_ir.cli import main
from valkyrie_ir.sendgrid.emaillogs import intake as I
from valkyrie_ir.sendgrid.emaillogs import mismatch as M
from valkyrie_ir.sendgrid.emaillogs import query as Q
from valkyrie_ir.sendgrid.emaillogs import reader as R

SRC = ["--source", "sendgrid-email-logs"]
OK = (0, 1)
DAY = 86400
RECIPIENT = "victim.person@harbor.example"


def _case(tmp_path) -> Path:
    root = tmp_path / "case"
    assert main(["case", "init", str(root)]) == 0
    return root


def _case_with_subusers(tmp_path) -> Path:
    """A case with a complete /v3/subusers snapshot that lists no subuser (an empty array, as the endpoint's schema
    gives it), so that the account's subuser set is known."""
    root = _case(tmp_path)
    folder = root / "evidence" / "config"
    folder.mkdir()
    (folder / "subusers.json").write_text("[]\n")
    (folder / "subusers.request.txt").write_text("GET https://api.sendgrid.com/v3/subusers?limit=500&offset=0\n")
    _lock(folder)
    assert main(["intake", str(root), str(folder / "subusers.json"), "--source", "sendgrid-config",
                 "--collected-utc", "2026-10-01T00:00:00Z"]) in OK
    return root


def _lock(folder: Path) -> None:
    for f in Path(folder).rglob("*"):
        if f.is_file():
            f.chmod(0o444)


def _entry(root: Path, n: int = -1) -> dict:
    return json.loads((root / "case.json").read_text())["evidence"][n]


def _report(root: Path, *extra) -> tuple[dict, str]:
    assert main(["sendgrid", "report", str(root), *extra]) in OK
    js = json.loads(sorted((root / "reports").glob("sendgrid-triage-*.json"))[-1].read_text())
    md = sorted((root / "reports").glob("sendgrid-triage-*.md"))[-1].read_text()
    return js, md


def _db(root: Path):
    return duckdb.connect(str(root / "analysis" / "valkyrie" / "evidence.duckdb"), read_only=True)


def _msgs(req: int, start: float, n: int = 3, **kw) -> list[dict]:
    return [F.search_message(F.sg_message_id(req, k), f"r{req}x{k}@harbor.example", start + k, **kw) for k in range(n)]


def _files_with(root: Path, *needles: str) -> list[str]:
    """The files of the case, outside the store, the evidence and the restricted folder, that hold a needle."""
    out = []
    for f in sorted(root.rglob("*")):
        rel = f.relative_to(root).as_posix()
        if not f.is_file() or rel.startswith(("evidence/", "restricted/")) or rel.endswith(".duckdb"):
            continue
        text = f.read_bytes().decode("utf-8", errors="replace").lower()
        if any(n.lower() in text for n in needles):
            out.append(rel)
    return out


def _headline(js: dict, part: str) -> list[dict]:
    return [h for h in js["headline_items"] if part in h["text"]]


# ----- a response and the request recorded for it -------------------------------------------------------------------

def test_a_search_whose_messages_lie_outside_its_request_body_window_is_not_complete(tmp_path, capsys):
    root = _case_with_subusers(tmp_path)
    ev = root / "evidence"
    F.write_pull(ev, "logs", [F.search_response(_msgs(1, F.T0 + 3600))],
                 bodies=[F.search_body(F.T0 + 5 * DAY, F.T0 + 6 * DAY)], headers=[F.header_block(date=F.T0 + 8 * DAY)])
    _lock(ev)
    capsys.readouterr()
    assert main(["intake", str(root), str(ev / "logs.json"), *SRC]) == 1
    io = capsys.readouterr()
    assert "1 search(es) and 0 message detail(s) do not match the request recorded for them" in io.out
    assert "3 of its 3 stored message(s) were created outside the window of its request body" in io.err
    mm = _entry(root)["request_mismatches"]
    assert mm["searches"] == 1 and mm["details"] == 0 and mm["request_bodies_do_not_line_up"] is True
    assert mm["examples"][0]["response"] == 1 and "outside the window" in mm["examples"][0]["reason"]
    js, md = _report(root)
    b = js["email_logs"]
    row = b["search_rows"][0]
    assert row["complete"] is False and row["state"].startswith("does not match the request recorded for it (3 of")
    assert b["searches"]["complete"] == 0 and b["searches"]["request_mismatch"] == 1
    assert b["searches"]["request_mismatch_changes_coverage"] == 1
    assert [(d["day"], d["messages"], d["messages_are"]) for d in b["inventory"]["days"]] == [
        ("2026-10-06", 3, "lower bound")]
    assert all(h["messages_are"] == "lower bound" for h in b["inventory"]["hours"])
    assert b["views"][0]["windows"] == [] if b["views"] else True
    [h] = _headline(js, "do not match the request recorded for them")
    assert h["attention"] is True
    assert "does not match the request recorded for it" in md.split("## 3.")[1].split("## 4.")[0]
    assert "do not match the request recorded for them" in md.split("## 1.")[1].split("## 2.")[0]
    assert main(["verify", str(root)]) == 0


def test_two_searches_with_swapped_request_bodies_cover_nothing(tmp_path):
    root = _case_with_subusers(tmp_path)
    ev = root / "evidence"
    day1, day2 = _msgs(1, F.T0 + 3600), _msgs(2, F.T0 + DAY + 3600)
    F.write_pull(ev, "logs", [F.search_response(day2), F.search_response(day1)],
                 bodies=[F.search_body(F.T0, F.T0 + DAY), F.search_body(F.T0 + DAY, F.T0 + 2 * DAY)],
                 headers=[F.header_block(date=F.T0 + 3 * DAY)] * 2)
    _lock(ev)
    assert main(["intake", str(root), str(ev / "logs.json"), *SRC]) == 1
    js, _md = _report(root)
    b = js["email_logs"]
    assert [r["complete"] for r in b["search_rows"]] == [False, False]
    assert {d["messages_are"] for d in b["inventory"]["days"]} == {"lower bound"}
    assert {h["messages_are"] for h in b["inventory"]["hours"]} == {"lower bound"}
    # the subuser view a body names is not known to be the one its response read
    assert {h["view"] for h in b["inventory"]["hours"]} == {"subuser not recorded"}
    assert b["activity_match"]["state"] != "compared"


def test_the_other_searches_of_a_file_whose_bodies_do_not_line_up_are_not_complete(tmp_path):
    """An empty response read with the body of another window would count as a complete search of that window."""
    root = _case_with_subusers(tmp_path)
    ev = root / "evidence"
    F.write_pull(ev, "logs", [F.search_response([]), F.search_response(_msgs(1, F.T0 + DAY + 60))],
                 bodies=[F.search_body(F.T0 + DAY, F.T0 + 2 * DAY), F.search_body(F.T0, F.T0 + DAY)],
                 headers=[F.header_block(date=F.T0 + 3 * DAY)] * 2)
    # a second file whose bodies are its own stays complete
    F.write_pull(ev, "good", [F.search_response(_msgs(2, F.T0 + 2 * DAY + 60))],
                 bodies=[F.search_body(F.T0 + 2 * DAY, F.T0 + 3 * DAY)], headers=[F.header_block(date=F.T0 + 4 * DAY)])
    _lock(ev)
    assert main(["intake", str(root), str(ev / "logs.json"), *SRC]) == 1
    assert _entry(root)["request_mismatches"]["other_searches_not_trusted"] == 1
    assert main(["intake", str(root), str(ev / "good.json"), *SRC]) == 0
    assert "request_mismatches" not in _entry(root)
    js, _md = _report(root)
    b = js["email_logs"]
    rows = {(r["evidence_id"], r["response_index"]): r for r in b["search_rows"]}
    first, second, good = rows[(2, 1)], rows[(2, 2)], rows[(3, 1)]
    assert first["complete"] is False and first["state"].startswith("response 2 of its evidence file does not match")
    assert second["complete"] is False and good["complete"] is True and good["state"] == "complete"
    s = b["searches"]
    assert (s["request_mismatch"], s["request_bodies_not_trusted"], s["complete"]) == (1, 1, 1)
    days = {d["day"]: d["messages_are"] for d in b["inventory"]["days"]}
    assert days == {"2026-10-07": "lower bound", "2026-10-08": "exact"}
    [h] = _headline(js, "do not match the request recorded for them")
    assert "1 other search(es) of the same evidence file(s)" in h["text"] and h["attention"] is True


def test_a_message_at_the_edge_of_its_window_follows_the_bounds_as_written(tmp_path):
    root = _case_with_subusers(tmp_path)
    ev = root / "evidence"
    at_lo = [F.search_message(F.sg_message_id(1, 0), "a@harbor.example", F.T0)]
    at_hi = [F.search_message(F.sg_message_id(2, 0), "b@harbor.example", F.T0 + DAY)]
    F.write_pull(ev, "logs", [F.search_response(at_lo), F.search_response(at_hi), F.search_response(at_lo + at_hi)],
                 bodies=[F.search_body(F.T0, F.T0 + DAY),                                  # >= lo AND < hi
                         F.search_body(F.T0, F.T0 + DAY, lo_op=">", hi_op="<="),           # > lo AND <= hi
                         F.search_body(F.T0, F.T0 + DAY, lo_op=">=", hi_op="<=")],
                 headers=[F.header_block(date=F.T0 + 3 * DAY)] * 3)
    F.write_pull(ev, "excluded", [F.search_response(at_hi)], bodies=[F.search_body(F.T0, F.T0 + DAY)],
                 headers=[F.header_block(date=F.T0 + 3 * DAY)])
    F.write_pull(ev, "excluded-lo", [F.search_response(at_lo)], bodies=[F.search_body(F.T0, F.T0 + DAY, lo_op=">")],
                 headers=[F.header_block(date=F.T0 + 3 * DAY)])
    _lock(ev)
    assert main(["intake", str(root), str(ev / "logs.json"), *SRC]) == 0
    assert "request_mismatches" not in _entry(root)
    for name in ("excluded", "excluded-lo"):
        assert main(["intake", str(root), str(ev / f"{name}.json"), *SRC]) == 1
        assert _entry(root)["request_mismatches"]["searches"] == 1
    js, _md = _report(root)
    assert [r["complete"] for r in js["email_logs"]["search_rows"]] == [True, True, True, False, False]


def test_a_status_outside_the_status_set_of_the_request_body(tmp_path):
    root = _case_with_subusers(tmp_path)
    ev = root / "evidence"
    msgs = _msgs(1, F.T0 + 60, status="delivered") + [
        F.search_message(F.sg_message_id(1, 9), "z@harbor.example", F.T0 + 90, status="Bounced ")]
    F.write_pull(ev, "match", [F.search_response(msgs)],
                 bodies=[F.search_body(F.T0, F.T0 + DAY, statuses=["delivered", "bounced"])],
                 headers=[F.header_block(date=F.T0 + 3 * DAY)])
    F.write_pull(ev, "other", [F.search_response(msgs)], bodies=[F.search_body(F.T0, F.T0 + DAY, statuses=["bounced"])],
                 headers=[F.header_block(date=F.T0 + 3 * DAY)])
    _lock(ev)
    assert main(["intake", str(root), str(ev / "match.json"), *SRC]) == 0
    assert main(["intake", str(root), str(ev / "other.json"), *SRC]) == 1
    mm = _entry(root)["request_mismatches"]
    assert mm["examples"][0]["reason"] == ("3 of its 4 stored message(s) have a status outside the status set of its "
                                           "request body")
    js, _md = _report(root)
    assert [r["complete"] for r in js["email_logs"]["search_rows"]] == [True, False]


def test_searches_without_a_readable_window_or_time_are_not_compared(tmp_path):
    """A window that is not recorded or not understood, one bound only, and a message without a usable creation time
    or status show no mismatch."""
    root = _case(tmp_path)
    ev = root / "evidence"
    odd = [F.search_message(F.sg_message_id(1, 0), "a@harbor.example", "soon", status=""),
           F.search_message(F.sg_message_id(1, 1), "b@harbor.example", F.T0 + 60)]
    bodies = [None, {"query": "sg_message_id_created_at BETWEEN 1 AND 2"},
              {"query": f'sg_message_id_created_at >= TIMESTAMP "{F.iso(F.T0)}"', "limit": 1000},
              F.search_body(F.T0, F.T0 + DAY, statuses=["delivered"])]
    F.write_pull(ev, "logs", [F.search_response(odd)] * 4, bodies=bodies,
                 headers=[F.header_block(date=F.T0 + 3 * DAY)] * 4)
    _lock(ev)
    assert main(["intake", str(root), str(ev / "logs.json"), *SRC]) == 1
    assert "request_mismatches" not in _entry(root)
    js, _md = _report(root)
    assert js["email_logs"]["searches"]["request_mismatch"] == 0
    # one bound is compared too
    con = _db(root)
    try:
        assert M.by_response(con, "1") == {}
    finally:
        con.close()


def test_request_lines_and_bodies_of_other_requests_on_details_and_searches(tmp_path, capsys):
    root = _case(tmp_path)
    ev = root / "evidence"
    sc = F.scenario(requests=3, per_request=1)
    ids = [d["sg_message_id"] for d in sc["details"]]
    api = "https://api.sendgrid.com/v3/logs"
    responses = sc["details"] + [F.search_response(sc["messages"])]
    lines = [f"GET {api}/{ids[0]}?subuser=777",        # its own
             f"GET {api}/{ids[0]}",                    # names another message
             f"POST {api}",                            # a search's line on a detail
             f"GET {api}/{ids[2]}"]                    # a detail's line on a search
    bodies = [None, {}, F.search_body(F.T0, F.T0 + 900), F.search_body(F.T0, F.T0 + 900)]
    F.write_pull(ev, "logs", responses, bodies=bodies, lines=lines, headers=[F.header_block(date=F.T0 + DAY)] * 4)
    _lock(ev)
    capsys.readouterr()
    assert main(["intake", str(root), str(ev / "logs.json"), *SRC]) == 1
    io = capsys.readouterr()
    assert "1 search(es) and 2 message detail(s) do not match the request recorded for them" in io.out
    con = _db(root)
    try:
        got = [r[0] for r in con.execute("SELECT request_mismatch FROM sg_logs_response ORDER BY response_index"
                                         ).fetchall()]
    finally:
        con.close()
    assert got == [None, M.OTHER_MESSAGE, f"{M.NOT_DETAIL_LINE}; {M.BODY_ON_DETAIL}", M.NOT_SEARCH_LINE]
    mm = _entry(root)["request_mismatches"]
    assert (mm["searches"], mm["details"], mm["request_bodies_do_not_line_up"]) == (1, 2, True)
    js, md = _report(root)
    b = js["email_logs"]
    assert b["details"]["request_mismatch"] == 2 and b["searches"]["request_mismatch"] == 1
    assert b["search_rows"][0]["complete"] is False and M.NOT_SEARCH_LINE in b["search_rows"][0]["state"]
    assert _headline(js, "message detail(s) do not match the request recorded for them")
    assert "2 that do not match the request recorded for them" in md
    assert main(["verify", str(root)]) == 0
    # changing a request line after intake is found by verify
    f = ev / "logs.request.txt"
    f.chmod(0o644)
    f.write_text(f.read_text().replace(f"GET {api}/{ids[0]}?subuser=777", f"GET {api}/{ids[1]}?subuser=777"))
    assert main(["verify", str(root)]) == 1


def test_request_reasons():
    api = "https://api.sendgrid.com/v3/logs"
    assert M.request_reasons("search", f"POST {api}", {"query": ""}, None) is None
    assert M.request_reasons("search", f"post {api}/", None, None) is None
    assert M.request_reasons("search", None, None, None) is None
    assert M.request_reasons("search", f"GET {api}", None, None) == M.NOT_SEARCH_LINE
    assert M.request_reasons("search", f"POST {api}/abc", None, None) == M.NOT_SEARCH_LINE
    assert M.request_reasons("detail", f"GET {api}/a.b-c.0?subuser=5", None, "a.b-c.0") is None
    assert M.request_reasons("detail", f"GET {api}/a%2Eb", {}, "a.b") is None
    assert M.request_reasons("detail", f"GET {api}/a.b", "", "other") == M.OTHER_MESSAGE
    assert M.request_reasons("detail", f"GET {api}", None, "logs") == M.NOT_DETAIL_LINE
    assert M.request_reasons("detail", f"DELETE {api}/a", None, "a") == M.NOT_DETAIL_LINE
    assert M.request_reasons("detail", None, {"limit": 5}, "a") == M.BODY_ON_DETAIL
    assert M.request_reasons("detail", f"GET {api}/a", None, None) is None     # a detail without a usable ID
    assert M.request_reasons("error", f"GET {api}", {"query": ""}, None) is None


# ----- request bodies -------------------------------------------------------------------------------------------

@pytest.mark.parametrize("extra", [{"subuser": "7654321"}, {"on_behalf_of": "sub1"}, {"offset": 1000},
                                   {"statuses": ["bounced"]}, {"Query": "x"}])
def test_a_request_body_with_a_key_outside_the_documented_body_is_not_understood(tmp_path, extra):
    body = dict(F.search_body(F.T0, F.T0 + DAY), **extra)
    got = Q.read_body(body)
    assert got["query_state"] == Q.NOT_UNDERSTOOD and got["subuser_id"] is None and got["window_lo_utc"] is None
    assert Q.read_body(F.search_body(F.T0, F.T0 + DAY, subuser="777"))["query_state"] == Q.READ
    root = _case_with_subusers(tmp_path)
    ev = root / "evidence"
    F.write_pull(ev, "logs", [F.search_response(_msgs(1, F.T0 + 60))], bodies=[body],
                 headers=[F.header_block(date=F.T0 + 3 * DAY)])
    _lock(ev)
    assert main(["intake", str(root), str(ev / "logs.json"), *SRC]) == 1
    assert _entry(root)["queries_not_understood"] == 1
    js, _md = _report(root)
    b = js["email_logs"]
    row = b["search_rows"][0]
    assert row["complete"] is False and row["state"].startswith("request body not understood")
    assert row["view"] == "subuser not recorded"
    assert {h["messages_are"] for h in b["inventory"]["hours"]} == {"lower bound"}
    assert _headline(js, "search request bod(y/ies) could not be read")


def test_a_subuser_id_is_never_an_address():
    for v in (RECIPIENT, "victim.person at harbor.example", "a b", "x%40y", ""):
        assert Q.read_subuser({"subusers": [v]}) == (None, False)
        assert R.request_subuser(f"GET https://api.sendgrid.com/v3/logs/x?subuser={v.replace(' ', '%20')}") in (None, "")
    assert Q.read_subuser({"subusers": ["7654321"]}) == ("7654321", True)
    assert R.request_subuser("GET https://api.sendgrid.com/v3/logs/x?subuser=7654321") == "7654321"
    assert R.request_subuser("GET https://api.sendgrid.com/v3/logs/x") == ""
    assert R.request_subuser(f"GET https://api.sendgrid.com/v3/logs/x?subuser={RECIPIENT}") is None


# ----- an error next to the records of a response --------------------------------------------------------------------

@pytest.mark.parametrize("extra, message", [
    ({"errors": "rate limit exceeded"}, "rate limit exceeded"),
    ({"errors": {"message": "rate limit exceeded"}}, "rate limit exceeded"),
    ({"error": "rate limit exceeded"}, "rate limit exceeded"),
    ({"error": {"message": "upstream timeout"}}, "upstream timeout"),
    ({"message": "partial results: timeout"}, "partial results: timeout"),
    ({"errors": 3}, "3"),
    ({"errors": [None]}, "an error body without a message"),
])
def test_a_search_response_that_also_holds_an_error_is_failed(tmp_path, extra, message):
    root = _case(tmp_path)
    ev = root / "evidence"
    msgs = _msgs(1, F.T0 + 60)
    F.write_pull(ev, "logs", [F.search_response(_msgs(2, F.T0 + 30)), dict(F.search_response(msgs), **extra)],
                 bodies=[F.search_body(F.T0, F.T0 + DAY)] * 2)
    _lock(ev)
    assert main(["intake", str(root), str(ev / "logs.json"), *SRC]) == 1
    e = _entry(root)
    assert e["responses"] == {"search": 1, "detail": 0, "error": 1} and e["records_rejected"] == 3
    assert e["failed_responses"] == [{"response": 2, "http_status": None, "error_message": message}]
    js, _md = _report(root)
    rows = js["email_logs"]["search_rows"]
    assert rows[1]["kind"] == "error" and rows[1]["complete"] is False and rows[1]["state"] == "failed"
    assert js["email_logs"]["searches"]["failed"] == 1
    assert main(["verify", str(root)]) == 0


def test_a_file_whose_only_response_also_holds_an_error_is_refused(tmp_path, capsys):
    root = _case(tmp_path)
    ev = root / "evidence"
    F.write_pull(ev, "logs", [{"messages": [], "errors": "rate limit exceeded"}],
                 bodies=[F.search_body(F.T0, F.T0 + DAY)])
    _lock(ev)
    capsys.readouterr()
    assert main(["intake", str(root), str(ev / "logs.json"), *SRC]) == 3
    assert "every response in the file is an error (1 failed response(s), the first: rate limit exceeded)" in \
        capsys.readouterr().err


@pytest.mark.parametrize("extra", [{"errors": []}, {"errors": None}, {"errors": 0}, {"error": ""}, {"error": False},
                                   {"message": "  "}, {"errors": {}}])
def test_an_empty_error_value_next_to_messages_is_no_error(tmp_path, extra):
    assert I.also_error(dict({"messages": []}, **extra)) is False
    root = _case(tmp_path)
    ev = root / "evidence"
    F.write_pull(ev, "logs", [dict(F.search_response(_msgs(1, F.T0 + 60)), **extra)],
                 bodies=[F.search_body(F.T0, F.T0 + DAY)])
    _lock(ev)
    assert main(["intake", str(root), str(ev / "logs.json"), *SRC]) in OK
    assert _entry(root)["responses"] == {"search": 1, "detail": 0, "error": 0}


def test_a_detail_that_also_holds_an_error_is_failed(tmp_path):
    root = _case(tmp_path)
    ev = root / "evidence"
    sc = F.scenario(requests=2, per_request=1)
    F.write_pull(ev, "logs", [sc["details"][0], dict(sc["details"][1], error="events truncated")])
    _lock(ev)
    assert main(["intake", str(root), str(ev / "logs.json"), *SRC]) == 1
    e = _entry(root)
    assert e["responses"] == {"search": 0, "detail": 1, "error": 1}
    assert e["failed_responses"][0]["error_message"] == "events truncated"
    con = _db(root)
    try:
        reasons = {r[0] for r in con.execute("SELECT reason FROM sg_logs_reject").fetchall()}
    finally:
        con.close()
    assert reasons == {I.ALSO_ERROR}


# ----- addresses in the text intake keeps -----------------------------------------------------------------------

ADDRESS_FORMS = [f"no mail for {RECIPIENT}", "no mail for victim.person at harbor.example",
                 "no mail for victim.person(at)harbor.example", "bad recipient victim.person @ harbor.example",
                 "x" * 170 + " " + RECIPIENT, "bad VICTIM.PERSON＠harbor.example",
                 "victim.person&#64;harbor.example", "to victim.person at harbor dot example"]


@pytest.mark.parametrize("message", ADDRESS_FORMS)
def test_an_address_in_an_error_message_reaches_no_file_or_output(tmp_path, capsys, message):
    assert "victim" not in I.error_message(F.error_body(message), 400).lower()
    root = _case(tmp_path)
    ev = root / "evidence"
    msgs = [F.search_message(F.sg_message_id(1, 0), RECIPIENT, F.T0 + 60)]
    F.write_pull(ev, "logs", [F.search_response(msgs), F.error_body(message)],
                 bodies=[F.search_body(F.T0, F.T0 + DAY), None],
                 headers=[F.header_block(date=F.T0 + DAY), F.header_block(status=400, date=F.T0 + DAY)])
    _lock(ev)
    capsys.readouterr()
    assert main(["intake", str(root), str(ev / "logs.json"), *SRC]) == 1
    io = capsys.readouterr()
    assert "victim" not in (io.out + io.err).lower() and "<email>" in io.err
    assert "<email>" in _entry(root)["failed_responses"][0]["error_message"]
    assert main(["sendgrid", "report", str(root)]) in OK
    assert main(["sendgrid", "report", str(root), "--shareable"]) in OK
    assert _files_with(root, "victim.person", "victim%2eperson") == []
    capsys.readouterr()


def test_a_refused_file_names_no_address(tmp_path, capsys):
    root = _case(tmp_path)
    ev = root / "evidence"
    raws = {"keys": json.dumps({RECIPIENT: 1, "to": 2}),
            "errors": json.dumps(F.error_body("no such recipient victim.person at harbor.example")),
            "string": json.dumps(RECIPIENT), "messages": json.dumps({"messages": RECIPIENT})}
    for name, raw in raws.items():
        (ev / f"{name}.json").write_text(raw)
    (ev / "line.json").write_text(json.dumps(F.search_response([])))
    (ev / "line.request.txt").write_text(f"{RECIPIENT}\n")
    _lock(ev)
    for name in list(raws) + ["line"]:
        capsys.readouterr()
        assert main(["intake", str(root), str(ev / f"{name}.json"), *SRC]) == 3
        io = capsys.readouterr()
        assert "victim" not in (io.out + io.err).lower(), name
    assert _files_with(root, "victim.person") == []
    capsys.readouterr()
    assert main(["intake", str(root), str(ev / "keys.json"), *SRC]) == 3
    err = capsys.readouterr().err
    assert "its keys: to, key 1 (not shown: contains an e-mail address)" in err


@pytest.mark.parametrize("line, kept", [
    ("POST https://api.sendgrid.com/v3/logs", None),
    ("GET https://api.sendgrid.com/v3/logs/abc.recvd-1.0?subuser=777", None),
    ("GET /v3/logs/a%20b?x=a+b#frag", None),
    (f"GET https://api.sendgrid.com/v3/logs/x?to={RECIPIENT}", "GET https://api.sendgrid.com/v3/logs/x?to=<email>"),
    (f"GET https://api.sendgrid.com/v3/logs/x?subuser={RECIPIENT}&a=1",
     "GET https://api.sendgrid.com/v3/logs/x?subuser=<email>&a=1"),
    ("POST https://api.sendgrid.com/v3/logs?to_email=victim%2eperson%40harbor.example",
     "POST https://api.sendgrid.com/v3/logs?to_email=<email>"),
    (f"GET https://user:secret@api.sendgrid.com/v3/logs/{RECIPIENT}", "GET https://api.sendgrid.com/v3/logs/<email>"),
    (f"GET https://api.sendgrid.com/v3/logs/x?{RECIPIENT}=1", "GET https://api.sendgrid.com/v3/logs/x?<email>"),
    ("GET https://api.sendgrid.com/v3/logs/victim.person%20at%20harbor.example",
     "GET https://api.sendgrid.com/v3/logs/<email>"),
])
def test_a_request_line_is_kept_without_addresses(line, kept):
    got = R.kept_line(line)
    assert got == (kept or line)
    assert R.kept_line(got) == got and R.request_lines(got.encode(), "x") == [got]


def test_an_address_in_a_request_line_or_a_subuser_list_reaches_no_file(tmp_path, capsys):
    """In a request-line file, in --request and as a 'subusers' value: the reports are written, and nothing outside
    the store and the restricted folder holds the address."""
    root = _case(tmp_path)
    ev = root / "evidence"
    sc = F.scenario(requests=2, per_request=1)
    sc["messages"][0]["to_email"] = RECIPIENT
    api = "https://api.sendgrid.com/v3/logs"
    ids = [d["sg_message_id"] for d in sc["details"]]
    body = F.search_body(F.T0, F.T0 + DAY)
    body["subusers"] = [RECIPIENT]
    F.write_pull(ev, "logs", [F.search_response(sc["messages"])] + sc["details"], bodies=[body, None, None],
                 lines=[f"POST {api}?to_email={RECIPIENT}", f"GET {api}/{ids[0]}?subuser={RECIPIENT}",
                        f"GET {api}/{ids[1]}?to=victim%2eperson%40harbor.example"],
                 headers=[F.header_block(date=F.T0 + 2 * DAY)] * 3)
    F.write_pull(ev, "one", [F.search_response(sc["messages"])], bodies=[F.search_body(F.T0, F.T0 + DAY)],
                 headers=[F.header_block(date=F.T0 + 2 * DAY)])
    _lock(ev)
    capsys.readouterr()
    assert main(["intake", str(root), str(ev / "logs.json"), *SRC]) == 1
    assert main(["intake", str(root), str(ev / "one.json"), *SRC, "--request", f"POST {api}?to_email={RECIPIENT}"]) == 0
    io = capsys.readouterr()
    assert "victim" not in (io.out + io.err).lower()
    assert _entry(root)["request"] == f"POST {api}?to_email=<email>"
    con = _db(root)
    try:
        lines = [r[0] for r in con.execute("SELECT request_line FROM sg_logs_response ORDER BY evidence_id, "
                                           "response_index").fetchall()]
        subs = [r[0] for r in con.execute("SELECT subuser_id FROM sg_logs_response WHERE evidence_id = 1 "
                                          "ORDER BY response_index").fetchall()]
    finally:
        con.close()
    assert lines == [f"POST {api}?to_email=<email>", f"GET {api}/{ids[0]}?subuser=<email>",
                     f"GET {api}/{ids[1]}?to=<email>", f"POST {api}?to_email=<email>"]
    assert subs == [None, None, ""]
    js, _md = _report(root)
    assert js["email_logs"]["search_rows"][0]["view"] == "subuser not recorded"
    assert all("request_line" not in r for r in js["email_logs"]["search_rows"])
    assert main(["sendgrid", "report", str(root), "--shareable"]) in OK
    assert main(["verify", str(root)]) == 0
    # the audit log holds the argv, which the command-line layer masks; the files the pack writes hold no address
    assert [f for f in _files_with(root, "victim.person", "victim%2eperson") if not f.endswith("valkyrie-audit.jsonl")] == []


# ----- long error messages --------------------------------------------------------------------------------------

def test_the_work_on_a_long_error_message_is_bounded():
    for text in ("a" * 400_000, "a " * 200_000, "a@" * 200_000, ("x" * 300 + " at ") * 2_000, "@" * 400_000):
        t = time.perf_counter()
        got = I.error_message(F.error_body(text), 400)
        assert time.perf_counter() - t < 2.0
        assert len(got) <= I.ERROR_SHOWN + len(" …[truncated]")
    assert I.error_message(F.error_body("a" * 5000), 400) == ("a message of more than 2,000 characters without a "
                                                              "space (not kept)")
    many = {"errors": [{"message": "m"}] * 500_000}
    t = time.perf_counter()
    assert I.error_message(many, 400).startswith("m; m; m")
    assert time.perf_counter() - t < 2.0


def test_no_part_of_an_address_cut_by_the_reading_limit_is_kept():
    long_address = "a" * 180 + "@harbor.example"
    for pad in range(0, 40):
        # addresses fill the text up to the limit, and the recipient's is cut by it at every place in turn
        text = "p" * pad + " " + " ".join([long_address] * 10) + " " + RECIPIENT + " tail"
        got = I.error_message(F.error_body(text), 400)
        assert "victim" not in got and "harbor" not in got, (pad, got)
    for cut in range(1, len(RECIPIENT)):
        text = "x" * (I.ERROR_READ - cut - 1) + " " + RECIPIENT + " and more"
        assert "victim" not in I.error_message(F.error_body(text), 400)


def test_an_error_message_of_a_file_is_read_in_bounded_time(tmp_path):
    root = _case(tmp_path)
    ev = root / "evidence"
    F.write_pull(ev, "logs", [F.search_response(_msgs(1, F.T0 + 60)), F.error_body("a" * 60_000)],
                 bodies=[F.search_body(F.T0, F.T0 + DAY)] * 2,
                 headers=[F.header_block(date=F.T0 + DAY), F.header_block(status=400, date=F.T0 + DAY)])
    _lock(ev)
    t = time.perf_counter()
    assert main(["intake", str(root), str(ev / "logs.json"), *SRC]) == 1
    assert time.perf_counter() - t < 10.0
    assert _entry(root)["failed_responses"][0]["error_message"].startswith("a message of more than 2,000")


# ----- leads ----------------------------------------------------------------------------------------------------

def test_a_key_whose_earlier_requests_are_placed_by_their_received_time_is_not_evaluable(tmp_path):
    root = _case(tmp_path)
    ev = root / "evidence"
    sc = F.scenario(requests=3, per_request=1, start=F.T0 + 3600)
    F.write_csv(ev / "act.csv", sc["rows"])
    (ev / "act.csv").chmod(0o444)
    assert main(["intake", str(root), str(ev / "act.csv"), "--source", "sendgrid-activity-csv", "--filter", "all",
                 "--requested-start", F.iso(F.T0), "--requested-end", F.iso(F.T0 + DAY)]) in OK
    # received 5 seconds before the window opens; no evidence holds a 'processed' event of its message
    early = F.detail(F.sg_message_id(50, 0), "x@harbor.example", [F.received(50, F.T0 + 3595, client_ip="192.0.2.10")],
                     client_ip="192.0.2.10")
    inside = sc["details"][1]
    inside["client_ip"] = inside["events"][0]["client_ip"] = "203.0.113.99"
    F.write_pull(ev, "pull", [early, inside], headers=[F.header_block(date=F.T0 + 2 * DAY)] * 2)
    _lock(ev)
    assert main(["intake", str(root), str(ev / "pull.json"), *SRC]) in OK
    js, md = _report(root)
    ld = js["email_logs"]["requests"]["leads"]
    assert ld["window"]["from_utc"] == "2026-10-06T01:00:00Z"
    assert ld["new_client_ips"] == [] and ld["new_client_ips_total"] == 0
    assert ld["keys_not_evaluable_total"] == 0
    assert [k["api_key_id"] for k in ld["keys_placed_by_received_time"]] == ["kA1b2C3d4"]
    assert ld["keys_placed_by_received_time_total"] == 1
    assert ld["user_agents_state"].startswith("not evaluable: the send requests before the sending window are all "
                                              "placed by their received time")
    assert ld["user_agents_only_in_window_total"] == 0
    assert not _headline(js, "first send with an API key inside the sending window")
    [h] = _headline(js, "placed by their received time")
    assert "not evaluable for 1 key(s)" in h["text"]
    assert "API keys whose requests before the window are all placed by their received time" in md


def test_a_request_placed_before_the_window_by_a_processed_event_still_gives_the_lead(tmp_path):
    root = _case(tmp_path)
    ev = root / "evidence"
    sc = F.scenario(requests=3, per_request=1, start=F.T0 + 3600)
    F.write_csv(ev / "act.csv", sc["rows"])
    (ev / "act.csv").chmod(0o444)
    assert main(["intake", str(root), str(ev / "act.csv"), "--source", "sendgrid-activity-csv", "--filter", "all",
                 "--requested-start", F.iso(F.T0 + 3600), "--requested-end", F.iso(F.T0 + DAY)]) in OK
    # received and processed half an hour before the window: placed there by its 'processed' event
    mid = F.sg_message_id(50, 0)
    early = F.detail(mid, "x@harbor.example", [F.received(50, F.T0 + 1800, client_ip="192.0.2.10"),
                                               F.event("processed", F.T0 + 1801, "x@harbor.example", mid)],
                     client_ip="192.0.2.10")
    inside = sc["details"][1]
    inside["client_ip"] = inside["events"][0]["client_ip"] = "203.0.113.99"
    F.write_pull(ev, "pull", [early, inside], headers=[F.header_block(date=F.T0 + 2 * DAY)] * 2)
    _lock(ev)
    assert main(["intake", str(root), str(ev / "pull.json"), *SRC]) in OK
    js, _md = _report(root)
    ld = js["email_logs"]["requests"]["leads"]
    assert ld["window"]["from_utc"] == "2026-10-06T01:00:00Z"
    assert [(x["client_ip"], x["requests_with_key_before_window"]) for x in ld["new_client_ips"]] == [
        ("203.0.113.99", 1)]
    assert ld["keys_placed_by_received_time_total"] == 0 and ld["keys_not_evaluable_total"] == 0
    assert ld["user_agents_state"] == "evaluated"


# ----- creation times -------------------------------------------------------------------------------------------

def test_search_messages_without_a_usable_creation_time_are_a_headline(tmp_path, capsys):
    root = _case_with_subusers(tmp_path)
    ev = root / "evidence"
    times = ["", "x", "0001-01-01T00:00:00Z", "9999-12-31T23:59:59Z", "infinity", "now", F.iso(F.T0 + 60),
             F.iso(F.T0 + 120)]
    msgs = [F.search_message(F.sg_message_id(1, k), f"a{k}@harbor.example", c) for k, c in enumerate(times)]
    F.write_pull(ev, "logs", [F.search_response(msgs)], bodies=[F.search_body(F.T0, F.T0 + DAY)],
                 headers=[F.header_block(date=F.T0 + 3 * DAY)])
    _lock(ev)
    capsys.readouterr()
    assert main(["intake", str(root), str(ev / "logs.json"), *SRC]) == 1
    assert "creation time that could not be read or is implausible" in capsys.readouterr().err
    assert main(["sendgrid", "report", str(root)]) == 1
    js, md = _report(root)
    assert js["email_logs"]["inventory"]["totals"]["without_created"] == 6
    assert js["email_logs"]["search_rows"][0]["state"] == "complete"
    [h] = _headline(js, "have no usable creation time")
    assert h["attention"] is True and h["text"].startswith("Email Logs: 6 of the 8 message(s)")
    assert "have no usable creation time" in md.split("## 1.")[1].split("## 2.")[0]
    assert {d["messages_are"] for d in js["email_logs"]["inventory"]["days"]} == {"lower bound"}


def test_no_creation_time_headline_when_every_message_has_one(tmp_path):
    root = _case_with_subusers(tmp_path)
    ev = root / "evidence"
    F.write_pull(ev, "logs", [F.search_response(_msgs(1, F.T0 + 60))], bodies=[F.search_body(F.T0, F.T0 + DAY)],
                 headers=[F.header_block(date=F.T0 + 3 * DAY)])
    _lock(ev)
    assert main(["intake", str(root), str(ev / "logs.json"), *SRC]) == 0
    js, _md = _report(root)
    assert not _headline(js, "have no usable creation time")
    assert not _headline(js, "do not match the request recorded for them")
    assert js["email_logs"]["search_rows"][0]["state"] == "complete"
    assert [d["messages_are"] for d in js["email_logs"]["inventory"]["days"]] == ["exact"]
