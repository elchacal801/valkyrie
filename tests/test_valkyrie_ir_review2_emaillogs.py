"""Regression tests for the second v0.2.0 review (group emaillogs-encoding): --encoding utf-16 on files and zip
members without a UTF-16 byte order mark, search messages rejected at intake, and the Email Logs retention applied
to what a search covers.

Every input is synthetic and schema-derived, not a capture: the Email Logs responses, the activity rows (also written
as activity JSON records) and the search request bodies and header blocks come from tests/sg_emaillogs_fixtures.py
(schema-derived from tsg_logs_v3.json). The hostile values (an unpaired surrogate escape in a subject, a README in a
zip, the byte order of the encodings) are added to those inputs by hand.
A day's count is exact only when the account's subuser set is known, which a configuration snapshot of /v3/subusers
gives; the fixture ``subusers_listed`` adds one that lists no subuser to each case of its test.
"""

import io
import json
import zipfile
from pathlib import Path

import duckdb
import pytest

from tests import sg_emaillogs_fixtures as F
from valkyrie_ir.cli import EXIT_ERROR, main

SRC = ["--source", "sendgrid-email-logs"]
OK = (0, 1)
DAY = 86400


def _case(tmp_path) -> Path:
    root = tmp_path / "case"
    assert main(["case", "init", str(root)]) == 0
    return root


def _evidence(root: Path) -> list[dict]:
    return json.loads((root / "case.json").read_text())["evidence"]


def _lock(folder: Path) -> None:
    for f in Path(folder).rglob("*"):
        if f.is_file():
            f.chmod(0o444)


def _out(capsys) -> str:
    c = capsys.readouterr()
    return c.out + c.err


def _events(root: Path) -> int:
    con = duckdb.connect(str(root / "analysis" / "valkyrie" / "evidence.duckdb"), read_only=True)
    try:
        return con.execute("SELECT count(*) FROM sg_event").fetchone()[0]
    finally:
        con.close()


def _member(root: Path, name: str) -> dict:
    return next(e for e in _evidence(root) if e["path"].endswith("!" + name))


def _records() -> list[dict]:
    """Activity records (the activity rows of the fixtures' scenario) for an activity JSON file."""
    return F.scenario(requests=2, per_request=1)["rows"]


@pytest.fixture
def subusers_listed(monkeypatch):
    """Every case of the test holds a configuration snapshot whose /v3/subusers response is complete and lists no
    subuser (an empty array, as the endpoint's schema gives it, with its request line), so that the account's
    subuser set is known: no subuser names and no subuser IDs."""
    import sys
    mod = sys.modules[__name__]
    make = mod._case

    def case_with_snapshot(tmp_path) -> Path:
        root = make(tmp_path)
        folder = root / "evidence" / "config"
        folder.mkdir()
        (folder / "subusers.json").write_text("[]\n")
        (folder / "subusers.request.txt").write_text("GET https://api.sendgrid.com/v3/subusers?limit=500&offset=0\n")
        _lock(folder)
        assert main(["intake", str(root), str(folder / "subusers.json"), "--source", "sendgrid-config",
                     "--collected-utc", "2026-10-01T00:00:00Z"]) in OK
        return root
    monkeypatch.setattr(mod, "_case", case_with_snapshot)


def _report(root: Path, *extra) -> tuple[dict, str]:
    assert main(["sendgrid", "report", str(root), *extra]) in OK
    js = json.loads(sorted((root / "reports").glob("sendgrid-triage-*.json"))[-1].read_text())
    md = sorted((root / "reports").glob("sendgrid-triage-*.md"))[-1].read_text()
    return js, md


# ----- --encoding utf-16 without a byte order mark ------------------------------------------------------------

@pytest.mark.parametrize("codec", ["utf-16-le", "utf-16-be"])
def test_utf16_json_without_a_byte_order_mark_is_read_in_the_order_its_first_character_shows(tmp_path, capsys, codec):
    root = _case(tmp_path)
    p = root / "evidence" / "events.json"
    p.write_bytes(json.dumps(_records()).encode(codec))
    _lock(root / "evidence")
    capsys.readouterr()
    assert main(["sendgrid", "inspect", str(p), "--encoding", "utf-16"]) == 0
    assert "UnicodeError" not in _out(capsys)
    assert main(["intake", str(root), str(p), "--source", "sendgrid-activity-json", "--encoding", "utf-16"]) in OK
    assert "UnicodeError" not in _out(capsys)
    assert _events(root) == len(_records())


def test_utf16_csv_without_a_byte_order_mark_is_read_as_little_endian(tmp_path, capsys):
    root = _case(tmp_path)
    tmp = tmp_path / "rows.csv"
    F.write_csv(tmp, F.scenario(requests=2, per_request=1)["rows"])
    p = root / "evidence" / "act.csv"
    p.write_bytes(tmp.read_text(encoding="utf-8").encode("utf-16-le"))
    _lock(root / "evidence")
    capsys.readouterr()
    assert main(["intake", str(root), str(p), "--source", "sendgrid-activity-csv", "--encoding", "utf-16",
                 "--filter", "all"]) in OK
    assert "UnicodeError" not in _out(capsys)
    assert _events(root) == 4


@pytest.mark.parametrize("source,name", [("sendgrid-activity-json", "events.json"),
                                         ("sendgrid-activity-csv", "act.csv")])
def test_a_file_that_is_not_utf16_is_refused_with_encoding_utf16(tmp_path, capsys, source, name):
    root = _case(tmp_path)
    p = root / "evidence" / name
    if name.endswith(".json"):
        p.write_text(json.dumps(_records()), encoding="utf-8")
    else:
        F.write_csv(p, F.scenario(requests=1, per_request=1)["rows"])
    _lock(root / "evidence")
    capsys.readouterr()
    assert main(["intake", str(root), str(p), "--source", source, "--encoding", "utf-16"]) == EXIT_ERROR
    out = _out(capsys)
    assert "not UTF-16" in out and "UnicodeError" not in out
    assert main(["sendgrid", "inspect", str(p), "--encoding", "utf-16"]) == EXIT_ERROR
    out = _out(capsys)
    assert "not UTF-16" in out and "UnicodeError" not in out


def _zip(members: list[tuple[str, bytes | str]]) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as z:
        for n, d in members:
            z.writestr(n, d)
    return buf.getvalue()


def test_the_zip_retry_with_encoding_utf16_reads_the_utf16_member_next_to_a_readme(tmp_path, capsys):
    root = _case(tmp_path)
    p = root / "evidence" / "export.zip"
    p.write_bytes(_zip([("README.txt", "Export made by support.\n"),
                        ("events.json", json.dumps(_records()).encode("utf-16"))]))
    _lock(root / "evidence")
    src = ["--source", "sendgrid-activity-json"]
    assert main(["intake", str(root), str(p), *src]) == 1
    assert "--encoding utf-16" in _member(root, "events.json")["reason"]
    capsys.readouterr()
    assert main(["intake", str(root), str(p), *src, "--encoding", "utf-16"]) == 1   # the README stays not parsed
    assert "UnicodeError" not in _out(capsys)
    assert _member(root, "events.json")["role"] == "parsed"
    readme = _member(root, "README.txt")
    assert readme["role"] == "member-not-parsed" and readme["reason"].startswith("not UTF-16")
    assert _events(root) == len(_records())


def test_a_utf8_member_of_a_zip_intaken_with_encoding_utf16_is_not_parsed_with_the_reason(tmp_path, capsys):
    root = _case(tmp_path)
    p = root / "evidence" / "export.zip"
    p.write_bytes(_zip([("a.json", json.dumps(_records()[:1])), ("b.json", json.dumps(_records()).encode("utf-16"))]))
    _lock(root / "evidence")
    src = ["--source", "sendgrid-activity-json"]
    capsys.readouterr()
    assert main(["intake", str(root), str(p), *src, "--encoding", "utf-16"]) == 1
    assert "UnicodeError" not in _out(capsys)
    assert _member(root, "b.json")["role"] == "parsed"
    a = _member(root, "a.json")
    assert a["role"] == "member-not-parsed" and a["reason"].startswith("not UTF-16")
    assert main(["intake", str(root), str(p), *src]) in OK   # the advice: again without --encoding utf-16
    assert _member(root, "a.json")["role"] == "parsed"
    assert _events(root) == len(_records()) + 1


# ----- search messages rejected at intake ---------------------------------------------------------------------

def _with_lone_surrogate(path: Path, subject: str = "Invoice") -> None:
    """The last message's subject gets an unpaired surrogate escape, which intake rejects."""
    t = path.read_text()
    i = t.rfind(f'"subject": "{subject}"')
    path.write_text(t[:i] + f'"subject": "{subject} \\ud800"' + t[i + len(f'"subject": "{subject}"'):])


def test_a_day_whose_search_has_a_rejected_message_is_a_lower_bound(tmp_path, subusers_listed):
    root = _case(tmp_path)
    ev = root / "evidence"
    msgs = [F.search_message(F.sg_message_id(i, 0), f"a{i}@harbor.example", F.T0 + 600 + i) for i in range(3)]
    F.write_pull(ev, "logs", [F.search_response(msgs)], bodies=[F.search_body(F.T0, F.T0 + DAY)],
                 headers=[F.header_block(date=F.T0 + 3 * DAY)])
    _with_lone_surrogate(ev / "logs.json")
    _lock(ev)
    assert main(["intake", str(root), str(ev / "logs.json"), *SRC]) in OK
    js, md = _report(root)
    b = js["email_logs"]
    s = b["searches"]
    assert (s["with_rejected_messages"], s["rejected_messages"], s["complete"]) == (1, 1, 0)
    assert "rejected at intake" in b["search_rows"][0]["state"]
    day = next(d for d in b["inventory"]["days"] if d["day"] == F.day(F.T0))
    assert (day["messages"], day["messages_are"]) == (2, "lower bound")
    assert "returned messages that intake rejected" in day["why"]
    assert all(h["messages_are"] == "lower bound" for h in b["inventory"]["hours"])
    assert any("were rejected at intake" in h["text"] for h in b["headline_items"])
    row = next(x for x in md.splitlines() if x.startswith(f"| {F.day(F.T0)} |"))
    assert "exact" not in row
    assert main(["sendgrid", "recipients", str(root), "--include-personal-data"]) == 0
    rdir = sorted((root / "analysis" / "valkyrie" / "restricted").glob("recipients-*"))[-1]
    assert "the 1 search message(s) that intake rejected are not in it" in (rdir / "README.txt").read_text()


def test_a_complete_search_without_rejects_over_the_same_day_keeps_the_day_exact(tmp_path, subusers_listed):
    root = _case(tmp_path)
    ev = root / "evidence"
    msgs = [F.search_message(F.sg_message_id(i, 0), f"a{i}@harbor.example", F.T0 + 600 + i) for i in range(3)]
    F.write_pull(ev, "bad", [F.search_response(msgs)], bodies=[F.search_body(F.T0, F.T0 + DAY)],
                 headers=[F.header_block(date=F.T0 + 3 * DAY)])
    _with_lone_surrogate(ev / "bad.json")
    F.write_pull(ev, "good", [F.search_response(msgs)], bodies=[F.search_body(F.T0, F.T0 + DAY)],
                 headers=[F.header_block(date=F.T0 + 3 * DAY)])
    _lock(ev)
    assert main(["intake", str(root), str(ev / "bad.json"), str(ev / "good.json"), *SRC]) in OK
    js, _md = _report(root)
    day = next(d for d in js["email_logs"]["inventory"]["days"] if d["day"] == F.day(F.T0))
    assert (day["messages"], day["messages_are"]) == (3, "exact")


def test_a_rejected_search_message_is_not_reported_as_missing_from_every_search(tmp_path, subusers_listed):
    root = _case(tmp_path)
    ev = root / "evidence"
    sc = F.scenario(requests=3, per_request=1, start=F.T0 + 600)
    F.write_csv(ev / "act.csv", sc["rows"])
    (ev / "act.csv").chmod(0o444)
    assert main(["intake", str(root), str(ev / "act.csv"), "--source", "sendgrid-activity-csv", "--filter", "all",
                 "--requested-start", F.iso(F.T0), "--requested-end", F.iso(F.T0 + DAY)]) in OK
    F.write_pull(ev, "logs", [F.search_response(sc["messages"])], bodies=[F.search_body(F.T0, F.T0 + DAY)],
                 headers=[F.header_block(date=F.T0 + 3 * DAY)])
    _with_lone_surrogate(ev / "logs.json")
    _lock(ev)
    assert main(["intake", str(root), str(ev / "logs.json"), *SRC]) in OK
    js, _md = _report(root)
    m = js["email_logs"]["activity_match"]
    assert m["state"] != "compared" or m["totals"]["in_activity_only"] == 0
    assert not [h for h in js["headline"] if "in no Email Logs search" in str(h)]
    day = next(d for d in js["email_logs"]["inventory"]["days"] if d["day"] == F.day(F.T0))
    assert day["messages_are"] == "lower bound"


# ----- the Email Logs retention ---------------------------------------------------------------------------------

def test_days_older_than_the_retention_at_search_time_are_not_exact(tmp_path, subusers_listed):
    root = _case(tmp_path)
    ev = root / "evidence"
    b0 = F.T0 - 60 * DAY
    msgs = [F.search_message(F.sg_message_id(i, 0), f"a{i}@harbor.example", b0 + 600 + i) for i in range(3)]
    F.write_pull(ev, "logs", [F.search_response(msgs), F.search_response([])],
                 bodies=[F.search_body(b0, b0 + DAY), F.search_body(b0 + DAY, b0 + 2 * DAY)],
                 headers=[F.header_block(date=F.T0 + DAY)] * 2)
    (ev / "stats.json").write_text(json.dumps([
        {"date": F.day(b0), "stats": [{"metrics": {"processed": 4000, "requests": 4000, "delivered": 3990}}]},
        {"date": F.day(b0 + DAY), "stats": [{"metrics": {"processed": 5000, "requests": 5000, "delivered": 4990}}]}]))
    _lock(ev)
    assert main(["intake", str(root), str(ev / "logs.json"), *SRC]) in OK
    assert main(["intake", str(root), str(ev / "stats.json"), "--source", "sendgrid-stats-json",
                 "--aggregated-by", "day"]) in OK
    js, md = _report(root, "--shareable")
    b = js["email_logs"]
    assert b["searches"]["window_before_retention"] == 2 and b["searches"]["complete"] == 0
    assert all("older than the retention" in r["state"] for r in b["search_rows"])
    days = {d["day"]: d for d in b["inventory"]["days"]}
    for d, n in ((F.day(b0), 3), (F.day(b0 + DAY), 0)):
        assert (days[d]["messages"], days[d]["messages_are"]) == (n, "lower bound")
        assert "retention" in days[d]["why"]
    assert any("older than the 30-day Email Logs retention" in h["text"] for h in b["headline_items"])
    sj = json.loads(sorted((root / "reports").glob("sendgrid-shareable-*.json"))[-1].read_text())
    assert {x["messages_are"] for x in sj["email_logs"]["messages_per_day"]} == {"lower bound"}
    rows = [x for x in md.split("### Email Logs inventory")[1].splitlines() if x.startswith("| 2026-08")]
    assert rows and not any("| exact" in x for x in rows)


def test_a_window_that_starts_before_the_retention_is_covered_only_from_then(tmp_path, subusers_listed):
    root = _case(tmp_path)
    ev = root / "evidence"
    made = F.T0 + DAY                                  # 2026-10-07T00:00:00Z: the retention starts 2026-09-07
    lo = made - 40 * DAY
    old, new = made - 35 * DAY + 600, made - 10 * DAY + 600
    msgs = [F.search_message(F.sg_message_id(1, 0), "a1@harbor.example", old),
            F.search_message(F.sg_message_id(2, 0), "a2@harbor.example", new)]
    F.write_pull(ev, "logs", [F.search_response(msgs)], bodies=[F.search_body(lo, made)],
                 headers=[F.header_block(date=made)])
    _lock(ev)
    assert main(["intake", str(root), str(ev / "logs.json"), *SRC]) in OK
    js, _md = _report(root)
    b = js["email_logs"]
    s = b["searches"]
    assert (s["complete"], s["window_before_retention"]) == (1, 1)
    assert "covers only from 2026-09-07T00:00:00Z" in b["search_rows"][0]["state"]
    assert b["views"][0]["windows"] == [{"from_utc": "2026-09-07T00:00:00Z", "to_utc": "2026-10-07T00:00:00Z"}]
    days = {d["day"]: d for d in b["inventory"]["days"]}
    assert days[F.day(old)]["messages_are"] == "lower bound" and "retention" in days[F.day(old)]["why"]
    assert days[F.day(new)]["messages_are"] == "exact"


def test_without_a_subuser_listing_no_day_is_exact(tmp_path):
    root = _case(tmp_path)
    ev = root / "evidence"
    msgs = [F.search_message(F.sg_message_id(i, 0), f"a{i}@harbor.example", F.T0 + 600 + i) for i in range(3)]
    F.write_pull(ev, "logs", [F.search_response(msgs)], bodies=[F.search_body(F.T0, F.T0 + DAY)],
                 headers=[F.header_block(date=F.T0 + 3 * DAY)])
    _lock(ev)
    assert main(["intake", str(root), str(ev / "logs.json"), *SRC]) in OK
    js, md = _report(root)
    b = js["email_logs"]
    assert b["searches"]["complete"] == 1 and not b["subusers_listed"]
    day = b["inventory"]["days"][0]
    assert (day["messages"], day["messages_are"]) == (3, "lower bound")
    assert "the account's subusers are not known" in day["why"]
    assert "the account's subuser set is not known, so no day's count of messages in the searches is exact" in md


def test_a_search_without_a_time_it_was_made_at_uses_the_collection_time(tmp_path, subusers_listed):
    root = _case(tmp_path)
    ev = root / "evidence"
    F.write_pull(ev, "logs", [F.search_response([])], bodies=[F.search_body(F.T0, F.T0 + DAY)])   # no headers
    _lock(ev)
    # collected in the middle of its window: the search returns nothing created after it was made
    assert main(["intake", str(root), str(ev / "logs.json"), *SRC, "--collected-utc", F.iso(F.T0 + DAY // 2)]) in OK
    js, _md = _report(root)
    b = js["email_logs"]
    assert b["searches"]["window_cut_at_search_time"] == 1 and b["searches"]["complete"] == 1
    assert "covers only up to 2026-10-06T12:00:00Z (by the evidence's collection time)" in b["search_rows"][0]["state"]
    assert b["views"][0]["windows"] == [{"from_utc": "2026-10-06T00:00:00Z", "to_utc": "2026-10-06T12:00:00Z"}]


def test_a_search_made_before_its_window_covers_nothing(tmp_path, subusers_listed):
    root = _case(tmp_path)
    ev = root / "evidence"
    F.write_pull(ev, "logs", [F.search_response([])], bodies=[F.search_body(F.T0 + DAY, F.T0 + 2 * DAY)],
                 headers=[F.header_block(date=F.T0)])
    _lock(ev)
    assert main(["intake", str(root), str(ev / "logs.json"), *SRC]) in OK
    js, _md = _report(root)
    s = js["email_logs"]["searches"]
    assert (s["total"], s["complete"], s["made_before_window"]) == (1, 0, 1)
    assert js["email_logs"]["views"][0]["windows"] == []
    assert any("None of the 1 search response(s) is complete" in h for h in js["headline"])
