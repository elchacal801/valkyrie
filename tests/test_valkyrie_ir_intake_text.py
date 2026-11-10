"""Text read from the evidence on its way to case.json, the manifest copies under logs/manifests, the intake output,
error messages and the audit log: addresses are masked, key and column names that look like data are shown by
position, and the masking takes linear time on long text.

Fixtures: schema-derived, not captures. The activity records use the Email Activity CSV column names; every value is
invented (.example domains, RFC 5737 addresses).
"""

import contextlib
import io
import json
import time
from pathlib import Path

import pytest

from valkyrie_ir.cli import main
from valkyrie_ir.sendgrid import activity_json, privacy, schema

T0 = 1791244800   # 2026-10-06T00:00:00Z
WINDOW = ["--filter", "all", "--requested-start", "2026-10-06T00:00:00Z", "--requested-end", "2026-10-06T01:00:00Z"]


def run(*argv):
    out, err = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        try:
            rc = main([str(a) for a in argv])
        except SystemExit as e:
            rc = e.code
    return rc, out.getvalue(), err.getvalue()


def new_case(tmp_path: Path, name: str = "case") -> Path:
    root = tmp_path / name
    assert run("case", "init", root)[0] == 0
    return root


def rec(i: int, **kw) -> dict:
    r = {"processed": T0 + i, "message_id": f"m{i:04d}.filter0001.1.0", "event": "processed",
         "api_key_id": "KeyAbc123", "email": f"user{i}@harbor.example", "originating_ip": "192.0.2.10",
         "subject": "Your order", "from": "shop@sender.example"}
    r.update(kw)
    return r


def outside_evidence(root: Path) -> str:
    """The text of every file of the case outside evidence/ and the store."""
    parts = []
    for p in sorted(root.rglob("*")):
        rel = p.relative_to(root).as_posix()
        if p.is_file() and not rel.startswith("evidence/") and ".duckdb" not in rel:
            parts.append(p.read_bytes().decode("utf-8", "replace"))
    return "\n".join(parts)


# ----- the helpers -----------------------------------------------------------------------------------------------

@pytest.mark.parametrize("text, want", [
    ("sent to jo@harborline.example today", "sent to <email> today"),
    ("u=jo%40harborline.example", "<email>"),
    ("jo&#64;harborline&#46;example", "<email>"),
    ("jo (at) harborline [dot] example", "<email>"),
    ("write jo at harborline dot example now", "write <email> now"),
    ("write jo at harborline.example now", "write <email> now"),
    ("jo @ harborline.example", "<email>"),
    ('for "jo smith"@harborline.example only', "for <email> only"),
    ("jo\u200b@harbor\u200bline.example", "<email>"),
    ("file_jo＠harborline.example.csv", "<email>"),
    ("stopped at end. Retry", "stopped at end. Retry"),
    ("error at line 5.3", "error at line 5.3"),
    ("nothing to mask", "nothing to mask"),
])
def test_mask_evidence_text_reads_every_written_form(text, want):
    assert privacy.mask_evidence_text(text) == want


def test_mask_evidence_text_cuts_after_masking_and_keeps_other_types():
    s = "x" * 50 + " jo@harborline.example " + "y" * 50
    cut = privacy.mask_evidence_text(s, limit=60)
    assert cut.startswith("x" * 50 + " <email> ") and len(cut) == 61 and "harborline" not in cut
    # a placeholder that the cut would split is dropped whole
    assert privacy.mask_evidence_text("x" * 50 + " jo@harborline.example", limit=54) == "x" * 50 + " …"
    assert privacy.mask_evidence_text(None) is None and privacy.mask_evidence_text(7) == 7
    # with the recipient keys, every other written form of those addresses
    keys = {"jo@harborline.example"}
    assert privacy.mask_evidence_text("jo at harborline . example", keys) == "<email>"


def test_shown_key_replaces_a_key_that_looks_like_data_with_its_position():
    assert privacy.shown_key("email", 1) == "email"
    assert privacy.shown_key("jo@harborline.example", 3) == "key 3 (not shown: contains an e-mail address)"
    assert privacy.shown_key("jo at harborline dot example", 4) == "key 4 (not shown: contains an e-mail address)"
    assert privacy.shown_key("192.0.2.7", 2) == "key 2 (not shown: is an IPv4 address)"
    assert privacy.shown_key("a\x1bb", 1) == repr("a\x1bb")
    assert privacy.key_data_reason("subject") == "" and schema.data_reason("2026-10-06 x") == "starts with a date"


def test_mask_argv_masks_the_values_of_the_options_that_can_hold_an_address():
    argv = ["intake", "c", "f.json", "--request", "GET https://api.sendgrid.com/v3/teammates/jo@harborline.example",
            "--req=GET /v3/x?username=jo%40harborline.example", "--on-behalf-of", "jo@harborline.example",
            "--note", "kept: jo@harborline.example", "--snapshot", "S1"]
    out = privacy.mask_argv(argv)
    assert "harborline" not in " ".join(out[:8])
    assert out[4] == "GET https:<email>" and out[5] == "--req=GET <email>" and out[7] == "<email>"
    assert out[8:] == ["--note", "kept: jo@harborline.example", "--snapshot", "S1"]


@pytest.mark.parametrize("unit", ["a", "@", "a ", " at ", ".", "a.", "(at)", "a at ", '"', '"a', "a@", "a@b.c ", "%",
                                  "a dot ", "a at b dot ", "&#64;", "a . ", "\\\""])
def test_masking_takes_linear_time_on_a_long_run(unit):
    def took(n: int) -> float:
        s = unit * n
        best = 9.0
        for _ in range(2):
            t = time.perf_counter()
            privacy.mask_evidence_text(s)
            privacy.redact(s)
            from valkyrie_ir.sendgrid.analyze import _RAW_EMAIL_TOKEN
            _RAW_EMAIL_TOKEN.sub("", s)
            best = min(best, time.perf_counter() - t)
        return best
    small, big = took(5_000), took(40_000)
    # eight times the text: quadratic time would take 64 times as long
    assert big < max(0.5, 24 * small), (small, big)


# ----- a JSON key that holds an address ------------------------------------------------------------------------

def test_a_json_key_that_is_an_address_is_kept_out_of_the_manifest_the_output_and_the_log(tmp_path):
    root = new_case(tmp_path)
    recs = [rec(i, **{f"victim{i}@target.example": "1", "note for victim9 at target dot example": "x"})
            for i in range(3)]
    for r in recs:
        del r["api_key_id"]   # a key field without a key: intake lists the keys that are not mapped
    p = root / "evidence" / "x.jsonl"
    p.write_text("".join(json.dumps(r) + "\n" for r in recs), encoding="utf-8")
    rc, out, err = run("intake", root, p, "--source", "sendgrid-activity-json", *WINDOW)
    assert rc == 1, err
    assert "Unmapped columns:" in err and "not shown: contains an e-mail address" in err
    for text in (out, err, outside_evidence(root)):
        assert "target.example" not in text and "victim" not in text
    e = json.loads((root / "case.json").read_text(encoding="utf-8"))["evidence"][0]
    hidden = [h for h in e["header"] if h.startswith("key ")]
    assert len(hidden) == 4 == e["keys_shown_by_position"]
    assert set(hidden) <= set(e["column_notes"])
    # the keys stay in the stored raw records, and verify reads the fields back
    rc, out, err = run("verify", root)
    assert rc == 0, out
    import duckdb
    con = duckdb.connect(str(root / "analysis/valkyrie/evidence.duckdb"), read_only=True)
    try:
        raw = con.execute("SELECT CAST(raw AS VARCHAR) FROM sg_event ORDER BY ordinal LIMIT 1").fetchone()[0]
    finally:
        con.close()
    assert "victim0@target.example" in raw
    # inspect shows the key by position too
    rc, out, err = run("sendgrid", "inspect", p)
    assert "target.example" not in out + err and "key 8 (not shown" in out


def test_map_refuses_a_json_key_that_looks_like_data(tmp_path):
    root = new_case(tmp_path)
    p = root / "evidence" / "x.json"
    p.write_text(json.dumps([{"victim@target.example": T0, "event": "open"}]), encoding="utf-8")
    rc, out, err = run("intake", root, p, "--source", "sendgrid-activity-json", *WINDOW,
                       "--map", "victim@target.example=ts")
    assert rc == 3 and "looks like data" in err and "key 1" in err
    assert "target.example" not in err


def test_a_first_object_error_names_data_like_keys_by_position(tmp_path):
    p = tmp_path / "w.json"
    p.write_text(json.dumps({"a@b.example": [{"x": 1}], "other": [{"y": 2}], "n": 1}), encoding="utf-8")
    with pytest.raises(activity_json.ReadError) as e:
        activity_json._shape(p, "none", "w.json", None)
    assert "b.example" not in str(e.value) and "key 1 (not shown" in str(e.value) and "other" in str(e.value)


# ----- a --map error on a file without a header ------------------------------------------------------------------

def test_a_map_error_does_not_copy_the_first_line_of_a_headerless_file(tmp_path):
    root = new_case(tmp_path)
    p = root / "evidence" / "nohdr.csv"
    p.write_text("John Smith,Acme Corp,+1 555 0100\nJane,X,Y\n", encoding="utf-8")
    rc, out, err = run("intake", root, p, "--source", "sendgrid-activity-csv", "--map", "nope=ts")
    assert rc == 3 and "--map names columns that are not in the file" in err
    assert "John" not in out + err and "3 column(s)" in err
    assert "John" not in (root / "logs" / "valkyrie-audit.jsonl").read_text(encoding="utf-8")
    # a real header is still named
    q = root / "evidence" / "hdr.csv"
    q.write_text("processed,event,email\n1791244800,open,a@b.example\n", encoding="utf-8")
    rc, out, err = run("intake", root, q, "--source", "sendgrid-activity-csv", "--map", "nope=ts")
    assert rc == 3 and "['processed', 'event', 'email']" in err


def test_a_header_cell_with_an_address_in_another_written_form_is_refused(tmp_path):
    assert schema.header_problems(["processed", "jo at harborline dot example"]) == \
        ["column 2 contains an e-mail address"]
    assert schema.header_problems(["processed", "event", "sent at"]) == []


# ----- names that normalize to nothing ---------------------------------------------------------------------------

def test_names_without_ascii_letters_or_digits_are_not_reported_as_repeated(tmp_path):
    _m, _notes, dups = schema.map_columns(["processed", "日付", "件名", "E-Mail", "e_mail"], {})
    assert dups == ["E-Mail / e_mail"]
    _m, _notes, dups, _alts = activity_json.mapping({"processed": False, "日付": False, "件名": False,
                                                    "Zq Extra": False, "zq_extra": False}, {})
    assert dups == ["Zq Extra / zq_extra"]


# ----- JSON Lines whose first record holds an array of objects ---------------------------------------------------

def test_json_lines_whose_first_record_holds_an_array_of_objects_is_read_as_records(tmp_path):
    root = new_case(tmp_path)
    p = root / "evidence" / "x.jsonl"
    recs = [rec(i, attachments=[{"name": "a.pdf"}], tags=[{"t": i}]) for i in range(3)]
    p.write_text("".join(json.dumps(r) + "\n" for r in recs), encoding="utf-8")
    rc, out, err = run("intake", root, p, "--source", "sendgrid-activity-json", *WINDOW)
    assert rc in (0, 1), err
    assert "3 records parsed" in out
    # one object alone can still be a record or the holder of the records
    q = root / "evidence" / "one.json"
    q.write_text(json.dumps(recs[0]), encoding="utf-8")
    rc, out, err = run("intake", root, q, "--source", "sendgrid-activity-json", *WINDOW)
    assert rc == 3 and "--records-key" in err


# ----- an address or a key value in the path of an evidence file ------------------------------------------------

def test_an_evidence_path_that_holds_an_address_is_refused_before_anything_is_recorded(tmp_path):
    root = new_case(tmp_path)
    p = root / "evidence" / "export for victim@target.example.csv"
    p.write_text("processed,event,email\n1791244800,open,a@b.example\n", encoding="utf-8")
    before = (root / "case.json").read_bytes()
    rc, out, err = run("intake", root, p, "--source", "sendgrid-activity-csv", *WINDOW)
    assert rc == 3 and "the path of the file holds an e-mail address" in err
    assert "target.example" not in out + err
    assert (root / "case.json").read_bytes() == before
    assert "victim@target.example" not in outside_evidence(root).replace(str(p), "")


def test_a_zip_members_name_is_recorded_with_its_address_masked(tmp_path):
    import zipfile
    root = new_case(tmp_path)
    z = root / "evidence" / "z.zip"
    with zipfile.ZipFile(z, "w") as zf:
        zf.writestr("victim@target.example.csv", "processed,event,email\n1791244800,open,a@b.example\n")
    rc, out, err = run("intake", root, z, "--source", "sendgrid-activity-csv", *WINDOW)
    assert rc in (0, 1), err
    assert "target.example" not in out + err + outside_evidence(root)
    ev = json.loads((root / "case.json").read_text(encoding="utf-8"))["evidence"]
    assert ev[0]["members"] == ["<email>"] and ev[1]["path"] == "evidence/z.zip!<email>" and ev[1]["role"] == "parsed"
    assert run("verify", root)[0] == 0


# ----- a SendGrid API key value in evidence text -----------------------------------------------------------------

KEY_VALUE = "SG.zqKEYIDzqAAAAAAAAAAAAA.zqSECRETBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB"


def test_a_sendgrid_key_value_reads_as_api_key_wherever_text_is_masked():
    assert privacy.redact(f"key {KEY_VALUE} leaked") == "key <api key> leaked"
    assert privacy.mask_evidence_text(f"Authorization: Bearer {KEY_VALUE}") == "Authorization: Bearer <api key>"
    assert privacy.redact("SG.short.x and msg.filter0001.1.0") == "SG.short.x and msg.filter0001.1.0"
    names = privacy.Names([("jo@harborline.example", "harborline.example", "harborline.example", False)])
    assert KEY_VALUE not in names.mask(f"Your key {KEY_VALUE}")[0]
    assert privacy.PLACEHOLDER.fullmatch(privacy.API_KEY)


def test_a_key_value_in_a_subject_stays_out_of_the_reports(tmp_path):
    root = new_case(tmp_path)
    recs = [rec(i, subject=f"Your API key {KEY_VALUE} expires") for i in range(3)]
    p = root / "evidence" / "x.jsonl"
    p.write_text("".join(json.dumps(r) + "\n" for r in recs), encoding="utf-8")
    assert run("intake", root, p, "--source", "sendgrid-activity-json", *WINDOW)[0] in (0, 1)
    rc, out, err = run("sendgrid", "report", root, "--shareable")
    assert rc in (0, 1), err
    assert run("sendgrid", "enrich-export", root)[0] in (0, 1)
    text = outside_evidence(root) + out + err
    assert "zqSECRET" not in text and "zqKEYID" not in text
    md = sorted((root / "reports").glob("sendgrid-triage-*.md"))[-1].read_text(encoding="utf-8")
    assert "Your API key <api key> expires" in md
