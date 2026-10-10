"""Tests for matching the copies of one record across SendGrid exports: the analysed record takes every field from the
copy that fills it, the result does not depend on the order the exports were intaken in, exports without a message_id
column or with rounded seconds are matched, and copies that cannot be matched safely are counted in section 1.

Every input here is SYNTHETIC: small CSVs built inline in the documented Email Activity column layout (console
exports) and in the layout of a support bulk export with extra columns. None is a capture of real SendGrid output.
"""

import csv
import itertools
import json
import re
from datetime import datetime, timezone

import pytest

duckdb = pytest.importorskip("duckdb")

from tests.test_valkyrie_ir_sendgrid import OK, intake, md_text, new_case, report  # noqa: E402
from valkyrie_ir.cli import main  # noqa: E402

T0 = 1759795200  # 2025-10-07T00:00:00Z
KEY = "pE2nQ0aXTf6a5a8Y7tw0Kw"
CONSOLE = ["processed", "message_id", "event", "api_key_id", "recv_message_id", "credential_id", "subject", "from",
           "email", "asm_group_id", "template_id", "originating_ip", "reason", "outbound_ip", "outbound_ip_type", "mx",
           "attempt", "url"]
REORDERED = ["event", "processed", "email", "message_id", "subject", "from", "api_key_id", "recv_message_id",
             "credential_id", "asm_group_id", "template_id", "originating_ip", "reason", "outbound_ip",
             "outbound_ip_type", "mx", "attempt", "url"]
SUPPORT = ["timestamp", "sg_event_id", "event", "email", "message_id", "recv_message_id", "api_key_id",
           "credential_id", "subject", "from", "originating_ip", "outbound_ip", "outbound_ip_type", "reason", "mx",
           "attempt", "url", "asm_group_id", "template_id", "useragent"]
NO_MID = ["event", "processed", "email", "subject", "from", "api_key_id", "credential_id", "originating_ip", "reason",
          "outbound_ip", "mx", "url"]


def events(n=150, two_per_second=()):
    """(time, seq, fields) of n messages, one every 4 s (with a millisecond part), each processed then delivered
    1.3 s later; every fifth message is opened 61.7 s later. Messages in ``two_per_second`` get a second message to
    the same recipient in the same second."""
    out, seq = [], 0
    for i in range(n):
        t = T0 + 4 * i + 0.125 + (i % 7) * 0.111
        rcpt = f"user{i:04d}@dom{i % 5}.example"
        req = f"rq{i // 10:04d}"
        mids = [f"{req}x{i:04d}.filterdrecv-1-0.0"]
        if i in two_per_second:
            mids.append(f"{req}y{i:04d}.filterdrecv-1-1.0")
        for k, mid in enumerate(mids):
            base = dict(message_id=mid, recv_message_id=req, credential_id="cr1", subject="Invoice overdue",
                        **{"from": "billing@pay-notice.example"}, email=rcpt, originating_ip="203.0.113.10",
                        reason="", outbound_ip="", outbound_ip_type="", mx="", attempt="", url="", api_key_id="",
                        asm_group_id="", template_id="", useragent="")
            tk = t + 0.2 * k
            for dt, ev, kw in ((0, "processed", {}),
                               (1.3, "delivered", dict(reason="250 2.0.0 OK", outbound_ip="198.51.100.200",
                                                       outbound_ip_type="dedicated", mx=f"mx1.dom{i % 5}.example")),
                               *(((61.7, "open", dict(useragent="Mozilla/5.0 (synthetic)")),) if i % 5 == 0 and not k
                                 else ())):
                seq += 1
                out.append((round(tk + dt, 3), seq, dict(base, event=ev, **kw)))
    out.sort(key=lambda e: (e[0], e[1]))
    return out


def iso_ms(t, zone="Z"):
    dt = datetime.fromtimestamp(t, tz=timezone.utc)
    return dt.strftime("%Y-%m-%dT%H:%M:%S.") + f"{round(dt.microsecond / 1000) % 1000:03d}" + zone


def write(path, evs, cols, ts, mod=None):
    path.parent.mkdir(parents=True, exist_ok=True)
    with open(path, "w", newline="", encoding="utf-8") as fh:
        w = csv.writer(fh)
        w.writerow(cols)
        for t, seq, d in evs:
            d = dict(d)
            if mod:
                d = mod(seq, d)
            d["processed"] = d["timestamp"] = ts(t)
            d["sg_event_id"] = f"ev{seq:06d}"
            w.writerow([d.get(c, "") for c in cols])
    return path


def analyst_mix(ev_dir):
    """A: console export from the start (api_key_id empty, ISO milliseconds). B: console export later, columns
    reordered, 10-digit seconds (truncated), some recipients in upper case. C: support export with api_key_id filled,
    extra sg_event_id and useragent columns, reason empty on deliveries and one mx value in upper case."""
    evs = events()
    a = [e for e in evs if e[0] < T0 + 300]
    b = [e for e in evs if T0 + 200 <= e[0] < T0 + 500]
    c = [e for e in evs if T0 + 260 <= e[0] < T0 + 700]

    def upper(seq, d):
        return dict(d, email=d["email"].upper()) if seq % 4 == 1 else d

    def support(seq, d):
        d = dict(d, api_key_id=KEY)
        if d["event"] == "delivered":
            d["reason"] = ""
        if seq == 244:   # a delivery in the B/C overlap
            d["mx"] = d["mx"].upper()
        return d
    files = [write(ev_dir / "a_console.csv", a, CONSOLE, iso_ms),
             write(ev_dir / "b_console.csv", b, REORDERED, lambda t: str(int(t)), upper),
             write(ev_dir / "c_support.csv", c, SUPPORT, lambda t: iso_ms(t, "+00:00"), support)]
    stats = ev_dir / "stats.json"
    stats.write_text(json.dumps([{"date": "2025-10-07", "stats": [{"metrics": {"processed": 14_000, "requests": 14_100,
                                                                               "delivered": 13_000}}]}]))
    return files, stats


WINDOWS = {"a_console.csv": ("2025-10-07T00:00:00Z", "2025-10-07T00:05:00Z"),
           "b_console.csv": ("2025-10-07T00:03:20Z", "2025-10-07T00:08:20Z"),
           "c_support.csv": ("2025-10-07T00:04:20Z", "2025-10-07T00:11:40Z"),
           "d_no_mid.csv": ("2025-10-07T00:06:00Z", "2025-10-07T00:10:00Z"),
           "r_rounded.csv": ("2025-10-07T00:00:00Z", "2025-10-07T00:10:00Z")}


def build(tmp_path, name, files, stats=None):
    root = new_case(tmp_path, name)
    for f in files:
        dst = root / "evidence" / f.name
        dst.write_bytes(f.read_bytes())
        lo, hi = WINDOWS[f.name]
        assert intake(root, dst, requested_start=lo, requested_end=hi, filter="API key: leaked key") in OK
    if stats is not None:
        dst = root / "evidence" / stats.name
        dst.write_bytes(stats.read_bytes())
        assert intake(root, dst, source="sendgrid-stats-json", aggregated_by="day") in OK
    return root, report(root)


DROP = {"intake_utc", "generated_utc", "audit_head_before_report", "ts_plausible_range", "realpath", "case_id",
        "writable_at_intake"}
ID_KEYS = {"evidence_id", "duplicate_of_evidence_id", "dup_of_evidence_id"}
ID_LISTS = {"evidence_ids", "present_in", "missing_in", "loose"}
# The lists of the report JSON whose order follows evidence numbers (and so the intake order).
BY_EVIDENCE = {"evidence", "coverage", "covered_intervals", "exact_duplicates_removed", "exports", "time_overlaps",
               "unmatched_copies", "not_evaluable_exports", "headline", "headline_items", "cannot_see"}


def canon(js):
    """The report JSON with evidence numbers replaced by file names and lists whose order follows evidence numbers
    sorted, without intake and report times."""
    names = {e["evidence_id"]: e["path"].rsplit("/", 1)[-1] for e in js["evidence"]}
    rx = re.compile(r"\b([Ee]vidence) (\d+(?:(?:, | and )\d+)*)")

    def sub(s):
        return rx.sub(lambda m: m.group(1) + " " + ", ".join(sorted(f"<{names[int(x)]}>" for x in
                                                                    re.findall(r"\d+", m.group(2)))), s)

    def walk(v, key=None):
        if isinstance(v, dict) and key == "partial":   # targeting: field -> exports without the column
            return {k: sorted(f"<{names[x]}>" for x in ids) for k, ids in v.items()}
        if isinstance(v, dict):
            return {(f"<{names[int(k)]}>" if key == "records_by_export" else k): walk(x, k)
                    for k, x in v.items() if k not in DROP}
        if isinstance(v, list):
            if key in ID_LISTS:
                return sorted(f"<{names[x]}>" for x in v)
            if key == "sides":
                return sorted(sorted(f"<{names[x]}>" for x in s) for s in v)
            out = [walk(x, key) for x in v]
            if key in BY_EVIDENCE:   # lists in evidence order: any other list must keep its order
                out = sorted(out, key=lambda x: json.dumps(x, sort_keys=True))
            return out
        if isinstance(v, int) and not isinstance(v, bool) and key in ID_KEYS:
            return f"<{names[v]}>"
        if isinstance(v, str):
            return sub(v)
        return v
    return walk(js)


def _diff(a, b, path=""):
    if type(a) is not type(b):
        return [f"{path}: {a!r} != {b!r}"]
    if isinstance(a, dict):
        out = []
        for k in sorted(set(a) | set(b)):
            out += _diff(a.get(k), b.get(k), f"{path}.{k}")
        return out
    if isinstance(a, list):
        if len(a) != len(b):
            return [f"{path}: {len(a)} items != {len(b)}"]
        return [d for i, (x, y) in enumerate(zip(a, b)) for d in _diff(x, y, f"{path}[{i}]")]
    return [] if a == b else [f"{path}: {a!r} != {b!r}"]


def test_the_merged_record_takes_each_field_from_the_copy_that_fills_it(tmp_path):
    files, stats = analyst_mix(tmp_path / "src")
    _, data = build(tmp_path, "case", files, stats)
    s = data["summary"]
    t = s["totals"]
    assert t["records"] == 331 and t["messages_processed"] == 150 and t["processed_records"] == 150
    keys = s["inventories"]["api_keys"]["top"]
    # every message the support export holds carries the key, including those first intaken from A or B
    in_c = {e[2]["message_id"] for e in events() if T0 + 260 <= e[0] < T0 + 700 and e[2]["event"] == "processed"}
    assert keys[0]["api_key_id"] == KEY and keys[0]["processed"] == len(in_c)
    ip = s["inventories"]["originating_ips"]["top"][0]
    assert ip["api_keys"] == 1 and ip["api_key_id_values"] == "recorded"
    # deliveries keep the reason the console exports hold although the support copies leave it empty (only the
    # deliveries no console export holds have none)
    reasons = {(r["event"], r["reason"]): r["records"] for r in s["inventories"]["reasons"]["top"]}
    in_console = len([e for e in events() if e[2]["event"] == "delivered" and e[0] < T0 + 500])
    assert reasons == {("delivered", "250 2.0.0 OK"): in_console + 1}   # + the copy kept apart for its mx
    # the one delivery whose mx differs is kept twice and said so; nothing else is double counted
    cf = data["cross_file"]
    assert cf["same_event_in_several_files_after_dedup"] == 2
    assert cf["possible_double_count"] == 0 and cf["unmatched_copies"] == []
    rec = data["reconciliation"]["rows"][0]
    assert rec["activity_processed_messages"] == 150


def test_the_report_is_the_same_whatever_order_the_exports_are_intaken_in(tmp_path):
    files, stats = analyst_mix(tmp_path / "src")
    first = None
    for n, order in enumerate(itertools.permutations(files)):
        _, data = build(tmp_path, f"case{n}", list(order), stats)
        got = canon(data)
        if first is None:
            first = got
            assert got["summary"]["inventories"]["api_keys"]["top"][0]["api_key_id"] == KEY
            continue
        diff = _diff(first, got)
        assert not diff, f"order {[f.name for f in order]}: " + "; ".join(diff[:10])


def no_mid_mix(ev_dir):
    """A as in analyst_mix; D: no message_id or recv_message_id column, columns reordered, 00:06 to 00:10, where
    one recipient gets two messages in one second; R: whole seconds rounded to the nearest (as a copy re-saved with a
    seconds-only format), no zone."""
    evs = events(two_per_second=(100,))
    a = [e for e in evs if e[0] < T0 + 300]
    c = [e for e in evs if T0 + 260 <= e[0] < T0 + 700]
    d = [e for e in evs if T0 + 360 <= e[0] < T0 + 600]
    r = [e for e in evs if e[0] < T0 + 600]

    def rounded(t):
        return datetime.fromtimestamp(round(t), tz=timezone.utc).strftime("%Y-%m-%d %H:%M:%S")
    return [write(ev_dir / "a_console.csv", a, CONSOLE, iso_ms),
            write(ev_dir / "c_support.csv", c, SUPPORT, lambda t: iso_ms(t, "+00:00"),
                  lambda seq, x: dict(x, api_key_id=KEY)),
            write(ev_dir / "d_no_mid.csv", d, NO_MID, iso_ms),
            write(ev_dir / "r_rounded.csv", r, CONSOLE, rounded)]


def test_exports_without_message_id_and_with_rounded_seconds_are_matched_in_any_order(tmp_path):
    files = no_mid_mix(tmp_path / "src")
    evs = events(two_per_second=(100,))
    truth = len([e for e in evs if e[0] < T0 + 700])
    first = None
    for n, order in enumerate(itertools.permutations(files[1:])):
        _, data = build(tmp_path, f"case{n}", [files[0], *order])
        cf = data["cross_file"]
        t = data["summary"]["totals"]
        # D's copies of the two messages sent to one recipient in one second (2 sends, 2 deliveries) name two
        # messages each: not matched, and section 1 gives the bound
        nm = [u for u in cf["unmatched_copies"] if u["kind"] == "near miss"]
        assert [(u["records"], u["upper_bound"]) for u in nm] == [(8, 4)], nm
        assert t["records"] == truth + 4
        assert cf["possible_double_count"] == 4
        assert cf["same_event_in_several_files_after_dedup"] == 0
        keys = data["summary"]["inventories"]["api_keys"]["top"]
        assert keys[0]["api_key_id"] == KEY
        got = canon(data)
        if first is None:
            first = got
            d_id = next(e["evidence_id"] for e in data["evidence"] if e["path"].endswith("d_no_mid.csv"))
            text = " ".join(next(c for c in data["coverage"] if c["evidence_id"] == d_id)["findings"])
            assert "could not be matched safely" in text and "too high by up to 4" in text
            continue
        diff = _diff(first, got)
        assert not diff, f"order {[f.name for f in order]}: " + "; ".join(diff[:10])


def test_an_overlapping_export_without_message_id_is_matched_not_counted_twice(tmp_path):
    evs = events()
    x = write(tmp_path / "src" / "x.csv", [e for e in evs if e[0] < T0 + 400], CONSOLE, iso_ms)
    y = write(tmp_path / "src" / "y.csv", [e for e in evs if e[0] >= T0 + 200], NO_MID, iso_ms)
    root = new_case(tmp_path)
    for f, (lo, hi) in ((x, ("2025-10-07T00:00:00Z", "2025-10-07T00:06:40Z")),
                        (y, ("2025-10-07T00:03:20Z", "2025-10-07T00:11:00Z"))):
        dst = root / "evidence" / f.name
        dst.write_bytes(f.read_bytes())
        assert intake(root, dst, requested_start=lo, requested_end=hi, filter="k") in OK
    data = report(root)
    t = data["summary"]["totals"]
    assert t["records"] == len(evs) and t["processed_records"] == 150
    cf = data["cross_file"]
    assert cf["exact_duplicates_removed"][0]["records"] == len([e for e in evs if T0 + 200 <= e[0] < T0 + 400])
    assert cf["possible_double_count"] == 0
    peak = data["summary"]["peak_processed_minute"]
    assert peak["processed"] == 15


def test_one_export_without_message_id_does_not_change_how_the_others_are_matched(tmp_path):
    evs = events()
    win = [e for e in evs if e[0] < T0 + 200]
    a = write(tmp_path / "src" / "a_console.csv", win, CONSOLE, iso_ms)
    c = write(tmp_path / "src" / "c_support.csv", win, SUPPORT, lambda t: iso_ms(t, "+00:00"),
              lambda seq, x: dict(x, api_key_id=KEY))
    later = [(t + 3600, s, d) for t, s, d in evs[:20]]
    d = write(tmp_path / "src" / "d_no_mid.csv", later, NO_MID, iso_ms)
    root = new_case(tmp_path)
    for f, (lo, hi) in ((a, ("2025-10-07T00:00:00Z", "2025-10-07T00:03:20Z")),
                        (c, ("2025-10-07T00:00:00Z", "2025-10-07T00:03:20Z")),
                        (d, ("2025-10-07T01:00:00Z", "2025-10-07T01:10:00Z"))):
        dst = root / "evidence" / f.name
        dst.write_bytes(f.read_bytes())
        assert intake(root, dst, requested_start=lo, requested_end=hi, filter="k") in OK
    data = report(root)
    assert data["summary"]["totals"]["records"] == len(win) + 20
    assert data["cross_file"]["exact_duplicates_removed"][0]["records"] == len(win)
    assert data["cross_file"]["possible_double_count"] == 0


@pytest.mark.parametrize("rounding", ["rounded", "truncated"])
def test_whole_seconds_rounded_or_truncated_are_matched(tmp_path, rounding):
    evs = events(40)
    # two opens of one message one second apart, and an identical open repeated in both exports, stay separate
    base = evs[0][2]
    evs += [(T0 + 300.2, 900, dict(base, event="open")), (T0 + 301.1, 901, dict(base, event="open")),
            (T0 + 302.6, 902, dict(base, event="open")), (T0 + 302.6, 903, dict(base, event="open"))]
    evs.sort(key=lambda e: (e[0], e[1]))
    x = write(tmp_path / "src" / "x.csv", evs, CONSOLE, iso_ms)

    def secs(t):
        v = round(t) if rounding == "rounded" else int(t)
        return datetime.fromtimestamp(v, tz=timezone.utc).strftime("%Y-%m-%d %H:%M:%S")
    y = write(tmp_path / "src" / "y.csv", evs, CONSOLE, secs)
    root = new_case(tmp_path)
    for f in (x, y):
        dst = root / "evidence" / f.name
        dst.write_bytes(f.read_bytes())
        assert intake(root, dst, requested_start="2025-10-07T00:00:00Z", requested_end="2025-10-07T00:06:00Z",
                      filter="k") in OK
    data = report(root)
    assert data["summary"]["totals"]["records"] == len(evs)
    assert data["cross_file"]["possible_double_count"] == 0
    assert {e["event"]: e["records"] for e in data["summary"]["events"]}["open"] == 8 + 4


def _secs(rounding):
    def f(t):
        v = round(t) if rounding == "rounded" else int(t)
        return datetime.fromtimestamp(v, tz=timezone.utc).strftime("%Y-%m-%d %H:%M:%S")
    return f


def _two(tmp_path, name, a, b):
    root = new_case(tmp_path, name)
    for f in (a, b):
        dst = root / "evidence" / f.name
        dst.write_bytes(f.read_bytes())
        assert intake(root, dst, requested_start="2025-10-07T00:00:00Z", requested_end="2025-10-07T00:06:00Z",
                      filter="k") in OK
    return report(root)


def test_rounded_copies_of_events_less_than_a_second_apart_are_paired_one_to_one(tmp_path):
    """Two clicks of one message 0.7 s apart (S+4.92 and S+5.62) round to S+5 and S+6, and two opens at .3 before and
    .2 after a whole second both round to it: each rounded copy is paired with the copy it rounds from, in either
    intake order, so nothing is counted twice and nothing is left for section 1."""
    evs = events(50)
    base = evs[0][2]
    extra = [(T0 + 99.7, 900, dict(base, event="open")), (T0 + 100.2, 901, dict(base, event="open"))]
    for i in range(0, 50, 5):
        b = next(e[2] for e in evs if e[2]["message_id"].endswith(f"x{i:04d}.filterdrecv-1-0.0"))
        s0 = T0 + 4 * i + 20
        extra += [(s0 + 4.92, 1000 + 2 * i, dict(b, event="click", url="https://login.example/a")),
                  (s0 + 5.62, 1001 + 2 * i, dict(b, event="click", url="https://login.example/a"))]
    evs = sorted(evs + extra)
    x = write(tmp_path / "src" / "x.csv", evs, CONSOLE, iso_ms)
    y = write(tmp_path / "src" / "y.csv", evs, CONSOLE, _secs("rounded"))
    for n, (a, b) in enumerate(((x, y), (y, x))):
        data = _two(tmp_path, f"case{n}", a, b)
        cf = data["cross_file"]
        assert data["summary"]["totals"]["records"] == len(evs)
        assert {e["event"]: e["records"] for e in data["summary"]["events"]}["click"] == 20
        assert cf["possible_double_count"] == 0 and cf["unmatched_copies"] == []
        y_id = next(e["evidence_id"] for e in data["evidence"] if e["path"].endswith("y.csv"))
        exp = next(x for x in cf["dedup"]["exports"] if x["evidence_id"] == y_id)
        assert exp["coarse_times"].startswith("rounded to the nearest second")


def test_whole_second_copies_that_cannot_be_paired_are_counted_in_section_1(tmp_path):
    """One export rounds to the second and the other truncates, and no export has finer times: a copy at half a
    second or later is written one second apart in the two, and two clicks 0.7 s apart are paired wrongly. Section 1
    bounds the double count by exactly the records counted twice."""
    evs = events(10)
    base = evs[0][2]
    evs = sorted(evs + [(T0 + 104.92, 900, dict(base, event="click", url="https://login.example/a")),
                        (T0 + 105.62, 901, dict(base, event="click", url="https://login.example/a"))])
    y = write(tmp_path / "src" / "y.csv", evs, CONSOLE, _secs("rounded"))
    z = write(tmp_path / "src" / "z.csv", evs, CONSOLE, _secs("truncated"))
    upper = len([e for e in evs if e[0] % 1 >= 0.5])
    for n, (a, b) in enumerate(((y, z), (z, y))):
        data = _two(tmp_path, f"case{n}", a, b)
        cf = data["cross_file"]
        extra = data["summary"]["totals"]["records"] - len(evs)
        # each other event at half a second or later counted twice, the two clicks (both there) as three
        assert extra == (upper - 2) + 1
        assert cf["possible_double_count"] == extra
        u = cf["unmatched_copies"]
        assert len(u) == 1 and u[0]["kind"] == "near miss" and "times" in u[0]["reasons"][0]
        assert u[0]["upper_bound"] == extra and u[0]["records"] == 2 * extra
        item = next(h for h in data["headline"] if "could not be matched safely" in h)
        assert f"too high by up to {extra}" in item


def test_conflicting_copies_in_three_exports_take_the_key_from_the_one_that_fills_it(tmp_path):
    evs = events(20)
    first = {e[2]["message_id"] for e in evs[:6]}
    x = write(tmp_path / "src" / "x.csv", evs, CONSOLE, iso_ms)
    y = write(tmp_path / "src" / "y.csv", evs, CONSOLE, iso_ms,
              lambda s, d: dict(d, originating_ip="203.0.113.20") if d["message_id"] in first else d)
    z = write(tmp_path / "src" / "z.csv", evs, CONSOLE, iso_ms,
              lambda s, d: dict(d, originating_ip="", api_key_id="KEYZ") if d["message_id"] in first
              else dict(d, api_key_id="KEYZ"))
    root = new_case(tmp_path)
    for f in (x, y, z):
        dst = root / "evidence" / f.name
        dst.write_bytes(f.read_bytes())
        assert intake(root, dst, requested_start="2025-10-07T00:00:00Z", requested_end="2025-10-07T00:06:00Z",
                      filter="k") in OK
    data = report(root)
    keys = data["summary"]["inventories"]["api_keys"]["top"]
    msgs = {e[2]["message_id"] for e in evs}
    assert keys[0]["api_key_id"] == "KEYZ"
    # every message's send carries the key; the conflicting copies (three per event of the first messages) too
    conflict_events = len([e for e in evs if e[2]["message_id"] in first])
    assert data["cross_file"]["same_event_in_several_files_after_dedup"] == 3 * conflict_events
    assert keys[0]["processed"] == len(msgs) + 2 * len([m for m in first])
    assert data["summary"]["totals"]["records"] == len(evs) + 2 * conflict_events


def test_markdown_names_the_matching_and_the_possible_double_count(tmp_path):
    files = no_mid_mix(tmp_path / "src")
    root, data = build(tmp_path, "case", files)
    md = md_text(root)
    assert "has no message_id column" in md
    assert "could not be matched safely" in md
    assert main(["sendgrid", "report", str(root)]) == 1


def test_earliest_sends_and_first_records_do_not_depend_on_the_intake_order(tmp_path):
    """Copies of one send kept apart (different originating IPs, and an empty one) share a timestamp: the earliest
    sends, the earliest recipients and the first record of each recipient are ordered by time and record ID, so the
    same records are listed in the same order whatever order the exports were intaken in."""
    evs = events(40)
    first = {e[2]["message_id"] for e in evs[:20]}
    x = write(tmp_path / "src" / "x.csv", evs, CONSOLE, iso_ms,
              lambda s, d: dict(d, originating_ip="203.0.113.10") if d["message_id"] in first else d)
    y = write(tmp_path / "src" / "y.csv", evs, CONSOLE, iso_ms,
              lambda s, d: dict(d, originating_ip="203.0.113.20") if d["message_id"] in first else d)
    z = write(tmp_path / "src" / "z.csv", evs, CONSOLE, iso_ms,
              lambda s, d: dict(d, originating_ip="") if d["message_id"] in first else d)
    seen = None
    for n, order in enumerate(itertools.permutations((x, y, z))):
        root = new_case(tmp_path, f"case{n}")
        for f in order:
            dst = root / "evidence" / f.name
            dst.write_bytes(f.read_bytes())
            assert intake(root, dst, requested_start="2025-10-07T00:00:00Z", requested_end="2025-10-07T00:06:00Z",
                          filter="k") in OK
        data = report(root)
        names = {e["evidence_id"]: e["path"].rsplit("/", 1)[-1] for e in data["evidence"]}
        earliest = [(r["ts_utc"], names[r["evidence_id"]], r["record_id"])
                    for r in data["targeting"]["trends"]["earliest_sends"]]
        res = sorted((root / "analysis" / "valkyrie" / "results").glob("sendgrid-*"))[-1]
        with open(res / "earliest_sends.csv", encoding="utf-8", newline="") as fh:
            csv_rows = [(r["ts_utc"], names[int(r["evidence_id"])], r["record_id"]) for r in csv.DictReader(fh)]
        assert main(["sendgrid", "recipients", str(root), "--include-personal-data"]) == 0
        out = sorted((root / "analysis" / "valkyrie" / "restricted").glob("recipients-*"))[-1]
        with open(out / "earliest_recipients.csv", encoding="utf-8", newline="") as fh:
            rcpt_rows = [(r["ts_utc"], names[int(r["evidence_id"])], r["record_id"]) for r in csv.DictReader(fh)]
        with open(out / "recipients.csv", encoding="utf-8", newline="") as fh:
            firsts = sorted((r["email"], r["first_record_id"]) for r in csv.DictReader(fh))
        # the kept-apart copies of the first sends: three per send, in one second
        assert len({r[0] for r in earliest[:3]}) == 1 and len({r[1] for r in earliest[:3]}) == 3
        got = (earliest, csv_rows, rcpt_rows, firsts)
        if seen is None:
            seen = got
            continue
        assert got == seen, f"order {[f.name for f in order]}"


@pytest.mark.parametrize("kind", ["one address", "one address, no message_id"])
def test_the_near_miss_check_does_not_grow_with_the_square_of_one_addresss_records(tmp_path, kind):
    """20,000 messages to one address in an export timed to the whole second, next to an export with milliseconds:
    the check for copies that could not be matched compares records within a few seconds of each other, not every
    pair of the address's records (which took minutes)."""
    import time

    from valkyrie_ir import store
    from valkyrie_ir.case import Case
    from valkyrie_ir.sendgrid import analyze
    n = 20_000
    mine = [(T0 + 1.5 * i + 0.25, i, dict(events(1)[0][2], event="processed", email="r0001@dom1.example",
                                          message_id=f"m{i:06d}x.filterdrecv-1-0.0")) for i in range(1000)]
    heavy = []
    for i in range(n):
        t = T0 + 1800 + 1800 * i / n
        d = dict(events(1)[0][2], email="archive@ops.example", message_id=f"h{i:07d}.filterdrecv-2-0.0")
        heavy += [(t, 2 * i, dict(d, event="processed")), (t + 1, 2 * i + 1, dict(d, event="delivered"))]
    if kind == "one address":
        x = write(tmp_path / "src" / "x.csv", mine, CONSOLE, iso_ms)
        y = write(tmp_path / "src" / "y.csv", heavy, CONSOLE, _secs("truncated"))
    else:   # the same messages in both exports, one without the message_id column: none can be matched safely
        x = write(tmp_path / "src" / "x.csv", mine + heavy, CONSOLE, iso_ms)
        y = write(tmp_path / "src" / "y.csv", heavy, NO_MID, _secs("truncated"))
    root = new_case(tmp_path)
    for f in (x, y):
        dst = root / "evidence" / f.name
        dst.write_bytes(f.read_bytes())
        assert intake(root, dst, requested_start="2025-10-07T00:00:00Z", requested_end="2025-10-07T02:00:00Z",
                      filter="k") in OK
    case = Case.open(root)
    con = store.connect(case, read_only=True)
    try:
        dedup = analyze.prepare(case, con)
        t = time.monotonic()
        found = analyze.unmatched_copies(con, case, dedup)
        took = time.monotonic() - t
    finally:
        con.close()
    assert took < 10, took
    if kind == "one address":
        assert found == []
    else:
        assert [(u["kind"], u["upper_bound"]) for u in found] == [("near miss", 2 * n)]


@pytest.mark.parametrize("layout", ["minutes truncated", "minutes rounded", "no message_id, seconds rounded"])
def test_copies_timed_to_the_minute_or_rounded_without_message_id_are_matched(tmp_path, layout):
    """An export re-saved with a minutes-only format (truncated or rounded), or without a message_id column and with
    seconds rounded, next to one with milliseconds: every copy is paired with the copy it was written from."""
    evs = events(60)

    def minutes(t):
        v = round(t / 60) * 60 if layout == "minutes rounded" else int(t // 60) * 60
        return datetime.fromtimestamp(v, tz=timezone.utc).strftime("%Y-%m-%d %H:%M")
    x = write(tmp_path / "src" / "x.csv", evs, CONSOLE, iso_ms)
    if layout.startswith("minutes"):
        y = write(tmp_path / "src" / "y.csv", evs, CONSOLE, minutes)
    else:
        y = write(tmp_path / "src" / "y.csv", evs, NO_MID, _secs("rounded"))
    data = _two(tmp_path, "case", x, y)
    cf = data["cross_file"]
    assert data["summary"]["totals"]["records"] == len(evs)
    assert cf["exact_duplicates_removed"][0]["records"] == len(evs)
    assert cf["possible_double_count"] == 0
    y_id = next(e["evidence_id"] for e in data["evidence"] if e["path"].endswith("y.csv"))
    exp = next(e for e in cf["dedup"]["exports"] if e["evidence_id"] == y_id)
    assert exp["coarse_times"].startswith({"minutes truncated": "truncated to the minute",
                                           "minutes rounded": "rounded to the nearest minute"}.get(
                                               layout, "rounded to the nearest second"))
