"""The cap check of a message trace export (design sections 4.2 and 5.3), a pure function over the counts a parser
read, with the caps from ``knowledge/m365/collectors.json`` (never written here).

**An EAC Enhanced summary report** (``trace.eac_enhanced_csv``; ``decide``): "The report returns up to 100,000
results", and "The maximum size for a downloadable CSV file is 800 MB" (the EAC page; ``eac.enhanced-summary-cap``,
``eac.csv-size``). A cap applies to one report as the EAC produced it:

- ``capped`` when a part (a report; a repeated header starts another) holds exactly 100,000 rows, or when the file
  holds at least 800,000,000 bytes of text (the smaller reading of 800 MB), even when the true total may equal the cap;
- ``not_capped`` for one report, not declared part of a larger export (``--part-of``), below both;
- ``not_evaluable`` otherwise, with the qualifier ``cap_not_evaluable``: several reports in one file and none at a
  cap, a file declared part of a larger export, and a part of more rows than one report returns (it is not one report
  as the EAC produced it), and a file read as the report only by ``--shape`` (its header lacks the columns that
  recognize the report, so another path's cap may apply).

**Rounds of Get-MessageTraceV2** (``decide_rounds``; no parser uses it yet: ``trace.v2_csv`` has no parser, since
no checked page gives its columns). A round is one query: "You can only return 10 days worth of data per query", "By
default, this cmdlet returns up to 1000 results, with a maximum of 5000 results", and "Pagination isn't supported in
this cmdlet": the next round is the same query with ``EndDate`` set to the ``Received`` time of the last record of
the round before (with ``StartingRecipientAddress`` its recipient), the results being "ordered by Received in
descending order first" (the cmdlet page and the EAC page's questions; ``trace-v2.window``, ``trace-v2.result-cap``,
``trace-v2.default-result-size``, ``trace-v2.no-paging``). So, over the rounds recorded for a window:

- ``not_evaluable`` when a round spans more than 10 days (no one query returns it, so it is not a round as the
  cmdlet returned it), when a round's rows exceed its result size, or when the rounds do not reach from the
  window's end back to its start;
- ``capped`` when the last round (the one no later round continues) holds as many rows as its result size: the
  stated ``-ResultSize``, or, where none is recorded, 1,000 (the default) or 5,000 (the maximum);
- ``not_evaluable`` too when the last round's ``-ResultSize`` is not recorded and it holds fewer rows than the
  default: the size asked for may have been its row count (as ``valkyrie_ir.m365.ual.caps`` reads a
  ``Search-UnifiedAuditLog`` file without its ``-ResultSize``);
- ``not_capped`` when the rounds reach across the window and the last round holds fewer rows than its stated
  ``-ResultSize``.

A full round that a later round continues (its ``EndDate`` is the full round's last ``Received``) is not a cap: the
next round fetched what it held back. Pure Python.
"""

from dataclasses import dataclass
from datetime import datetime, timedelta

ENHANCED_CAPS = ("eac.enhanced-summary-cap",)
SIZE_CAP = "eac.csv-size"
ROUND_CAPS = ("trace-v2.result-cap", "trace-v2.default-result-size")
ROUND_WINDOW = "trace-v2.window"
BYTES_PER_MB = 1000 * 1000   # the smaller reading of "MB": a file at either reading of 800 MB counts as at the cap


def _caps(ids) -> list[tuple[str, int]]:
    from valkyrie_ir.m365.ual import caps
    return caps.caps(ids)


def decide(parts: list[int], decoded_bytes: int, *, part_of: str | None = None, signature: bool = True) -> dict:
    """The cap check of an Enhanced summary report file (module docstring): {"cap", "cap_state", "cap_basis",
    "qualifiers", "parts"}. ``parts`` holds the rows of each report in the file, ``decoded_bytes`` the bytes of its
    text as decoded (a .gz file's content, not its compressed size)."""
    ((cid, cap_rows),) = _caps(ENHANCED_CAPS)
    ((sid, size_mb),) = _caps((SIZE_CAP,))
    size = size_mb * BYTES_PER_MB
    cap = {"path": "EAC message trace Enhanced summary report", "results": [cap_rows], "megabytes": [size_mb],
           "sources": [cid, sid]}
    capped, undecided = [], []
    several = len(parts) > 1
    for n, rows in enumerate(parts, 1):
        where = f"part {n}: " if several else ""
        if rows == cap_rows:
            capped.append(f"{where}{rows:,} rows, the most an Enhanced summary report returns ({cid})")
        elif rows > cap_rows:
            undecided.append(f"{where}{rows:,} rows, more than one Enhanced summary report returns ({cap_rows:,}): "
                             f"the part is not one report as the EAC produced it")
    if decoded_bytes >= size:
        capped.append(f"{decoded_bytes:,} bytes, at least the size the EAC page names as the most a downloadable "
                      f"CSV file holds ({size_mb:,} MB, {sid})")
    if not capped:
        if several:
            undecided.append(f"the file holds {len(parts):,} reports (a repeated header) and none shows a cap; the "
                             f"cap applies to each report as the EAC produced it")
        if part_of is not None:
            undecided.append("the file is declared as part of a larger export (--part-of); the cap applies to the "
                             "whole export")
        if not signature:
            undecided.append("the header lacks origin_timestamp or Recipient_status, so the file is read as an "
                             "Enhanced summary report only because --shape says so; that it is one, whose cap is "
                             "100,000 rows, is not shown")
    if capped:
        state, basis = "capped", capped
    elif undecided:
        state, basis = "not_evaluable", undecided
    else:
        state, basis = "not_capped", [f"{parts[0] if parts else 0:,} rows and {decoded_bytes:,} bytes, below the "
                                      f"result cap and the file size cap of the report ({cid}, {sid})"]
    return {"cap": cap, "cap_state": state, "cap_basis": basis,
            "qualifiers": ["cap_not_evaluable"] if state == "not_evaluable" else [], "parts": list(parts)}


@dataclass(frozen=True)
class Round:
    """One Get-MessageTraceV2 query as recorded: its StartDate and EndDate (UTC), its rows, the -ResultSize stated
    (None when not recorded) and the Received time of its last row (None when it has none)."""
    start: datetime
    end: datetime
    rows: int
    result_size: int | None = None
    last_received: datetime | None = None


def decide_rounds(rounds: list[Round], window_start: datetime, window_end: datetime) -> dict:
    """The cap check of the rounds that cover one window (module docstring)."""
    limits = dict(_caps(ROUND_CAPS))
    ((wid, days),) = _caps((ROUND_WINDOW,))
    top, default = limits["trace-v2.result-cap"], limits["trace-v2.default-result-size"]
    cap = {"path": "Get-MessageTraceV2 rounds", "results": [default, top], "days": [days],
           "sources": list(ROUND_CAPS) + [wid, "trace-v2.no-paging"]}
    capped, undecided = [], []
    if not rounds:
        undecided.append("no round is recorded for the window")
    for k, r in enumerate(rounds, 1):
        if r.end - r.start > timedelta(days=days):
            undecided.append(f"round {k} spans more than {days} days, more than one query returns ({wid})")
        if r.rows > (r.result_size or top):
            undecided.append(f"round {k} holds {r.rows:,} rows, more than its result size")
    # the chain: each later round continues the one before it from that round's last Received time
    by_end = sorted(rounds, key=lambda r: r.end, reverse=True)
    reach = window_end
    last = None
    def full(r):
        return r.rows == r.result_size if r.result_size is not None else r.rows in (default, top)
    for r in by_end:
        if r.end < reach:
            break
        last = r
        if full(r):   # it held rows back: the next round starts from its last Received time
            if r.last_received is None:
                break
            reach = r.last_received
            continue
        reach = min(reach, r.start)
        break
    if last is not None and full(last):
        capped.append(f"the last round holds {last.rows:,} rows, its result size "
                      f"({'the stated -ResultSize' if last.result_size is not None else 'the default or the maximum'}"
                      f"), and no later round continues it ({', '.join(ROUND_CAPS)})")
    else:
        if reach > window_start:
            undecided.append("the rounds do not reach from the window's end back to its start")
        if last is not None and last.result_size is None:
            undecided.append(f"the last round holds {last.rows:,} rows and its -ResultSize is not recorded, so it may "
                             f"have been that count: whether the round held rows back cannot be told")
    if capped:
        state, basis = "capped", capped
    elif undecided:
        state, basis = "not_evaluable", undecided
    else:
        state, basis = "not_capped", ["the rounds reach across the window, and the last holds fewer rows than its "
                                      "stated -ResultSize"]
    return {"cap": cap, "cap_state": state, "cap_basis": basis,
            "qualifiers": ["cap_not_evaluable"] if state == "not_evaluable" else [], "rounds": len(rounds)}
