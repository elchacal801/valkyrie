"""The cap check of a Unified Audit Log export (design sections 4.2 and 5.3): a pure function over the counts and
signals a parser read, with the caps from ``knowledge/m365/collectors.json`` (never written here).

A cap applies to one export as its path produced it. ``decide`` takes the parts of a file (Part: its rows, and for
a ``Search-UnifiedAuditLog`` export its ``ResultIndex`` and ``ResultCount`` per row) and gives ``cap_state``:

- ``capped`` when any part shows a cap, even when the true total may equal it and whatever else the file shows
  (merging never removes a code): a part whose row count equals a cap of the path; for ``ual.sual_csv`` a
  ``ResultCount`` above the rows the file holds for it, a ``ResultCount`` equal to a cap, and an
  ``AuditSearchRequestMetadata.moreRecordsAvailable`` true;
- ``not_capped`` only when the path is known and a signal decides it for every part: one Purview export (a single
  part, not declared with ``--part-of``) whose rows are below both caps, or ``Search-UnifiedAuditLog`` sessions
  whose ``ResultCount`` equals the rows read in each (assumption: ``ResultCount`` is the session total, as the
  cmdlet page's "hits for all iterations" reads; checked on captures in M6);
- ``not_evaluable`` otherwise, with the qualifier ``cap_not_evaluable``: every Management Activity API content blob
  (``ual.mgmt_api_json``: the listing of available content, which a ``NextPageUri`` header pages, is not in the
  file), several exports in one file, a file declared
  as part of a larger export, a ``Search-UnifiedAuditLog`` file without ``ResultCount`` (the ``-ResultSize`` used is
  not recorded, so any count may be one page), rows whose ``ResultIndex`` or ``ResultCount`` is not a number, and
  rows whose order does not show the sessions (a re-export that sorted them).

The records of a Graph ``auditLogQuery`` (``ual.auditlogquery_json``) are checked by ``decide_query``: they are a
paged Graph list (valkyrie_ir.m365.graph.decide) of one query, whose record-count limit the saved query object
(``--query-object``) reports:

- ``capped`` when the last response body holds ``@odata.nextLink`` (``graph.next-link``), when the query object's
  ``isRecordCountLimitExceeded`` is true ("A value of true is authoritative", the auditLogQuery page; the
  throttling page: a query over its limit "completes successfully with information indicating that the limit was
  exceeded", so a ``succeeded`` status does not clear it; ``auditlogquery.limit-indicator``), or when the file holds
  at least 1,000,000 records (``auditlogquery.records-per-query``) or at least the query object's ``recordCountLimit``;
- ``not_capped`` only when the query object, matched to the records by its id (the records' ``@odata.context`` or
  the request line), has status ``succeeded`` and ``isRecordCountLimitExceeded`` false ("Use
  isRecordCountLimitExceeded to determine whether the limit was exceeded", the auditLogQuery page;
  ``auditlogquery.limit-flag``), the records are below 1,000,000 and below ``recordCountLimit``, and the
  paging check gives ``not_capped`` (one body, the first page of its list, without ``@odata.nextLink``);
- ``not_evaluable`` otherwise: no query object, a query object without ``isRecordCountLimitExceeded`` (absence is not
  read as false), a status other than ``succeeded``, a query object the records file does not name, or a paging
  check that is ``not_evaluable``.

The result names the cap of the path, the state, its basis (each signal that decided it, with the collectors.json
entry it rests on) and the qualifiers. Pure Python.
"""

from dataclasses import dataclass, field

PURVIEW_CAPS = ("purview-portal.export-cap-standard", "purview-portal.export-cap-premium")
SUAL_CAPS = ("sual.result-size", "sual.mixed-session-commands", "sual.return-large-set")
SUAL_SIGNALS = ("sual.result-count", "sual.more-records-available")
MGMT_SIGNALS = ("mgmt-api.next-page-uri",)
QUERY_CAPS = ("auditlogquery.records-per-query",)
QUERY_SIGNALS = ("auditlogquery.limit-indicator", "auditlogquery.limit-flag", "auditlogquery.record-count-limit",
                 "graph.next-link", "graph.final-page")
STATES = ("capped", "not_capped", "not_evaluable")


def caps(entry_ids) -> list[tuple[str, int]]:
    """(collectors.json entry, value) of each cap, read from the knowledge file."""
    from valkyrie_ir.knowledge import dated
    kf = dated.m365("collectors")
    return [(i, int(kf.entry(i)["value"])) for i in entry_ids]


@dataclass
class Part:
    """One export as the file shows it: the rows a repeated header separates (rows), and for a
    Search-UnifiedAuditLog file the ResultIndex and ResultCount of each row as read (None where a cell is not a
    whole number), in file order, and whether any row's moreRecordsAvailable was true."""
    rows: int = 0
    result_index: list = field(default_factory=list)
    result_count: list = field(default_factory=list)
    more_records: int = 0
    metadata_unread: int = 0      # rows whose AuditSearchRequestMetadata cell could not be read
    has_result_columns: bool = False


def _sessions(p: Part):
    """The sessions of a part in file order (each a list of (ResultIndex, ResultCount)), when the order shows them:
    a run whose ResultIndex counts 1, 2, 3 ... with one ResultCount. None when it does not."""
    out, cur = [], []
    for i, c in zip(p.result_index, p.result_count):
        if i is None or c is None:
            return None
        if cur and (i != cur[-1][0] + 1 or c != cur[-1][1]):
            out.append(cur)
            cur = []
        if not cur and i != 1:
            return None
        cur.append((i, c))
    if cur:
        out.append(cur)
    return out


def decide(shape: str, parts: list, *, part_of: str | None = None) -> dict:
    """The cap check of one file (module docstring): {"cap", "cap_state", "cap_basis", "qualifiers", "parts"}."""
    capped, undecided, decided = [], [], []
    several = len(parts) > 1
    if shape == "ual.purview_csv":
        limits = caps(PURVIEW_CAPS)
        cap = {"path": "Purview portal CSV export", "records": [v for _, v in limits],
               "sources": [i for i, _ in limits]}
        largest = max(v for _, v in limits)
        for n, p in enumerate(parts, 1):
            for i, v in limits:
                if p.rows == v:
                    capped.append(f"part {n}: {p.rows:,} rows, the export cap of the path ({i})")
            if p.rows > largest:
                undecided.append(f"part {n}: {p.rows:,} rows, more rows than one export can hold (at most "
                                 f"{largest:,}): the part is not one export as the portal produced it")
        if not capped and not undecided:
            if several:
                undecided.append(f"the file holds {len(parts):,} exports (a repeated header) and none shows a cap; "
                                 "the cap applies to each export as the portal produced it")
            elif part_of is not None:
                undecided.append("the file is declared as part of a larger export (--part-of); the cap applies to "
                                 "the whole export")
            else:
                decided.append(f"{parts[0].rows if parts else 0:,} rows, below both export caps of the path "
                               f"({', '.join(i for i, _ in limits)})")
        qualifiers = ["vendor_incomplete"] if capped else []
    elif shape == "ual.sual_csv":
        limits = caps(SUAL_CAPS)
        cap = {"path": "Search-UnifiedAuditLog", "results": [v for _, v in limits],
               "sources": [i for i, _ in limits] + list(SUAL_SIGNALS)}
        qualifiers = []
        for n, p in enumerate(parts, 1):
            where = f"part {n}: " if several else ""
            if p.metadata_unread:
                undecided.append(f"{where}{p.metadata_unread:,} row(s) whose AuditSearchRequestMetadata cannot be "
                                 f"read, so moreRecordsAvailable is not evaluable for them")
            if p.rows == 0:
                undecided.append(f"{where}no record: nothing shows what the session returned")
            if p.more_records:
                capped.append(f"{where}{p.more_records:,} row(s) with AuditSearchRequestMetadata.moreRecordsAvailable "
                              f"true (sual.more-records-available)")
            if not p.has_result_columns:
                for i, v in limits:
                    if p.rows == v:
                        capped.append(f"{where}{p.rows:,} rows, a cap of the path ({i})")
                undecided.append(f"{where}no ResultIndex and ResultCount columns: the -ResultSize used is not "
                                 f"recorded, so the rows may be one page of a session")
                continue
            sessions = _sessions(p)
            if sessions is not None:
                for k, s in enumerate(sessions, 1):
                    rows, total = len(s), s[0][1]
                    label = f"{where}session {k} (rows {rows:,}, ResultCount {total:,})"
                    hit = [i for i, v in limits if rows == v or total == v]
                    if total > rows:
                        capped.append(f"{label}: ResultCount above the rows read (sual.result-count)")
                    elif hit:
                        capped.append(f"{label}: a count at a cap of the path ({', '.join(hit)})")
                    elif total < rows:
                        undecided.append(f"{label}: more rows than ResultCount")
                    else:
                        decided.append(f"{label}: ResultCount equals the rows read (sual.result-count; assumption: "
                                       f"ResultCount is the session total)")
                continue
            # The order does not show the sessions: each ResultCount value is checked over every row that gives it.
            seen: dict = {}
            unplaced = 0
            for i, c in zip(p.result_index, p.result_count):
                if i is None or c is None:
                    unplaced += 1
                else:
                    seen.setdefault(c, set()).add(i)
            for total in sorted(seen):
                missing = total - len({i for i in seen[total] if 1 <= i <= total})
                hit = [i for i, v in limits if total == v]
                if missing > 0:
                    capped.append(f"{where}ResultCount {total:,}: {missing:,} of its ResultIndex values 1 to "
                                  f"{total:,} are in no row (ResultCount above the rows read, sual.result-count)")
                elif hit:
                    capped.append(f"{where}ResultCount {total:,}: a count at a cap of the path ({', '.join(hit)})")
            if unplaced:
                undecided.append(f"{where}{unplaced:,} row(s) whose ResultIndex or ResultCount is not a whole number")
            undecided.append(f"{where}the rows are not in session order (ResultIndex does not run 1, 2, 3 ... per "
                             f"session), so the sessions cannot be told apart")
        if part_of is not None and not capped and not decided:
            undecided.append("the file is declared as part of a larger export (--part-of)")
    elif shape == "ual.mgmt_api_json":
        cap = {"path": "Office 365 Management Activity API content", "sources": list(MGMT_SIGNALS)}
        qualifiers = []
        undecided.append("a content blob holds the records of one aggregation; which blobs the content listing of a "
                         "time window named, and whether a listing response carried NextPageUri, is not in the file "
                         "(mgmt-api.next-page-uri)")
    else:
        raise ValueError(f"no cap check for shape {shape!r}")
    if capped:
        state, basis = "capped", capped
    elif undecided:
        state, basis = "not_evaluable", undecided
        qualifiers.append("cap_not_evaluable")
    else:
        state, basis = "not_capped", decided
    return {"cap": cap, "cap_state": state, "cap_basis": basis, "qualifiers": qualifiers,
            "parts": [p.rows for p in parts]}


def decide_query(pages: list, records: int, *, request, part_of: str | None, query: dict | None,
                 query_ids: list) -> dict:
    """The cap check of a file of auditLogQuery records (module docstring): {"cap", "cap_state", "cap_basis",
    "qualifiers", "parts"}. ``query`` is read_query_object's result, ``query_ids`` the ids the records file names (its
    @odata.context values and its request line)."""
    from valkyrie_ir.m365 import graph
    ((lid, limit),) = caps(QUERY_CAPS)
    cap = {"path": "Graph auditLogQuery records", "records": [limit],
           "sources": [lid] + list(QUERY_SIGNALS)}
    paging = graph.decide(pages, request=request, part_of=part_of)
    capped, undecided = [], []
    if paging["cap_state"] == "capped":
        capped += paging["cap_basis"]
    elif paging["cap_state"] == "not_evaluable":
        undecided += paging["cap_basis"]
    if records >= limit:
        capped.append(f"{records:,} records, at least the record-count limit of a query under the baseline allocation "
                      f"({lid})")
    if query is None:
        undecided.append("no query object is recorded (--query-object), so whether the query exceeded its "
                         "record-count limit (isRecordCountLimitExceeded) cannot be read")
    else:
        from valkyrie_ir.intake import shown_name
        flag, status, qlimit = (query.get("is_record_count_limit_exceeded"), query.get("status"),
                                query.get("record_count_limit"))
        shown = shown_name(status) if isinstance(status, str) else None   # text from the evidence, escaped
        if flag is True:
            capped.append(f"the query object's isRecordCountLimitExceeded is true (status {shown or 'not given'}): "
                          f"the query stopped at its record-count limit (auditlogquery.limit-indicator, "
                          f"auditlogquery.limit-flag)")
        if qlimit and records >= qlimit:
            capped.append(f"{records:,} records, at least the query object's recordCountLimit "
                          f"(auditlogquery.record-count-limit)")
        if flag is None:
            undecided.append("the query object has no isRecordCountLimitExceeded, and its absence is not read as "
                             "false")
        if status != "succeeded":
            undecided.append(f"the query object's status is {shown or 'not given'}, not succeeded: the query had "
                             f"not completed when it was saved")
        if not query_ids:
            undecided.append("the records file names no query id (no @odata.context of the records, no --request), "
                             "so the query object is not shown to be the query of these records")
    if capped:
        state, basis = "capped", capped
    elif undecided:
        state, basis = "not_evaluable", undecided
    else:
        state, basis = "not_capped", paging["cap_basis"] + [
            f"the query object (status succeeded) has isRecordCountLimitExceeded false and {records:,} records are "
            f"below the record-count limit (auditlogquery.limit-flag)"]
    return {"cap": cap, "cap_state": state, "cap_basis": basis,
            "qualifiers": ["cap_not_evaluable"] if state == "not_evaluable" else [],
            "parts": paging["parts"]}
