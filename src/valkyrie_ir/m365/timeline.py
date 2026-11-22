"""``m365 timeline`` (design sections 7 and 8): the records of the case's Microsoft 365 families in time order, each
with its time-model fields, operation, roles and the join basis of each identity; the coverage of each family over the span
asked, read from the cells of ``coverage.compute`` over the case's incident window; and, with ``--format jsonl``, an
export Timesketch can import [E4].

**Rows** (``rows``): one per record of ``m365_ual_unique`` (one row per UAL record, the earliest copy, with its
``copies``), ``m365_signin``, ``m365_dir_audit`` and ``m365_trace``, read with the columns of ``FAMILIES`` only. Each
row carries the time-model fields of its record (``ts_utc``, ``ts_raw``, ``ts_role``, ``ts_basis``, ``ts_precision``,
``ts_assumed_tz``; valkyrie_ir.timemodel), the evidence id and record id, and the identities of the record from
``m365_identity_obs``: per value its role, key type, field, the cluster it belongs to (valkyrie_ir.identity.resolve)
and the join basis (``same_record`` when the value shares its subject with another key of the record, else
``same_value``). A cluster's heuristic links (case-folded UPNs, the ``#EXT#`` guest form, display names) are listed
apart and never merged. Rows are sorted by time, family and record id; a row without ``ts_utc`` cannot be placed in
any span and is counted (``without_time``), never dropped silently. ``--from`` and ``--to`` (default: the incident
window, else the rows' own span), ``--family`` and ``--identity`` filter before ``--limit`` caps what is shown, and
the total before the cap is printed.

**Coverage** (``family_coverage``): per family asked, the tenant cells of every scope of the family (every path and
record class) on each UTC day of the span; a day outside the incident window is ``not_assessed``. A family is
``covered`` only when every such cell is ``covered`` without qualifiers. Its answer is valkyrie_ir.coverage
.query_answer over the first code in the design's order among its cells (``covered`` with the union of qualifiers when
every cell is covered): nothing found over a day that is not ``covered`` reads "not evaluable", never "none". Without
an incident window every family is ``not_evaluable`` (no cell is computed) and the reason is printed.

**The export** (``export_rows``, pseudonymized as design section 8 says for result files): user principal names,
addresses and display names, and user object IDs, PUIDs, SIDs and mailbox GUIDs, become ``user-`` pseudonyms; device
IDs and device names ``device-`` pseudonyms; IP addresses ``ip-`` pseudonyms with the IP class (valkyrie_ir.ipclass)
and, where the case's IP intelligence matches, the ASN and country kept; the UAL and message trace
``internet_message_id`` (which has the form of an address) a ``msg-`` pseudonym (Q64), made from the value as written
(valkyrie_ir.pseudonyms.normalized_message_id), so the UAL and message trace rows of one message carry one pseudonym;
session, token, correlation and application IDs are kept as they are (the joins need them). Columns are exported by
the allow-list of ``FAMILIES``: the record's ``raw`` and ``audit_data`` and the UAL ``object_id`` and ``user_id_raw``
are not exported, the full values staying in the store. Each line has the Timesketch fields
``message``, ``datetime`` (ISO 8601) and ``timestamp_desc`` [E4]; a string longer than 32,766 bytes in UTF-8 is cut
there, the field ``<name>_cut`` set and the name listed in ``cut_fields`` [E4]. Every line passes the identity gate
in mask mode (valkyrie_ir.m365.identity_gate) before anything is written. With ``--include-personal-data`` the export
holds the identities, IP addresses, device names and message IDs in clear and goes to the restricted folder
``analysis/valkyrie/restricted/timeline-<time>/`` (mode 0700, files 0600, with a README.txt), never to ``results/``.

**Labels.** A row's IP address is shown with the AS number, organization and country of the case's IP intelligence
(``--source ip-intel``, "stated by analyst, not reproduced") where a network matches, and an application ID with the
name knowledge/m365/first_party_apps.json gives it (``app_label``); the export keeps the ASN and country and the
label. An empty value (a ``deviceId`` of ``""``) gets no pseudonym and is not exported.

Every text that comes from the case is escaped in printed lines (valkyrie_ir.m365.pack.safe) and written as JSON
strings in files. The terminal output holds identities in clear, as ``show`` does (design section 8). No network.
"""

import json
from datetime import date, datetime, timedelta, timezone

from valkyrie_ir import coverage

FAMILY_NAMES = ("ual", "signin", "dir_audit", "trace")
CUT_BYTES = 32766   # [E4]: OpenSearch ignores keyword sub-fields over 32,766 bytes
RESULT_PREFIX = "timeline"
SCHEMA_VERSION = 1
TS = ("ts_utc", "ts_raw", "ts_role", "ts_basis", "ts_precision", "ts_assumed_tz")
# Per column of a family: how the export writes it. clear: as stored; ip: an ip- pseudonym with class, ASN and
# country; device_id: a device- pseudonym; msg: a msg- pseudonym (Q64); none: not exported (restricted export only: in
# clear).
FAMILIES = {
    "ual": {"table": "m365_ual_unique", "time_field": "CreationTime",
            "operation": "operation",
            "columns": {"record_type": "clear", "operation": "clear", "workload": "clear", "result_status": "clear",
                        "client_ip": "ip", "session_id": "clear", "session_basis": "clear", "app_id": "clear",
                        "user_agent": "clear", "copies": "clear", "unique_token_id": "clear",
                        "internet_message_id": "msg"},
            # AppAccessContext.UniqueTokenId (the Management Activity API schema page's common schema [B16]) is no
            # column of m365_ual: read from AuditData
            "expressions": {"unique_token_id": "(CASE WHEN json_valid(CAST(audit_data AS VARCHAR)) THEN "
                                               "json_extract_string(CAST(audit_data AS VARCHAR), "
                                               "'$.AppAccessContext.UniqueTokenId') END)"}},
    "signin": {"table": "m365_signin", "time_field": "createdDateTime", "operation": "signin_kind",
               "columns": {"signin_id": "clear", "signin_kind": "clear", "status_code": "clear", "ca_status": "clear",
                           "is_interactive": "clear", "ip": "ip", "session_id": "clear", "unique_token_id": "clear",
                           "correlation_id": "clear", "app_id": "clear", "resource_id": "clear",
                           "incoming_token_type": "clear", "authentication_protocol": "clear",
                           "device_id": "device_id", "user_agent": "clear"}},
    "dir_audit": {"table": "m365_dir_audit", "time_field": "activityDateTime", "operation": "activity",
                  "columns": {"audit_id": "clear", "category": "clear", "activity": "clear",
                              "operation_type": "clear", "result": "clear", "result_reason": "clear",
                              "logged_by_service": "clear", "correlation_id": "clear", "user_agent": "clear"}},
    "trace": {"table": "m365_trace", "time_field": "origin_timestamp", "operation": "status",
              "columns": {"message_trace_id": "clear", "status": "clear", "direction": "clear",
                          "from_ip": "ip", "to_ip": "ip", "connector_id": "clear", "total_bytes": "clear",
                          "recipient_count": "clear", "internet_message_id": "msg"}},
}
# Key types of m365_identity_obs and the pseudonym class each takes in the export; None: kept as it is (app IDs).
KEY_CLASS = {"upn": "user", "smtp_address": "user", "display_name": "user", "object_id": "user", "puid": "user",
             "sid": "user", "mailbox_guid": "user", "app_id": None, "sp_object_id": None}
NOT_ASSESSED = "not_assessed"
_APPS: dict = {}


def app_label(app_id) -> str | None:
    """The name knowledge/m365/first_party_apps.json gives a Microsoft first-party application ID (the first of its
    names, with the page it is from), or None for an ID the file does not list (design section 6.9)."""
    if not _APPS:
        from valkyrie_ir.knowledge import dated
        for e in dated.m365("first_party_apps").entries:
            n = e["names"][0]
            _APPS[str(e["app_id"]).lower()] = f"{n['name']} (first_party_apps.json, {n['source']})"
    return _APPS.get(str(app_id).strip().lower()) if app_id else None


class TimelineError(ValueError):
    pass


def _aware(t):
    if t is None:
        return None
    return t.replace(tzinfo=timezone.utc) if t.tzinfo is None else t.astimezone(timezone.utc)


def _existing(con) -> set:
    from valkyrie_ir import store
    return set(store.existing_tables(con)) | ({"m365_ual_unique"} if "m365_ual" in store.existing_tables(con)
                                              else set())


def device_names(con) -> dict:
    """{record_id: device name} of the sign-ins whose ``deviceDetail.displayName`` is text."""
    out = {}
    if "m365_signin" not in _existing(con):
        return out
    for rid, raw in con.execute("SELECT record_id, raw FROM m365_signin WHERE raw IS NOT NULL").fetchall():
        try:
            d = (json.loads(raw) or {}).get("deviceDetail")
        except (ValueError, AttributeError):
            continue
        if isinstance(d, dict) and isinstance(d.get("displayName"), str) and d["displayName"].strip():
            out[rid] = d["displayName"].strip()
    return out


def rows(con, families=FAMILY_NAMES) -> list:
    """Every record of ``families`` as a row (module docstring), sorted; identities added by ``with_identities``."""
    have = _existing(con)
    out = []
    for fam in families:
        spec = FAMILIES[fam]
        if spec["table"] not in have:
            continue
        cols = list(spec["columns"])
        exprs = spec.get("expressions") or {}
        sql = (f"SELECT evidence_id, record_id, {', '.join(TS)}, "
               f"{', '.join(exprs.get(c, c) for c in cols)} FROM {spec['table']}")
        for r in con.execute(sql).fetchall():
            row = {"family": fam, "evidence_id": r[0], "record_id": r[1]}
            row.update(zip(TS, r[2:2 + len(TS)]))
            row["ts_utc"] = _aware(row["ts_utc"])
            row["fields"] = dict(zip(cols, r[2 + len(TS):]))
            row["operation"] = row["fields"].get(spec["operation"])
            out.append(row)
    devices = device_names(con) if "signin" in families else {}
    for row in out:
        if row["family"] == "signin" and row["record_id"] in devices:
            row["device_name"] = devices[row["record_id"]]
    out.sort(key=lambda x: (x["ts_utc"] is None, x["ts_utc"] or datetime.min.replace(tzinfo=timezone.utc),
                            FAMILY_NAMES.index(x["family"]), x["record_id"]))
    return out


def with_identities(con, the_rows, clusters) -> None:
    """Add ``identities`` to each row: the record's observations with role, key type, field, cluster and join basis,
    and ``heuristic`` (the heuristic links of those clusters, never merged)."""
    by_record: dict = {}
    if clusters.evaluable:
        by_obs = clusters._cluster_by_obs()
        linked = {}
        for c in clusters.clusters:
            for rl in c.record_links:
                linked[(rl["record_table"], rl["record_id"], rl["subject"])] = c.cluster_id
        for o in clusters.observations:
            cid = by_obs[id(o)]
            basis = "same_record" if linked.get((o.record_table, o.record_id, o.subject)) == cid else "same_value"
            by_record.setdefault(o.record_id, []).append(
                {"role": o.role, "key_type": o.key_type, "field": o.field, "subject": o.subject, "value": o.key_raw,
                 "cluster": cid, "basis": basis, "labels": list(o.labels)})
    links = {}
    for li in clusters.links if clusters.evaluable else ():
        for cid in li.clusters:
            other = [x for x in li.clusters if x != cid][0]
            links.setdefault(cid, []).append({"cluster": other, "basis": li.basis, "reason": li.reason})
    for row in the_rows:
        ids = by_record.get(row["record_id"], [])
        row["identities"] = ids
        hs = []
        for cid in sorted({i["cluster"] for i in ids}, key=lambda c: int(c.rsplit("-", 1)[1])):
            hs += [dict(h, from_cluster=cid) for h in links.get(cid, [])]
        row["heuristic"] = hs


# ----- selecting an identity ----------------------------------------------------------------------------------------

def identity_clusters(clusters, value: str, key) -> dict:
    """{"clusters": [cluster ids], "heuristic": [cluster ids linked heuristically], "given_as": "pseudonym"|"value"}
    of the identity ``value``, given in clear or as a ``user-`` pseudonym under ``key``. A value that only a heuristic
    link matches (another letter case, the ``#EXT#`` form, a display name of another cluster) selects no cluster: those
    are listed, never merged."""
    from valkyrie_ir import identity, pseudonyms
    if not clusters.evaluable:
        raise TimelineError(f"--identity: {clusters.reason}")
    v = value.strip()
    picked = set()
    as_token = bool(pseudonyms.TOKEN.fullmatch(v))
    if as_token:
        if key is None:
            raise TimelineError("--identity is given as a pseudonym, but the case has no pseudonym key yet (m365 "
                                "coverage, m365 report or an export makes it); give the value in clear")
        for c in clusters.clusters:
            for m in c.members:
                cls = KEY_CLASS.get(m.key_type)
                if cls and any(pseudonyms.token(key, cls, o.key_raw) == v for o in m.observations):
                    picked.add(c.cluster_id)
    else:
        for kt in identity.KEY_TYPES:
            c = clusters.cluster_of(kt, v)
            if c is not None:
                picked.add(c.cluster_id)
    folded = " ".join(v.split()).casefold()
    near = set()
    for li in clusters.links:
        if set(li.clusters) & picked:
            near |= set(li.clusters) - picked
    if not as_token:
        for c in clusters.clusters:
            if c.cluster_id not in picked and any(o.key_norm == folded for m in c.members for o in m.observations):
                near.add(c.cluster_id)
    order = lambda c: int(c.rsplit("-", 1)[1])   # noqa: E731
    return {"clusters": sorted(picked, key=order), "heuristic": sorted(near, key=order),
            "given_as": "pseudonym" if as_token else "value"}


# ----- spans and coverage -------------------------------------------------------------------------------------------

def _days(start: datetime, end: datetime) -> list:
    d, out = start.date(), []
    while coverage.day_start(d) < end:
        out.append(d.isoformat())
        d += timedelta(days=1)
    return out


def span_of(args_from, args_to, window, the_rows) -> tuple:
    """(start, end, basis) of the span asked: ``--from``/``--to`` where given, else the incident window's end, else
    the rows' own first and last time."""
    times = [r["ts_utc"] for r in the_rows if r["ts_utc"] is not None]
    start = coverage.utc(args_from) if args_from else (window.start if window else (min(times) if times else None))
    end = coverage.utc(args_to) if args_to else (window.end if window else
                                                  (max(times) + timedelta(microseconds=1) if times else None))
    basis = {"from": "--from" if args_from else "incident_window" if window else "rows",
             "to": "--to" if args_to else "incident_window" if window else "rows"}
    if start is not None and end is not None and not start < end:
        raise TimelineError(f"the span is empty or reversed: from {coverage.iso(start)} to {coverage.iso(end)}")
    return start, end, basis


def family_coverage(cov, window_reason, families, start, end, counts: dict) -> dict:
    """{family: {...}} (module docstring). ``cov`` is the coverage.Coverage of the incident window, or None with
    ``window_reason``."""
    days = _days(start, end) if start is not None and end is not None else []
    out = {}
    for fam in families:
        n = counts.get(fam, 0)
        if cov is None:
            out[fam] = {"status": "not_evaluable", "reason": window_reason, "rows": n, "scopes": [],
                        "answer": {"answer": "not_evaluable", "count": n,
                                   "text": (f"{n} found; " if n else "") + f"not evaluable: {window_reason}"}}
            continue
        cells = [c for c in cov.cells if c["family"] == fam and c["principal_set"]["kind"] == "tenant"]
        scopes: dict = {}
        for c in cells:
            scopes.setdefault((c["path"], c["record_class"]), {})[c["day"]] = c
        rs, worst, quals = [], [], set()
        for (path, cls), by_day in sorted(scopes.items()):
            runs = []
            for d in days:
                c = by_day.get(d) or {"code": NOT_ASSESSED, "cause": None, "qualifiers": [], "basis": []}
                key = (c["code"], c.get("cause"), tuple(c["qualifiers"]))
                if runs and runs[-1]["key"] == key:
                    runs[-1]["to_day"], runs[-1]["days"] = d, runs[-1]["days"] + 1
                else:
                    runs.append({"key": key, "from_day": d, "to_day": d, "days": 1, "code": c["code"],
                                 "cause": c.get("cause"), "qualifiers": list(c["qualifiers"]),
                                 "basis": list(c.get("basis") or ())})
                worst.append(c["code"])
                quals |= set(c["qualifiers"])
            for r in runs:
                r.pop("key")
                r["text"] = ("not assessed: outside the incident window; not evaluable for these days"
                             if r["code"] == NOT_ASSESSED else coverage.describe(r) +
                             ("" if r["code"] == "covered" else "; not evaluable for these days"))
            rs.append({"path": path, "record_class": cls, "runs": runs})
        if not days or not rs:
            status, cell = "not_evaluable", None
        elif all(w == "covered" for w in worst):
            status = "covered_with_limits" if quals else "covered"
            cell = {"code": "covered", "qualifiers": sorted(quals, key=coverage.QUALIFIERS.index)}
        else:
            status = "not_covered"
            codes = [w for w in worst if w != "covered"]
            first = min(codes, key=lambda w: coverage.CODES.index(w) if w in coverage.CODES else -1)
            cell = {"code": first, "qualifiers": []}
        if cell is None:
            reason = "no day in the span" if not days else "no cell of this family"
            ans = {"answer": "not_evaluable", "count": n, "text": (f"{n} found; " if n else "") +
                   f"not evaluable: {reason}"}
        elif cell["code"] == NOT_ASSESSED:
            ans = {"answer": NOT_ASSESSED, "count": n, "code": NOT_ASSESSED,
                   "text": (f"{n} found; " if n else "") + "not evaluable: part of the span is outside the incident "
                                                           "window"}
        else:
            ans = coverage.query_answer(cell, n)
        out[fam] = {"status": status, "rows": n, "scopes": rs, "answer": ans}
    return out


def status_of(fc: dict) -> str:
    """``covered`` when every family asked is covered without qualifiers; else ``not_covered``."""
    return "covered" if fc and all(v["status"] == "covered" for v in fc.values()) else "not_covered"


# ----- the export ---------------------------------------------------------------------------------------------------

class Pseudonymizer:
    """The pseudonyms of one export under the case's key; the same value always gets the same pseudonym, and two
    values that would share one refuse the export (pseudonyms.PseudonymError)."""

    def __init__(self, key: bytes, nets):
        self.key, self.nets, self.seen = key, nets, {}

    def token(self, cls: str, value: str) -> str:
        from valkyrie_ir import pseudonyms
        t = pseudonyms.token(self.key, cls, value)
        n = pseudonyms.normalized_for(cls, value)
        if self.seen.setdefault(t, n) != n:
            raise pseudonyms.PseudonymError(f"two {cls} values would be written with the pseudonym {t} (a collision "
                                            f"of its 12 hex characters); nothing was written")
        return t

    def ip(self, value) -> dict:
        return ip_facts(value, self.nets, self.token("ip", str(value)))


def ip_facts(value, nets, shown) -> dict:
    """{"value": shown, "class", "asn", "country"} of an IP address (class from valkyrie_ir.ipclass; ASN and country
    from the case's IP intelligence, None where nothing matches)."""
    from valkyrie_ir import ipclass
    try:
        cls = ipclass.classify(str(value))
    except ValueError:
        cls = "not_an_ip_address"
    hit = []
    if cls != "not_an_ip_address" and nets is not None and nets.present:
        try:
            hit = nets.match(str(value))
        except ValueError:
            hit = []
    return {"value": shown, "class": cls, "asn": hit[0]["asn"] if hit else None,
            "country": hit[0]["country"] if hit else None}


def _cut(doc: dict) -> dict:
    cut = []
    for k in list(doc):
        v = doc[k]
        if isinstance(v, str) and len(v.encode("utf-8")) > CUT_BYTES:
            doc[k] = v.encode("utf-8")[:CUT_BYTES].decode("utf-8", "ignore")
            doc[f"{k}_cut"] = True
            cut.append(k)
    if cut:
        doc["cut_fields"] = cut
    return doc


def export_row(row: dict, p: Pseudonymizer | None, nets) -> dict:
    """One JSONL line of ``row`` (module docstring); ``p`` None writes identities in clear (restricted export)."""
    spec = FAMILIES[row["family"]]
    ts = row["ts_utc"]
    doc = {"datetime": coverage.iso(ts), "timestamp_desc": f"{row['ts_role']} ({spec['time_field']})",
           "family": row["family"], "evidence_id": row["evidence_id"], "record_id": row["record_id"],
           "ts_raw": row["ts_raw"], "ts_role": row["ts_role"], "ts_basis": row["ts_basis"],
           "ts_precision": row["ts_precision"], "ts_assumed_tz": row["ts_assumed_tz"]}
    for col, how in spec["columns"].items():
        v = row["fields"].get(col)
        if v is None or (isinstance(v, str) and not v.strip()):   # an empty value gets no pseudonym
            continue
        if how == "none" and p is not None:
            continue
        if how == "ip":
            f = p.ip(v) if p is not None else ip_facts(v, nets, str(v))
            doc[col] = f["value"]
            doc[f"{col}_class"], doc[f"{col}_asn"], doc[f"{col}_country"] = f["class"], f["asn"], f["country"]
        elif how == "device_id" and p is not None:
            doc[col] = p.token("device", str(v))
        elif how == "msg" and p is not None:
            doc[col] = p.token("msg", str(v))
        else:
            doc[col] = v if isinstance(v, (int, float, bool)) else str(v)
        if col == "app_id" and app_label(v):
            doc["app_id_label"] = app_label(v)
    if row.get("device_name"):
        doc["device_name"] = p.token("device", row["device_name"]) if p is not None else row["device_name"]
    ids = []
    for i in row.get("identities", []):
        cls = KEY_CLASS.get(i["key_type"])
        shown = p.token(cls, i["value"]) if (p is not None and cls) else i["value"]
        ids.append({"role": i["role"], "key_type": i["key_type"], "field": i["field"], "value": shown,
                    "cluster": i["cluster"], "basis": i["basis"]})
        if i["key_type"] == "app_id" and app_label(i["value"]):
            ids[-1]["label"] = app_label(i["value"])
    doc["identities"] = ids
    doc["heuristic_links"] = row.get("heuristic", [])
    actor = next((i["value"] for i in ids if i["role"] == "actor"), None)
    ip = next((doc[c] for c, h in spec["columns"].items() if h == "ip" and c in doc), None)
    doc["message"] = (f"{row['family']} {row['operation'] if row['operation'] is not None else '(no operation)'}"
                      + (f" by {actor}" if actor else "") + (f" from {ip}" if ip else ""))
    return _cut(doc)


# ----- the text ----------------------------------------------------------------------------------------------------

def _ip_text(ip, nets) -> str:
    """The address with the AS number, organization and country of the case's IP intelligence where a network
    matches (design section 6.11), labeled as the analyst's statement."""
    from valkyrie_ir.m365.pack import safe
    hit = []
    if nets is not None and nets.present:
        try:
            hit = nets.match(str(ip))
        except ValueError:
            hit = []
    if not hit:
        return f"ip {safe(ip)}"
    h = hit[0]
    return (f"ip {safe(ip)} (AS{h['asn'] if h['asn'] is not None else '?'} {safe(h['as_org'] or '')} "
            f"{safe(h['country'] or '')}, stated by analyst, not reproduced)")


def row_line(row: dict, nets=None) -> str:
    from valkyrie_ir.m365.pack import safe
    spec = FAMILIES[row["family"]]
    when = coverage.iso(row["ts_utc"]) if row["ts_utc"] else "(no time)"
    ip = next((row["fields"].get(c) for c, h in spec["columns"].items() if h == "ip" and row["fields"].get(c)), None)
    parts = [when, f"[{row['ts_role']}, {row['ts_basis']}]", row["family"], row["record_id"][:16],
             safe(row["operation"] if row["operation"] is not None else "(no operation)")]
    if ip:
        parts.append(_ip_text(ip, nets))
    if row.get("device_name"):
        parts.append(f"device {safe(row['device_name'])}")

    def label(i):
        lb = app_label(i["value"]) if i["key_type"] == "app_id" else None
        return f" [{safe(lb)}]" if lb else ""
    ids = "; ".join(f"{i['role']} {i['key_type']} {safe(i['value'])}{label(i)} ({i['cluster']}, {i['basis']})"
                    for i in row.get("identities", []))
    line = "  ".join(parts) + (f"  | {ids}" if ids else "")
    for h in row.get("heuristic", []):
        line += f"  | heuristic link {h['from_cluster']} ~ {h['cluster']} ({h['reason']}, not merged)"
    return line


def coverage_lines(fc: dict) -> list:
    out = []
    for fam, v in fc.items():
        out.append(f"  {fam}: {v['status']}; {v['rows']:,} row(s) in the span: {v['answer']['text']}")
        if v.get("reason"):
            out.append(f"    {v['reason']}")
        for s in v["scopes"]:
            out.append(f"    {s['path']} {s['record_class']} (tenant)")
            for r in s["runs"]:
                when = r["from_day"] if r["days"] == 1 else f"{r['from_day']} to {r['to_day']} ({r['days']} days)"
                out.append(f"      {when}: {r['text']}")
    return out


def date_of(s: str) -> date:
    return date.fromisoformat(s)


# ----- the whole ---------------------------------------------------------------------------------------------------

def build(case, con, *, families, start_arg, end_arg, identity_value, key, now) -> dict:
    """Everything ``m365 timeline`` prints or writes, before ``--limit`` (module docstring)."""
    from valkyrie_ir import identity, ipintel
    try:
        window, reason = coverage.case_window(case.data), None
    except coverage.WindowNotEvaluable as e:
        window, reason = None, f"the case has no incident window ({e})"
    clusters = identity.resolve(con) if con is not None else identity.Clusters(evaluable=False,
                                                                               reason=identity.NOT_EVALUABLE)
    the_rows = rows(con, families) if con is not None else []
    with_identities(con, the_rows, clusters)
    picked = None
    if identity_value is not None:
        picked = identity_clusters(clusters, identity_value, key)
        want = set(picked["clusters"])
        the_rows = [r for r in the_rows if any(i["cluster"] in want for i in r["identities"])]
    start, end, span_basis = span_of(start_arg, end_arg, window, the_rows)
    without_time = {}
    for r in the_rows:
        if r["ts_utc"] is None:
            without_time[r["family"]] = without_time.get(r["family"], 0) + 1
    in_span = [r for r in the_rows if r["ts_utc"] is not None and start is not None and start <= r["ts_utc"] < end]
    counts: dict = {}
    for r in in_span:
        counts[r["family"]] = counts.get(r["family"], 0) + 1
    cov = coverage.compute(case, con, window, now) if window is not None else None
    fc = family_coverage(cov, reason, families, start, end, counts)
    nets = ipintel.networks(con) if con is not None else ipintel.Networks([])
    return {"window": window, "window_reason": reason, "start": start, "end": end, "span_basis": span_basis,
            "rows": in_span, "without_time": without_time, "counts": counts, "coverage": fc,
            "status": status_of(fc), "clusters": clusters, "picked": picked, "nets": nets, "cov": cov}


def manifest(got: dict, *, families, limit, exported: int, cut: int, file_name: str, sha256: str, identity_shown,
             stamp: str, now, restricted: bool) -> dict:
    """The manifest ``timeline-<time>.json`` beside the JSONL file: filters, counts, coverage and the banner."""
    w = got["window"]
    return {"kind": "m365-timeline", "schema_version": SCHEMA_VERSION, "banner": coverage.NO_DETECTIONS,
            "generated_utc": stamp, "computed_against_utc": coverage.iso(now),
            "restricted": restricted,
            "window": w.as_dict() if w else None, "window_reason": got["window_reason"],
            "span": {"from_utc": coverage.iso(got["start"]) if got["start"] else None,
                     "to_utc": coverage.iso(got["end"]) if got["end"] else None, "basis": got["span_basis"]},
            "filters": {"families": list(families), "identity": identity_shown,
                        "identity_clusters": len(got["picked"]["clusters"]) if got["picked"] else None,
                        "identity_heuristic_clusters_not_included": len(got["picked"]["heuristic"])
                        if got["picked"] else None, "limit": limit},
            "counts": {"rows_in_span": len(got["rows"]), "exported": exported, "by_family": got["counts"],
                       "without_time": got["without_time"], "values_cut": cut},
            "coverage": got["coverage"], "status": got["status"],
            "ip_intelligence": got["nets"].status,
            "identity_resolution": got["clusters"].summary(),
            "export": {"file": file_name, "sha256": sha256, "timesketch_fields": ["message", "datetime",
                                                                                 "timestamp_desc"],
                       "not_exported": [] if restricted else
                       ["raw", "audit_data", "object_id", "user_id_raw"],
                       "cut_bytes": CUT_BYTES}}


def unique_suffix(base, stamp: str, names) -> str:
    """'' or ``_02`` and on: the first suffix for which no ``<prefix><stamp><suffix><ext>`` of ``names`` exists."""
    import os
    for n in range(1, 1000):
        sfx = "" if n == 1 else f"_{n:02d}"
        if not any(os.path.lexists(base / f"{p}{stamp}{sfx}{x}") for p, x in names):
            return sfx
    from valkyrie_ir.case import CaseError
    raise CaseError(f"too many outputs named {names[0][0]}{stamp}; wait a second and run again")


def write_files(case, folder, files) -> list:
    """Write ``files`` ([(name, text)]) in ``folder`` through Case.guard_output, never overwriting one (mode 0600); a
    failure removes what was written."""
    import os
    written = []
    try:
        for name, text in files:
            path = case.guard_output(folder / name)
            fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0), 0o600)
            with os.fdopen(fd, "w", encoding="utf-8", newline="") as f:
                written.append(path)
                f.write(text)
    except BaseException:
        for p in written:
            try:
                p.unlink()
            except OSError:
                pass
        raise
    return written


def restricted_folder(case, command: str, stamp: str):
    """A new owner-only folder ``analysis/valkyrie/restricted/<command>-<stamp>/`` (as sendgrid recipients makes)."""
    import os
    import stat
    from valkyrie_ir.sendgrid.enrich import new_dir, real_dir
    base = case.analysis_dir / "restricted"
    old = os.umask(0o077)
    try:
        real_dir(case, base, mode=0o700)
        os.chmod(base, stat.S_IRWXU)
        return new_dir(case, base, f"{command}-", stamp, mode=0o700)
    finally:
        os.umask(old)


RESTRICTED_README = """This folder was written by valkyrie-ir m365 {command} --include-personal-data.

It holds personal data in clear: user principal names, e-mail addresses, display names, object IDs, device IDs and
names, IP addresses and message IDs of the case's Microsoft 365 records. Keep it inside the case and share it only
with people who need it. The audit log records each file with its SHA-256.

{listing}
"""
