"""``m365 pivot`` (design sections 7 and 8): every record of the case's Microsoft 365 families that holds one value,
with the link basis of each match, grouped by family, and the coverage of each family over the span asked.

**Selectors and link bases** (``SELECTORS``). The value is one of: an identity (``--identity``), a session ID
(``--session``), a token ID (``--token``), an IP address (``--ip``), an application ID (``--app``), a device ID
(``--device``) or a message ID (``--message-id``). A record matches:

- ``--identity``: when one of its identity observations belongs to a cluster that holds the value
  (valkyrie_ir.identity.resolve): the basis is the observation's own, ``same_value`` (the key itself) or
  ``same_record`` (another key of the same subject of the record, which merged into the cluster);
- every other selector: when a column the vendor's schema documents for that value holds it exactly, basis
  ``documented_field`` with the column and its source: the UAL ``AppAccessContext.AADSessionId`` or record type 15
  ``DeviceProperties`` ``SessionId`` (as recorded in ``session_basis``) and the sign-in ``sessionId`` [B16]; the UAL
  ``AppAccessContext.UniqueTokenId`` and the sign-in ``uniqueTokenIdentifier``; the UAL ``ClientIP``, the sign-in
  ``ipAddress`` and the message trace ``from_ip``/``to_ip``; the UAL ``AppAccessContext.ClientAppId`` or
  ``ApplicationId`` and the sign-in ``appId``; the sign-in ``deviceDetail.deviceId``; the UAL and message trace
  ``InternetMessageId``. A session or token ID links records as an inference (design section 12, [B16]; ``INFERRED``):
  the basis says so.
- ``heuristic``: shown in a group of its own and never merged: for ``--identity``, the records of clusters a heuristic
  link joins (case-folded UPNs, the ``#EXT#`` guest form, display names; valkyrie_ir.identity.LINK_BASES); for a
  value of any other kind, a column that holds it in another letter case (or, for a message ID, without its angle
  brackets).

``LINK_BASES`` are the three bases of section 7 (``same_record``, ``documented_field``, ``heuristic``) and
``same_value``, the base an identity's own key gives.

**Coverage**: as ``m365 timeline`` reads it (valkyrie_ir.m365.timeline.family_coverage), over every family: a
family that is not ``covered`` reads "not evaluable for these days", never "no records".

**The value** may be given in clear or, for ``--identity``, ``--ip``, ``--device`` and ``--message-id``, as its
pseudonym under the case's key (a ``msg-`` pseudonym matches the message ID it was made from, as written; Q64).
**The JSON file** (``--json``: ``analysis/valkyrie/results/pivot-<time>.json``) is pseudonymized as the timeline export
is (valkyrie_ir.m365.timeline.export_row) and passes the identity gate in mask mode; the value asked for is written as
its pseudonym (identity, IP address, device ID, message ID) or as given (session, token and application IDs). The terminal output holds values in clear, as ``show``
does. No network.
"""

from valkyrie_ir.m365 import timeline

LINK_BASES = ("same_value", "same_record", "documented_field", "heuristic")
# selector -> [(family, column, documented as)]
SELECTORS = {
    "identity": [],
    "session": [("ual", "session_id", "session_basis"), ("signin", "session_id", "signIn sessionId")],
    "token": [("ual", "unique_token_id", "AppAccessContext.UniqueTokenId"),
              ("signin", "unique_token_id", "signIn uniqueTokenIdentifier")],
    "ip": [("ual", "client_ip", "ClientIP"), ("signin", "ip", "signIn ipAddress"),
           ("trace", "from_ip", "message trace from_ip"), ("trace", "to_ip", "message trace to_ip")],
    "app": [("ual", "app_id", "AppAccessContext.ClientAppId or ApplicationId"), ("signin", "app_id", "signIn appId")],
    "device": [("signin", "device_id", "signIn deviceDetail.deviceId")],
    "message_id": [("ual", "internet_message_id", "InternetMessageId"),
                   ("trace", "internet_message_id", "message trace message_id")],
}
CLAIMS = {"session": ("B16",), "token": ("B16",)}
# A session or token ID joins records of two families as an inference: the UAL's AppAccessContext names the Entra
# sign-in "performed by the app on behalf of the user", and no checked page says that the UAL UniqueTokenId and the
# sign-in uniqueTokenIdentifier ("a unique base64-encoded request identifier") are one value (read 2026-11-16)
INFERRED = ("session", "token")
TOKEN_CLASS = {"identity": "user", "ip": "ip", "device": "device", "message_id": "msg"}
RESULT_PREFIX = "pivot"


class PivotError(ValueError):
    pass


def _fold(v: str, kind: str) -> str:
    v = " ".join(str(v).split()).casefold()
    return v.strip("<>") if kind == "message_id" else v


def select(the_rows, clusters, kind: str, value: str, key) -> dict:
    """{"matched": [(row, [link])], "heuristic": [(row, [link])], "picked": ...} (module docstring)."""
    from valkyrie_ir import pseudonyms
    v = value.strip()
    if not v:
        raise PivotError("the value to pivot on is empty")
    matched, near = [], []
    if kind == "identity":
        picked = timeline.identity_clusters(clusters, v, key)
        want, heur = set(picked["clusters"]), set(picked["heuristic"])
        for r in the_rows:
            links = [{"basis": i["basis"], "field": i["field"], "key_type": i["key_type"], "role": i["role"],
                      "cluster": i["cluster"]} for i in r["identities"] if i["cluster"] in want]
            hl = [{"basis": "heuristic", "field": i["field"], "key_type": i["key_type"], "role": i["role"],
                   "cluster": i["cluster"]} for i in r["identities"] if i["cluster"] in heur]
            if links:
                matched.append((r, links))
            elif hl:
                near.append((r, hl))
        return {"matched": matched, "heuristic": near, "picked": picked}
    as_token = bool(pseudonyms.TOKEN.fullmatch(v))
    cls = TOKEN_CLASS.get(kind)
    if as_token and (cls is None or not v.startswith(cls + "-")):
        takes = "a value in clear" if cls is None else f"a value in clear or a {cls}- pseudonym"
        raise PivotError(f"--{kind.replace('_', '-')} takes {takes}")
    if as_token and key is None:
        raise PivotError("the value is given as a pseudonym, but the case has no pseudonym key yet; give it in clear")
    cols = {(f, c): doc for f, c, doc in SELECTORS[kind]}
    folded = _fold(v, kind)
    for r in the_rows:
        links, hl = [], []
        for (fam, col), doc in cols.items():
            if r["family"] != fam:
                continue
            got = r["fields"].get(col)
            if got is None or str(got) == "":
                continue
            got = str(got)
            documented = r["fields"].get("session_basis") if doc == "session_basis" else doc
            link = {"basis": "documented_field", "field": f"{fam}.{col}", "documented_as": documented,
                    "claims": list(CLAIMS.get(kind, ())),
                    "inference": kind in INFERRED}
            if (pseudonyms.token(key, cls, got) == v) if as_token else got == v:
                links.append(link)
            elif not as_token and _fold(got, kind) == folded:
                hl.append(dict(link, basis="heuristic", reason="another letter case" if kind != "message_id" else
                               "another letter case or angle brackets"))
        if links:
            matched.append((r, links))
        elif hl:
            near.append((r, hl))
    return {"matched": matched, "heuristic": near, "picked": None}


def document(got: dict, sel: dict, *, kind: str, shown_value, p, nets, stamp: str, now) -> dict:
    """The JSON file's document: the banner, the value asked for as shown, the records by family with their links,
    the heuristic group, and the coverage of each family."""
    from valkyrie_ir import coverage

    def group(items):
        out: dict = {}
        for r, links in items:
            doc = timeline.export_row(r, p, nets)
            out.setdefault(r["family"], []).append({"record": doc, "links": links})
        return out
    w = got["window"]
    return {"kind": "m365-pivot", "schema_version": 1, "banner": coverage.NO_DETECTIONS, "generated_utc": stamp,
            "computed_against_utc": coverage.iso(now), "selector": kind, "value": shown_value,
            "window": w.as_dict() if w else None, "window_reason": got["window_reason"],
            "span": {"from_utc": coverage.iso(got["start"]) if got["start"] else None,
                     "to_utc": coverage.iso(got["end"]) if got["end"] else None, "basis": got["span_basis"]},
            "link_bases": list(LINK_BASES),
            "records": group(sel["matched"]), "heuristic": group(sel["heuristic"]),
            "counts": {"records": len(sel["matched"]), "heuristic": len(sel["heuristic"]),
                       "without_time": got["without_time"]},
            "coverage": got["coverage"], "status": got["status"], "ip_intelligence": got["nets"].status,
            "not_exported": ["raw", "audit_data", "object_id", "user_id_raw"]}


def link_text(link: dict) -> str:
    from valkyrie_ir.m365.pack import safe
    if link["basis"] in ("same_value", "same_record"):
        return f"{link['basis']} ({link['key_type']} in {link['field']}, {link['role']}, {link['cluster']})"
    if link["basis"] == "heuristic" and "cluster" in link:
        return f"heuristic ({link['key_type']} in {link['field']}, {link['cluster']}, not merged)"
    tail = f" [{', '.join(link['claims'])}]" if link.get("claims") else ""
    inf = ", an inference" if link.get("inference") else ""
    why = f", {link['reason']}, not merged" if link.get("reason") else ""
    return f"{link['basis']} ({link['field']}, documented as {safe(link['documented_as'])}{inf}{why}){tail}"
