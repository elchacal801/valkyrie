"""The search request body of ``POST /v3/logs``: the window, status set and other conditions of its query, its
limit and the subuser it reads.

The documented grammar (EmailLogsGetMessagesByFilterRequest): conditions joined with AND, without nesting;
``sg_message_id_created_at`` with ``>``, ``<``, ``>=`` or ``<=`` and ``TIMESTAMP "..."``; ``status IN ('a', 'b')``;
``sg_message_id``, ``subject``, ``to_email`` and ``reason`` with ``=``; ``categories IN (...)``. A query outside it
is not understood, so that what its search covers is never guessed. The text is read in one pass (each token is
matched where the last one ended), so the work grows with the query's length. The body's documented keys are
``query``, ``limit`` and ``subusers``: a body with any other key is not understood either, since what that key
does to the search is not known.
"""

import re
from datetime import datetime, timedelta

from valkyrie_ir.sendgrid.emaillogs import windows as W
from valkyrie_ir.sendgrid.emaillogs.reader import Num

CREATED = "sg_message_id_created_at"
EQUAL_FIELDS = ("sg_message_id", "subject", "to_email", "reason")
MAX_LIMIT = 1000        # the most messages a response holds
DEFAULT_LIMIT = 10
BODY_KEYS = ("query", "limit", "subusers")      # the documented keys of a search request body
# A subuser ID as it is kept and shown: SendGrid's are numbers; letters, digits, '_' and '-' are accepted, so that no
# value that holds '@', '.', '%' or a space (an address, in any written form) is ever taken as one.
SUBUSER_ID = re.compile(r"[A-Za-z0-9_-]{1,64}")
READ, NOT_RECORDED, NOT_UNDERSTOOD = "read", "not recorded", "not understood"
LIMIT_READ, LIMIT_DEFAULT, LIMIT_ABOVE = "read", "default", "above the documented maximum"

_TOKEN = re.compile(r"""[ \t\r\n]*(?:
      (?P<op>>=|<=|=|>|<)
    | (?P<str>"(?:[^"\\]|\\.)*"|'(?:[^'\\]|\\.)*')
    | (?P<word>[A-Za-z_][A-Za-z0-9_]*)
    | (?P<lp>\()
    | (?P<rp>\))
    | (?P<comma>,)
    )""", re.X | re.S)
_END = re.compile(r"[ \t\r\n]*\Z")
_TIME = re.compile(r"(\d{4})-(\d{2})-(\d{2})[Tt ](\d{2}):(\d{2})(?::(\d{2})(?:[.,](\d{1,9}))?)?"
                   r"[ ]?(?:([Zz])|([+-])(\d{2}):?(\d{2})?)?\Z")


class _Bad(ValueError):
    pass


def timestamp(text: str) -> datetime | None:
    """An ISO 8601 time as naive UTC (without a zone it is read as UTC); None when it does not read as one."""
    m = _TIME.match(text.strip())
    if not m:
        return None
    y, mo, d, h, mi, s, frac, _z, sign, oh, om = m.groups()
    try:
        t = datetime(int(y), int(mo), int(d), int(h), int(mi), int(s or 0), int(((frac or "") + "000000")[:6]))
        if sign:
            off = timedelta(hours=int(oh), minutes=int(om or 0))
            t = t - off if sign == "+" else t + off
    except (ValueError, OverflowError):
        return None
    return t


def _tokens(q: str) -> list[tuple[str, str]]:
    out, pos = [], 0
    while not _END.match(q, pos):
        m = _TOKEN.match(q, pos)
        if not m:
            raise _Bad(f"character {pos + 1} starts nothing the documented grammar has")
        out.append((m.lastgroup, m.group(m.lastgroup)))
        pos = m.end()
    return out


def _unquote(s: str) -> str:
    return re.sub(r"\\(.)", r"\1", s[1:-1], flags=re.S)


def read_query(q) -> dict:
    """{"state", "why", "lo", "hi" (window keys or None), "statuses" (sorted list, or None for every status),
    "other" (number of other conditions)}."""
    out = {"state": READ, "why": None, "lo": None, "hi": None, "statuses": None, "other": 0}
    try:
        if not isinstance(q, str):
            raise _Bad("the query is not a string")
        toks = _tokens(q)
        i, n = 0, len(toks)
        statuses = None

        def take(kind: str, what: str) -> str:
            nonlocal i
            if i >= n or toks[i][0] != kind:
                raise _Bad(f"{what} expected at token {i + 1}")
            i += 1
            return toks[i - 1][1]

        def in_list() -> list[str]:
            nonlocal i
            if take("word", "IN").upper() != "IN":
                raise _Bad("IN expected")
            take("lp", "'('")
            vals = [_unquote(take("str", "a quoted value"))]
            while i < n and toks[i][0] == "comma":
                i += 1
                vals.append(_unquote(take("str", "a quoted value")))
            take("rp", "')'")
            return vals
        while i < n:
            field = take("word", "a field name")
            if field == CREATED:
                op = take("op", "an operator")
                if op == "=":
                    raise _Bad(f"{CREATED} takes >, <, >= or <=")
                if i < n and toks[i][0] == "word" and toks[i][1].upper() == "TIMESTAMP":
                    i += 1
                t = timestamp(_unquote(take("str", "a quoted time")))
                if t is None:
                    raise _Bad("a time bound does not read as an ISO 8601 time")
                if op in (">", ">="):
                    k = W.lo_key(t, op == ">=")
                    out["lo"] = k if out["lo"] is None else max(out["lo"], k)
                else:
                    k = W.hi_key(t, op == "<=")
                    out["hi"] = k if out["hi"] is None else min(out["hi"], k)
            elif field == "status":
                vals = {v.strip().lower() for v in in_list()}
                statuses = vals if statuses is None else statuses & vals
            elif field == "categories":
                in_list()
                out["other"] += 1
            elif field in EQUAL_FIELDS:
                if take("op", "an operator") != "=":
                    raise _Bad(f"{field} takes =")
                take("str", "a quoted value")
                out["other"] += 1
            else:
                raise _Bad(f"token {i} is not a field the documented grammar has")
            if i < n and (toks[i][0] != "word" or toks[i][1].upper() != "AND" or i + 1 >= n):
                raise _Bad(f"AND and another condition expected at token {i + 1}")
            i += 1
        out["statuses"] = None if statuses is None else sorted(statuses)
    except _Bad as e:
        out = {"state": NOT_UNDERSTOOD, "why": str(e), "lo": None, "hi": None, "statuses": None, "other": None}
    return out


def read_limit(body: dict) -> tuple[int | None, str]:
    """(limit, state): the documented limit is a whole number from 1 to 1,000 (default 10). A larger one is kept as
    sent; anything else is not understood."""
    if "limit" not in body:
        return DEFAULT_LIMIT, LIMIT_DEFAULT
    v = body["limit"]
    text = str.__str__(v) if type(v) is Num else (str(v) if type(v) is int else None)
    if text is None or not re.fullmatch(r"[0-9]{1,18}", text) or int(text) < 1:
        return None, NOT_UNDERSTOOD
    n = int(text)
    return n, (LIMIT_ABOVE if n > MAX_LIMIT else LIMIT_READ)


def read_subuser(body: dict) -> tuple[str | None, bool]:
    """(subuser ID, understood): '' for the parent account (no ``subusers``, or an empty list)."""
    if "subusers" not in body or body["subusers"] is None:
        return "", True
    v = body["subusers"]
    if isinstance(v, list) and not v:
        return "", True
    if isinstance(v, list) and len(v) == 1 and isinstance(v[0], str) and SUBUSER_ID.fullmatch(v[0].strip()):
        return v[0].strip(), True
    return None, False


def read_body(body) -> dict:
    """The response-row fields a search request body gives: query_state, subuser_id, the window, statuses,
    other_filters, limit_value and limit_state. A body that is not an object, that has a key outside BODY_KEYS (the
    subuser it reads is then not known either) or whose ``subusers`` does not name one subuser is not understood."""
    out = {"query_state": NOT_UNDERSTOOD, "subuser_id": None, "window_lo_utc": None, "window_lo_incl": None,
           "window_hi_utc": None, "window_hi_incl": None, "statuses": None, "other_filters": None,
           "limit_value": None, "limit_state": NOT_UNDERSTOOD}
    if not isinstance(body, dict):
        return out
    out["limit_value"], out["limit_state"] = read_limit(body)
    sub, ok = read_subuser(body)
    if any(k not in BODY_KEYS for k in body):
        return out
    out["subuser_id"] = sub
    q = read_query(body["query"]) if "query" in body and body["query"] is not None else read_query("")
    if not ok or q["state"] != READ or getattr(body, "repeated", None):
        return out
    out.update(query_state=READ, statuses=q["statuses"], other_filters=q["other"])
    if q["lo"] is not None:
        out.update(window_lo_utc=q["lo"][0], window_lo_incl=q["lo"][1] == 0)
    if q["hi"] is not None:
        out.update(window_hi_utc=q["hi"][0], window_hi_incl=q["hi"][1] == 1)
    return out

