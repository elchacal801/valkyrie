"""Microsoft Graph list responses as saved files: the response bodies a file holds, the request line the analyst
recorded, the API version and resource they name, and the paging check of a saved list (design sections 4.2 and
5.1).

**A file** holds one response body of a Graph list request as received: a JSON object with a ``value`` array of
records, and ``@odata.context``, ``@odata.nextLink`` and other ``@odata.`` annotations where the response carried
them (the paging page, PAGING_URL, and the list pages of each resource show this layout). A file may instead hold
several bodies, one per line (JSON Lines), in the order they were received (assumption: no Microsoft page names a
file layout for saved pages). A file is refused whole (GraphError) when it is not one of these: a bare JSON array
(the output of a PowerShell cmdlet, whose property names and layout differ), a body with a key that is neither
``value`` nor an annotation (an error response, for example), or a line that does not parse.

**The API version and resource** of a file come from ``--shape``, from the request line (``--request``), from
``@odata.context`` (``https://HOST/VERSION/$metadata#RESOURCE``) and from the keys of the records (``beta_keys``:
properties the beta resource page lists and the v1.0 resource page and ``$metadata`` do not). Two of these that
disagree refuse the file; none of them refuses it too, since a v1.0 and a beta record without a beta-only key cannot
be told apart. The basis recorded is the first of ``odata_context``, ``key_set``, ``request_line`` and ``stated``
that applies: the file's own evidence before what the analyst states.

**Paging** (``decide``): Microsoft Graph returns ``@odata.nextLink`` "when there's at least one more page of data
available", and "The final page will not contain an @odata.nextLink property" (PAGING_URL, BEST_PRACTICES_URL). So:

- ``capped`` when the last body of the file holds ``@odata.nextLink``: at least one more page exists and is not in
  the file (collectors.json ``graph.next-link``);
- ``not_capped`` only for one body kept as received (it has ``@odata.context``) that is the first page of its list
  (its request line is recorded and has no ``$skiptoken`` or ``$skip``), holds no ``@odata.nextLink`` and is not
  declared part of a larger export (``--part-of``): the first page and the final page are the same
  (``graph.final-page``);
- ``not_evaluable`` otherwise, with the qualifier ``cap_not_evaluable``: several bodies in one file (that each body
  is the page its predecessor's link names cannot be shown from the bodies), a body without ``@odata.context``, a
  body whose request line is not recorded or names a later page (earlier pages may be missing), or a file declared
  part of a larger export.

Pure Python: no DuckDB. Messages name lines and keys, never a value from the file.
"""

import re
from dataclasses import dataclass, field
from urllib.parse import parse_qsl, urlsplit

from valkyrie_ir import jsonread

PAGING_URL = "https://learn.microsoft.com/graph/paging"
BEST_PRACTICES_URL = "https://learn.microsoft.com/graph/best-practices-concept"
VERSIONS = ("v1.0", "beta")
_CONTEXT = re.compile(r"^https://([A-Za-z0-9.-]+)/(v1\.0|beta)/\$metadata#([A-Za-z0-9_./]+)(\(.*\))?(/\$entity)?$")
_PATH = re.compile(r"^/(v1\.0|beta)/([A-Za-z0-9_./-]+?)/?$")


class GraphError(ValueError):
    """A file that is not a Graph list response as this module reads it; the message says where and why."""


@dataclass
class Page:
    number: int                    # 1 for the first body of the file
    line: int                      # the line the body starts on
    values: list                   # the elements of its value array, as parsed
    context: str | None = None     # @odata.context as written
    next_link: bool = False        # whether it holds @odata.nextLink
    annotations: list = field(default_factory=list)   # the names of its @ keys, in file order


@dataclass
class Request:
    """A request line as the analyst recorded it (--request): 'GET URL' or a URL alone."""
    version: str | None
    resource: str | None
    later_page: bool               # a $skiptoken or $skip query parameter: not the first page of the list
    host: str | None
    query: dict


@dataclass
class Context:
    host: str
    version: str
    resource: str
    projection: bool               # a $select projection: the body holds the selected properties only


def parse_request(text: str) -> Request:
    """The parts of a request line (Request); raises GraphError for one that is not a Graph GET of a list."""
    if not isinstance(text, str) or not text.strip() or len(text) > 8192 or any(not c.isprintable() for c in text):
        raise GraphError("--request: a request line of printable characters, at most 8,192 of them")
    words = text.strip().split(None, 1)
    if len(words) == 2 and words[0].upper() == "GET":
        url = words[1].strip()
    elif words[0].lower().startswith(("https://", "/")):
        url = text.strip()
    else:
        raise GraphError("--request: give 'GET URL' (a Graph list request is a GET)")
    u = urlsplit(url)
    if u.scheme not in ("https", "") or (u.scheme and not u.netloc) or u.fragment:
        raise GraphError("--request: the URL is not an https URL of Microsoft Graph or a path such as "
                         "/beta/auditLogs/signIns")
    m = _PATH.fullmatch(u.path)
    if not m:
        raise GraphError("--request: the URL's path does not start with /v1.0/ or /beta/")
    query = dict(parse_qsl(u.query, keep_blank_values=True))
    later = any(k.lower() in ("$skiptoken", "$skip") for k in query)
    return Request(m.group(1), m.group(2), later, u.netloc or None, query)


def parse_context(text) -> Context | None:
    if not isinstance(text, str):
        return None
    m = _CONTEXT.fullmatch(text)
    if not m:
        return None
    return Context(m.group(1), m.group(2), m.group(3), bool(m.group(4)))


def _page(value, number: int, line: int) -> Page:
    where = f"line {line}" if number == 1 else f"response body {number} (line {line})"
    if isinstance(value, list):
        raise GraphError(f"{where}: a JSON array, not a Graph response body (an object with a value array); a "
                         f"saved array of records, such as cmdlet output, is not read under a Graph shape")
    if not isinstance(value, dict):
        raise GraphError(f"{where}: not a JSON object")
    if "value" not in value:
        raise GraphError(f"{where}: the object has no value array, so it is not a Graph list response")
    if not isinstance(value["value"], list):
        raise GraphError(f"{where}: value is not an array")
    other = [k for k in value if k != "value" and not k.startswith("@")]
    if other:
        raise GraphError(f"{where}: {len(other):,} key(s) other than value and @odata annotations (an error "
                         f"response, or a body changed after it was received)")
    ctx = value.get("@odata.context")
    if "@odata.context" in value and not isinstance(ctx, str):
        raise GraphError(f"{where}: @odata.context is not text")
    nl = value.get("@odata.nextLink")
    if "@odata.nextLink" in value and not (isinstance(nl, str) and nl.strip()):
        raise GraphError(f"{where}: @odata.nextLink is not a link")
    return Page(number, line, value["value"], ctx, "@odata.nextLink" in value,
                [k for k in value if k.startswith("@")])


def line_page(text: str, number: int, line: int) -> Page:
    """Response body ``number`` of a file of one body per line: the line ``line`` (``text``) as a Page. Raises
    GraphError."""
    try:
        v = jsonread.parse_value(text)
    except jsonread.JsonError as e:
        raise GraphError(f"line {line}: the line does not parse as JSON ({e.kind}); a body that cannot be read holds "
                         f"records that cannot be counted, so the file is not read") from None
    return _page(v, number, line)


class Drained:
    """The value array of a Page whose records were read and handed on (valkyrie_ir.m365.ual.GraphRecords, so that a
    large records list is not held whole): its length only. Reading its elements is an error, never an empty list."""

    def __init__(self, n: int):
        self.n = n

    def __len__(self):
        return self.n

    def __iter__(self):
        raise RuntimeError("the records of this response body were read and handed on; only their count is kept")


def read_pages(text: str) -> tuple[str, list[Page]]:
    """(layout, pages) of a file's text: ``body`` (one response body) or ``json_lines`` (one body per line)."""
    lines = text.splitlines()
    filled = [(n, ln) for n, ln in enumerate(lines, 1) if ln.strip(" \t\r\n")]
    if not filled:
        raise GraphError("the file holds no JSON value")
    first = None
    if len(filled) > 1:
        try:
            first = jsonread.parse_value(filled[0][1])
        except jsonread.JsonError:
            first = None
    if isinstance(first, dict):
        return "json_lines", [line_page(ln, k, n) for k, (n, ln) in enumerate(filled, 1)]
    try:
        res = jsonread.read_document(text)
    except jsonread.DocumentError as e:
        raise GraphError(str(e)) from None
    if res.layout == "array":
        raise GraphError("line 1: a JSON array, not a Graph response body (an object with a value array); a saved "
                         "array of records, such as cmdlet output, is not read under a Graph shape")
    rec = res.records[0]
    return "body", [_page(rec.value, 1, rec.line)]


@dataclass
class Version:
    version: str
    basis: str            # stated (--shape), request_line, odata_context or key_set
    contexts: list        # the distinct @odata.context values (Context) of the bodies


def resolve_version(pages: list[Page], *, resource: str, stated: str | None, request: Request | None,
                    beta_keys: frozenset) -> Version:
    """The API version of a file (module docstring); raises GraphError when the sources disagree or none tells."""
    found: dict[str, str] = {}
    if stated is not None:
        found["stated"] = stated
    if request is not None:
        if request.resource is not None and request.resource.lower() != resource.lower():
            raise GraphError(f"--request names the resource {request.resource!r}, not {resource}")
        found["request_line"] = request.version
    ctxs = []
    for p in pages:
        if p.context is None:
            continue
        c = parse_context(p.context)
        if c is None:
            raise GraphError(f"response body {p.number} (line {p.line}): @odata.context is not the metadata URL of a "
                             f"Graph v1.0 or beta resource")
        if c.resource.lower() != resource.lower():
            raise GraphError(f"response body {p.number} (line {p.line}): @odata.context names another resource, not "
                             f"{resource}")
        ctxs.append(c)
    versions = {c.version for c in ctxs}
    if len(versions) > 1:
        raise GraphError("the response bodies name both API versions in @odata.context")
    if versions:
        found["odata_context"] = versions.pop()
    beta_seen = any(isinstance(r, dict) and beta_keys & set(r) for p in pages for r in p.values)
    if beta_seen:
        found["key_set"] = "beta"
    values = set(found.values())
    if len(values) > 1:
        said = "; ".join(f"{k}: {v}" for k, v in found.items())
        raise GraphError(f"the API version is not one reading ({said}); a record with a beta-only property cannot "
                         f"come from a v1.0 list")
    if not values:
        raise GraphError("the API version cannot be told: no --shape, no --request line, no @odata.context, and no "
                         "record holds a beta-only property (a v1.0 record and a beta record without one look "
                         "alike). Give --shape or --request")
    # the file's own evidence first: what the analyst states is the basis only where the file tells nothing
    basis = next(k for k in ("odata_context", "key_set", "request_line", "stated") if k in found)
    uniq = []
    for c in ctxs:
        if c not in uniq:
            uniq.append(c)
    return Version(values.pop(), basis, uniq)


def decide(pages: list[Page], *, request: Request | None, part_of: str | None) -> dict:
    """The paging check of a saved Graph list (module docstring): {"cap", "cap_state", "cap_basis",
    "qualifiers", "parts"}."""
    cap = {"path": "Microsoft Graph list (paged)", "sources": ["graph.next-link", "graph.final-page"]}
    last = pages[-1]
    n = len(pages)
    if last.next_link:
        where = "the response body" if n == 1 else f"the last response body ({n:,} in the file)"
        state, basis = "capped", [f"{where} holds @odata.nextLink: the list has at least one more page, which is not "
                                  f"in this file (graph.next-link)"]
    else:
        undecided = []
        if n > 1:
            undecided.append(f"the file holds {n:,} response bodies: that each body after the first is the page its "
                             f"predecessor's @odata.nextLink names cannot be shown from the bodies")
        if any(p.context is None for p in pages):
            undecided.append("a body without @odata.context may not be the response body as received")
        if request is None:
            undecided.append("no request line is recorded (--request), so whether the first body is the first page "
                             "of its list, with no earlier page missing, cannot be told")
        elif request.later_page:
            undecided.append("the request line holds $skiptoken or $skip: the body is a later page of its list, and "
                             "the earlier pages are not in this file")
        if part_of is not None:
            undecided.append("the file is declared as part of a larger export (--part-of)")
        if undecided:
            state, basis = "not_evaluable", undecided
        else:
            state, basis = "not_capped", ["one response body, the first page of its list (the request line has no "
                                          "$skiptoken or $skip), holds no @odata.nextLink: it is also the final "
                                          "page (graph.final-page)"]
    return {"cap": cap, "cap_state": state, "cap_basis": basis,
            "qualifiers": ["cap_not_evaluable"] if state == "not_evaluable" else [],
            "parts": [len(p.values) for p in pages]}
