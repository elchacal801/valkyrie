"""The identity gate of the Microsoft 365 pack (design section 8): before ``m365 coverage`` or ``m365 report`` records
an output, it is checked for every identity value of the case and for any address.

**The identity name set** (``names``), each value with its class (valkyrie_ir.pseudonyms.CLASSES):

- ``user``: the user principal names, SMTP addresses and display names of ``m365_identity_obs``; ``upn_raw`` and
  ``user_display_name`` of ``m365_signin``; the ``userPrincipalName`` and ``displayName`` of a user in the
  ``initiatedBy`` and ``targetResources`` of ``m365_dir_audit``; and the ``userPrincipalName``, ``displayName``,
  ``mail``, ``UserPrincipalName``, ``DisplayName``, ``PrimarySmtpAddress``, ``WindowsEmailAddress``, ``Identity``,
  ``Name`` and ``Alias`` of the objects of ``m365_snap_object`` (users, mailboxes and the organization's name);
- ``device``: ``deviceDetail.displayName`` of a sign-in, and a ``DeviceProperties`` entry named ``DisplayName`` or
  ``DeviceName`` in the ``AuditData`` of a UAL record.

A name (display or device name) is looked for only when it holds a letter and at least ``NAME_MIN`` characters; a
value with ``@`` whatever its length. A name of one word (no space, no ``@``) is not looked for when it is a word of
the output's own text (``vocabulary``: the words of the modules that write the coverage outputs, the report, the
timeline and the pivot, and
knowledge.common_words), so a mailbox named ``Coverage`` or an alias ``tenant`` neither masks nor refuses the
report's own words; such a name in an output is still an identity value, but it cannot be told apart from them. Matching is on the folded form of valkyrie_ir.sendgrid.privacy (case, accents
and look-alike letters folded, so ``JOSÉ`` matches ``jose``) and on whole tokens: a value never matches inside a
longer word, address or pseudonym (``user-01`` is not found in ``user-01ab23cd45ef``). Every address is found too
(``ADDRESS``: a local part, ``@`` and a domain of two or more labels whose last starts with a letter, in any script,
so ``jo@bücher.example`` is found) whether or not the case holds it; the reference grammar's ``@2026-11-10`` and
Graph's ``@odata.nextLink`` are not addresses. Each table is read with SQL ``DISTINCT`` (Q62): a value, or a JSON text,
that many records hold is read once.

**Two modes.** ``mask`` (``Gate.mask_text``, ``Gate.mask``: the full report and the coverage result file and output,
which section 8 lets hold pseudonyms): a display or device name in a string value is replaced by its pseudonym under
the case's key; a user principal name or address (of the case or not) refuses the output, as the report and the
coverage result refused an address before the gate (nothing in them is meant to hold one, so one is a fault to show,
not to hide); dict keys are the outputs' own names and are not changed. Two values that would be written with one pseudonym (a
collision of its 12 hex characters) refuse the output (exit 3); values that are not written are never compared. ``refuse``
(``Gate.check``: the shareable report, which holds no identity data, not even a pseudonym): a hit, a pseudonym token
or a value of ``forbid`` (the tenant ID) refuses the output, and the refusal names the class of the hit, never the
value. In both modes a refusal also names where in the output the (first) hit is, as a path of the document's keys
and list indexes or the line of a text (a key that is not a plain name reads ``<key>``), and the field of the case the
value was read from (``NameSet.fields``: a table and column, or a JSON key the gate names itself; Q61), or says that an
address is not in the case's name set. JSON documents are gated as data, string by string and key by key, before
they are serialized (an escaped ``\\u00fc`` would hide a non-ASCII domain from a scan of the serialized text).
"""

import json
import re

from valkyrie_ir import pseudonyms

NAME_MIN = 4
ADDRESS = re.compile(r"(?<![\w.%+'@-])[\w.%+'-]*\w@[\w-]+(?:\.[\w-]+)*\.[^\W\d_][\w-]*")
SNAPSHOT_KEYS = ("userPrincipalName", "displayName", "mail", "UserPrincipalName", "DisplayName", "PrimarySmtpAddress",
                 "WindowsEmailAddress", "Identity", "Name", "Alias")
DEVICE_PROPERTY_NAMES = ("DisplayName", "DeviceName")


from valkyrie_ir.case import CaseError

VOCABULARY_MODULES = ("valkyrie_ir.coverage", "valkyrie_ir.m365.coverage_output", "valkyrie_ir.m365.coverage_rules",
                      "valkyrie_ir.m365.report", "valkyrie_ir.m365.catalog", "valkyrie_ir.references",
                      "valkyrie_ir.m365.timeline", "valkyrie_ir.m365.pivot")
_VOCABULARY: set = set()


class GateRefusal(CaseError):
    pass


def vocabulary() -> frozenset:
    """The folded words of the outputs' own text (module docstring)."""
    if not _VOCABULARY:
        import importlib
        import inspect
        from valkyrie_ir import knowledge
        words = set(knowledge.common_words())
        for name in VOCABULARY_MODULES:
            words.update(w.lower() for w in re.findall(r"[A-Za-z]+", inspect.getsource(importlib.import_module(name))))
        _VOCABULARY.update(words)
    return frozenset(_VOCABULARY)


def _fold(s: str) -> str:
    from valkyrie_ir.sendgrid import privacy
    return privacy.fold(s)


class NameSet(dict):
    """{value as written: class}, with ``fields``: {value as written: the field it was first read from}, named by the
    gate's own constants (a table and column, a JSON key of SNAPSHOT_KEYS or DEVICE_PROPERTY_NAMES, or an
    observation's table and field-map field), never by a key the evidence supplies."""

    def __init__(self):
        super().__init__()
        self.fields: dict = {}


def _take(out: dict, cls: str, v, field: str = "") -> None:
    if not isinstance(v, str):
        return
    v = v.strip()
    if not v:
        return
    if "@" not in v and (len(v) < NAME_MIN or not re.search(r"[^\W\d_]", v)):
        return
    if v not in out:
        out[v] = cls
        if isinstance(out, NameSet) and field:
            out.fields[v] = field


def _json(blob):
    try:
        return json.loads(blob) if blob else None
    except (ValueError, TypeError):
        return None


_FIELD = re.compile(r"^[a-z][a-z0-9_]{0,63}$")


def names(con) -> NameSet:
    """{value as written: class} of the case's identity values (module docstring), with the field each was read from
    (NameSet.fields); empty without a store. Each table is read with SQL ``DISTINCT`` (Q62): the flat columns as
    distinct values, and the JSON columns as distinct texts, parsed here (a text that does not parse is skipped, as
    before)."""
    out = NameSet()
    if con is None:
        return out
    from valkyrie_ir import store
    have = store.existing_tables(con)
    if "m365_identity_obs" in have:
        for v, kt, where in con.execute(
                "SELECT key_raw, key_type, min(record_table || '.' || field) FROM m365_identity_obs WHERE key_type "
                "IN ('upn', 'smtp_address', 'display_name') GROUP BY key_raw, key_type ORDER BY key_raw, key_type"
                ).fetchall():
            t, _, f = str(where).partition(".")
            _take(out, "user", v, f"{where} ({kt})" if _FIELD.match(t) and _FIELD.match(f) else
                  f"m365_identity_obs ({kt})")
    if "m365_signin" in have:
        for (v,) in con.execute("SELECT DISTINCT upn_raw FROM m365_signin WHERE upn_raw IS NOT NULL "
                                "ORDER BY 1").fetchall():
            _take(out, "user", v, "m365_signin.upn_raw")
        for (v,) in con.execute("SELECT DISTINCT user_display_name FROM m365_signin WHERE user_display_name IS NOT "
                                "NULL ORDER BY 1").fetchall():
            _take(out, "user", v, "m365_signin.user_display_name")
        for (raw,) in con.execute("SELECT DISTINCT raw FROM m365_signin WHERE raw IS NOT NULL ORDER BY 1").fetchall():
            o = _json(raw)
            d = o.get("deviceDetail") if isinstance(o, dict) else None
            if isinstance(d, dict):
                _take(out, "device", d.get("displayName"), "m365_signin.raw deviceDetail.displayName")
    if "m365_dir_audit" in have:
        for col in ("initiated_by", "target_resources"):
            for (blob,) in con.execute(f"SELECT DISTINCT {col} FROM m365_dir_audit WHERE {col} IS NOT NULL "
                                       f"ORDER BY 1").fetchall():
                for o in _walk_users(_json(blob)):
                    _take(out, "user", o.get("userPrincipalName"), f"m365_dir_audit.{col} userPrincipalName")
                    _take(out, "user", o.get("displayName"), f"m365_dir_audit.{col} displayName")
    if "m365_snap_object" in have:
        for col in ("attrs", "raw"):
            for (blob,) in con.execute(f"SELECT DISTINCT {col} FROM m365_snap_object WHERE {col} IS NOT NULL "
                                       f"ORDER BY 1").fetchall():
                o = _json(blob)
                if isinstance(o, dict):
                    for k in SNAPSHOT_KEYS:
                        _take(out, "user", o.get(k), f"m365_snap_object.{col} {k}")
    if "m365_ual" in have:
        for (ad,) in con.execute("SELECT DISTINCT CAST(audit_data AS VARCHAR) FROM m365_ual WHERE audit_data IS NOT "
                                 "NULL AND CAST(audit_data AS VARCHAR) LIKE '%DeviceProperties%' ORDER BY 1"
                                 ).fetchall():
            o = _json(ad)
            props = o.get("DeviceProperties") if isinstance(o, dict) else None
            for p in props if isinstance(props, list) else ():
                if isinstance(p, dict) and p.get("Name") in DEVICE_PROPERTY_NAMES:
                    _take(out, "device", p.get("Value"), f"m365_ual.audit_data DeviceProperties {p['Name']}")
    return out


def _walk_users(v):
    """The user objects of an initiatedBy or targetResources value: {"user": {...}} and resources of type User."""
    if isinstance(v, dict):
        if isinstance(v.get("user"), dict):
            yield v["user"]
        if v.get("type") == "User":
            yield v
        for x in v.values():
            if isinstance(x, (list, dict)):
                yield from _walk_users(x)
    elif isinstance(v, list):
        for x in v:
            yield from _walk_users(x)


class Gate:
    """The gate over one case's name set under its pseudonym key (module docstring)."""

    def __init__(self, key: bytes, name_set: dict, forbid=()):
        self.key = key
        self.classes: dict = {}   # folded value -> (class, value as written)
        self.fields: dict = {}    # folded value -> the field it was read from (NameSet.fields), for refusals
        vocab = vocabulary()
        given = getattr(name_set, "fields", {})
        for v, cls in name_set.items():
            f = _fold(v)
            if not f or f in self.classes:
                continue
            if "@" not in f and " " not in f and f in vocab:
                continue
            self.classes[f] = (cls, v)
            if given.get(v):
                self.fields[f] = given[v]
        self.forbid = tuple(_fold(f) for f in forbid if f)
        alts = sorted(self.classes, key=len, reverse=True)
        self._names = re.compile("(?<![\\w@])(?:" + "|".join(re.escape(a) for a in alts) + ")(?![\\w@]|[.-]\\w)") \
            if alts else None
        self.hits: dict = {}      # class -> count, over every call
        self._written: dict = {}  # pseudonym -> normalized value, of every pseudonym written

    def _token(self, cls: str, value: str) -> str:
        t = pseudonyms.token(self.key, cls, value)
        n = pseudonyms.normalized_for(cls, value)
        if self._written.setdefault(t, n) != n:
            raise pseudonyms.PseudonymError(f"two {cls} values would be written with the pseudonym {t} (a collision "
                                            f"of its 12 hex characters); nothing was written")
        return t

    def _spans(self, t, tokens: bool):
        spans = []
        if self._names is not None:
            for m in self._names.finditer(t.fold):
                cls, value = self.classes[m.group(0)]
                spans.append((m.start(), m.end(), cls, value, self.fields.get(m.group(0))))
        for m in ADDRESS.finditer(t.fold):
            if not any(a <= m.start() < b for a, b, *_ in spans):
                spans.append((m.start(), m.end(), "address", m.group(0), None))
        if tokens:
            for m in pseudonyms.TOKEN.finditer(t.fold):
                spans.append((m.start(), m.end(), "pseudonym", None, None))
            for f in self.forbid:
                i = t.fold.find(f)
                while i >= 0:
                    spans.append((i, i + len(f), "tenant ID", None, None))
                    i = t.fold.find(f, i + 1)
        out, end = [], -1
        for s in sorted(spans):
            if s[0] >= end:
                out.append(s)
                end = s[1]
        return out

    def mask_text(self, s: str, what: str = "the output", where: str = "") -> str:
        """``s`` with every display or device name of the case replaced by its pseudonym; an address (a UPN or
        address of the case, or any other) refuses ``what`` (module docstring). The refusal names where in the
        output the hit is (``where``) and the field of the case it came from (Q61), never the value."""
        from valkyrie_ir.sendgrid import privacy
        if not isinstance(s, str) or not s:
            return s
        t = privacy.Text(s)
        spans = self._spans(t, tokens=False)
        if not spans:
            return s
        for _a, _b, cls, value, field in spans:
            if cls == "address" or "@" in value:
                raise GateRefusal(f"refusing to write {what}: it holds an address{_at(_line(self, s, where, True))} "
                                  f"(the identity gate; "
                                  f"{_source(cls, field)}); nothing was written")
        for _a, _b, cls, _v, _f in spans:
            self.hits[cls] = self.hits.get(cls, 0) + 1
        shown, _ = t.apply([(a, b, self._token(cls, value)) for a, b, cls, value, _f in spans])
        return shown

    def mask(self, obj, what: str = "the output", where: str = ""):
        """``obj`` (a JSON-like value) with every string value masked as mask_text does; keys are kept."""
        if isinstance(obj, str):
            return self.mask_text(obj, what, where)
        if isinstance(obj, (list, tuple)):
            return [self.mask(x, what, f"{where}[{i}]") for i, x in enumerate(obj)]
        if isinstance(obj, dict):
            return {k: self.mask(v, what, _child(where, k)) for k, v in obj.items()}
        return obj

    def hits_in(self, obj) -> list:
        """[(class, field or None, where)] of what refuse mode finds in ``obj`` (a string or a JSON-like value)."""
        from valkyrie_ir.sendgrid import privacy
        got = []

        def walk(o, where):
            if isinstance(o, str):
                if o:
                    hits = [(cls, f) for _a, _b, cls, _v, f in self._spans(privacy.Text(o), tokens=True)]
                    if hits:
                        at = _line(self, o, where, False)
                        got.extend((cls, f, at) for cls, f in hits)
            elif isinstance(o, (list, tuple)):
                for i, x in enumerate(o):
                    walk(x, f"{where}[{i}]")
            elif isinstance(o, dict):
                for k, v in o.items():
                    walk(k, _child(where, k) + " (key)")
                    walk(v, _child(where, k))
        walk(obj, "")
        return got

    def found(self, obj) -> list:
        """The classes of what refuse mode finds in ``obj`` (a string or a JSON-like value), sorted, each once."""
        return sorted({cls for cls, _f, _w in self.hits_in(obj)})

    def check(self, obj, what: str) -> None:
        """Refuse ``obj`` when it holds an identity value, an address, a pseudonym or a forbidden value. The refusal
        names the class of each hit, the field of the case it came from and where in the output the first is (Q61),
        never the value."""
        got = self.hits_in(obj)
        if got:
            classes = sorted({cls for cls, _f, _w in got})
            fields = sorted({f for _c, f, _w in got if f})
            first = got[0][2]
            raise GateRefusal(f"refusing to write {what}: it holds {', '.join(classes)}{_at(first)} (the identity "
                              f"gate" + (f"; from {', '.join(fields)}" if fields else "") + "); nothing was written")


_KEY = re.compile(r"^[A-Za-z_][A-Za-z0-9_]{0,63}$")


def _child(where: str, key) -> str:
    """The path of a dict value: the key when it is a plain name, else ``<key>`` (a key can come from the case)."""
    k = key if isinstance(key, str) and _KEY.match(key) else "<key>"
    return f"{where}.{k}" if where else k


def _at(where: str) -> str:
    return f" at {where}" if where else ""


def _line(gate, s: str, where: str, address_only: bool) -> str:
    """``where``, with the line of the first hit when ``s`` has several lines (the folded text has none)."""
    from valkyrie_ir.sendgrid import privacy
    if "\n" not in s:
        return where
    for n, line in enumerate(s.split("\n"), 1):
        spans = gate._spans(privacy.Text(line), tokens=not address_only) if line else []
        if any(sp[2] == "address" or (sp[3] and "@" in sp[3]) for sp in spans) if address_only else spans:
            return f"{where} line {n}" if where else f"line {n}"
    return where


def _source(cls: str, field) -> str:
    if field:
        return f"a value of the case's name set, from {field}"
    return "an address that is not in the case's name set" if cls == "address" else f"a {cls} value of the case"


def for_case(case, con, forbid=()) -> Gate:
    """The gate of ``case`` (its key made when it has none)."""
    key, _ = pseudonyms.ensure(case)
    return Gate(key, names(con), forbid)
