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
the output's own text (``vocabulary``: the words of the modules that write the coverage outputs and the report, and
knowledge.common_words), so a mailbox named ``Coverage`` or an alias ``tenant`` neither masks nor refuses the
report's own words; such a name in an output is still an identity value, but it cannot be told apart from them. Matching is on the folded form of valkyrie_ir.sendgrid.privacy (case, accents
and look-alike letters folded, so ``JOSÉ`` matches ``jose``) and on whole tokens: a value never matches inside a
longer word, address or pseudonym (``user-01`` is not found in ``user-01ab23cd``). Every address is found too
(``ADDRESS``: a local part, ``@`` and a domain of two or more labels whose last starts with a letter, in any script,
so ``jo@bücher.example`` is found) whether or not the case holds it; the reference grammar's ``@2026-11-10`` and
Graph's ``@odata.nextLink`` are not addresses.

**Two modes.** ``mask`` (``Gate.mask_text``, ``Gate.mask``: the full report and the coverage result file and output,
which section 8 lets hold pseudonyms): a display or device name in a string value is replaced by its pseudonym under
the case's key; a user principal name or address (of the case or not) refuses the output, as the report and the
coverage result refused an address before the gate (nothing in them is meant to hold one, so one is a fault to show,
not to hide); dict keys are the outputs' own names and are not changed. Two values that would be written with one pseudonym (a
collision of its 8 hex characters) refuse the output (exit 3); values that are not written are never compared. ``refuse``
(``Gate.check``: the shareable report, which holds no identity data, not even a pseudonym): a hit, a pseudonym token
or a value of ``forbid`` (the tenant ID) refuses the output, and the refusal names the class of the hit, never the
value. JSON documents are gated as data, string by string and key by key, before they are serialized (an escaped
``\\u00fc`` would hide a non-ASCII domain from a scan of the serialized text).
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
                      "valkyrie_ir.m365.report", "valkyrie_ir.m365.catalog", "valkyrie_ir.references")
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


def _take(out: dict, cls: str, v) -> None:
    if not isinstance(v, str):
        return
    v = v.strip()
    if not v:
        return
    if "@" not in v and (len(v) < NAME_MIN or not re.search(r"[^\W\d_]", v)):
        return
    out.setdefault(v, cls)


def names(con) -> dict:
    """{value as written: class} of the case's identity values (module docstring); empty without a store."""
    out: dict = {}
    if con is None:
        return out
    from valkyrie_ir import store
    have = store.existing_tables(con)
    if "m365_identity_obs" in have:
        for v, kt in con.execute("SELECT DISTINCT key_raw, key_type FROM m365_identity_obs WHERE key_type IN "
                                 "('upn', 'smtp_address', 'display_name')").fetchall():
            _take(out, "user", v)
    if "m365_signin" in have:
        for upn, dn, raw in con.execute("SELECT upn_raw, user_display_name, raw FROM m365_signin").fetchall():
            _take(out, "user", upn)
            _take(out, "user", dn)
            try:
                d = (json.loads(raw) or {}).get("deviceDetail") if raw else None
            except ValueError:
                d = None
            if isinstance(d, dict):
                _take(out, "device", d.get("displayName"))
    if "m365_dir_audit" in have:
        for ib, tr in con.execute("SELECT initiated_by, target_resources FROM m365_dir_audit").fetchall():
            for blob in (ib, tr):
                try:
                    v = json.loads(blob) if blob else None
                except ValueError:
                    continue
                for o in _walk_users(v):
                    _take(out, "user", o.get("userPrincipalName"))
                    _take(out, "user", o.get("displayName"))
    if "m365_snap_object" in have:
        for attrs, raw in con.execute("SELECT attrs, raw FROM m365_snap_object").fetchall():
            for blob in (attrs, raw):
                try:
                    o = json.loads(blob) if blob else None
                except ValueError:
                    continue
                if isinstance(o, dict):
                    for k in SNAPSHOT_KEYS:
                        _take(out, "user", o.get(k))
    if "m365_ual" in have:
        for (ad,) in con.execute("SELECT audit_data FROM m365_ual WHERE audit_data IS NOT NULL AND "
                                 "CAST(audit_data AS VARCHAR) LIKE '%DeviceProperties%'").fetchall():
            try:
                props = (json.loads(ad) or {}).get("DeviceProperties")
            except (ValueError, AttributeError):
                continue
            for p in props if isinstance(props, list) else ():
                if isinstance(p, dict) and p.get("Name") in DEVICE_PROPERTY_NAMES:
                    _take(out, "device", p.get("Value"))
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
        vocab = vocabulary()
        for v, cls in name_set.items():
            f = _fold(v)
            if not f or f in self.classes:
                continue
            if "@" not in f and " " not in f and f in vocab:
                continue
            self.classes[f] = (cls, v)
        self.forbid = tuple(_fold(f) for f in forbid if f)
        alts = sorted(self.classes, key=len, reverse=True)
        self._names = re.compile("(?<![\\w@])(?:" + "|".join(re.escape(a) for a in alts) + ")(?![\\w@]|[.-]\\w)") \
            if alts else None
        self.hits: dict = {}      # class -> count, over every call
        self._written: dict = {}  # pseudonym -> normalized value, of every pseudonym written

    def _token(self, cls: str, value: str) -> str:
        t = pseudonyms.token(self.key, cls, value)
        n = pseudonyms.normalized(value)
        if self._written.setdefault(t, n) != n:
            raise pseudonyms.PseudonymError(f"two {cls} values would be written with the pseudonym {t} (a collision "
                                            f"of its 8 hex characters); nothing was written")
        return t

    def _spans(self, t, tokens: bool):
        spans = []
        if self._names is not None:
            for m in self._names.finditer(t.fold):
                cls, value = self.classes[m.group(0)]
                spans.append((m.start(), m.end(), cls, value))
        for m in ADDRESS.finditer(t.fold):
            if not any(a <= m.start() < b for a, b, *_ in spans):
                spans.append((m.start(), m.end(), "address", m.group(0)))
        if tokens:
            for m in pseudonyms.TOKEN.finditer(t.fold):
                spans.append((m.start(), m.end(), "pseudonym", None))
            for f in self.forbid:
                i = t.fold.find(f)
                while i >= 0:
                    spans.append((i, i + len(f), "tenant ID", None))
                    i = t.fold.find(f, i + 1)
        out, end = [], -1
        for s in sorted(spans):
            if s[0] >= end:
                out.append(s)
                end = s[1]
        return out

    def mask_text(self, s: str, what: str = "the output") -> str:
        """``s`` with every display or device name of the case replaced by its pseudonym; an address (a UPN or
        address of the case, or any other) refuses ``what`` (module docstring)."""
        from valkyrie_ir.sendgrid import privacy
        if not isinstance(s, str) or not s:
            return s
        t = privacy.Text(s)
        spans = self._spans(t, tokens=False)
        if not spans:
            return s
        for _a, _b, cls, value in spans:
            if cls == "address" or "@" in value:
                raise GateRefusal(f"refusing to write {what}: it holds an address (the identity gate); nothing was "
                                  f"written")
        for _a, _b, cls, _v in spans:
            self.hits[cls] = self.hits.get(cls, 0) + 1
        shown, _ = t.apply([(a, b, self._token(cls, value)) for a, b, cls, value in spans])
        return shown

    def mask(self, obj, what: str = "the output"):
        """``obj`` (a JSON-like value) with every string value masked as mask_text does; keys are kept."""
        if isinstance(obj, str):
            return self.mask_text(obj, what)
        if isinstance(obj, (list, tuple)):
            return [self.mask(x, what) for x in obj]
        if isinstance(obj, dict):
            return {k: self.mask(v, what) for k, v in obj.items()}
        return obj

    def found(self, obj) -> list:
        """The classes of what refuse mode finds in ``obj`` (a string or a JSON-like value), sorted, each once."""
        from valkyrie_ir.sendgrid import privacy
        got = set()

        def walk(o):
            if isinstance(o, str):
                if o:
                    got.update(cls for *_x, cls, _t in self._spans(privacy.Text(o), tokens=True))
            elif isinstance(o, (list, tuple)):
                for x in o:
                    walk(x)
            elif isinstance(o, dict):
                for k, v in o.items():
                    walk(k)
                    walk(v)
        walk(obj)
        return sorted(got)

    def check(self, obj, what: str) -> None:
        """Refuse ``obj`` when it holds an identity value, an address, a pseudonym or a forbidden value."""
        got = self.found(obj)
        if got:
            raise GateRefusal(f"refusing to write {what}: it holds {', '.join(got)} (the identity gate); nothing was "
                              f"written")


def for_case(case, con, forbid=()) -> Gate:
    """The gate of ``case`` (its key made when it has none)."""
    key, _ = pseudonyms.ensure(case)
    return Gate(key, names(con), forbid)
