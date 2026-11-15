"""Identity resolution: identity values seen in records (observations), grouped into principals (clusters), with the
basis of every link (design section 6.12).

**Observations.** An Observation is one identity value in one record: the record's table and ID, the field it was
read from, its key type (KEY_TYPES), the value as written (``key_raw``), the field's role (valkyrie_ir.fields.ROLES)
and its **subject**: which principal of the record the value describes. Values with one subject in one record
describe one principal (a sign-in record's ``userId`` and ``userPrincipalName``; a UAL record's ``UserId`` and
``UserKey``); every entry of a list of principals (the ``Actor`` list of a UAL record, fields.list_entries) is its own
subject, so a user and an application named in one list are never merged. The parser that writes observations sets
the subject; nothing here guesses it. One subject has one role.

**Links and merges.**

- ``same_value``: the same key in two records (GUIDs compared as 128-bit values, every other key exactly as written).
  The observations are one node.
- ``same_record``: two keys with one subject in one record. These merge.
- ``heuristic``: case-folded UPNs, the ``#EXT#`` guest form of a UPN (``name_home.example#EXT#@tenant``, read as
  ``name@home.example``; the form is not on the schema page), equal display names. Shown as links between clusters
  (Clusters.links), never merged. Case variants of a UPN are distinct keys: two clusters and one link.

A display name never merges anything (two people can share one): it joins the cluster of its subject through
``same_record`` and links clusters only heuristically.

**Labels.** A value that starts with ``ServicePrincipal_`` (UAL actors; the prefix is not documented on the schema
page) gets the label ``service_principal_prefix``; its key type stays as the parser read it.

**Values that identify no one.** The all-zero GUID (NIL_GUID, in any GUID spelling) under a GUID key type cannot
identify a principal: no checked page documents it as a placeholder, but one value shared by unrelated records would
otherwise merge them. Such an observation never acts as a merge key: like a display name it joins only its own
subject's cluster, it links no two records, it never makes a cluster ambiguous, and it carries the label
``non_identifying``.

**Ambiguity.** A cluster that holds two different values of one of CONFLICT_KEYS (object ID, service principal
object ID, PUID, SID or application ID) is ``ambiguous``: some key linked principals that are not one. Two UPNs in
one cluster are not (a renamed user keeps its object ID and PUID).

**The actor subset.** Clusters.actor_subset gives, per record, the clusters in each of the four places of the actor
model, kept apart: ``initiator`` (role ``actor``), ``effective_identity``, ``target`` and ``acting_app`` (role
``client_app``).

**Privacy.** Identity values are untrusted strings and personal data. They stay in memory here; error messages name
the key type, field and record, never a value; Clusters.summary holds counts only. Nothing here writes a file.

IDENTITY_OBS_SCHEMA defines the table ``m365_identity_obs`` of design section 6.4 with the ``subject`` column added;
no pack registers it yet. resolve(con) reads it, and says the case is not evaluable for identities when the store
has no such table. Pure Python: no DuckDB import.
"""

import re
import uuid
from dataclasses import dataclass, field

from valkyrie_ir import fields

# smtp_address (M4 run 1): an e-mail address as message trace writes a sender or recipient; it is not a UPN, so it
# never merges with one (a mailbox's address and its user's UPN can differ)
KEY_TYPES = ("upn", "object_id", "puid", "sid", "mailbox_guid", "app_id", "sp_object_id", "display_name",
             "smtp_address")
GUID_KEYS = ("object_id", "mailbox_guid", "app_id", "sp_object_id")
MERGE_KEYS = tuple(k for k in KEY_TYPES if k != "display_name")
CONFLICT_KEYS = ("object_id", "sp_object_id", "puid", "sid", "app_id")   # two of one of these make a cluster ambiguous
# A GUID that cannot identify a principal: the all-zero GUID, in any spelling. No checked page documents it as a
# placeholder; it is kept as an observation of its record and never links two records.
NIL_GUID = "00000000-0000-0000-0000-000000000000"
LINK_BASES = ("same_value", "same_record", "heuristic")
HEURISTIC_REASONS = ("case_folded_upn", "ext_guest_form", "display_name")
LABELS = ("service_principal_prefix", "non_identifying")
SP_PREFIX = "ServicePrincipal_"
ACTOR_SUBSET = (("actor", "initiator"), ("effective_identity", "effective_identity"), ("target", "target"),
                ("client_app", "acting_app"))
NOT_EVALUABLE = "not evaluable: the case holds no identity observations (no m365_identity_obs table)"

IDENTITY_OBS_TABLE = "m365_identity_obs"
IDENTITY_OBS_SCHEMA = """
CREATE TABLE IF NOT EXISTS m365_identity_obs (
    evidence_id  INTEGER NOT NULL,
    record_table VARCHAR NOT NULL,   -- the table of the record the value was read from
    record_id    VARCHAR NOT NULL,
    field        VARCHAR NOT NULL,   -- the field map's field name
    subject      VARCHAR NOT NULL,   -- which principal of the record the value describes
    key_type     VARCHAR NOT NULL,   -- one of valkyrie_ir.identity.KEY_TYPES
    key_raw      VARCHAR NOT NULL,   -- the value as written
    key_norm     VARCHAR NOT NULL,   -- valkyrie_ir.identity.Observation.key_norm
    role         VARCHAR NOT NULL    -- one of valkyrie_ir.fields.ROLES
);
"""
_TOKEN = re.compile(r"^[a-z][a-z0-9_]{0,63}$")
_SUBJECT = re.compile(r"^[a-z][a-z0-9_]{0,63}(\[[0-9]{1,6}\])?$")


class IdentityError(ValueError):
    """An observation that does not fit. The message names the key type, field and record, never the value."""


def _guid(raw: str) -> str | None:
    try:
        return str(uuid.UUID(raw))
    except (ValueError, AttributeError, TypeError):
        return None


def guest_home(upn: str) -> str | None:
    """The home address a guest UPN of the ``#EXT#`` form stands for (``name_home.example#EXT#@tenant`` gives
    ``name@home.example``), case-folded; None for any other UPN. Heuristic: the last ``_`` is taken as the '@'."""
    local, sep, _tenant = upn.partition("#EXT#@")
    if not sep or "_" not in local:
        return None
    name, _, home = local.rpartition("_")
    return f"{name}@{home}".casefold() if name and "." in home else None


@dataclass(frozen=True)
class Observation:
    record_table: str
    record_id: str
    field: str
    key_type: str
    key_raw: str
    role: str
    subject: str
    synthetic: bool = False   # built by hand for a test, not read from evidence

    def problems(self) -> list[str]:
        where = f"{self.record_table!r} record, field {self.field!r}"
        out = []
        if not isinstance(self.record_table, str) or not _TOKEN.fullmatch(self.record_table):
            out.append("record_table is not a lower-case table name")
        if not isinstance(self.record_id, str) or not self.record_id:
            out.append(f"{where}: no record_id")
        if not isinstance(self.field, str) or not _TOKEN.fullmatch(self.field):
            out.append("field is not a lower-case identifier")
        if self.key_type not in KEY_TYPES:
            out.append(f"{where}: key_type is not one of {KEY_TYPES}")
        if self.role not in fields.ROLES:
            out.append(f"{where}: role is not one of {fields.ROLES}")
        if not isinstance(self.subject, str) or not _SUBJECT.fullmatch(self.subject):
            out.append(f"{where}: subject is not a lower-case name, optionally with a list index")
        if not isinstance(self.key_raw, str) or not self.key_raw.strip():
            out.append(f"{where}: key_raw is empty or not text (a value that is not populated is not an "
                       f"observation)")
        return out

    def check(self) -> "Observation":
        p = self.problems()
        if p:
            raise IdentityError("; ".join(p))
        return self

    @property
    def key_exact(self) -> str:
        """What ``same_value`` compares: a GUID key as its canonical 128-bit text, every other key as written."""
        if self.key_type in GUID_KEYS:
            g = _guid(self.key_raw)
            if g is not None:
                return g
        return self.key_raw

    @property
    def key_norm(self) -> str:
        """The heuristic form: case-folded, white space runs as one space (a GUID key: key_exact)."""
        if self.key_type in GUID_KEYS:
            return self.key_exact.casefold()
        return " ".join(self.key_raw.split()).casefold()

    @property
    def identifying(self) -> bool:
        """False for a value that cannot identify a principal (the all-zero GUID under a GUID key type)."""
        return not (self.key_type in GUID_KEYS and self.key_exact == NIL_GUID)

    @property
    def labels(self) -> tuple[str, ...]:
        out = ("service_principal_prefix",) if self.key_raw.startswith(SP_PREFIX) else ()
        return out if self.identifying else out + ("non_identifying",)

    @property
    def record(self) -> tuple[str, str]:
        return (self.record_table, self.record_id)


def from_list_entries(record_table: str, record_id: str, entries: list[dict], types: dict,
                      synthetic: bool = False) -> tuple[list[Observation], list[dict]]:
    """Observations from the entries of a list of principals (fields.list_entries), one subject per entry
    (``field[index]``), never merged. ``types`` maps an entry's type as written (``type_raw``) to (key type, role or
    None for the field's own role), as the field map's vendor schema gives them: a list that names a user and an
    application can give the application's entry the role ``client_app``. Returns (observations, entries not read,
    each with its index and why: not populated, or a type ``types`` does not map)."""
    out, skipped = [], []
    for e in entries:
        if e.get("state") != "populated":
            skipped.append({"field": e.get("field"), "index": e.get("index"), "why": f"state {e.get('state')}"})
            continue
        kt = types.get(e.get("type_raw"))
        if kt is None:
            skipped.append({"field": e.get("field"), "index": e.get("index"), "why": "type not in the field map"})
            continue
        key_type, role = kt
        value = e.get("value")
        if not isinstance(value, str):
            value = str(value) if isinstance(value, (int, float)) and not isinstance(value, bool) else None
        if value is None or not value.strip():
            skipped.append({"field": e.get("field"), "index": e.get("index"), "why": "value is not text"})
            continue
        out.append(Observation(record_table, record_id, e["field"], key_type, value, role or e["role"],
                               f"{e['field']}[{e['index']}]", synthetic).check())
    return out, skipped


@dataclass
class Member:
    key_type: str
    key_exact: str
    observations: list = field(default_factory=list)   # the Observations of this key in the cluster

    @property
    def records(self) -> list[tuple[str, str]]:
        return sorted({o.record for o in self.observations})


@dataclass
class Cluster:
    cluster_id: str
    members: list            # Members, by key type and key
    record_links: list       # same_record links: {"record_table", "record_id", "subject", "key_types"}
    labels: tuple = ()
    ambiguous: bool = False
    ambiguous_why: tuple = ()  # the key types that conflict

    def keys(self, key_type: str) -> list[str]:
        return [m.key_exact for m in self.members if m.key_type == key_type]


@dataclass(frozen=True)
class Link:
    """A heuristic link between two clusters: never a merge."""
    clusters: tuple
    basis: str
    reason: str
    records: tuple   # the records of the observations on both sides


class _Union:
    def __init__(self):
        self.parent: dict = {}

    def find(self, x):
        self.parent.setdefault(x, x)
        while self.parent[x] != x:
            self.parent[x] = self.parent[self.parent[x]]
            x = self.parent[x]
        return x

    def union(self, a, b):
        ra, rb = self.find(a), self.find(b)
        if ra != rb:
            self.parent[max(ra, rb)] = min(ra, rb)


@dataclass
class Clusters:
    clusters: list = field(default_factory=list)
    links: list = field(default_factory=list)
    observations: list = field(default_factory=list)
    evaluable: bool = True
    reason: str | None = None

    def cluster_of(self, key_type: str, key_raw: str) -> Cluster | None:
        probe = Observation("x", "x", "x", key_type, key_raw, "actor", "x")
        for c in self.clusters:
            for m in c.members:
                if m.key_type == key_type and m.key_exact == probe.key_exact:
                    return c
        return None

    def _cluster_by_obs(self) -> dict:
        return {id(o): c.cluster_id for c in self.clusters for m in c.members for o in m.observations}

    def actor_subset(self, record_table: str, record_id: str) -> dict:
        """The clusters in each place of the actor model for one record, kept apart (ACTOR_SUBSET)."""
        if not self.evaluable:
            return {"not_evaluable": self.reason}
        by_obs = self._cluster_by_obs()
        slot = dict(ACTOR_SUBSET)
        out = {name: [] for _, name in ACTOR_SUBSET}
        for o in self.observations:
            if o.record == (record_table, record_id) and o.role in slot:
                cid = by_obs[id(o)]
                if cid not in out[slot[o.role]]:
                    out[slot[o.role]].append(cid)
        return out

    def summary(self) -> dict:
        """Counts only: no identity value."""
        if not self.evaluable:
            return {"evaluable": False, "reason": self.reason}
        reasons: dict = {}
        for li in self.links:
            reasons[li.reason] = reasons.get(li.reason, 0) + 1
        return {"evaluable": True, "observations": len(self.observations), "clusters": len(self.clusters),
                "ambiguous": sum(1 for c in self.clusters if c.ambiguous),
                "labeled": {lb: sum(1 for c in self.clusters if lb in c.labels) for lb in LABELS},
                "heuristic_links": reasons}


def resolve_observations(observations) -> Clusters:
    """Group observations into clusters (module docstring)."""
    obs = [o.check() for o in observations]
    uf = _Union()

    def node(i: int, o: Observation):
        if o.key_type in MERGE_KEYS and o.identifying:
            return ("key", o.key_type, o.key_exact)
        return ("obs", i)   # a display name, or a value that identifies no one, joins only through its subject

    subjects: dict = {}
    for i, o in enumerate(obs):
        uf.find(node(i, o))
        subjects.setdefault((o.record_table, o.record_id, o.subject), []).append((i, o))
    record_links = []
    for (table, rid, subject), group in subjects.items():
        roles = {o.role for _, o in group}
        if len(roles) > 1:
            raise IdentityError(f"{table!r} record, subject {subject!r}: the values of one subject have the roles "
                                f"{sorted(roles)}; one subject has one role")
        first = node(*group[0])
        for i, o in group[1:]:
            uf.union(first, node(i, o))
        kinds = sorted({o.key_type for _, o in group})
        if len(group) > 1:
            record_links.append(((table, rid, subject), first, kinds))
    groups: dict = {}
    for i, o in enumerate(obs):
        groups.setdefault(uf.find(node(i, o)), []).append(o)

    def order(item):
        root, members = item
        return min((m.key_type, m.key_exact, m.record_table, m.record_id) for m in members)
    clusters, root_to_id = [], {}
    for n, (root, members) in enumerate(sorted(groups.items(), key=order), 1):
        cid = f"cluster-{n}"
        root_to_id[root] = cid
        by_key: dict = {}
        for o in members:
            by_key.setdefault((o.key_type, o.key_exact), Member(o.key_type, o.key_exact)).observations.append(o)
        ms = [by_key[k] for k in sorted(by_key)]
        conflict = tuple(k for k in CONFLICT_KEYS
                         if len({m.key_exact for m in ms if m.key_type == k and m.key_exact != NIL_GUID}) > 1)
        labels = tuple(lb for lb in LABELS if any(lb in o.labels for o in members))
        clusters.append(Cluster(cid, ms, [], labels, bool(conflict), conflict))
    by_id = {c.cluster_id: c for c in clusters}
    for (table, rid, subject), first, kinds in record_links:
        by_id[root_to_id[uf.find(first)]].record_links.append(
            {"record_table": table, "record_id": rid, "subject": subject, "key_types": kinds})
    result = Clusters(clusters, [], obs)
    result.links = _heuristic_links(result)
    return result


def _heuristic_links(res: Clusters) -> list:
    by_obs = res._cluster_by_obs()
    index: dict = {}
    for o in res.observations:
        cid = by_obs[id(o)]
        if o.key_type == "upn":
            index.setdefault(("case_folded_upn", o.key_norm), {}).setdefault(cid, []).append(o)
            home = guest_home(o.key_raw)
            if home is not None:
                index.setdefault(("ext_guest_form", home), {}).setdefault(("guest", cid), []).append(o)
        elif o.key_type == "display_name":
            index.setdefault(("display_name", o.key_norm), {}).setdefault(cid, []).append(o)
    links = set()
    for (reason, key), sides in index.items():
        if reason == "ext_guest_form":
            homes = index.get(("case_folded_upn", key), {})
            for (_g, gcid), gobs in sides.items():
                for hcid, hobs in homes.items():
                    if hcid != gcid:
                        links.add(_link(gcid, hcid, reason, gobs + hobs))
            continue
        ids = sorted(sides, key=_num)
        for a in range(len(ids)):
            for b in range(a + 1, len(ids)):
                links.add(_link(ids[a], ids[b], reason, sides[ids[a]] + sides[ids[b]]))
    return sorted(links, key=lambda li: (_num(li.clusters[0]), _num(li.clusters[1]), li.reason))


def _num(cid: str) -> int:
    return int(cid.rsplit("-", 1)[1])


def _link(a: str, b: str, reason: str, obs) -> Link:
    pair = tuple(sorted((a, b), key=_num))
    return Link(pair, "heuristic", reason, tuple(sorted({o.record for o in obs})))


def resolve(con) -> Clusters:
    """The clusters of the observations in the store's m365_identity_obs table; not evaluable (NOT_EVALUABLE) when
    the store has no such table, never an empty set."""
    have = con.execute("SELECT count(*) FROM information_schema.tables WHERE table_name = ? AND table_schema = 'main'",
                       [IDENTITY_OBS_TABLE]).fetchone()[0]
    if not have:
        return Clusters(evaluable=False, reason=NOT_EVALUABLE)
    rows = con.execute(f"SELECT record_table, record_id, field, key_type, key_raw, role, subject "
                       f"FROM {IDENTITY_OBS_TABLE} ORDER BY evidence_id, record_table, record_id, field, subject"
                       ).fetchall()
    return resolve_observations(Observation(*r) for r in rows)
