"""``m365 restricted`` (design sections 7 and 8): the restricted folder of the Microsoft 365 pack, the one output that
holds the case's identities in clear beside their pseudonyms, and the deletion of a restricted folder of the pack.

**``--include-personal-data``** writes ``analysis/valkyrie/restricted/m365-<time>/`` (mode 0700, files 0600, through
valkyrie_ir.m365.timeline.restricted_folder and write_files, so every path passes Case.guard_output and none is under
evidence) with:

- ``pseudonyms.csv``: the pseudonym map: the pseudonym under the case's key of every value of the case that the
  pack's outputs pseudonymize, with its class, the value in clear and where the value was read. It is made by the
  rules the outputs use: the columns the timeline export and the pivot result pseudonymize
  (valkyrie_ir.m365.timeline.FAMILIES: IP addresses as ``ip-``, device IDs and sign-in device names as ``device-``,
  message IDs as ``msg-``), every identity observation of ``m365_identity_obs`` whose key type has a class
  (timeline.KEY_CLASS: user principal names, addresses, display names, user object IDs, PUIDs, SIDs and mailbox GUIDs
  as ``user-``, of every record table, snapshot objects included), the identity name set the gate masks with
  (valkyrie_ir.m365.identity_gate.names) and the owner principal sets of the coverage cells
  (valkyrie_ir.m365.coverage_rules.owner_tokens). A value the case does not hold (a selector typed for ``m365
  pivot`` that matches nothing) is not in it. Two values that would share one pseudonym refuse the
  folder (exit 3, nothing written), as they refuse every output that writes pseudonyms.
- ``devices.csv``: the device IDs and device names of the case (sign-in ``deviceDetail`` and the UAL
  ``DeviceProperties`` names of the gate's name set), each with its pseudonym and where it was read.
- ``ip_addresses.csv``: the IP addresses of the records by family and column, each with its pseudonym, IP class
  (valkyrie_ir.ipclass), the AS number and country of the case's IP intelligence where a network matches ("stated by
  analyst, not reproduced"), and the record count.
- ``snapshot_objects.jsonl``: the snapshot objects of ``m365_snap_object`` as parsed, with their evidence id,
  ordinal, kind and object key.
- ``README.txt``: what the folder holds.

The key itself is never written. CSV cells are neutralized as the SendGrid CSV tables are (a cell a spreadsheet would
read as a formula starts with ``'``) and the JSON Lines are ASCII JSON, so no text of the case is followed as an
instruction or a formula.

**``--delete DIR``** removes one restricted folder of the pack, ``m365-<time>`` (this command) or ``timeline-<time>``
(``m365 timeline --include-personal-data``; Q68), and only one whose files an audit entry of that command recorded:
the folder must be a real directory directly in ``analysis/valkyrie/restricted/`` and hold only regular files that the
log records; each file is hashed, checked by Case.guard_output and removed, then the folder. Nothing is deleted when a
check fails. The caller records the deletion with each file's SHA-256 (``m365 restricted (delete)``), so ``verify``
stops expecting the files.

No network, and nothing is read from outside the case.
"""

import csv
import io
import json
import os
import stat
from pathlib import Path

from valkyrie_ir.case import CaseError

PREFIX = "m365"
DELETE_COMMAND = "m365 restricted (delete)"
COMMAND = "m365 restricted"
# folder prefix -> the command whose audit entries record its files
FOLDERS = {"m365-": COMMAND, "timeline-": "m365 timeline"}
MAP_COLUMNS = ("class", "pseudonym", "value", "read_from")
DEVICE_COLUMNS = ("kind", "pseudonym", "value", "read_from")
IP_COLUMNS = ("pseudonym", "value", "ip_class", "asn", "country", "family", "column", "records")
README = """This folder was written by valkyrie-ir m365 restricted --include-personal-data.

It holds personal data in clear: the pseudonym map of the case (each pseudonym the Microsoft 365 outputs write, with
the value it stands for), device IDs and names, user IP addresses and the snapshot objects as parsed. The pseudonym
key is not in it. Keep the folder inside the case and share it only with people who need it. The audit log records
each file with its SHA-256; 'valkyrie-ir m365 restricted CASE --delete DIR' removes the folder and records that.

pseudonyms.csv: {pseudonyms:,} pseudonym(s) of {values:,} value(s): class, pseudonym, value, where it was read
devices.csv: {devices:,} device ID(s) and name(s), with their pseudonyms and where they were read
ip_addresses.csv: {ips:,} IP address(es) by family and column, with pseudonym, IP class, ASN and country
snapshot_objects.jsonl: {objects:,} snapshot object(s) as parsed
"""


class RestrictedError(CaseError):
    pass


class _Map:
    """Pseudonyms by value under one key; a collision refuses (as the outputs refuse it)."""

    def __init__(self, key: bytes):
        self.key = key
        self.by_token: dict = {}   # pseudonym -> {"class", "norm", "values": {value: set(read_from)}}

    def add(self, cls: str, value, read_from: str) -> str | None:
        from valkyrie_ir import pseudonyms
        if value is None or (isinstance(value, str) and not value.strip()):
            return None
        value = str(value)
        t = pseudonyms.token(self.key, cls, value)
        n = pseudonyms.normalized_for(cls, value)
        e = self.by_token.setdefault(t, {"class": cls, "norm": n, "values": {}})
        if e["norm"] != n:
            raise RestrictedError(f"two {cls} values would have the pseudonym {t} (a collision of its "
                                  f"{pseudonyms.HEX} hex characters); nothing was written")
        e["values"].setdefault(value, set()).add(read_from)
        return t

    def rows(self) -> list:
        out = []
        for t, e in sorted(self.by_token.items(), key=lambda x: (x[1]["class"], x[0])):
            for v, where in sorted(e["values"].items()):
                out.append([e["class"], t, v, "; ".join(sorted(where))])
        return out


def build(case, con, key: bytes) -> dict:
    """Everything ``--include-personal-data`` writes, as data (module docstring)."""
    from valkyrie_ir import identity, ipintel, store
    from valkyrie_ir.m365 import coverage_rules, identity_gate, licenses, timeline
    m = _Map(key)
    have = set(store.existing_tables(con))
    nets = ipintel.networks(con)
    rows = timeline.rows(con)
    timeline.with_identities(con, rows, identity.resolve(con))
    devices: dict = {}
    ips: dict = {}
    for r in rows:
        spec = timeline.FAMILIES[r["family"]]
        for col, how in spec["columns"].items():
            v = r["fields"].get(col)
            if v is None or (isinstance(v, str) and not v.strip()):
                continue
            where = f"{spec['table']}.{col}"
            if how == "ip":
                t = m.add("ip", v, where)
                f = timeline.ip_facts(v, nets, t)
                k = (str(v), r["family"], col)
                got = ips.setdefault(k, [t, str(v), f["class"], f["asn"], f["country"], r["family"], col, 0])
                got[7] += 1
            elif how == "device_id":
                t = m.add("device", v, where)
                devices.setdefault(("device_id", str(v)), ["device_id", t, str(v), set()])[3].add(where)
            elif how == "msg":
                m.add("msg", v, where)
        if r.get("device_name"):
            where = "m365_signin.raw deviceDetail.displayName"
            t = m.add("device", r["device_name"], where)
            devices.setdefault(("device_name", r["device_name"]), ["device_name", t, r["device_name"], set()])[3].add(
                where)
    if "m365_identity_obs" in have:
        for kt, v, table, field in con.execute(
                "SELECT DISTINCT key_type, key_raw, record_table, field FROM m365_identity_obs WHERE key_raw IS NOT "
                "NULL ORDER BY 1, 2, 3, 4").fetchall():
            cls = timeline.KEY_CLASS.get(kt)
            if cls:
                m.add(cls, v, f"m365_identity_obs {kt} ({table}.{field})")
    names = identity_gate.names(con)
    for v, cls in names.items():
        where = names.fields.get(v) or "identity name set"
        t = m.add(cls, v, where)
        if cls == "device" and t:
            devices.setdefault(("device_name", v.strip()), ["device_name", t, v.strip(), set()])[3].add(where)
    if "m365_snap_object" in have:
        st = licenses.state(case, con)
        users = coverage_rules._user_classes(st)
        if users:
            for _k, _tok, ident in coverage_rules.owner_tokens(key, st, users):
                m.add("user", ident, "coverage owner principal set (graph.user_licenses)")
        objects = [{"evidence_id": eid, "ordinal": n, "kind": kind, "object_key": ok, "raw": json.loads(raw)}
                   for eid, n, kind, ok, raw in con.execute(
                       "SELECT evidence_id, ordinal, kind, object_key, CAST(raw AS VARCHAR) FROM m365_snap_object "
                       "ORDER BY evidence_id, ordinal").fetchall()]
    else:
        objects = []
    devs = [[k, t, v, "; ".join(sorted(w))] for k, t, v, w in sorted(devices.values(), key=lambda x: x[:3])]
    return {"map": m.rows(), "pseudonyms": len(m.by_token), "devices": devs,
            "ips": sorted(ips.values(), key=lambda x: (x[5], x[6], x[1])), "objects": objects}


def _csv(header, rows) -> str:
    from valkyrie_ir.sendgrid.report import _safe_cell
    buf = io.StringIO()
    w = csv.writer(buf, lineterminator="\n")
    w.writerow(header)
    for r in rows:
        w.writerow([_safe_cell(x) if x is not None else "" for x in r])
    return buf.getvalue()


def files(got: dict) -> list:
    """[(name, text)] of the folder (module docstring)."""
    objs = "".join(json.dumps(o, ensure_ascii=True, sort_keys=True) + "\n" for o in got["objects"])
    return [("pseudonyms.csv", _csv(MAP_COLUMNS, got["map"])),
            ("devices.csv", _csv(DEVICE_COLUMNS, got["devices"])),
            ("ip_addresses.csv", _csv(IP_COLUMNS, got["ips"])),
            ("snapshot_objects.jsonl", objs),
            ("README.txt", README.format(pseudonyms=got["pseudonyms"], values=len(got["map"]),
                                         devices=len(got["devices"]), ips=len(got["ips"]),
                                         objects=len(got["objects"])))]


def write(case, con, key: bytes, stamp: str) -> tuple:
    """(folder, [paths], counts): the restricted folder, written (module docstring)."""
    from valkyrie_ir.m365 import timeline
    got = build(case, con, key)
    out = files(got)
    folder = timeline.restricted_folder(case, PREFIX, stamp)
    try:
        paths = timeline.write_files(case, folder, out)
    except BaseException:
        try:
            os.rmdir(case.guard_output(folder))
        except OSError:
            pass
        raise
    counts = {"pseudonyms": got["pseudonyms"], "values": len(got["map"]), "devices": len(got["devices"]),
              "ip_addresses": len(got["ips"]), "snapshot_objects": len(got["objects"])}
    return folder, paths, counts


# ----- delete -------------------------------------------------------------------------------------------------------

def folder_of(case, directory) -> tuple:
    """(folder, command): the restricted folder ``directory`` names, and the command whose entries record its files.
    Raises RestrictedError for anything but a folder of FOLDERS directly in ``analysis/valkyrie/restricted/``."""
    base = case.analysis_dir / "restricted"
    p = Path(directory)
    if not p.is_absolute() and not os.path.lexists(p) and os.path.lexists(case.root / p):
        p = case.root / p
    d = base / Path(os.path.abspath(p)).name
    command = next((c for pre, c in FOLDERS.items() if d.name.startswith(pre)), None)
    if command is None or os.path.realpath(p) != os.path.realpath(d):
        raise RestrictedError(f"{directory} is not a restricted folder of the Microsoft 365 pack (expected "
                              f"{base}/m365-<time> or {base}/timeline-<time>). Nothing was deleted.")
    try:
        st = os.lstat(d)
    except FileNotFoundError:
        raise RestrictedError(f"{d} does not exist. Nothing was deleted.") from None
    if stat.S_ISLNK(st.st_mode) or not stat.S_ISDIR(st.st_mode):
        raise RestrictedError(f"{d} is not a directory (a link is never followed). Nothing was deleted.")
    return d, command


def retire(case, d: Path, recorded: dict, deleted: list) -> Path:
    """Delete the restricted folder ``d`` (folder_of). ``recorded`` maps every file the folder's command recorded
    (case-relative path) to its SHA-256. Each file is hashed, checked by Case.guard_output and removed, and appended
    to ``deleted`` as {path, sha256, recorded_sha256} (sha256 None for a file already gone); then the folder is
    removed. Nothing is deleted when a check fails."""
    from valkyrie_ir.hashing import sha256_file
    prefix = case.rel(d) + "/"
    want = {path: sha for path, sha in recorded.items() if path.startswith(prefix)}
    if not want:
        raise RestrictedError(f"no audit entry recorded files in {d}; only a restricted folder made by valkyrie-ir "
                              f"can be deleted this way. Nothing was deleted.")
    present = sorted(os.scandir(d), key=lambda e: e.name)
    extra = [e.name for e in present if case.rel(d / e.name) not in want or not e.is_file(follow_symlinks=False)]
    if extra:
        raise RestrictedError(f"{d} holds entries that no audit entry recorded or that are not regular files "
                              f"({', '.join(extra[:10])}); move them out first. Nothing was deleted.")
    targets = [case.guard_output(Path(e.path)) for e in present]   # every check before the first removal
    case.guard_output(d)
    names = {e.name for e in present}
    for path, sha in sorted(want.items()):
        if Path(path).name not in names:
            deleted.append({"path": path, "sha256": None, "recorded_sha256": sha})
    for e, target in zip(present, targets):
        path = case.rel(d / e.name)
        now = sha256_file(target)[0]
        os.remove(case.guard_output(target))
        deleted.append({"path": path, "sha256": now, "recorded_sha256": want[path]})
    os.rmdir(case.guard_output(d))
    return d
