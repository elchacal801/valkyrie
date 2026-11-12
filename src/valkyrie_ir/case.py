"""Case layout, manifest and the evidence write guard.

Layout (created by ``valkyrie-ir case init``)::

    <case>/case.json                 manifest: case id, evidence files, hashes, acquisition metadata
    <case>/evidence/                 put exports here and make them read-only (never written by VALKYRIE)
    <case>/analysis/valkyrie/        derived store (evidence.duckdb), extracted zip members, result tables
    <case>/reports/                  generated reports
    <case>/logs/valkyrie-audit.jsonl hash-chained audit log

VALKYRIE writes only to ``case.json`` and below ``analysis/``, ``reports/`` and ``logs/``. Every output path is
checked by :meth:`Case.guard_output` before it is opened, after resolving symlinks, so an output can never land in an
evidence directory or on an evidence file. Output directories that are symlinks are refused.

Paths inside the case are recorded relative to the case root (``evidence/a.csv``, ``case.json``) in the manifest and
in the audit log, and resolved against the case being opened, so a copied or moved case checks its own files.
Evidence outside the case keeps its absolute path.

:meth:`Case.open` refuses a case that a later valkyrie-ir wrote (:func:`newer_case`), and a case.json that no
valkyrie-ir wrote (:func:`manifest_damage`), before it creates, locks or records anything, so the refused command
leaves the case as it was.
"""

import hashlib
import json
import os
import re
from pathlib import Path

from valkyrie_ir import __version__
from valkyrie_ir.audit import utc_now
from valkyrie_ir.hashing import sha256_file

CASE_FILE = "case.json"
OUTPUT_DIRS = ("analysis", "reports", "logs")
_CASE_ID = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,63}")   # matched against the whole value (fullmatch)

# What this version reads in case.json. A case that states anything else was written by a later valkyrie-ir.
KNOWN_ROLES = ("parsed", "container", "member-not-parsed", "member-skipped", "member-duplicate", "recognized")
# The highest store layout this version reads. An entry is held to the store_schema of its source type in the
# source-type registry (every SendGrid type: 2), and an entry that states no store_schema is read as schema 2
# (registry.DEFAULT_STORE_SCHEMA), as every entry of 0.2.0.dev1 and every SendGrid entry of later versions.
MAX_STORE_SCHEMA = 3
# What makes a case need valkyrie-ir 0.3.0 or later to read it: an evidence entry of a pack below, or with a role
# below, or a top-level key below. Case.save then writes top-level min_reader MIN_READER_V030; a case with none of
# these (every SendGrid-only case) gets no min_reader, so that 0.2.0.dev1 still reads it.
MIN_READER_V030 = "0.3.0"
V030_PACKS = ("m365", "ipintel")
V030_ROLES = ("recognized",)
V030_KEYS = ("declarations",)
_REASONS_SHOWN = 5        # reasons a refusal lists; it counts the rest


class CaseError(Exception):
    """A user-facing error about the case or its evidence."""


# The signal that interrupted the running command (set by the command line's handlers), so that code which turns an
# error of a library into a recorded result can tell an interruption from a failure of the file it reads.
SIGNAL: list = [None]


class Interrupted(KeyboardInterrupt):
    """SIGINT, SIGTERM or SIGHUP, raised like Ctrl-C so that the interrupted command cleans up and records the
    failure."""

    def __init__(self, signum: int):
        super().__init__(signum)
        self.signum = signum


def interrupt_error(exc: BaseException) -> bool:
    """Whether ``exc`` is how DuckDB reports a query that a signal interrupted."""
    first = (str(exc).splitlines() or [""])[0]
    return type(exc).__name__ == "InterruptException" or first.upper().startswith("INTERRUPT")


def raise_if_interrupted(exc: BaseException | None = None) -> None:
    """Raise Interrupted when a signal arrived (SIGNAL), or when ``exc`` is DuckDB's report of an interrupted query:
    for an ``except`` block that would otherwise record the error as a property of the file being read."""
    if SIGNAL[0] is not None:
        raise Interrupted(SIGNAL[0]) from None
    if exc is not None and interrupt_error(exc):
        raise KeyboardInterrupt() from None


# ----- versions written by later valkyrie-ir releases ------------------------------------------------------------
# A version number as PEP 440 writes it: epoch, release, pre-release, post-release, development release, local label.
_VERSION = re.compile(r"v?(?:(\d+)!)?(\d+(?:\.\d+)*)"
                      r"(?:[-_.]?(a|alpha|b|beta|c|rc|pre|preview)[-_.]?(\d*))?"
                      r"(?:-(\d+)|[-_.]?(post|rev|r)[-_.]?(\d*))?"
                      r"(?:[-_.]?(dev)[-_.]?(\d*))?"
                      r"(?:\+[a-z0-9]+(?:[-_.][a-z0-9]+)*)?", re.IGNORECASE | re.ASCII)
_PRE_RANK = {"a": 0, "alpha": 0, "b": 1, "beta": 1, "c": 2, "rc": 2, "pre": 2, "preview": 2}


def _number(digits: str | None) -> tuple:
    """A run of ASCII digits as a key in numeric order, however many digits it has (``int()`` refuses a string of
    more than 4,300 digits): without its leading zeros, ordered by length and then digit by digit. None is 0."""
    d = (digits or "").lstrip("0")
    return len(d), d


_ZERO = _number("0")


def version_key(text) -> tuple | None:
    """A sort key for a version number in PEP 440 order (0.10.0 after 0.9.0, 0.2 equal to 0.2.0, 0.3.0.dev1 and
    0.3.0rc1 before 0.3.0, 0.3.0.post1 after it), or None when ``text`` is not one. The local label is ignored. A
    number of any length is compared by its value."""
    m = _VERSION.fullmatch(text) if isinstance(text, str) else None
    if m is None:
        return None
    epoch, release, pre, pre_n, post_implicit, post, post_n, dev, dev_n = m.groups()
    parts = [_number(x) for x in release.split(".")]
    while len(parts) > 1 and parts[-1] == _ZERO:
        parts.pop()
    if pre:
        pre_key = (1, _PRE_RANK[pre.lower()], _number(pre_n))
    else:   # a development release of X sorts before every pre-release of X; X itself after them
        pre_key = (0,) if dev and post_implicit is None and not post else (2,)
    if post_implicit is not None or post:
        post_key = (1, _number(post_implicit if post_implicit is not None else post_n))
    else:
        post_key = (0,)
    dev_key = (0, _number(dev_n)) if dev else (1,)
    return _number(epoch), tuple(parts), pre_key, post_key, dev_key


def _reader_key(version: str) -> tuple:
    """The key of the version this reader counts as: a development or pre-release build reads what its release reads
    (0.2.0.dev1 opens a case that needs 0.2.0)."""
    key = version_key(version)
    if key is None:
        raise ValueError(f"valkyrie-ir version {version!r} is not a version number")
    epoch, release, _pre, post, _dev = key
    return epoch, release, (2,), post, (1,)


def _shown(value, limit: int = 80) -> str:
    """A value from case.json as a message shows it: a string as a Python literal and anything else as JSON, so that
    control, format and line-break characters are escaped; cut at ``limit`` characters."""
    s = repr(value) if isinstance(value, str) else json.dumps(value, ensure_ascii=True, default=str)
    return s if len(s) <= limit else s[:limit] + "…"


def newer_case(data: dict, version: str | None = None) -> tuple[str | None, list[str]]:
    """Why valkyrie-ir ``version`` cannot read this manifest, which a later valkyrie-ir wrote: (the version the case
    states that it needs, when that is later than ``version``, else None; the reasons). The reasons are empty for a
    case that this version or an earlier one wrote. A later version states what it needs in a top-level
    ``min_reader``; an evidence entry whose ``source_type`` or ``role`` this version does not know, or whose
    ``store_schema`` is above the store schema of its source type in the registry (at most MAX_STORE_SCHEMA; 2 for an
    entry whose source type is not known), also needs a later version. ``version`` defaults to this version."""
    from valkyrie_ir import registry

    mine = _reader_key(__version__ if version is None else version)
    needed, reasons = None, []
    if "min_reader" in data:
        want = data["min_reader"]
        key = version_key(want)
        if key is None:
            reasons.append(f"case.json states min_reader {_shown(want)}, which is not a version number this version "
                           f"can compare")
        elif key > mine:   # the pattern admits ASCII letters, digits and . _ - + ! only
            needed = want if len(want) <= 64 else want[:64] + "…"
            reasons.append(f"case.json states min_reader {needed}")
    known_sources = set(registry.source_names())
    evidence = data.get("evidence")
    for i, e in enumerate(evidence if isinstance(evidence, list) else []):
        if not isinstance(e, dict):
            continue   # Case.open refuses such a manifest as damaged
        eid = e.get("evidence_id")
        which = f"evidence {eid}" if isinstance(eid, int) and not isinstance(eid, bool) else \
            f"evidence entry {i + 1} (evidence_id {_shown(eid)})"
        st = e.get("source_type")
        if "source_type" in e and not (isinstance(st, str) and st in known_sources):
            reasons.append(f"{which} has source_type {_shown(st)}, which this version does not know")
        role = e.get("role")
        if "role" in e and not (isinstance(role, str) and role in KNOWN_ROLES):
            reasons.append(f"{which} has role {_shown(role)}, which this version does not know")
        schema = e.get("store_schema")
        limit = min(MAX_STORE_SCHEMA, registry.store_schema(st) or registry.DEFAULT_STORE_SCHEMA)
        if "store_schema" in e and not (isinstance(schema, (int, float)) and not isinstance(schema, bool)
                                        and schema <= limit):
            what = f" for source_type {_shown(st)}" if isinstance(st, str) and st in known_sources else ""
            reasons.append(f"{which} has store_schema {_shown(schema)}; this version reads store_schema "
                           f"{limit} and earlier{what}")
    return needed, reasons


def min_reader_needed(data: dict) -> str | None:
    """The min_reader that a manifest's content calls for (K3 of the v0.3.0 design), or None: MIN_READER_V030 when an
    evidence entry belongs to a pack of V030_PACKS (by its source type in the registry) or has a role of V030_ROLES,
    or when the manifest has a top-level key of V030_KEYS."""
    from valkyrie_ir import registry

    if any(k in data for k in V030_KEYS):
        return MIN_READER_V030
    evidence = data.get("evidence")
    for e in evidence if isinstance(evidence, list) else []:
        if not isinstance(e, dict):
            continue
        if e.get("role") in V030_ROLES:
            return MIN_READER_V030
        st = e.get("source_type")
        s = registry.source_type(st) if isinstance(st, str) else None
        if s is not None and s.pack in V030_PACKS:
            return MIN_READER_V030
    return None


def later_reader_for(source_type: str, version: str | None = None) -> str | None:
    """The min_reader that an entry of ``source_type`` gives a case (min_reader_needed) when this version (or
    ``version``) is earlier than it, else None. Intake refuses such a source type before it changes anything:
    Case.save would refuse to write the manifest, as this version could not open the case it wrote."""
    need = min_reader_needed({"evidence": [{"source_type": source_type, "role": "parsed"}]})
    mine = _reader_key(__version__ if version is None else version)
    return need if need is not None and version_key(need) > mine else None


def _listed(reasons: list[str]) -> str:
    """Every reason counted, the first few listed."""
    shown = "; ".join(reasons[:_REASONS_SHOWN])
    if len(reasons) > _REASONS_SHOWN:
        shown += f"; and {len(reasons) - _REASONS_SHOWN:,} more"
    return shown


def newer_case_message(needed: str | None, reasons: list[str], version: str | None = None) -> str:
    """The refusal for a case that a later valkyrie-ir wrote: every reason is counted, the first few are listed."""
    version = __version__ if version is None else version
    need = f"valkyrie-ir {needed} or later" if needed else "a later valkyrie-ir"
    use = f"valkyrie-ir {needed} or later" if needed else "the valkyrie-ir release that wrote it, or a later one"
    return (f"this case needs {need}; this is valkyrie-ir {version}, which does not open it ({_listed(reasons)}). "
            f"Nothing was changed. Open the case with {use}.")


def _json_kind(value) -> str:
    if isinstance(value, bool) or value is None:
        return json.dumps(value)
    return {dict: "an object", list: "a list", str: "a string"}.get(type(value), "a number")


def _is_int(v) -> bool:
    return isinstance(v, int) and not isinstance(v, bool)


def _text(v) -> bool:
    """A string a path or a name can be: no NUL character."""
    return isinstance(v, str) and "\x00" not in v


# The keys of an evidence entry that code reads as a given type whatever the source type: (keys, what the value must
# be, the test). A key that is absent or null passes; the keys every entry has are checked apart.
_ENTRY_TYPES = (
    (("realpath", "extracted_path"), "a path (a string without a NUL character)", _text),
    (("sha256", "container_sha256", "source_type", "role", "reason", "custody",
      "intake_utc", "requested_start", "requested_end", "collected_utc", "filter", "received_from", "note",
      "assume_tz", "ts_format", "encoding", "aggregated_by", "ts_min_utc", "ts_max_utc"),
     "a string", lambda v: isinstance(v, str)),
    (("size_bytes", "records_parsed", "records_rejected", "records_rejected_invalid_encoding", "ts_unparsed",
      "ts_implausible", "lines_unaccounted", "records_upper_bound", "stats_rows", "days", "container_evidence_id",
      "duplicate_of", "same_content_as", "keys_not_listed"),
     "an integer", _is_int),
    (("header", "members", "duplicate_header_names", "fields_not_in_export", "key_fields_not_in_export"),
     "a list of strings", lambda v: isinstance(v, list) and all(isinstance(x, str) for x in v)),
    (("column_map", "column_notes"),
     "an object of strings", lambda v: isinstance(v, dict) and all(isinstance(x, str) for x in v.values())),
    (("column_positions", "alias_conflicts"),
     "an object of integers", lambda v: isinstance(v, dict) and all(_is_int(x) for x in v.values())),
    (("column_alternates",),
     "an object of lists of strings",
     lambda v: isinstance(v, dict) and all(isinstance(x, list) and all(isinstance(y, str) for y in x)
                                           for x in v.values())),
    (("line_accounting", "line_stats", "ts_plausible_range", "attempt_options"), "an object",
     lambda v: isinstance(v, dict)),
    (("annotations", "retries"), "a list of objects",
     lambda v: isinstance(v, list) and all(isinstance(x, dict) for x in v)),
    (("sidecars",), "a list of objects with 'path', 'sha256' and 'role' strings",
     lambda v: isinstance(v, list) and all(
         isinstance(x, dict) and _text(x.get("path")) and isinstance(x.get("sha256"), str)
         and isinstance(x.get("role"), str) and (x.get("realpath") is None or _text(x.get("realpath")))
         for x in v)),
)


def manifest_damage(data) -> list[str]:
    """Why ``data`` (case.json as read) is not a manifest that any valkyrie-ir wrote, or [] when it is one: a JSON
    object with a ``case_id`` string, whose ``evidence_dirs`` (when present) is a list of strings and whose
    ``evidence`` (when present) is a list of objects, each with an integer ``evidence_id`` that no other entry has, a
    ``path`` string, a ``source_type`` and a ``role``. Every entry every valkyrie-ir release wrote has these four
    keys; the values of ``source_type`` and ``role`` are checked by :func:`newer_case`. The other keys that are read
    whatever the source type (_ENTRY_TYPES) must hold the kind of value valkyrie-ir writes there, and
    ``declarations`` (when present) must be as ``m365 declare`` writes it (declarations.damage)."""
    if not isinstance(data, dict):
        return [f"it holds {_json_kind(data)}, not an object"]
    evidence = data.get("evidence", [])
    if not isinstance(evidence, list):
        return [f"its 'evidence' is {_json_kind(evidence)}, not a list"]
    out = []
    if not isinstance(data.get("case_id"), str):
        out.append("it has no 'case_id' string")
    dirs = data.get("evidence_dirs", [])
    if not (isinstance(dirs, list) and all(_text(d) for d in dirs)):
        out.append("its 'evidence_dirs' is not a list of strings")
    if "declarations" in data:   # m365 declare's statements, read by the coverage window (valkyrie_ir.declarations)
        from valkyrie_ir import declarations
        out += declarations.damage(data["declarations"])
    seen: set = set()
    for i, e in enumerate(evidence, 1):
        if not isinstance(e, dict):
            out.append(f"evidence entry {i} is {_json_kind(e)}, not an object")
            continue
        eid = e.get("evidence_id")
        good_id = isinstance(eid, int) and not isinstance(eid, bool)
        which = f"evidence {eid}" if good_id else f"evidence entry {i}"
        missing = [k for k in ("evidence_id", "path", "source_type", "role") if k not in e]
        if missing:
            out.append(f"{which} has no {', '.join(missing)}")
        if "evidence_id" in e and not good_id:
            out.append(f"{which} has evidence_id {_shown(eid)}, not an integer")
        if "path" in e and not _text(e["path"]):
            out.append(f"{which} has path {_shown(e['path'])}, not a string" if not isinstance(e["path"], str) else
                       f"{which} has a path that holds a NUL character")
        if good_id:
            if eid in seen:
                out.append(f"evidence_id {eid} is given to more than one entry")
            seen.add(eid)
        for keys, kind, test in _ENTRY_TYPES:
            for k in keys:
                if k in ("source_type", "role"):
                    continue   # their values are newer_case's to judge
                if e.get(k) is not None and not test(e[k]):
                    out.append(f"{which} has {k} {_shown(e[k], 40)}, not {kind}")
    return out


def damaged_manifest_message(f, damage: list[str]) -> str:
    """The refusal for a case.json that no valkyrie-ir wrote (edited by hand or replaced)."""
    return (f"{f} is not a valkyrie-ir case manifest ({_listed(damage)}): every case.json valkyrie-ir writes holds a "
            f"JSON object whose 'evidence' is a list of objects, each with an integer 'evidence_id', a 'path', a "
            f"'source_type' and a 'role'. Nothing was changed. If case.json was edited, 'valkyrie-ir case repair' "
            f"does not restore it; copy the last recorded version back from logs/manifests, or create a new case.")


def _real(p) -> Path:
    return Path(os.path.realpath(os.path.abspath(str(p))))


def _inside(child: Path, parent: Path) -> bool:
    try:
        return os.path.commonpath([str(child), str(parent)]) == str(parent)
    except ValueError:  # different drives
        return False


class Case:
    def __init__(self, root: Path, data: dict):
        self.root = _real(root)
        self.data = data

    # ----- layout -------------------------------------------------------------------------------------------
    @property
    def evidence_dir(self) -> Path:
        return self.root / "evidence"

    @property
    def analysis_dir(self) -> Path:
        return self.root / "analysis" / "valkyrie"

    @property
    def results_dir(self) -> Path:
        return self.analysis_dir / "results"

    @property
    def extracted_dir(self) -> Path:
        return self.analysis_dir / "extracted"

    @property
    def reports_dir(self) -> Path:
        return self.root / "reports"

    @property
    def logs_dir(self) -> Path:
        return self.root / "logs"

    @property
    def db_path(self) -> Path:
        return self.analysis_dir / "evidence.duckdb"

    @property
    def audit_path(self) -> Path:
        return self.logs_dir / "valkyrie-audit.jsonl"

    @property
    def manifest_path(self) -> Path:
        return self.root / CASE_FILE

    @property
    def snapshots_dir(self) -> Path:
        """Copies of every manifest state the audit log records (named by SHA-256), for ``case repair``."""
        return self.logs_dir / "manifests"

    # ----- paths --------------------------------------------------------------------------------------------
    def rel(self, path) -> str:
        """The path relative to the case root (POSIX separators) when it is inside the case, else absolute."""
        p = Path(os.path.abspath(str(path)))
        for candidate in (p, _real(p)):
            if _inside(candidate, self.root):
                return candidate.relative_to(self.root).as_posix() or "."
        return str(p)

    def resolve(self, recorded) -> Path | None:
        """A recorded path (relative to the case root, or absolute) as an absolute path in this case."""
        if not recorded:
            return None
        p = Path(recorded)
        return p if p.is_absolute() else self.root / p

    @property
    def evidence(self) -> list[dict]:
        return self.data.setdefault("evidence", [])

    def evidence_dirs(self) -> list[Path]:
        dirs = [_real(self.evidence_dir)]
        dirs += [_real(d) for d in self.data.get("evidence_dirs", [])]
        return dirs

    # ----- create / open ------------------------------------------------------------------------------------
    @classmethod
    def init(cls, root, case_id: str | None = None, evidence_dirs=()) -> "Case":
        root = _real(root)
        if (root / CASE_FILE).exists():
            raise CaseError(f"{root} already holds a case ({CASE_FILE} exists)")
        case_id = case_id or root.name
        if not _CASE_ID.fullmatch(case_id):
            raise CaseError(f"case id {case_id!r} must be 1-64 characters of letters, digits, '.', '_' or '-'")
        ev_dirs = [str(_real(d)) for d in evidence_dirs]
        for d in ev_dirs:
            if _inside(root, Path(d)):
                raise CaseError(f"the case directory {root} is inside the evidence directory {d}")
        root.mkdir(parents=True, exist_ok=True)
        existing = [p.name for p in root.iterdir() if p.name not in ("evidence",) + OUTPUT_DIRS]
        # An output directory that already holds files is another case's (its audit log, store or reports).
        for d in OUTPUT_DIRS:
            if os.path.lexists(root / d) and (not (root / d).is_dir() or (root / d).is_symlink()
                                              or any(f for _r, _d, f in os.walk(root / d))):
                existing.append(f"{d}/")
        if existing:
            raise CaseError(f"{root} is not empty ({', '.join(sorted(existing)[:5])}). Create the case in a new "
                            f"directory and copy the exports into its evidence/ folder.")
        case = cls(root, {
            "case_id": case_id,
            "created_utc": utc_now(),
            "created_by_tool": __version__,
            "evidence_dirs": ev_dirs,
            "evidence": [],
        })
        for d in (case.evidence_dir, case.analysis_dir, case.results_dir, case.reports_dir, case.logs_dir):
            d.mkdir(parents=True, exist_ok=True)
        case.save()
        return case

    @classmethod
    def open(cls, root) -> "Case":
        root = _real(root)
        f = root / CASE_FILE
        if not f.is_file():
            raise CaseError(f"{root} is not a VALKYRIE case (no {CASE_FILE}); run 'valkyrie-ir case init {root}'")
        try:
            with open(f, encoding="utf-8") as fh:
                data = json.load(fh)
        except (OSError, UnicodeDecodeError, json.JSONDecodeError, RecursionError) as e:
            raise CaseError(f"cannot read {f}: {e}") from None
        # Before anything is created, locked or recorded: a refused command leaves the case as it was. What a later
        # valkyrie-ir states comes first, since a later release may also lay out its entries differently.
        needed, reasons = newer_case(data) if isinstance(data, dict) else (None, [])
        if reasons:
            raise CaseError(newer_case_message(needed, reasons))
        damage = manifest_damage(data)
        if damage:
            raise CaseError(damaged_manifest_message(f, damage))
        case = cls(root, data)
        for d in OUTPUT_DIRS + ("analysis/valkyrie", "analysis/valkyrie/results"):
            p = root / d
            if p.is_symlink():
                raise CaseError(f"{p} is a symbolic link; output directories must be real directories")
        for d in (case.analysis_dir, case.results_dir, case.reports_dir, case.logs_dir):
            case.guard_output(d)
            d.mkdir(parents=True, exist_ok=True)
        return case

    def save(self) -> Path:
        """Write case.json. A manifest whose content needs a later reader (min_reader_needed) gets that min_reader
        first; one that this version would then refuse to open (newer_case) is not written, so that no command leaves
        a case this version cannot read."""
        need = min_reader_needed(self.data)
        if need is not None:
            have = version_key(self.data.get("min_reader"))
            if have is None or have < version_key(need):
                self.data["min_reader"] = need
        _needed, reasons = newer_case(self.data)
        if reasons:
            raise CaseError(f"case.json was not written: valkyrie-ir {__version__} could not open the case it would "
                            f"write ({_listed(reasons)})")
        target = self.guard_output(self.manifest_path)
        tmp = target.with_name(CASE_FILE + ".tmp")
        self.guard_output(tmp)
        with open(tmp, "w", encoding="utf-8") as fh:
            json.dump(self.data, fh, indent=2, sort_keys=True, ensure_ascii=True)
            fh.write("\n")
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp, target)
        return target

    def manifest_sha256(self) -> str:
        return sha256_file(self.manifest_path)[0]

    def snapshot_manifest(self) -> str:
        """Keep a copy of the current case.json under logs/manifests/<sha256>.json; returns the SHA-256."""
        data = self.manifest_path.read_bytes()
        sha = hashlib.sha256(data).hexdigest()
        self.guard_output(self.snapshots_dir)
        self.snapshots_dir.mkdir(parents=True, exist_ok=True)
        target = self.guard_output(self.snapshots_dir / f"{sha}.json")
        if not target.exists():
            tmp = self.guard_output(self.snapshots_dir / f".{sha}.tmp")
            with open(tmp, "wb") as fh:
                fh.write(data)
                fh.flush()
                os.fsync(fh.fileno())
            os.replace(tmp, target)
        return sha

    def prune_snapshots(self, keep: str) -> None:
        """Remove every snapshot but ``keep`` (the version the audit log now records as the last one): 'case repair'
        only ever restores the last recorded version."""
        if not re.fullmatch(r"[0-9a-f]{64}", keep or "") or not (self.snapshots_dir / f"{keep}.json").is_file():
            return
        for p in self.snapshots_dir.glob("*.json"):
            if re.fullmatch(r"[0-9a-f]{64}\.json", p.name) and p.name != f"{keep}.json":
                self.guard_output(p).unlink(missing_ok=True)

    def load_snapshot(self, sha: str) -> dict | None:
        """The manifest state with this SHA-256, if a snapshot of it exists and is intact."""
        p = self.snapshots_dir / f"{sha}.json"
        if not re.fullmatch(r"[0-9a-f]{64}", sha or "") or not p.is_file() or p.is_symlink():
            return None
        data = p.read_bytes()
        if hashlib.sha256(data).hexdigest() != sha:
            return None
        try:
            return json.loads(data.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError):
            return None

    # ----- guards -------------------------------------------------------------------------------------------
    def _entry_files(self, e: dict) -> set[str]:
        # realpath is recorded resolved, and extracted copies live in the case's own (non-symlink) analysis/ tree,
        # so joining with the (resolved) root gives the real path without a system call per entry.
        files = {str(self.resolve(e[key])) for key in ("realpath", "extracted_path") if e.get(key)}
        # Sidecar files (files read with an evidence file, see ingest.read_sidecar).
        files |= {str(self.resolve(s["realpath"])) for s in e.get("sidecars") or [] if s.get("realpath")}
        return files

    def _index(self) -> dict:
        """Lookups over the evidence entries, kept up to date as entries are added, so that guarding an output or
        looking up a SHA-256 costs the same however many entries the case holds: the evidence files and the (device,
        inode) of each, the entries by SHA-256, the source types of parsed evidence and the highest evidence id.
        Entries are only ever appended to the list, or the list (or the whole manifest) is replaced, which builds the
        index again; the id, paths, SHA-256, role and source type of an entry in the list never change. The (device,
        inode) of a file is read once per command; a file that does not exist yet is looked up again on every
        guard."""
        ev = self.evidence
        st = self.__dict__.get("_ix")
        if st is None or st["list"] is not ev or st["seen"] > len(ev):
            st = self._ix = {"list": ev, "seen": 0, "files": set(), "inodes": set(), "absent": set(), "by_sha": {},
                             "parsed_sources": set(), "max_id": 0}
        if st["seen"] < len(ev):
            for e in ev[st["seen"]:]:
                new = self._entry_files(e) - st["files"]
                st["files"] |= new
                st["absent"] |= new
                if e.get("sha256"):
                    st["by_sha"].setdefault(e["sha256"], []).append(e)
                if e.get("role") == "parsed":
                    st["parsed_sources"].add(e.get("source_type"))
                if isinstance(e.get("evidence_id"), int):
                    st["max_id"] = max(st["max_id"], e["evidence_id"])
            st["seen"] = len(ev)
        return st

    def _guard_state(self) -> dict:
        st = self._index()
        for p in list(st["absent"]):
            try:
                s = os.stat(p)
            except OSError:
                continue
            st["inodes"].add((s.st_dev, s.st_ino))
            st["absent"].discard(p)
        return st

    def _evidence_files(self) -> set[str]:
        return self._guard_state()["files"]

    def _evidence_inodes(self) -> set[tuple[int, int]]:
        return self._guard_state()["inodes"]

    def guard_output(self, path) -> Path:
        """Return the resolved output path, or raise if it could touch evidence."""
        target = _real(path)
        allowed = [_real(self.root / d) for d in OUTPUT_DIRS]
        case_files = {_real(self.root / CASE_FILE), _real(self.root / (CASE_FILE + ".tmp"))}
        if target not in case_files and not any(_inside(target, a) for a in allowed):
            raise CaseError(f"refusing to write {target}: outside the case's analysis/, reports/ and logs/")
        for d in self.evidence_dirs():
            if _inside(target, d):
                raise CaseError(f"refusing to write {target}: inside evidence directory {d}")
        if str(target) in self._evidence_files():
            raise CaseError(f"refusing to write {target}: it is an evidence file")
        if os.path.exists(target):
            st = os.stat(target)
            if (st.st_dev, st.st_ino) in self._evidence_inodes():
                raise CaseError(f"refusing to write {target}: it is a link to an evidence file")
        return target

    def check_evidence_location(self, path: Path) -> Path | None:
        """Refuse evidence where VALKYRIE writes. Returns a directory to protect, if the file is outside the case."""
        real = _real(path)
        for d in OUTPUT_DIRS:
            if _inside(real, _real(self.root / d)):
                raise CaseError(f"{real} is inside the case's {d}/ directory, which VALKYRIE writes to; "
                                f"move it to {self.evidence_dir}")
        parent = real.parent
        if parent == self.root:
            raise CaseError(f"{real} is in the case's top directory; move it to {self.evidence_dir}")
        if _inside(real, self.root):
            return None
        if any(_inside(real, d) for d in self.evidence_dirs()):
            return None
        if _inside(self.root, parent):
            raise CaseError(f"{real} is in a directory that contains the case, so that directory cannot be "
                            f"protected from writes. Copy the file into {self.evidence_dir} and intake the copy.")
        return parent

    def protect_dir(self, d: Path) -> None:
        d = str(_real(d))
        if d not in self.data.setdefault("evidence_dirs", []):
            self.data["evidence_dirs"].append(d)

    def next_evidence_id(self) -> int:
        return 1 + self._index()["max_id"]

    def find_by_sha256(self, sha256: str) -> dict | None:
        """The parsed evidence, zip container or recognized file with this content, if any. Entries that were not
        parsed (skipped, duplicate or not-parsed zip members) do not count: their content is not in the analysis. A
        recognized file (another tool's output, recorded and hashed, never parsed) counts: a later intake of it would
        give the same answer."""
        return next(iter(self.with_sha256(sha256)), None)

    def with_sha256(self, sha256: str) -> list[dict]:
        """The parsed evidence, zip containers and recognized files with this content, in manifest order."""
        return [e for e in self._index()["by_sha"].get(sha256, ())
                if e.get("role") in ("parsed", "container", "recognized")]

    def has_parsed(self, source_type: str) -> bool:
        """Whether the case holds parsed evidence of this source type."""
        return source_type in self._index()["parsed_sources"]

    def members_of(self, container_id: int) -> list[dict]:
        return [e for e in self.evidence if e.get("container_evidence_id") == container_id]

    def by_id(self, eid: int) -> dict | None:
        for e in self.evidence:
            if e["evidence_id"] == eid:
                return e
        return None
