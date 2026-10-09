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
_CASE_ID = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$")


class CaseError(Exception):
    """A user-facing error about the case or its evidence."""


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
        if not _CASE_ID.match(case_id):
            raise CaseError(f"case id {case_id!r} must be 1-64 characters of letters, digits, '.', '_' or '-'")
        ev_dirs = [str(_real(d)) for d in evidence_dirs]
        for d in ev_dirs:
            if _inside(root, Path(d)):
                raise CaseError(f"the case directory {root} is inside the evidence directory {d}")
        root.mkdir(parents=True, exist_ok=True)
        existing = [p.name for p in root.iterdir() if p.name not in ("evidence",) + OUTPUT_DIRS]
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
        except (OSError, json.JSONDecodeError) as e:
            raise CaseError(f"cannot read {f}: {e}") from None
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
    def _evidence_files(self) -> set[str]:
        # realpath is recorded resolved, and extracted copies live in the case's own (non-symlink) analysis/ tree,
        # so joining with the (resolved) root gives the real path without a system call per entry.
        return {str(self.resolve(e[key])) for e in self.evidence for key in ("realpath", "extracted_path")
                if e.get(key)}

    def _evidence_inodes(self) -> set[tuple[int, int]]:
        out = set()
        for p in self._evidence_files():
            if os.path.exists(p):
                st = os.stat(p)
                out.add((st.st_dev, st.st_ino))
        return out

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
        return 1 + max((e["evidence_id"] for e in self.evidence), default=0)

    def find_by_sha256(self, sha256: str) -> dict | None:
        """The parsed evidence or zip container with this content, if any. Entries that were not parsed (skipped,
        duplicate or not-parsed zip members) do not count: their content is not in the analysis."""
        for e in self.evidence:
            if e.get("sha256") == sha256 and e.get("role") in ("parsed", "container"):
                return e
        return None

    def members_of(self, container_id: int) -> list[dict]:
        return [e for e in self.evidence if e.get("container_evidence_id") == container_id]

    def by_id(self, eid: int) -> dict | None:
        for e in self.evidence:
            if e["evidence_id"] == eid:
                return e
        return None
