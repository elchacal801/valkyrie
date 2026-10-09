"""Case layout, manifest and the evidence write guard.

Layout (created by ``valkyrie-ir case init``)::

    <case>/case.json                 manifest: case id, evidence files, hashes, acquisition metadata
    <case>/evidence/                 put exports here and make them read-only (never written by VALKYRIE)
    <case>/analysis/valkyrie/        derived, rebuildable store (evidence.duckdb) and result tables
    <case>/reports/                  generated reports
    <case>/logs/valkyrie-audit.jsonl hash-chained audit log

VALKYRIE writes only to ``case.json`` and below ``analysis/``, ``reports/`` and ``logs/``. Every output path is
checked by :meth:`Case.guard_output` before it is opened, after resolving symlinks, so an output can never land in an
evidence directory or on an evidence file.
"""

import json
import os
import re
from pathlib import Path

from valkyrie_ir import __version__
from valkyrie_ir.audit import utc_now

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
        with open(f, encoding="utf-8") as fh:
            data = json.load(fh)
        case = cls(root, data)
        for d in (case.analysis_dir, case.results_dir, case.reports_dir, case.logs_dir):
            case.guard_output(d)
            d.mkdir(parents=True, exist_ok=True)
        return case

    def save(self) -> Path:
        target = self.guard_output(self.root / CASE_FILE)
        tmp = target.with_name(CASE_FILE + ".tmp")
        self.guard_output(tmp)
        with open(tmp, "w", encoding="utf-8") as fh:
            json.dump(self.data, fh, indent=2, sort_keys=True, ensure_ascii=False)
            fh.write("\n")
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp, target)
        return target

    # ----- guards -------------------------------------------------------------------------------------------
    def _evidence_inodes(self) -> set[tuple[int, int]]:
        out = set()
        for e in self.evidence:
            for key in ("realpath", "extracted_path"):
                p = e.get(key)
                if p and os.path.exists(p):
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
        for e in self.evidence:
            if str(target) == e.get("realpath"):
                raise CaseError(f"refusing to write {target}: it is an evidence file")
        if os.path.exists(target):
            st = os.stat(target)
            if (st.st_dev, st.st_ino) in self._evidence_inodes():
                raise CaseError(f"refusing to write {target}: it is a link to an evidence file")
        return target

    def check_evidence_location(self, path: Path) -> None:
        """Evidence must not live where VALKYRIE writes."""
        real = _real(path)
        for d in OUTPUT_DIRS:
            if _inside(real, _real(self.root / d)):
                raise CaseError(f"{real} is inside the case's {d}/ directory, which VALKYRIE writes to; "
                                f"move it to {self.evidence_dir}")
        if real == _real(self.root / CASE_FILE):
            raise CaseError(f"{real} is the case manifest, not evidence")

    def next_evidence_id(self) -> int:
        return 1 + max((e["evidence_id"] for e in self.evidence), default=0)

    def find_by_sha256(self, sha256: str) -> dict | None:
        for e in self.evidence:
            if e["sha256"] == sha256:
                return e
        return None
