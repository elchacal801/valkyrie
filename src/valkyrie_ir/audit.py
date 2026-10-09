"""Hash-chained, append-only audit log of every command run against a case.

Each line is a JSON object. ``hash`` is SHA-256 over the previous entry's hash and the canonical JSON of the entry
without its own ``hash`` field, so editing, removing or reordering any line breaks the chain from that point on.
Removing lines from the end leaves a valid but shorter chain; reports therefore embed the head they were made
from, and ``valkyrie-ir verify --expect-head`` checks a head recorded elsewhere.
"""

import json
import os
import platform
import stat
import sys
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path

from valkyrie_ir import __version__
from valkyrie_ir.hashing import canonical_json, sha256_text

GENESIS = "0" * 64

try:  # POSIX
    import fcntl
except ImportError:  # pragma: no cover - Windows
    fcntl = None


class AuditError(Exception):
    pass


def utc_now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ")


def _open_append(path: Path):
    """Open the log for read/append without following a symlink, and refuse anything but a plain, singly linked file."""
    path.parent.mkdir(parents=True, exist_ok=True)
    flags = os.O_RDWR | os.O_APPEND | os.O_CREAT | getattr(os, "O_NOFOLLOW", 0)
    try:
        fd = os.open(path, flags, 0o644)
    except OSError as e:
        raise AuditError(f"cannot open the audit log {path} ({e}); it must be a regular file, not a link") from None
    st = os.fstat(fd)
    if not stat.S_ISREG(st.st_mode) or st.st_nlink != 1:
        os.close(fd)
        raise AuditError(f"the audit log {path} is not a regular, singly linked file; refusing to write to it")
    return os.fdopen(fd, "a+", encoding="utf-8")


@contextmanager
def _locked(path: Path):
    f = _open_append(path)
    try:
        if fcntl is not None:
            fcntl.flock(f.fileno(), fcntl.LOCK_EX)
        yield f
    finally:
        if fcntl is not None:
            fcntl.flock(f.fileno(), fcntl.LOCK_UN)
        f.close()


def _entry_hash(prev: str, entry: dict) -> str:
    body = {k: v for k, v in entry.items() if k != "hash"}
    return sha256_text(prev + canonical_json(body))


def _runtime() -> dict:
    try:
        import duckdb
        duck = duckdb.__version__
    except Exception:  # pragma: no cover
        duck = None
    return {"valkyrie_ir": __version__, "python": sys.version.split()[0], "duckdb": duck,
            "platform": platform.platform()}


def entries(path: Path) -> list[dict]:
    """All entries; raises AuditError on a line that is not valid JSON (for example a torn last write)."""
    out = []
    if not path.exists():
        return out
    with open(path, encoding="utf-8") as f:
        for lineno, line in enumerate(f, 1):
            if not line.strip():
                continue
            try:
                out.append(json.loads(line))
            except json.JSONDecodeError as e:
                raise AuditError(f"audit log {path} line {lineno} is not valid JSON ({e}). The log may have been "
                                 f"cut by a crash or a full disk. It is not repaired automatically; copy it aside "
                                 f"and inspect it before continuing.") from None
    return out


def head(path: Path) -> tuple[int, str]:
    e = entries(path)
    return (e[-1]["seq"], e[-1]["hash"]) if e else (0, GENESIS)


def append(path: Path, command: str, argv: list, inputs: list | None = None, outputs: list | None = None,
           result: dict | None = None) -> dict:
    """Append one entry and return it. ``inputs`` and ``outputs`` are lists of {path, sha256}."""
    with _locked(path) as f:
        f.seek(0)
        prev, seq = GENESIS, 0
        for lineno, line in enumerate(f, 1):
            if not line.strip():
                continue
            try:
                last = json.loads(line)
            except json.JSONDecodeError:
                raise AuditError(f"audit log {path} line {lineno} is not valid JSON; refusing to append") from None
            prev, seq = last["hash"], last["seq"]
        entry = {
            "seq": seq + 1,
            "ts_utc": utc_now(),
            "prev_hash": prev,
            "command": command,
            "argv": argv,
            "inputs": inputs or [],
            "outputs": outputs or [],
            "result": result or {},
            "runtime": _runtime(),
        }
        entry["hash"] = _entry_hash(prev, entry)
        f.seek(0, os.SEEK_END)
        f.write(json.dumps(entry, ensure_ascii=True, sort_keys=True) + "\n")
        f.flush()
        os.fsync(f.fileno())
    return entry


def verify(path: Path) -> tuple[bool, int, list[str]]:
    """Check the whole chain. Returns (ok, entries, problems)."""
    problems: list[str] = []
    if not path.exists():
        return False, 0, [f"audit log missing: {path}"]
    prev, n = GENESIS, 0
    with open(path, encoding="utf-8") as f:
        for lineno, line in enumerate(f, 1):
            if not line.strip():
                continue
            try:
                entry = json.loads(line)
            except json.JSONDecodeError as e:
                problems.append(f"line {lineno}: not valid JSON ({e})")
                return False, n, problems
            n += 1
            if entry.get("seq") != n:
                problems.append(f"line {lineno}: sequence {entry.get('seq')} where {n} was expected")
            if entry.get("prev_hash") != prev:
                problems.append(f"line {lineno}: prev_hash does not match the previous entry")
            if _entry_hash(entry.get("prev_hash", ""), entry) != entry.get("hash"):
                problems.append(f"line {lineno}: entry hash does not match its content")
            prev = entry.get("hash", "")
    return not problems, n, problems


def recorded_outputs(path: Path, normalize=None) -> dict[str, str]:
    """Latest recorded SHA-256 of every output path in the log (unparseable lines are skipped; verify reports them).

    ``normalize`` maps each recorded path to a key, so that a file recorded once by an absolute path (older versions)
    and later by a case-relative path counts as one file, with the latest hash.
    """
    norm = normalize or (lambda p: p)
    out: dict[str, str] = {}
    if not path.exists():
        return out
    with open(path, encoding="utf-8") as f:
        for line in f:
            if not line.strip():
                continue
            try:
                e = json.loads(line)
            except json.JSONDecodeError:
                continue
            for o in e.get("outputs", []):
                out[norm(o["path"])] = o["sha256"]
    return out


def recorded_inputs(path: Path, normalize=None) -> set[tuple[str, str]]:
    """Every (path, sha256) that a successful intake recorded (paths mapped by ``normalize``, as above)."""
    norm = normalize or (lambda p: p)
    out: set[tuple[str, str]] = set()
    if not path.exists():
        return out
    with open(path, encoding="utf-8") as f:
        for line in f:
            if not line.strip():
                continue
            try:
                e = json.loads(line)
            except json.JSONDecodeError:
                continue
            if e.get("command") == "intake":
                for i in e.get("inputs", []):
                    out.add((norm(i["path"]), i["sha256"]))
    return out
