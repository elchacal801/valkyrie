"""Hash-chained, append-only audit log of every command run against a case.

Each line is a JSON object. ``hash`` is SHA-256 over the previous entry's hash and the canonical JSON of the entry
without its own ``hash`` field, so editing, removing or reordering any line breaks the chain from that point on.
"""

import json
import os
import platform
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


def utc_now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ")


@contextmanager
def _locked(path: Path):
    path.parent.mkdir(parents=True, exist_ok=True)
    with open(path, "a+", encoding="utf-8") as f:
        if fcntl is not None:
            fcntl.flock(f.fileno(), fcntl.LOCK_EX)
        try:
            yield f
        finally:
            if fcntl is not None:
                fcntl.flock(f.fileno(), fcntl.LOCK_UN)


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


def append(path: Path, command: str, argv: list, inputs: list | None = None, outputs: list | None = None,
           result: dict | None = None) -> dict:
    """Append one entry and return it. ``inputs`` and ``outputs`` are lists of {path, sha256}."""
    with _locked(path) as f:
        f.seek(0)
        prev, seq = GENESIS, 0
        for line in f:
            line = line.strip()
            if not line:
                continue
            last = json.loads(line)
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
        f.write(json.dumps(entry, ensure_ascii=False, sort_keys=True) + "\n")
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


def recorded_outputs(path: Path) -> dict[str, str]:
    """Latest recorded SHA-256 of every output path in the log."""
    out: dict[str, str] = {}
    if not path.exists():
        return out
    with open(path, encoding="utf-8") as f:
        for line in f:
            if line.strip():
                for o in json.loads(line).get("outputs", []):
                    out[o["path"]] = o["sha256"]
    return out
