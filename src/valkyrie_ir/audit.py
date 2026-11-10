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


def _open_append(path: Path, create: bool = True):
    """Open the log for read/append without following a symlink, and refuse anything but a plain, singly linked file.
    Without ``create``, a log that does not exist is not made."""
    flags = os.O_RDWR | os.O_APPEND | getattr(os, "O_NOFOLLOW", 0)
    if create:
        path.parent.mkdir(parents=True, exist_ok=True)
        flags |= os.O_CREAT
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


def _is_int(v) -> bool:
    return isinstance(v, int) and not isinstance(v, bool)


def _files_problem(v, name: str) -> str | None:
    if not isinstance(v, list):
        return f"its '{name}' is not a list"
    for x in v:
        if not (isinstance(x, dict) and isinstance(x.get("path"), str) and isinstance(x.get("sha256"), str)):
            return f"its '{name}' holds an item that is not an object with a 'path' and a 'sha256' string"
    return None


def entry_problem(e) -> str | None:
    """Why a parsed line of the log is not an entry this module wrote, or None when it is one: a JSON object with an
    integer ``seq``, the strings ``hash``, ``prev_hash`` and ``command``, an ``argv`` list, ``inputs`` and
    ``outputs`` lists of {path, sha256} and a ``result`` object."""
    if not isinstance(e, dict):
        kind = {list: "a list", str: "a string", type(None): "null", bool: "true or false"}.get(type(e), "a number")
        return f"it holds {kind}, not an object"
    if not _is_int(e.get("seq")):
        return "it has no integer 'seq'"
    for k in ("hash", "prev_hash", "command"):
        if not isinstance(e.get(k), str):
            return f"it has no '{k}' string"
    if not isinstance(e.get("argv", []), list):
        return "its 'argv' is not a list"
    for k in ("inputs", "outputs"):
        why = _files_problem(e.get(k, []), k)
        if why:
            return why
    if not isinstance(e.get("result", {}), dict):
        return "its 'result' is not an object"
    return None


def _read_lines(path: Path):
    """(line number, the parsed line or None, why it is not an entry or None) for every line of the log that is not
    blank. A line that is not valid UTF-8 or not valid JSON gives None with the reason."""
    with open(path, "rb") as f:
        for lineno, raw in enumerate(f, 1):
            if not raw.strip():
                continue
            try:
                obj = json.loads(raw.decode("utf-8"))
            except UnicodeDecodeError:
                yield lineno, None, "not valid UTF-8"
                continue
            except (json.JSONDecodeError, RecursionError) as e:
                yield lineno, None, f"not valid JSON ({e})" if isinstance(e, json.JSONDecodeError) else \
                    "not valid JSON (nested too deeply)"
                continue
            why = entry_problem(obj)
            yield lineno, obj, (f"not an audit entry ({why})" if why else None)


def entries(path: Path, skip_invalid: bool = False) -> list[dict]:
    """All entries; raises AuditError on a line that is not valid UTF-8, not valid JSON (for example a torn last
    write) or not an entry (entry_problem). With ``skip_invalid`` such lines are left out instead ('verify' reports
    them with the chain)."""
    out = []
    if not path.exists():
        return out
    for lineno, obj, why in _read_lines(path):
        if why is None:
            out.append(obj)
        elif not skip_invalid:
            raise AuditError(f"audit log {path} line {lineno} is {why}. The log may have been "
                             f"cut by a crash or a full disk, or edited. It is not repaired automatically; copy it "
                             f"aside and inspect it before continuing.")
    return out


def head(path: Path) -> tuple[int, str]:
    e = entries(path)
    return (e[-1]["seq"], e[-1]["hash"]) if e else (0, GENESIS)


def check_appendable(path: Path) -> None:
    """Raise AuditError unless the log exists, is a plain file, holds at least one entry and ends with a whole
    entry and a line break, so that a command which changes a case finds out before it changes anything that it
    could not record the change."""
    advice = ("Every case has an audit log that starts with its 'case init' entry, and a command that changes the "
              "case appends to it. Nothing was changed. Restore the log from a backup, or create a new case and "
              "intake the evidence again; 'valkyrie-ir verify' reports what else differs.")
    if not os.path.lexists(path):
        raise AuditError(f"the audit log {path} is missing. {advice}")
    f = _open_append(path, create=False)
    try:
        if _last_entry(f, path) is None:
            raise AuditError(f"the audit log {path} is empty. {advice}")
    finally:
        f.close()


_TAIL_BLOCK = 64 * 1024


def _last_entry(f, path: Path) -> dict | None:
    """The last entry of the log open as ``f``, read back from the end of the file, so that an append costs the same
    however long the log is; None for an empty log. Raises AuditError when the last line is not a whole entry (cut
    by a crash or a full disk, or edited). Every command that changes a case reads the whole log first
    (``entries``), and ``verify`` checks the whole chain."""
    b = getattr(f, "buffer", f)
    pos = b.seek(0, os.SEEK_END)
    buf = b""
    while pos > 0:
        n = min(_TAIL_BLOCK, pos)
        pos -= n
        b.seek(pos)
        buf = b.read(n) + buf
        body = buf.rstrip()
        if not body:
            continue
        i = body.rfind(b"\n")
        if i < 0 and pos > 0:
            continue
        if b"\n" not in buf[len(body):]:
            raise AuditError(f"the last line of the audit log {path} does not end with a line break (a write was cut "
                             f"short, or the log was edited); refusing to append")
        try:
            last = json.loads(body[i + 1:].decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError):
            last = None
        if not (isinstance(last, dict) and isinstance(last.get("hash"), str) and isinstance(last.get("seq"), int)):
            raise AuditError(f"the last line of the audit log {path} is not a valid entry; refusing to append")
        return last
    return None


def append(path: Path, command: str, argv: list, inputs: list | None = None, outputs: list | None = None,
           result: dict | None = None) -> dict:
    """Append one entry and return it. ``inputs`` and ``outputs`` are lists of {path, sha256}. Only the last line of
    the log is read (under an exclusive lock), for the hash and sequence number that the new entry continues."""
    with _locked(path) as f:
        last = _last_entry(f, path)
        prev, seq = (last["hash"], last["seq"]) if last else (GENESIS, 0)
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
    for lineno, entry, why in _read_lines(path):
        if entry is None and why.startswith("not valid JSON"):
            problems.append(f"line {lineno}: {why}")
            return False, n, problems
        if why:   # not valid UTF-8, or JSON that is not an entry: reported, and the lines after it are still checked
            problems.append(f"line {lineno}: {why}")
            continue
        n += 1
        if entry["seq"] != n:
            problems.append(f"line {lineno}: sequence {entry['seq']} where {n} was expected")
        if entry["prev_hash"] != prev:
            problems.append(f"line {lineno}: prev_hash does not match the previous entry")
        try:
            good = _entry_hash(entry["prev_hash"], entry) == entry["hash"]
        except (TypeError, ValueError):   # a value canonical JSON cannot write
            good = False
        if not good:
            problems.append(f"line {lineno}: entry hash does not match its content")
        prev = entry["hash"]
    with open(path, "rb") as f:
        size = f.seek(0, os.SEEK_END)
        if size:
            f.seek(size - 1)
            if f.read(1) != b"\n":
                problems.append("the last line does not end with a line break (a write was cut short, or the log "
                                "was edited); commands that change the case refuse to append to it")
    return not problems, n, problems


def recorded_outputs(path: Path, normalize=None) -> dict[str, str]:
    """Latest recorded SHA-256 of every output path in the log (unparseable lines are skipped; verify reports them).

    ``normalize`` maps each recorded path to a key, so that a file recorded once by an absolute path and later by a
    case-relative path counts as one file, with the latest hash.
    """
    norm = normalize or (lambda p: p)
    out: dict[str, str] = {}
    if not path.exists():
        return out
    for _lineno, e, why in _read_lines(path):
        if why is None:
            for o in e.get("outputs", []):
                out[norm(o["path"])] = o["sha256"]
    return out


def recorded_inputs(path: Path, normalize=None) -> set[tuple[str, str]]:
    """Every (path, sha256) that a successful intake recorded (paths mapped by ``normalize``, as above)."""
    norm = normalize or (lambda p: p)
    out: set[tuple[str, str]] = set()
    if not path.exists():
        return out
    for _lineno, e, why in _read_lines(path):
        if why is None and e.get("command") == "intake":
            for i in e.get("inputs", []):
                out.add((norm(i["path"]), i["sha256"]))
    return out
