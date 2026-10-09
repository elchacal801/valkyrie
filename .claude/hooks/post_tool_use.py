#!/usr/bin/env python3
"""VALKYRIE tool-call audit hook: hash-chained log of Claude Code tool calls.

Appends one JSON line per hook event to ``<case>/logs/claude-tool-calls.jsonl``.
Register this script under ``PostToolUse`` (calls that succeeded) and
``PostToolUseFailure`` (calls that started and failed, e.g. a Bash command that
exited non-zero); ``PermissionDenied`` (auto-mode denials) is optional. A call
rejected before it runs (unknown tool, invalid input, a deny rule, a PreToolUse
block, a manual denial) fires none of these events and leaves no entry here;
only an auto-mode denial fires PermissionDenied.

Each entry records ``hook_event_name``, the tool input (strings over 4096
characters are replaced by their length and SHA-256), and the SHA-256 of the
canonical JSON of the tool's result: ``tool_response`` for PostToolUse,
``error`` for PostToolUseFailure. ``response_field`` names the field hashed.
Failures also record ``is_interrupt`` and the first line of ``error``
(``Exit code N`` when a Bash command ran and exited); PermissionDenied records
``reason``.

Entries are hash-chained (``prev_hash`` / ``entry_hash``). ``--verify`` detects
an edited entry, and an entry deleted or inserted before the last one, unless
whoever changed the file also recomputed the hashes from that entry on. The
chain has no key, so it cannot by itself detect entries removed from the end of
the file, or a whole file regenerated with consistent hashes. Those need a head
recorded outside the agent's reach::

    post_tool_use.py --head <log>                         # prints "COUNT HASH"
    post_tool_use.py --verify <log> --expect-head COUNT HASH

The second command fails unless entry COUNT of the current file still has the
recorded hash, which holds only if entries 1..COUNT are unchanged. Both can run
while hooks append: they wait for an append in progress, then check the file as
it stood at that point.

Lines are written ASCII-only (``ensure_ascii``), so the file never holds a raw
U+2028/U+2029/U+0085, and the log is read in binary and split on ``\\n`` only.
Logs whose lines hold raw (unescaped) UTF-8 still verify.

This log complements, and never replaces, the MCP server's own
``logs/tool-execution.jsonl``. It uses a separate file because the schemas differ.

Case directory resolution, in order:
  1. ``$VALKYRIE_CASE_DIR``
  2. the case root containing the session's working directory (``.../cases/<id>``)
  3. ``~/.valkyrie/audit`` (never another case's directory)

All data is handled as JSON values in-process; nothing from the tool call is
interpolated into a shell or code string. The hook never blocks a tool call. If
an entry cannot be written, it exits 2 and prints the error on stderr and as a
``systemMessage``. On PostToolUse and PostToolUseFailure, Claude Code shows the
stderr to Claude (these events cannot block; the tool has already run) and the
``systemMessage`` to the user. On PermissionDenied it ignores the exit code and
stderr, so only the user is told, through the ``systemMessage``.

The log is never written inside evidence: a log path that resolves under
``$VALKYRIE_EVIDENCE_PATH`` or ``<case>/evidence`` (for example through a
symlinked ``logs/`` directory) is refused. The file itself is opened with
``O_NOFOLLOW`` and must be a regular file with a single link, so neither a
symlink nor a hard link planted at the log path (e.g. to an evidence file) is
written through. In each case the call is reported as not recorded.
"""

from __future__ import annotations

import argparse
import fcntl
import hashlib
import json
import os
import re
import stat
import sys
import time
from datetime import datetime, timezone

LOG_NAME = "claude-tool-calls.jsonl"
MAX_INLINE_CHARS = 4096  # larger string fields are stored as length + SHA-256
GENESIS = "0" * 64
TAIL_CHUNK = 64 * 1024  # bytes read per step while looking for the last line
VERIFY_LOCK_SECONDS = 30.0  # how long --verify/--head wait for an append in progress


def canonical(value) -> str:
    # The hash input. Unchanged from earlier versions so their logs still verify.
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False, default=str)


def sha256(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8", errors="replace")).hexdigest()


def compact(value):
    """Replace very large strings (e.g. Write content) with a digest."""
    if isinstance(value, str) and len(value) > MAX_INLINE_CHARS:
        return {"_omitted_chars": len(value), "_sha256": sha256(value)}
    if isinstance(value, dict):
        return {k: compact(v) for k, v in value.items()}
    if isinstance(value, list):
        return [compact(v) for v in value]
    return value


def case_dir_for(cwd: str) -> str:
    env = os.environ.get("VALKYRIE_CASE_DIR", "").strip()
    if env:
        return env
    match = re.search(r"^(.*?/cases/[^/]+)(/|$)", os.path.abspath(cwd or ""))
    if match and os.path.isdir(match.group(1)):
        return match.group(1)
    return os.path.join(os.path.expanduser("~"), ".valkyrie", "audit")


def last_line(handle, chunk_size: int = TAIL_CHUNK) -> bytes:
    """Return the last non-blank line of a binary file, stripped, or b"" if there is none.

    Reads backwards in chunks until a b"\\n" precedes that line or the start of the
    file is reached, so a line of any length is returned whole.
    """
    handle.seek(0, os.SEEK_END)
    pos = handle.tell()
    chunks: list[bytes] = []
    while pos > 0:
        step = min(chunk_size, pos)
        pos -= step
        handle.seek(pos)
        data = handle.read(step)
        if not chunks:
            data = data.rstrip()  # skip trailing newline / blank lines
            if not data:
                continue
        cut = data.rfind(b"\n")
        if cut != -1:
            chunks.append(data[cut + 1:])
            break
        chunks.append(data)
    return b"".join(reversed(chunks)).strip()


def last_entry_hash(handle, chunk_size: int = TAIL_CHUNK) -> str:
    line = last_line(handle, chunk_size)
    if not line:
        return GENESIS
    try:
        entry = json.loads(line.decode("utf-8"))
    except (ValueError, RecursionError):  # UnicodeDecodeError and JSONDecodeError are ValueErrors
        entry = None
    if isinstance(entry, dict) and isinstance(entry.get("entry_hash"), str):
        return entry["entry_hash"]
    # Not a line this hook wrote (torn write or tampering). Chain onto its raw bytes so
    # logging continues; verify_chain reports the line.
    return hashlib.sha256(line).hexdigest()


def _under(path: str, root: str) -> bool:
    try:
        return os.path.commonpath([path, root]) == root
    except ValueError:  # different drives or mixed absolute/relative paths
        return False


def refuse_evidence_location(log_path: str, case_dir: str) -> None:
    """Raise if the log would land inside evidence (same test as denylist.check_write_path)."""
    real = os.path.realpath(log_path)  # resolves a symlinked logs/ directory
    # VALKYRIE_EVIDENCE_PATH may name several paths, os.pathsep-separated (as the
    # PreToolUse hook and the MCP server read it).
    roots = [os.path.join(case_dir, "evidence")] + [
        part.strip() for part in os.environ.get("VALKYRIE_EVIDENCE_PATH", "").split(os.pathsep)]
    for root in filter(None, roots):
        real_root = os.path.realpath(root)
        if _under(real, real_root):
            raise PermissionError(f"log path {log_path} resolves to {real}, inside evidence ({real_root})")


def append_entry(log_path: str, entry: dict) -> dict:
    os.makedirs(os.path.dirname(log_path), exist_ok=True)
    # O_NOFOLLOW: a symlink planted at the log path (e.g. to an evidence file) is refused.
    fd = os.open(log_path, os.O_RDWR | os.O_APPEND | os.O_CREAT | os.O_NOFOLLOW, 0o666)
    st = os.fstat(fd)
    if not stat.S_ISREG(st.st_mode) or st.st_nlink != 1:  # a hard link would write into its other names
        os.close(fd)
        raise PermissionError(f"{log_path} is not a regular file with a single link "
                              f"(links: {st.st_nlink}); refusing to write through it")
    with open(fd, "a+b") as handle:
        fcntl.flock(handle, fcntl.LOCK_EX)  # parallel tool calls and subagents fire hooks concurrently
        try:
            entry["prev_hash"] = last_entry_hash(handle)
            entry["entry_hash"] = sha256(entry["prev_hash"] + canonical(
                {k: v for k, v in entry.items() if k not in ("prev_hash", "entry_hash")}))
            line = json.dumps(entry, ensure_ascii=True, default=str).encode("ascii") + b"\n"
            size = handle.seek(0, os.SEEK_END)
            if size:
                handle.seek(size - 1)
                if handle.read(1) != b"\n":
                    line = b"\n" + line  # never glue an entry onto a torn last line
            handle.write(line)  # "a" mode: always appended at the end
            handle.flush()
        finally:
            fcntl.flock(handle, fcntl.LOCK_UN)
    return entry


def _lock_shared(handle, timeout: float) -> None:
    deadline = time.monotonic() + timeout
    while True:
        try:
            fcntl.flock(handle, fcntl.LOCK_SH | fcntl.LOCK_NB)
            return
        except BlockingIOError:
            if time.monotonic() >= deadline:
                raise TimeoutError(f"{handle.name} is locked by another process (an append has not finished "
                                   f"in {timeout:g} s)") from None
            time.sleep(0.05)


def verify_chain(log_path: str, expect_head: tuple[int, str] | None = None,
                 lock_timeout: float | None = None) -> tuple[bool, int, str, str]:
    """Check a JSONL log chained as append_entry writes it.

    Each entry's ``entry_hash`` is sha256(``prev_hash`` + canonical(the other fields)), and
    the first ``prev_hash`` is GENESIS. Returns (ok, entries_checked, message, head_hash).
    With ``expect_head=(count, hash)``, also requires entry ``count`` to have that
    entry_hash (an externally recorded head). Never raises for malformed content: a bad
    line is reported as ``line N: ...``.

    Checks the file as it stood once any append in progress had finished: it waits for
    the writers' lock, notes the size and reads only that far, without holding the lock
    while it reads, so hooks never wait on a long check. Raises TimeoutError if the lock
    is not released within ``lock_timeout`` seconds (default VERIFY_LOCK_SECONDS).
    """
    prev = GENESIS
    count = 0
    anchor_ok = expect_head is not None and expect_head[0] == 0 and expect_head[1] == GENESIS

    def failed(lineno: int, why: str) -> tuple[bool, int, str, str]:
        return False, count, f"line {lineno}: {why} ({count} entries verified before it)", prev

    with open(log_path, "rb") as handle:
        _lock_shared(handle, VERIFY_LOCK_SECONDS if lock_timeout is None else lock_timeout)  # writers hold LOCK_EX
        unread = os.fstat(handle.fileno()).st_size  # appends only add bytes after this
        fcntl.flock(handle, fcntl.LOCK_UN)
        for lineno, raw in enumerate(handle, 1):  # binary iteration splits on b"\n" only
            if unread <= 0:
                break
            raw, unread = raw[:unread], unread - len(raw)
            if not raw.strip():
                continue
            try:
                text = raw.rstrip(b"\n").decode("utf-8")  # a torn line reads as unterminated
            except UnicodeDecodeError as exc:
                return failed(lineno, f"not valid UTF-8 ({exc.reason} at byte {exc.start})")
            try:
                entry = json.loads(text)
            except json.JSONDecodeError as exc:  # exc.msg may end in "at", as in str(exc)
                return failed(lineno, f"not valid JSON ({exc.msg}: column {exc.colno})")
            except (ValueError, RecursionError) as exc:
                return failed(lineno, f"not valid JSON ({type(exc).__name__})")
            if not isinstance(entry, dict):
                return failed(lineno, f"not a JSON object (found {type(entry).__name__})")
            body = {k: v for k, v in entry.items() if k not in ("prev_hash", "entry_hash")}
            if entry.get("prev_hash") != prev:
                return failed(lineno, "prev_hash does not match previous entry")
            if entry.get("entry_hash") != sha256(prev + canonical(body)):
                return failed(lineno, "entry_hash mismatch (entry modified)")
            prev = entry["entry_hash"]
            count += 1
            if expect_head is not None and count == expect_head[0]:
                if prev != expect_head[1]:
                    return (False, count, f"line {lineno}: entry {count} has entry_hash {prev}, but the recorded "
                                          f"head is {expect_head[1]}: entries 1..{count} were changed or "
                                          f"regenerated", prev)
                anchor_ok = True
    if expect_head is not None and not anchor_ok:
        if expect_head[0] == 0:
            return False, count, f"recorded head for 0 entries must be {GENESIS}", prev
        return (False, count, f"log has {count} entries but the recorded head is at entry {expect_head[0]}: "
                              f"entries were removed from the end", prev)
    return True, count, "chain intact", prev


def response_payload(data: dict) -> tuple[str | None, object]:
    """Pick the field holding the tool's result for this hook event."""
    for field in ("tool_response", "error"):  # PostToolUse, PostToolUseFailure
        if field in data:
            return field, data[field]
    return None, None  # e.g. PermissionDenied: the tool never ran


def build_entry(data: dict) -> dict:
    field, payload = response_payload(data)
    payload_text = canonical(payload)
    entry = {
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "hook_event_name": data.get("hook_event_name"),
        "session_id": data.get("session_id"),
        "tool_use_id": data.get("tool_use_id"),
        "tool_name": data.get("tool_name"),
        "tool_input": compact(data.get("tool_input")),
        "cwd": data.get("cwd"),
        "response_field": field,
        "response_sha256": sha256(payload_text),
        "response_length": len(payload_text),  # characters of the canonical JSON
    }
    if "is_interrupt" in data:
        entry["is_interrupt"] = data["is_interrupt"]
    if isinstance(data.get("error"), str):
        entry["error_first_line"] = compact(data["error"].split("\n", 1)[0])
    if "reason" in data:
        entry["reason"] = compact(data["reason"])
    return entry


def main() -> None:
    data = json.loads(sys.stdin.buffer.read())  # bytes: independent of the locale's encoding
    if not isinstance(data, dict):
        raise ValueError(f"hook input is a JSON {type(data).__name__}, not an object")
    entry = build_entry(data)
    case_dir = case_dir_for(data.get("cwd") or "")
    log_path = os.path.join(case_dir, "logs", LOG_NAME)
    refuse_evidence_location(log_path, case_dir)
    append_entry(log_path, entry)


def cli(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(
        prog="post_tool_use.py",
        description="Check the hash chain of a claude-tool-calls.jsonl file, or of any JSONL log chained the same "
                    "way (see verify_chain). Without arguments, runs as a Claude Code hook.")
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--verify", metavar="LOG", help="verify the chain; prints the entry count and head hash")
    mode.add_argument("--head", metavar="LOG",
                      help="print 'COUNT HASH' of a verified chain, to record outside the agent's reach")
    parser.add_argument("--expect-head", nargs=2, metavar=("COUNT", "HASH"),
                        help="with --verify: fail unless entry COUNT has entry_hash HASH (a recorded head)")
    args = parser.parse_args(argv)
    expect = None
    if args.expect_head:
        if args.verify is None:  # an empty LOG is still a LOG: it fails below as unreadable
            parser.error("--expect-head requires --verify")
        count, head = args.expect_head
        if not re.fullmatch(r"[0-9]+", count) or not re.fullmatch(r"[0-9a-f]{64}", head.lower()):
            parser.error("--expect-head takes COUNT (a non-negative integer) and a 64-hex-digit HASH")
        expect = (int(count), head.lower())
    log = args.verify if args.verify is not None else args.head
    try:
        ok, n, msg, head = verify_chain(log, expect)
    except TimeoutError as exc:
        print(f"FAILED: {exc}")
        return 1
    except OSError as exc:
        print(f"FAILED: cannot read {log!r}: {exc.strerror or exc}")
        return 1
    if not ok:
        print(f"FAILED: {msg}")
        return 1
    if args.head is not None:
        print(f"{n} {head}")
    else:
        print(f"OK: {n} entries, {msg}, head {head}" + (f", matches recorded head at entry {expect[0]}"
                                                         if expect else ""))
    return 0


if __name__ == "__main__":
    if len(sys.argv) > 1:
        sys.exit(cli(sys.argv[1:]))
    try:
        main()
    except Exception as exc:  # report, but never block: the tool call has already run
        message = f"VALKYRIE audit hook: this tool call was NOT recorded in {LOG_NAME}: {type(exc).__name__}: {exc}"
        print(message, file=sys.stderr)
        print(json.dumps({"systemMessage": message}))
        sys.exit(2)
    sys.exit(0)
