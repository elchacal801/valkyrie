#!/usr/bin/env python3
"""VALKYRIE PostToolUse hook: tamper-evident log of every Claude Code tool call.

Appends one JSON line per tool call to ``<case>/logs/claude-tool-calls.jsonl``.
Each entry records the tool input and the SHA-256 of the canonical JSON of the
tool response, and is hash-chained to the previous entry (``prev_hash`` /
``entry_hash``) so deletions or edits are detectable with ``verify_chain()``.

This log complements, and never replaces, the MCP server's own
``logs/tool-execution.jsonl``. It uses a separate file because the schemas differ.

Case directory resolution, in order:
  1. ``$VALKYRIE_CASE_DIR``
  2. the case root containing the session's working directory (``.../cases/<id>``)
  3. ``~/.valkyrie/audit`` (never another case's directory)

All data is handled as JSON values in-process; nothing from the tool call is
interpolated into a shell or code string. The hook never blocks a tool call.
"""

from __future__ import annotations

import fcntl
import hashlib
import json
import os
import re
import sys
from datetime import datetime, timezone

LOG_NAME = "claude-tool-calls.jsonl"
MAX_INLINE_CHARS = 4096  # larger string fields are stored as length + SHA-256
GENESIS = "0" * 64


def canonical(value) -> str:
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


def last_entry_hash(handle) -> str:
    handle.seek(0, os.SEEK_END)
    size = handle.tell()
    if size == 0:
        return GENESIS
    handle.seek(max(0, size - 65536))
    for line in reversed(handle.read().splitlines()):
        line = line.strip()
        if line:
            try:
                return json.loads(line).get("entry_hash", GENESIS)
            except json.JSONDecodeError:
                return sha256(line)  # chain onto whatever is there; verify_chain will flag it
    return GENESIS


def append_entry(log_path: str, entry: dict) -> dict:
    os.makedirs(os.path.dirname(log_path), exist_ok=True)
    with open(log_path, "a+", encoding="utf-8") as handle:
        fcntl.flock(handle, fcntl.LOCK_EX)  # parallel subagents fire hooks concurrently
        try:
            entry["prev_hash"] = last_entry_hash(handle)
            entry["entry_hash"] = sha256(entry["prev_hash"] + canonical(
                {k: v for k, v in entry.items() if k not in ("prev_hash", "entry_hash")}))
            handle.seek(0, os.SEEK_END)
            handle.write(json.dumps(entry, ensure_ascii=False, default=str) + "\n")
            handle.flush()
        finally:
            fcntl.flock(handle, fcntl.LOCK_UN)
    return entry


def verify_chain(log_path: str) -> tuple[bool, int, str]:
    """Return (ok, entries_checked, message) for a claude-tool-calls.jsonl file."""
    prev = GENESIS
    count = 0
    with open(log_path, encoding="utf-8") as handle:
        for lineno, line in enumerate(handle, 1):
            if not line.strip():
                continue
            entry = json.loads(line)
            body = {k: v for k, v in entry.items() if k not in ("prev_hash", "entry_hash")}
            if entry.get("prev_hash") != prev:
                return False, count, f"line {lineno}: prev_hash does not match previous entry"
            if entry.get("entry_hash") != sha256(prev + canonical(body)):
                return False, count, f"line {lineno}: entry_hash mismatch (entry modified)"
            prev = entry["entry_hash"]
            count += 1
    return True, count, "chain intact"


def main() -> None:
    data = json.load(sys.stdin)
    response = data.get("tool_response")
    response_text = canonical(response)
    entry = {
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "session_id": data.get("session_id"),
        "tool_use_id": data.get("tool_use_id"),
        "tool_name": data.get("tool_name"),
        "tool_input": compact(data.get("tool_input")),
        "cwd": data.get("cwd"),
        "response_sha256": sha256(response_text),
        "response_length": len(response_text),
    }
    append_entry(os.path.join(case_dir_for(data.get("cwd", "")), "logs", LOG_NAME), entry)


if __name__ == "__main__":
    if len(sys.argv) == 3 and sys.argv[1] == "--verify":
        ok, n, msg = verify_chain(sys.argv[2])
        print(f"{'OK' if ok else 'FAILED'}: {n} entries, {msg}")
        sys.exit(0 if ok else 1)
    try:
        main()
    except Exception as exc:  # audit logging must never block the tool call
        print(f"post_tool_use hook error: {exc}", file=sys.stderr)
    sys.exit(0)
