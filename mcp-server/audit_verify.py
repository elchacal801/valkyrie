#!/usr/bin/env python3
"""Check the hash chain of a VALKYRIE MCP server audit log.

    python3 mcp-server/audit_verify.py <case>/logs/tool-execution.jsonl
    python3 mcp-server/audit_verify.py --head <log>     # prints "COUNT HASH"
    python3 mcp-server/audit_verify.py <log> --expect-head COUNT HASH

Each entry of logs/tool-execution.jsonl carries ``prev_hash`` (the previous
entry's ``entry_hash``; 64 zeros for the first) and ``entry_hash`` =
SHA-256 of the UTF-8 text prev_hash + the entry's other fields as canonical
JSON (sorted keys, no whitespace, non-ASCII characters unescaped).

Verification detects an edited entry, and an entry deleted or inserted before
the last one, unless whoever changed the file also recomputed every later hash:
the chain has no key. Entries removed from the end, or a whole regenerated log,
are detected only against a head recorded outside the agent's reach: record
``--head`` output, then check with ``--expect-head``, which fails unless entry
COUNT still has that hash.

Exit status: 0 if the chain is intact, 1 otherwise.
"""

import argparse
import os
import re
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from parsers.common import verify_audit_log  # noqa: E402


def main(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(prog="audit_verify.py",
                                     description="Check the hash chain of logs/tool-execution.jsonl.")
    parser.add_argument("log", help="path to a tool-execution.jsonl file")
    parser.add_argument("--head", action="store_true", help="print 'COUNT HASH' of the verified chain")
    parser.add_argument("--expect-head", nargs=2, metavar=("COUNT", "HASH"),
                        help="fail unless entry COUNT has entry_hash HASH (a head recorded earlier)")
    args = parser.parse_args(argv)
    expect = None
    if args.expect_head:
        count, head = args.expect_head
        if not re.fullmatch(r"[0-9]+", count) or not re.fullmatch(r"[0-9a-fA-F]{64}", head):
            parser.error("--expect-head takes COUNT (a non-negative integer) and a 64-hex-digit HASH")
        expect = (int(count), head.lower())
    try:
        ok, count, message, head = verify_audit_log(args.log, expect)
    except OSError as e:
        print(f"FAILED: cannot read {args.log!r}: {e.strerror or e}")
        return 1
    if not ok:
        print(f"FAILED: {message}")
        return 1
    print(f"{count} {head}" if args.head else f"OK: {count} entries, {message}, head {head}")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
